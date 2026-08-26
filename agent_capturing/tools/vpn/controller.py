#!/usr/bin/env python3
"""
通用 VPN 管理器 —— 自动发现并控制所有 VPN/代理软件 (跨平台)

支持: Clash, WireGuard, OpenVPN, Shadowsocks, V2Ray, Surge, Tailscale, 系统VPN
平台:
  macOS:   pgrep / networksetup / open -a
  Windows: tasklist / 注册表系统代理 / Clash REST API (127.0.0.1:9090/9097)

用法:
  python tools/vpn/controller.py status          # 全部VPN状态
  python tools/vpn/controller.py start <name>    # 启动
  python tools/vpn/controller.py stop <name>     # 停止
  python tools/vpn/controller.py profile <name>  # 应用预置配置 (direct/proxy/global)
  python tools/vpn/controller.py mode global|rule|direct   # 同 profile (AGENTS.md 用法)
  python tools/vpn/controller.py proxy on|off    # 系统代理开关
"""

import json
import re
import subprocess
import sys
from pathlib import Path

IS_WINDOWS = sys.platform == "win32"

# Clash external controller 常见端口 (clash-verge-rev 默认 9097, 老版 9090)
CLASH_API_PORTS = [9097, 9090]
CLASH_PROXY_PORT = 7897
SYSTEM_PROXY_HOST = "127.0.0.1"


# ─── 平台原语 ────────────────────────────────────────────────

def _proc_running(pattern: str) -> bool:
    """按进程名关键字检测进程是否在运行 (macOS: pgrep; Windows: tasklist)"""
    try:
        if IS_WINDOWS:
            result = subprocess.run(
                ["tasklist", "/FO", "CSV", "/NH"],
                capture_output=True, text=True, timeout=10,
            )
            return pattern.lower() in result.stdout.lower()
        result = subprocess.run(
            ["pgrep", "-f", pattern], capture_output=True, text=True
        )
        return result.returncode == 0
    except Exception:
        return False


def _run_shell(cmd: str, timeout: int = 10) -> bool:
    try:
        subprocess.run(cmd, shell=True, timeout=timeout)
        return True
    except Exception:
        return False


def _http_json(method: str, path: str, body=None, timeout: float = 3.0):
    """对 Clash external controller 发 REST 请求 (urllib, 免依赖)"""
    import urllib.request
    last_err = None
    for port in CLASH_API_PORTS:
        url = f"http://127.0.0.1:{port}{path}"
        try:
            data = json.dumps(body).encode() if body is not None else None
            req = urllib.request.Request(url, data=data, method=method)
            req.add_header("Content-Type", "application/json")
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                text = resp.read().decode("utf-8", errors="replace")
                return json.loads(text) if text.strip() else {}
        except Exception as e:
            last_err = e
    raise ConnectionError(f"Clash API 不可达 ({CLASH_API_PORTS}): {last_err}")


# ─── Windows 系统代理 (注册表) ───────────────────────────────

_REG_PROXY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"


def _win_system_proxy_enabled() -> bool:
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _REG_PROXY) as key:
            value, _ = winreg.QueryValueEx(key, "ProxyEnable")
            return bool(value)
    except Exception:
        return False


def _win_set_system_proxy(enable: bool, server: str = None):
    import winreg
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _REG_PROXY, 0, winreg.KEY_ALL_ACCESS) as key:
        if enable:
            winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ,
                              server or f"{SYSTEM_PROXY_HOST}:{CLASH_PROXY_PORT}")
            winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 1)
        else:
            winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 0)
    # 广播设置变更, 让系统代理立即生效 (InternetSetOption)
    ps = (
        "$sig='[DllImport(\"wininet.dll\",SetLastError=true)]"
        "public static extern bool InternetSetOption(IntPtr h,int o,IntPtr b,int l)';"
        "$t=Add-Type -MemberDefinition $sig -Name W -Namespace P -PassThru;"
        "$t::InternetSetOption([IntPtr]::Zero,95,[IntPtr]::Zero,0);"
        "$t::InternetSetOption([IntPtr]::Zero,95,[IntPtr]::Zero,0)"
    )
    _run_shell(f'powershell -NoProfile -NonInteractive -Command "{ps}"')


# ─── 平台相关检测 ────────────────────────────────────────────

def _wg_interfaces() -> list:
    if IS_WINDOWS:
        try:
            result = subprocess.run(
                ["wireguard", "/tunnels"], capture_output=True, text=True, timeout=5)
            return [l.strip() for l in result.stdout.split("\n") if l.strip()]
        except Exception:
            return []
    try:
        result = subprocess.run(["sudo", "wg", "show"], capture_output=True, text=True, timeout=5)
        return [l.split(":")[0].replace("interface:", "").strip()
                for l in result.stdout.split("\n") if l.startswith("interface:")]
    except Exception:
        return []


def _system_vpn_interfaces() -> list:
    if IS_WINDOWS:
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command",
                 "(Get-NetIPAddress -AddressFamily IPv4 | Where-Object "
                 "{$_.InterfaceAlias -match 'VPN|TAP|TUN|WireGuard|OpenVPN|Clash'}"
                 ").InterfaceAlias"],
                capture_output=True, text=True, timeout=10,
            )
            return [l.strip() for l in result.stdout.split("\n") if l.strip()]
        except Exception:
            return []
    try:
        result = subprocess.run(["ifconfig"], capture_output=True, text=True, timeout=5)
        vpn_ifaces = []
        for line in result.stdout.split("\n"):
            if line.startswith(("utun", "ppp", "ipsec")):
                vpn_ifaces.append(line.split(":")[0])
        return [i for i in vpn_ifaces if i not in ("utun0", "utun1", "utun2", "utun3")]
    except Exception:
        return []


def _is_system_proxy_enabled() -> bool:
    if IS_WINDOWS:
        return _win_system_proxy_enabled()
    try:
        for svc in ["Wi-Fi", "Ethernet"]:
            result = subprocess.run(
                ["networksetup", "-getwebproxy", svc],
                capture_output=True, text=True, timeout=5
            )
            if "Enabled: Yes" in result.stdout:
                return True
        return False
    except Exception:
        return False


def _get_routing() -> dict:
    routing = {}
    if IS_WINDOWS:
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command",
                 "$r=Get-NetRoute -DestinationPrefix '0.0.0.0/0' | "
                 "Sort-Object RouteMetric,InterfaceMetric | Select-Object -First 1; "
                 "'{0}|{1}' -f $r.NextHop, $r.InterfaceAlias"],
                capture_output=True, text=True, timeout=10,
            )
            gateway, iface = (result.stdout.strip().split("|") + ["", ""])[:2]
            routing["gateway"] = gateway
            routing["interface"] = iface
        except Exception:
            pass
        routing["tunnel_interfaces"] = _system_vpn_interfaces()
        return routing

    try:
        result = subprocess.run(["route", "-n", "get", "default"],
                                capture_output=True, text=True, timeout=5)
        for line in result.stdout.split("\n"):
            if "interface:" in line:
                routing["interface"] = line.split("interface:")[1].strip()
            if "gateway:" in line:
                routing["gateway"] = line.split("gateway:")[1].strip()
    except Exception:
        pass
    try:
        result = subprocess.run(["ifconfig"], capture_output=True, text=True, timeout=5)
        routing["tunnel_interfaces"] = [
            l.split(":")[0] for l in result.stdout.split("\n")
            if "inet " in l and any(l.startswith(p) for p in ("utun", "tun", "ppp", "ipsec"))
        ]
    except Exception:
        routing["tunnel_interfaces"] = []
    return routing


# ─── VPN 定义 ────────────────────────────────────────────────

def _clash_mode_config_path() -> str:
    if IS_WINDOWS:
        return str(Path.home() / "AppData/Roaming/io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml")
    return str(Path.home() / "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml")


VPN_BACKENDS = {
    "clash": {
        "name": "Clash Verge",
        "check_running": lambda: _proc_running("clash"),
        "start_cmd": "start clash-verge" if IS_WINDOWS else "open -a 'Clash Verge'",
        "stop_cmd": None,  # 强杀 clash 进程风险高, 不提供自动停止
        "mode_config": _clash_mode_config_path,
        "proxy_port": CLASH_PROXY_PORT,
        "type": "proxy",
    },
    "wireguard": {
        "name": "WireGuard",
        "check_running": lambda: bool(_wg_interfaces()),
        "start_cmd": None,   # 需要管理员权限, 由用户手动启停
        "stop_cmd": None,
        "type": "vpn",
    },
    "openvpn": {
        "name": "OpenVPN",
        "check_running": lambda: _proc_running("openvpn"),
        "start_cmd": None,
        "stop_cmd": None,
        "type": "vpn",
    },
    "shadowsocks": {
        "name": "Shadowsocks",
        "check_running": lambda: _proc_running("shadowsocks"),
        "start_cmd": None,
        "stop_cmd": None,
        "type": "proxy",
    },
    "v2ray": {
        "name": "V2Ray / Xray",
        "check_running": lambda: _proc_running("v2ray") or _proc_running("xray"),
        "start_cmd": None,
        "stop_cmd": None,
        "type": "proxy",
    },
    "surge": {
        "name": "Surge",
        "check_running": lambda: _proc_running("Surge"),
        "start_cmd": None if IS_WINDOWS else "open -a Surge",
        "stop_cmd": None if IS_WINDOWS else "osascript -e 'quit app \"Surge\"'",
        "type": "proxy",
    },
    "tailscale": {
        "name": "Tailscale",
        "check_running": lambda: _proc_running("tailscale"),
        "start_cmd": None,
        "stop_cmd": None,
        "type": "vpn",
    },
    "system_vpn": {
        "name": "系统 VPN",
        "check_running": lambda: bool(_system_vpn_interfaces()),
        "start_cmd": None,
        "stop_cmd": None,
        "type": "vpn",
    },
    "system_proxy": {
        "name": "系统代理",
        "check_running": lambda: _is_system_proxy_enabled(),
        "start_cmd": None,
        "stop_cmd": None,
        "type": "system",
    },
}

VPN_PROFILES = {
    "direct": {
        "desc": "直连模式 — 关闭所有代理和VPN",
        "actions": [
            ("system_proxy", "disable"),
            ("clash", "mode_direct"),
        ],
    },
    "proxy": {
        "desc": "代理模式 — Clash规则代理 + 系统代理",
        "actions": [
            ("system_proxy", "enable"),
            ("clash", "mode_rule"),
        ],
    },
    "rule": {
        "desc": "规则模式 — 同 proxy (Clash规则代理)",
        "actions": [
            ("system_proxy", "enable"),
            ("clash", "mode_rule"),
        ],
    },
    "global": {
        "desc": "全局模式 — Clash全局代理 + 系统代理",
        "actions": [
            ("system_proxy", "enable"),
            ("clash", "mode_global"),
        ],
    },
}


# ─── 核心 API ────────────────────────────────────────────────

def get_all_status() -> dict:
    """获取所有 VPN 状态"""
    vpns = {}
    for key, cfg in VPN_BACKENDS.items():
        try:
            running = cfg["check_running"]() if callable(cfg.get("check_running")) else False
            vpns[key] = {
                "name": cfg["name"],
                "type": cfg["type"],
                "running": running,
                "can_start": cfg.get("start_cmd") is not None,
                "can_stop": cfg.get("stop_cmd") is not None,
            }
        except Exception:
            vpns[key] = {"name": cfg["name"], "type": cfg["type"],
                         "running": False, "error": True}

    routing = _get_routing()

    return {
        "vpns": vpns,
        "routing": routing,
        "profiles": list(VPN_PROFILES.keys()),
        "active_vpn": [k for k, v in vpns.items() if v.get("running")],
        "tunnel_count": len(routing.get("tunnel_interfaces", [])),
    }


def apply_profile(profile_name: str) -> dict:
    """应用预置配置（代理组合）"""
    if profile_name not in VPN_PROFILES:
        return {"error": f"未知配置: {profile_name}. 可选: {list(VPN_PROFILES.keys())}"}

    profile = VPN_PROFILES[profile_name]
    results = []

    for target, action in profile["actions"]:
        if target == "system_proxy":
            if action == "enable":
                _set_proxy(True)
                results.append("系统代理: 已启用")
            elif action == "disable":
                _set_proxy(False)
                results.append("系统代理: 已禁用")

        elif target == "clash":
            mode = {"mode_rule": "rule", "mode_global": "global",
                    "mode_direct": "direct"}[action]
            if _set_clash_mode(mode):
                results.append(f"Clash: {mode} 模式")
            else:
                results.append(f"Clash: 设置 {mode} 失败 (Clash 未运行或 API 不可达)")

    return {"profile": profile_name, "desc": profile["desc"], "results": results}


def start_vpn(name: str) -> dict:
    """启动指定 VPN"""
    if name not in VPN_BACKENDS:
        return {"error": f"未知 VPN: {name}"}
    cfg = VPN_BACKENDS[name]
    cmd = cfg.get("start_cmd")
    if not cmd:
        return {"error": f"{cfg['name']} 不支持自动启动"}
    _run_shell(cmd)
    return {"started": cfg["name"], "command": cmd}


def stop_vpn(name: str) -> dict:
    """停止指定 VPN"""
    if name not in VPN_BACKENDS:
        return {"error": f"未知 VPN: {name}"}
    cfg = VPN_BACKENDS[name]
    cmd = cfg.get("stop_cmd")
    if not cmd:
        return {"error": f"{cfg['name']} 不支持自动停止"}
    _run_shell(cmd)
    return {"stopped": cfg["name"], "command": cmd}


# ─── 内部操作 ────────────────────────────────────────────────

def _set_proxy(enable: bool, host: str = SYSTEM_PROXY_HOST, port: int = CLASH_PROXY_PORT):
    if IS_WINDOWS:
        try:
            _win_set_system_proxy(enable, f"{host}:{port}")
        except Exception:
            pass
        return
    for svc in ["Wi-Fi", "Ethernet"]:
        try:
            if enable:
                subprocess.run(["networksetup", "-setwebproxy", svc, host, str(port)], timeout=5)
                subprocess.run(["networksetup", "-setsecurewebproxy", svc, host, str(port)], timeout=5)
            else:
                subprocess.run(["networksetup", "-setwebproxystate", svc, "off"], timeout=5)
                subprocess.run(["networksetup", "-setsecurewebproxystate", svc, "off"], timeout=5)
        except Exception:
            pass


def _set_clash_mode(mode: str) -> bool:
    """切换 Clash 模式: 优先 REST API (立即生效); 回退改配置文件 (需重启 Clash)"""
    if mode not in ("rule", "global", "direct"):
        return False
    try:
        _http_json("PATCH", "/configs", {"mode": mode})
        return True
    except Exception:
        pass
    config_path = _clash_mode_config_path()
    try:
        content = Path(config_path).read_text(encoding="utf-8")
        content = re.sub(r'^mode:\s*\w+', f'mode: {mode}', content, flags=re.MULTILINE)
        Path(config_path).write_text(content, encoding="utf-8")
        return True
    except Exception:
        return False


# ─── CLI ─────────────────────────────────────────────────────

def main():
    if len(sys.argv) < 2:
        print("通用 VPN 管理器 (跨平台)")
        print()
        print("用法:")
        print("  python tools/vpn/controller.py status            查看所有VPN状态")
        print("  python tools/vpn/controller.py start <name>      启动指定VPN")
        print("  python tools/vpn/controller.py stop <name>       停止指定VPN")
        print("  python tools/vpn/controller.py profile <name>    应用预置配置")
        print("  python tools/vpn/controller.py mode <m>          global|rule|direct (同 profile)")
        print("  python tools/vpn/controller.py proxy on|off      系统代理开关")
        print()
        print("预置配置:", ", ".join(VPN_PROFILES.keys()))
        print("可用的VPN:", ", ".join(f"{k}({v['name']})" for k, v in VPN_BACKENDS.items()))
        sys.exit(0)

    cmd = sys.argv[1]

    if cmd == "status":
        print(json.dumps(get_all_status(), ensure_ascii=False, indent=2))

    elif cmd in ("profile", "mode"):
        name = sys.argv[2] if len(sys.argv) > 2 else "direct"
        print(json.dumps(apply_profile(name), ensure_ascii=False, indent=2))

    elif cmd == "proxy":
        state = sys.argv[2] if len(sys.argv) > 2 else None
        if state not in ("on", "off"):
            print("用法: python tools/vpn/controller.py proxy on|off")
            sys.exit(1)
        _set_proxy(state == "on")
        print(json.dumps({"system_proxy": "enabled" if state == "on" else "disabled"},
                         ensure_ascii=False))

    elif cmd == "start":
        name = sys.argv[2] if len(sys.argv) > 2 else None
        if not name:
            print("用法: python tools/vpn/controller.py start <name>")
            sys.exit(1)
        print(json.dumps(start_vpn(name), ensure_ascii=False, indent=2))

    elif cmd == "stop":
        name = sys.argv[2] if len(sys.argv) > 2 else None
        if not name:
            print("用法: python tools/vpn/controller.py stop <name>")
            sys.exit(1)
        print(json.dumps(stop_vpn(name), ensure_ascii=False, indent=2))

    else:
        print(f"未知命令: {cmd}")


if __name__ == "__main__":
    main()
