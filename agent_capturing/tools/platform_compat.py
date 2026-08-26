#!/usr/bin/env python3
"""跨平台兼容层 — 统一 tshark 路径 / 网卡检测 / 进程连接快照 (macOS ⇄ Windows)

macOS 原版依赖: /Applications/Wireshark.app/.../tshark, ifconfig, route get, lsof, osascript
Windows 适配:   Get-NetRoute/Get-NetAdapter (网卡), netstat+tasklist (连接), 注册表/PowerShell

环境变量覆盖: PROTOCOL_IDENT_TSHARK 指定 tshark 可执行文件路径
"""

import os
import shutil
import socket
import subprocess
import sys
from pathlib import Path

# Windows GBK 控制台无法输出 emoji, 统一重配置为 UTF-8 (导入本模块的所有工具生效)
if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

IS_WINDOWS = sys.platform == "win32"

# Windows 上常见的 Wireshark 安装位置 (首位为本机自定义路径)
_WIN_TSHARK_CANDIDATES = [
    r"E:\internet_tools\运维工具\wireshark\tshark.exe",
    r"C:\Program Files\Wireshark\tshark.exe",
    r"C:\Program Files (x86)\Wireshark\tshark.exe",
]
_MAC_TSHARK_CANDIDATES = [
    "/Applications/Wireshark.app/Contents/MacOS/tshark",
    "/opt/homebrew/bin/tshark",
    "/usr/local/bin/tshark",
]


def find_tshark() -> str:
    """解析 tshark 可执行文件路径 (env 覆盖 > PATH > 常见安装位置)"""
    env = os.environ.get("PROTOCOL_IDENT_TSHARK")
    if env and Path(env).exists():
        return env
    found = shutil.which("tshark")
    if found:
        return found
    for candidate in (_WIN_TSHARK_CANDIDATES if IS_WINDOWS else _MAC_TSHARK_CANDIDATES):
        if Path(candidate).exists():
            return candidate
    raise FileNotFoundError(
        "未找到 tshark — 请安装 Wireshark, 或设置 PROTOCOL_IDENT_TSHARK 环境变量指向 tshark 可执行文件"
    )


def _powershell(command: str, timeout: int = 10) -> str:
    """执行 PowerShell 命令, 返回 stdout (仅 Windows; 输出建议为 ASCII)"""
    result = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", command],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout,
    )
    return result.stdout.strip()


# ─── 网卡检测 ─────────────────────────────────────────────────

def get_default_interface() -> str:
    """自动检测默认路由网卡, 返回 tshark -i 可用的接口名

    Windows: \\Device\\NPF_{GUID} (经 Get-NetRoute → Get-NetAdapter 反查, 避免中文名编码问题)
    macOS:   en0/en1... (route get default)
    """
    if IS_WINDOWS:
        try:
            guid = _powershell(
                "$a=(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | "
                "Sort-Object RouteMetric,InterfaceMetric | Select-Object -First 1).InterfaceAlias; "
                "(Get-NetAdapter -InterfaceAlias $a).InterfaceGuid"
            )
            guid = guid.strip().strip("{}").strip()
            if guid:
                return f"\\Device\\NPF_{{{guid}}}"
        except Exception:
            pass
        return "1"  # 兜底: tshark -D 列表第一个接口

    # ── macOS / Linux ──
    try:
        result = subprocess.run(
            ["route", "-n", "get", "default"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=5
        )
        for line in result.stdout.split("\n"):
            if "interface:" in line:
                return line.split("interface:")[1].strip()
    except Exception:
        pass
    try:
        result = subprocess.run(["ifconfig"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=5)
        for line in result.stdout.split("\n"):
            if line.startswith("en0:") and "RUNNING" in line:
                return "en0"
    except Exception:
        pass
    return "en0"


def get_interface_ip(iface: str) -> str:
    """获取网卡 IPv4 (元信息展示用)

    Windows 下接口为 NPF 设备名, 反查绕; 直接取默认路由出口 IP 即可。
    """
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
        finally:
            s.close()
    except Exception:
        pass

    if not IS_WINDOWS:
        try:
            result = subprocess.run(
                ["ifconfig", iface], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=5
            )
            for line in result.stdout.split("\n"):
                if "inet " in line:
                    return line.strip().split()[1]
        except Exception:
            pass
    return "unknown"


# ─── 进程连接快照 (lsof -i 等价) ──────────────────────────────

def get_connections() -> list[dict]:
    """当前 TCP/UDP 连接快照 [{process,pid,protocol,local,state}]"""
    if IS_WINDOWS:
        return _connections_windows()
    return _connections_lsof()


def _connections_lsof() -> list[dict]:
    try:
        result = subprocess.run(
            ["lsof", "-i", "-n", "-P"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10
        )
        connections = []
        for line in result.stdout.split("\n")[1:]:  # 跳过表头
            parts = line.split()
            if len(parts) < 9:
                continue
            try:
                connections.append({
                    "process": parts[0],
                    "pid": int(parts[1]),
                    "protocol": "TCP" if "TCP" in line else "UDP" if "UDP" in line else "?",
                    "local": parts[8] if len(parts) > 8 else "",
                    "state": parts[9] if len(parts) > 9 and "(" in parts[9] else "",
                })
            except (ValueError, IndexError):
                continue
        return connections
    except Exception:
        return []


def _connections_windows() -> list[dict]:
    try:
        result = subprocess.run(
            ["netstat", "-ano"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10
        )
    except Exception:
        return []
    pid2name = _tasklist_map()
    connections = []
    for line in result.stdout.split("\n"):
        parts = line.split()
        if len(parts) < 4 or parts[0] not in ("TCP", "UDP"):
            continue
        proto = parts[0]
        try:
            pid = int(parts[-1])
        except ValueError:
            continue
        connections.append({
            "process": pid2name.get(pid, str(pid)),
            "pid": pid,
            "protocol": proto,
            "local": parts[1],
            "state": parts[3] if proto == "TCP" and len(parts) >= 4 else "",
        })
    return connections


def _tasklist_map() -> dict[int, str]:
    """PID → 进程名映射 (tasklist CSV)"""
    try:
        result = subprocess.run(
            ["tasklist", "/FO", "CSV", "/NH"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10
        )
        mapping = {}
        for line in result.stdout.split("\n"):
            fields = [f.strip('"') for f in line.split('","')]
            if len(fields) >= 2:
                try:
                    mapping[int(fields[1])] = fields[0]
                except ValueError:
                    continue
        return mapping
    except Exception:
        return {}


# ─── Chrome 标签页 ────────────────────────────────────────────

def get_chrome_tabs() -> list[dict]:
    """获取 Chrome 标签页 (仅 macOS AppleScript; Windows 返回 [] — 由 chrome_driver 服务替代)"""
    if IS_WINDOWS:
        return []
    try:
        result = subprocess.run([
            "osascript", "-e",
            'tell application "Google Chrome"\n'
            '    set tabList to {}\n'
            '    repeat with w in windows\n'
            '        repeat with t in tabs of w\n'
            '            set end of tabList to URL of t\n'
            '        end repeat\n'
            '    end repeat\n'
            '    return tabList\n'
            'end tell'
        ], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10)
        urls = [u.strip() for u in result.stdout.split(",") if u.strip()]
        return [{"url": u} for u in urls]
    except Exception:
        return []


# ─── 网卡流量统计 (netstat -ib 等价) ─────────────────────────

def get_network_stats() -> dict:
    """网卡收发字节统计 {iface: {ibytes, obytes}}"""
    if IS_WINDOWS:
        try:
            out = _powershell(
                "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; "
                "Get-NetAdapterStatistics | ForEach-Object { "
                "'{0}|{1}|{2}' -f $_.Name, $_.ReceivedBytes, $_.SentBytes }"
            )
            stats = {}
            for line in out.split("\n"):
                fields = (line.split("|") + ["", "", ""])[:3]
                if fields[0]:
                    try:
                        stats[fields[0]] = {
                            "ibytes": int(fields[1] or 0),
                            "obytes": int(fields[2] or 0),
                        }
                    except ValueError:
                        continue
            return stats
        except Exception:
            return {}

    try:
        result = subprocess.run(
            ["netstat", "-ib"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=5
        )
        stats = {}
        for line in result.stdout.split("\n")[1:]:
            parts = line.split()
            if len(parts) >= 10 and parts[0].startswith("en"):
                try:
                    stats[parts[0]] = {
                        "ibytes": int(parts[6]),
                        "obytes": int(parts[9]) if len(parts) > 9 else 0,
                    }
                except (ValueError, IndexError):
                    pass
        return stats
    except Exception:
        return {}
