#!/usr/bin/env python3
"""
项目规范验证脚本 —— 覆盖工具链核心行为的回归检查 (canonical test entry)

用法:
  .venv/bin/python tools/verify.py

覆盖 (2026-08-08 重构):
  - capture_controller.py    total-size 阈值 + stall-timeout 停滞检测
  - rule_optimization_loop.py classify_sni 规则单源 / test_coverage 父域匹配 / app 感知
  - test_rules.py            回归入口 (exit code 语义)
  - run_full.py              --json 复用分支
  - safari_links.py          入口解析 (实时列链接需 Safari 运行, 自动 SKIP)

纯单元级, 不依赖真实抓包/网络/Safari。临时文件用 tempfile 自清理。
"""
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

# Windows GBK 控制台输出 emoji/中文会崩, 强制 UTF-8
if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[1]  # tools/verify.py -> 项目根
sys.path.insert(0, str(ROOT))

IS_WINDOWS = sys.platform == "win32"
# 子进程脚本同样需要 UTF-8
_SUBPROC_ENV = {**os.environ, "PYTHONUTF8": "1"}
_SUBPROC_KW = {"encoding": "utf-8", "errors": "replace", "env": _SUBPROC_ENV}

failures = []


def check(name, cond, detail=""):
    print(("PASS" if cond else "FAIL"), name, detail)
    if not cond:
        failures.append(name)


# ═══ 1. capture_controller.py: CaptureMonitor 阈值/停滞逻辑 ═══
def verify_capture_controller():
    from tools.capture.capture_controller import CaptureMonitor

    tmp = Path(tempfile.mkdtemp(prefix="hv-"))
    try:
        mon = CaptureMonitor(str(tmp), time.time(), total_size_mb=1)
        mon.start()
        (tmp / "x_00001_20260101.pcap").write_bytes(b"\x00" * (1536 * 1024))
        time.sleep(2.5)
        mon.stop()
        check("capture: total-size threshold triggers", mon.threshold_reached())

        mon = CaptureMonitor(str(tmp), time.time(), stall_timeout=2)
        mon.start()
        (tmp / "y.pcap").write_bytes(b"\x00" * 1024)
        time.sleep(3.2)
        mon.stop()
        check("capture: stall timeout triggers", mon.stalled())

        mon = CaptureMonitor(str(tmp), time.time(), stall_timeout=2)
        mon.start()
        p = tmp / "grow.pcap"
        for _ in range(6):
            time.sleep(0.4)
            with p.open("ab") as f:
                f.write(b"\x00" * (512 * 1024))
        time.sleep(0.5)
        mon.stop()
        check("capture: growing traffic does not stall", not mon.stalled())
    finally:
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)


# ═══ 2. rule_optimization_loop.py: 单源 classify + 父域匹配 + app 感知 ═══
def verify_rule_loop():
    from tools.generate.rule_optimization_loop import classify_sni, parse_rules, test_coverage

    xml = (ROOT / "rules/bilibili_20260806_AI.xml").read_text(encoding="utf-8")
    rules = parse_rules(xml)
    check("rol: rules parse == 7", len(rules) == 7, f"got {len(rules)}")
    check("rol: biliimg via rules => target_app",
          classify_sni("archive.biliimg.com", "bilibili", rules) == "target_app")
    check("rol: no hardcode (biliapi.net => not target)",
          classify_sni("api.biliapi.net", "bilibili") != "target_app")
    r_no = [r for r in rules if "biliimg.com" not in r["ssl_servers"]]
    check("rol: single-source (drop rule => not target)",
          classify_sni("archive.biliimg.com", "bilibili", r_no) != "target_app")

    spoof = {"bilibili.com.evil.example": 10}
    rs = test_coverage(rules, spoof, app_name="bilibili")
    check("rol: spoofed domain not matched (parent-domain match)", rs["fp"] == 0 and rs["tp"] == 0)
    good = {"api.bilibili.com": 10, "bilibili.com": 3, "i0.hdslb.com": 5,
            "upos-sz-mirrorbd.bilivideo.com": 2}
    rg = test_coverage(rules, good, app_name="bilibili")
    check("rol: legit domains P=R=100", rg["precision"] == 100.0 and rg["recall"] == 100.0)
    ra = test_coverage(rules, {"otheve.beacon.qq.com": 5, "api.bilibili.com": 10},
                       app_name="bilibili")
    check("rol: app-aware targets (beacon not FN for bilibili)", ra["f1"] == 100.0)


# ═══ 2b. 腾讯视频规则: 解析 + 关键域名 + 噪音排除 (合成 SNI) ═══
def verify_tx_rules():
    from tools.generate.rule_optimization_loop import parse_rules, test_coverage

    xml = (ROOT / "rules/腾讯视频_20260808_AI.xml").read_text(encoding="utf-8")
    rules = parse_rules(xml)
    check("tx: rules parse == 13", len(rules) == 13, f"got {len(rules)}")
    contents = [c for r in rules for c in r["ssl_servers"]]
    check("tx: noise mmecoa removed",
          not any("mmecoa" in c for c in contents))

    # 合成目标 SNI (新数据实际出现的腾讯视频域名)
    targets = {
        "persist-conn.video.qq.com": 106, "ltsyd.qq.com": 27, "h5vv6.video.qq.com": 27,
        "pl.video.qq.com": 18, "webrtczb.video.qq.com": 12, "txycdn3.video.qq.com": 2,
        "tv.puui.qpic.cn": 4, "vip.image.video.qpic.cn": 4, "image.video.qpic.cn": 3,
        "live.image.video.qpic.cn": 1, "apd-vlive.apdcdn.tc.qq.com": 4,
        "cache.wuji.qq.com": 12, "tvpic.gtimg.cn": 3, "iwan.video.qq.com": 4,
    }
    noise = {
        "doh-pure.onedns.net": 291, "api.deepseek.com": 46, "otheve.beacon.qq.com": 5,
        "data.ab.qq.com": 3, "staticfile.qq.com": 2, "docs.qq.com": 4, "mmecoa.qpic.cn": 1,
    }
    sni = {**targets, **noise}
    r = test_coverage(rules, sni, app_name="腾讯视频")
    check("tx: coverage P=100 R=100 on synth", r["precision"] == 100.0 and r["recall"] == 100.0,
          f'P={r["precision"]} R={r["recall"]}')


# ═══ 3+4. test_rules.py / run_full.py: CLI 入口 (合成 JSON) ═══
def make_synthetic_json() -> Path:
    sni = [
        {"value": "api.bilibili.com", "count": 10},
        {"value": "archive.biliimg.com", "count": 1},
        {"value": "impression.biligame.com", "count": 1},
        {"value": "doh-pure.onedns.net", "count": 50},
    ]
    analysis = {"total_packets": 1000, "tls": {"sni_names": sni}}
    fd, path = tempfile.mkstemp(prefix="hv-sni-", suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(analysis, f)
    return Path(path)


def verify_cli():
    py = sys.executable
    sni_json = make_synthetic_json()
    try:
        tr = subprocess.run(
            [py, "tools/generate/test_rules.py", "--rules", "rules/bilibili_20260806_AI.xml",
             "--json", str(sni_json)],
            capture_output=True, timeout=60, cwd=str(ROOT), **_SUBPROC_KW)
        check("test_rules: exit 0 on F1>=90", tr.returncode == 0, f"rc={tr.returncode}")
        check("test_rules: reports F1=100", "F1:100.0%" in tr.stdout)

        trb = subprocess.run(
            [py, "tools/generate/test_rules.py", "--rules", "rules/bilibili_20260806_AI.xml",
             "--json", str(sni_json), "--min-f1", "101"],
            capture_output=True, timeout=60, cwd=str(ROOT), **_SUBPROC_KW)
        check("test_rules: exit 1 below threshold", trb.returncode == 1, f"rc={trb.returncode}")

        t0 = time.time()
        rf = subprocess.run(
            [py, "run_full.py", "--app", "bilibili", "--pcap", "pcaps/bilibili/20260808",
             "--rules", "rules/bilibili_20260806_AI.xml", "--json", str(sni_json)],
            capture_output=True, timeout=60, cwd=str(ROOT), **_SUBPROC_KW)
        dt = time.time() - t0
        check("run_full: --json reuse exits 0 fast", rf.returncode == 0 and dt < 10,
              f"rc={rf.returncode} dt={dt:.1f}s")
        check("run_full: --json F1=100", "F1:100.0%" in rf.stdout)
    finally:
        sni_json.unlink(missing_ok=True)


# ═══ 5. safari_links.py: 入口解析; 实时列表需 Safari, 自动 SKIP ═══
def verify_safari_links():
    if IS_WINDOWS:
        print("SKIP safari_links (macOS only: osascript/pgrep)")
        return

    venv_py = ROOT / ".venv/bin/python"
    py = str(venv_py) if venv_py.exists() else sys.executable
    h = subprocess.run([py, "tools/capture/safari_links.py", "--help"],
                       capture_output=True, text=True, timeout=30, cwd=str(ROOT))
    check("safari_links: --help parses", h.returncode == 0 and "--click" in h.stdout,
          f"rc={h.returncode}")

    out = subprocess.run(["pgrep", "-x", "Safari"], capture_output=True, text=True)
    if out.stdout.strip():
        sl = subprocess.run([py, "tools/capture/safari_links.py", "--limit", "8"],
                            capture_output=True, text=True, timeout=30, cwd=str(ROOT))
        txt = sl.stdout + sl.stderr
        check("safari_links: lists links (Safari running)", sl.returncode == 0 and "共 0 个" not in txt,
              f"rc={sl.returncode}")
    else:
        print("SKIP safari_links live list (Safari not running)")


def main():
    print(f"tools/verify.py — 规范回归验证 ({time.strftime('%Y-%m-%d %H:%M:%S')})\n")
    verify_capture_controller()
    verify_rule_loop()
    verify_tx_rules()
    verify_cli()
    verify_safari_links()
    print()
    if failures:
        print("FAILED:", failures)
        sys.exit(1)
    print("ALL PASS (ad-hoc verification, not a test suite)")


if __name__ == "__main__":
    main()
