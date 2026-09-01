#!/usr/bin/env python3
"""M0 ETW 可行性 spike — 管理员终端一键验证 UDP sendto 五元组+PID

前置: 管理员 shell (netsh trace 需提权, 非管理员报 错误=5)
用法:
  python tools/etljoin/etw_spike.py            # 完整流程: 起trace → curl+QUIC流量
                                                # → 停trace → tracerpt → 字段检查
产出: pcaps/etw_spike/ 下 m0.etl / events.xml / spike_report.json

验证点 (Gate):
  [G1] tracerpt XML 中 Kernel-Network 事件含 PID (事件头)
  [G2] UDP sendto 类事件含远端地址端口五元组  ← 补 psutil 盲区的核心
  [G3] 事件量与 ETL 体量实测 (决定 maxSize 预算)
  [G4] EventID/opcode 布局记录 (M1 etw_parse 的输入契约)

已知事实 (2026-08-28 实测, 本机 26200):
  - Kernel-Network keyword 只有 IPV4(0x10)/IPV6(0x20)/Analytic —— 无 connect/sendto
    细分档位, 事件量控制只能靠 maxSize+circular + 解析时按 EventID 过滤
  - netsh trace 非管理员报 "无法启动跟踪会话(错误=5)"
"""

import json
import os
import re
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

OUT = Path("pcaps/etw_spike")
ETL = OUT / "m0.etl"
XML = OUT / "events.xml"


def _run(cmd: list, timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, timeout=timeout)


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)

    # 1) 起 trace (只挂 Kernel-Network, 不开 ndis capture — 纯事件平面)
    print("1) netsh trace start …")
    r = _run(["netsh", "trace", "start", "capture=no",
              "provider=Microsoft-Windows-Kernel-Network",
              f"tracefile={ETL}", "maxSize=64", "filemode=circular"])
    if r.returncode != 0 or not ETL.parent.exists():
        out = (r.stdout or r.stderr).decode("gbk", errors="replace")
        print("  [FAIL] netsh 起不来 (rc=%d): %s" % (r.returncode, out.strip()[:150]))
        print("  → 请用管理员 shell 重跑本脚本 (非管理员报 错误=5)")
        return 2

    # 2) 制造流量: 2 条 curl (TCP connect) + 1 条 UDP sendto (DNS 查询)
    print("2) 生成测试流量 …")
    my_pid = os.getpid()
    try:
        urllib.request.urlopen("http://example.com/", timeout=10).read()
        urllib.request.urlopen("http://www.iana.org/", timeout=10).read()
    except Exception as exc:
        print("  [warn] HTTP 失败: %s" % exc)
    # UDP sendto: 裸 socket 发 DNS 查询 (psutil 看不到 raddr 的那种)
    import socket as sk
    s = sk.socket(sk.AF_INET, sk.SOCK_DGRAM)
    s.sendto(b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01",
             ("223.5.5.5", 53))
    time.sleep(1)
    s.close()

    # 3) 停 trace
    print("3) netsh trace stop …")
    _run(["netsh", "trace", "stop"], timeout=180)
    etl_size = ETL.stat().st_size if ETL.exists() else 0
    print("   etl=%dB" % etl_size)
    if not etl_size:
        print("  [FAIL] ETL 空")
        return 3

    # 4) tracerpt XML
    print("4) tracerpt 解码 …")
    _run(["tracerpt", str(ETL), "-of", "XML", "-o", str(XML), "-y"], timeout=300)
    xml_size = XML.stat().st_size if XML.exists() else 0
    print("   xml=%dB" % xml_size)
    if not xml_size:
        print("  [FAIL] tracerpt 无输出")
        return 3

    # 5) 字段检查 (G1/G2/G4): 正则流式扫 <Event> 块 (tracerpt XML 结构稳定)
    print("5) 检查 PID / UDP 远端五元组 / EventID 布局 …")
    report = {"etl_bytes": etl_size, "xml_bytes": xml_size, "my_pid": my_pid,
              "events": 0, "with_pid": 0, "udp_events": 0,
              "udp_with_remote": 0, "event_ids": {}, "gates": {}}
    data = XML.read_text(encoding="utf-8", errors="replace")
    events = re.findall(r"<Event[^>]*>.*?</Event>", data, re.S)
    report["events"] = len(events)
    ev_ids = {}
    my_pid_events = 0
    for ev in events:
        mid = re.search(r"<EventId>(\d+)</EventId>", ev) or re.search(
            r'EventID="(\d+)"', ev)
        eid = mid.group(1) if mid else "?"
        ev_ids[eid] = ev_ids.get(eid, 0) + 1
        m_pid = re.search(r'ProcessID="(\d+)"', ev)
        has_pid = m_pid is not None
        if has_pid:
            report["with_pid"] += 1
            if m_pid.group(1) == str(my_pid):
                my_pid_events += 1
        if re.search(r"(?i)udp", ev):
            report["udp_events"] += 1
            if re.search(r'(daddr|remote|destination)[^>"]*["\s>]\d+\.\d+\.\d+\.\d+', ev):
                report["udp_with_remote"] += 1
    report["my_pid_events"] = my_pid_events
    report["event_ids"] = dict(sorted(ev_ids.items(), key=lambda x: -x[1])[:20])

    g1 = report["with_pid"] > 0 and my_pid_events > 0
    g2 = report["udp_with_remote"] > 0
    report["gates"] = {"G1_pid_visible": g1, "G2_udp_remote_5tuple": g2}
    print(json.dumps(report, ensure_ascii=False, indent=2))

    with open(OUT / "spike_report.json", "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    print("\n%s" % ("=== GATE PASS ===" if (g1 and g2) else
                    "=== GATE FAIL (见计划风险预案: 降级路线) ==="))
    return 0 if (g1 and g2) else 1


if __name__ == "__main__":
    sys.exit(main())
