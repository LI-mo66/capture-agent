#!/usr/bin/env python3
"""金标准自测 — 完整链路: tshark 抓包 + psutil 时间线 → join → 断言

固化里程碑 1/2 的手工验收为可重复测试:
  1. 起 tshark (等 pcap 真正有数据才算就绪 — Npcap 打开接口有延迟)
  2. 起 ConnRecorder (时间线后启先停, 覆盖整个抓包窗)
  3. 当前 python 进程发 2 条已知 HTTP (example.com / www.iana.org)
  4. 先停 tshark 再停 recorder (保证 pcap 窗口 ⊆ 时间线窗口)
  5. join, 断言:
     [a] python 的 80 端口流存在且 label=target, via=5tuple
     [b] 时间线覆盖窗内的公网 TCP 无 unattributed (多播/SSDP 噪音不算漏网)
     [c] 归因到的进程名 == python.exe

用法:
  python -m tools.etljoin selftest [--duration 15]
"""

import argparse
import ipaddress
import json
import os
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.platform_compat import find_tshark, get_default_interface  # noqa: E402

if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

GOLDEN_URLS = ["http://example.com/", "http://www.iana.org/"]


def _check(name: str, cond: bool, detail: str = "") -> bool:
    print("  [%s] %s%s" % ("PASS" if cond else "FAIL", name,
                           (" — " + detail) if detail else ""))
    return cond


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m tools.etljoin selftest")
    ap.add_argument("--duration", type=int, default=15, help="tshark 抓包时长秒")
    args = ap.parse_args(argv)

    from tools.etljoin.conn_recorder import ConnRecorder
    from tools.etljoin import join_flows

    out_dir = Path("pcaps/selftest_conns")
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%H%M%S")
    pcap = str(out_dir / ("selftest_%s.pcapng" % stamp))
    timeline = str(out_dir / ("selftest_%s.jsonl" % stamp))
    my_pid = os.getpid()

    # ── 1) tshark 就绪判定: pcap 有数据 ──
    print("1) 起 tshark …")
    tshark = subprocess.Popen(
        [find_tshark(), "-i", get_default_interface(), "-w", pcap,
         "-a", "duration:%d" % args.duration],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    t0 = time.time()
    while time.time() - t0 < 20:
        if os.path.exists(pcap) and os.path.getsize(pcap) > 0:
            break
        time.sleep(0.2)
    else:
        tshark.kill()
        raise AssertionError("tshark 20s 未就绪 (pcap 无数据)")
    print("   就绪耗时 %.1fs" % (time.time() - t0))

    # ── 2) 时间线 (后启, 覆盖整个抓包窗) ──
    print("2) 起连接时间线录制 …")
    rec = ConnRecorder(timeline, interval=0.5)
    rec.start()

    # ── 3) 金标准动作 ──
    http_ok = []
    for url in GOLDEN_URLS:
        try:
            http_ok.append(len(urllib.request.urlopen(url, timeout=10).read()) > 0)
        except Exception as exc:
            print("   HTTP FAILED: %s (%s)" % (url, exc))
            http_ok.append(False)

    # ── 4) 先停 tshark 再停 recorder ──
    print("3) 停止 (tshark 先, recorder 后) …")
    tshark.wait(timeout=60)
    rec.stop()
    print("   pcap=%dB timeline=%dB" % (
        os.path.getsize(pcap), os.path.getsize(timeline)))

    # ── 5) join + 断言 ──
    print("4) join + 断言:")
    result = join_flows.join(pcap, timeline, target_pids={my_pid})
    flows = result["flows"]
    mine = [f for f in flows if f["pid"] == my_pid]

    ok = True
    ok &= _check("HTTP 金标准请求全部成功", all(http_ok),
                 "%d/%d" % (sum(http_ok), len(http_ok)))
    ok &= _check("python 流被归因 (label=target)",
                 any(f["label"] == "target" for f in mine),
                 "%d 条: %s" % (len(mine),
                                ["%s:%d" % (f["a_ip"], f["b_port"]) for f in mine[:3]]))
    ok &= _check("归因路径为 5 元组 (非降级回退)",
                 any(f["via"] == "5tuple" for f in mine))
    ok &= _check("进程名解析为 python.exe",
                 any(f["proc"] == "python.exe" for f in mine))

    # 时间线覆盖窗内的公网 TCP 不得 unattributed (多播/SSDP 不算)
    tmin = tmax = None
    with open(timeline, encoding="utf-8") as fh:
        for line in fh:
            ev = json.loads(line)
            if ev.get("ev") in ("start", "stop"):
                tmin = ev["ts"] if tmin is None else min(tmin, ev["ts"])
                tmax = ev["ts"] if tmax is None else max(tmax, ev["ts"])

    # 本机 IP (默认路由出口) — 动态取, 避免写死
    from tools.platform_compat import get_interface_ip
    local_ip = get_interface_ip(get_default_interface())
    def _is_local(ip):
        return ip == local_ip or ip.startswith("127.")

    def _pub_tcp2(f):
        peer = f["b_ip"] if _is_local(f["a_ip"]) else f["a_ip"]
        try:
            addr = ipaddress.ip_address(peer)
        except ValueError:
            return False
        return f["proto"] == "TCP" and addr.is_global

    # 口径分两层:
    #   硬断言: 时长 ≥ 2×轮询间隔的流零漏网 — 这种流横跨至少一个 poll tick,
    #           轮询必能看到; 漏了 = join/recorder 真 bug
    #   软上报: 短于此的流 (轮询间隙生灭) 是已知原理性限制, 单独计数 —
    #           这正是 ETW 二期触发条件的量化对象, 不算失败
    in_window = lambda f: f["last_ts"] >= tmin - 2 and f["first_ts"] <= tmax + 2
    gap_limit = 2 * 0.5
    leaks = [f for f in flows
             if f["label"] == "unattributed" and _pub_tcp2(f) and in_window(f)
             and (f["last_ts"] - f["first_ts"]) >= gap_limit]
    gap_flows = [f for f in flows
                 if f["label"] == "unattributed" and _pub_tcp2(f) and in_window(f)
                 and (f["last_ts"] - f["first_ts"]) < gap_limit]
    ok &= _check("时长≥2×间隔的公网 TCP 零漏网", not leaks,
                 ("%d 条漏网" % len(leaks)) if leaks else "")
    _check("轮询间隙短命流 (原理性, 不计失败)", len(gap_flows) <= 8,
           "%d 条 / %dB" % (len(gap_flows), sum(f["bytes"] for f in gap_flows)))

    report = {
        "result": "PASS" if ok else "FAIL",
        "pid": my_pid, "pcap": pcap, "timeline": timeline,
        "local_ip": local_ip,
        "summary": result["summary"],
        "my_flows": [{k: f[k] for k in
                      ("a_ip", "a_port", "b_ip", "b_port", "proto",
                       "bytes", "label", "via", "proc")} for f in mine],
    }
    rp = out_dir / ("selftest_%s_report.json" % stamp)
    with open(rp, "w", encoding="utf-8") as fh:
        json.dump(report, fh, ensure_ascii=False, indent=2)

    print("\n%s  (报告: %s)" % ("=== SELFTEST PASS ===" if ok else
                                "=== SELFTEST FAIL ===", rp))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
