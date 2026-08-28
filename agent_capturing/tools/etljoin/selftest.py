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
  6. 合成数据 join 级单测 (无抓包): 时感知标签 — 中途新进程收编 / PID 复用降级
  7. 合成数据 join() 全链路单测 (无抓包): 时间线+归属时间线+伪造流 → 标签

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


def _synthetic_join_check() -> bool:
    """合成数据 join 级单测 (无需抓包): 归属时间线加载 + 时感知 target 判定

    覆盖六类场景 (对应 CHANGELOG 的时感知归因改造):
      [a] PID 复用: pid 100 先是树成员 (msedge) 后被系统复用 (notepad, 非成员) —
          复用后窗口内的流即使 pid ∈ 目标集也必须降级为 background
      [b] 中途新进程: pid 300 不在目标 PID 集、名字也不在目标名, 但为树成员
          (浏览器子进程) → 收编为 target
      [c] 名字兜底: 归属时间线无数据时, 时间线区间 proc 命中 target_names → target
      [d] 树未激活: 归属文件存在但 roots 为空 → 成员标志不生效, 退回 PID 集合判定
      [e] 默认语义 (名字即归属): 非目标树同名进程 (chrome.exe, member=False) →
          target — 用户确认: 只要是 chrome.exe 就是 target, 不区分实例
      [f] 实例精度 (--instance-precise): 同一场景 → background
    """
    import tempfile
    from pathlib import Path
    from tools.etljoin import join_flows
    ok = True
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        # 归属时间线: pid 100 复用 (msedge→notepad), pid 300 树成员, pid 600 非目标树同名
        own = td / "own.jsonl"
        lines = [
            {"ev": "start", "ts": 100.0, "interval": 3.0, "roots": [100]},
            {"ev": "seen", "ts": 101.0, "pid": 100, "name": "msedge.exe",
             "ppid": 1, "ctime": 111, "member": True},
            {"ev": "chg", "ts": 105.0, "pid": 100, "name": "notepad.exe",
             "ppid": 1, "ctime": 222, "member": False},
            {"ev": "gone", "ts": 110.0, "pid": 100},
            {"ev": "seen", "ts": 101.0, "pid": 300, "name": "msedgewebview2.exe",
             "ppid": 100, "ctime": 333, "member": True},
            {"ev": "gone", "ts": 110.0, "pid": 300},
            {"ev": "seen", "ts": 101.0, "pid": 600, "name": "chrome.exe",
             "ppid": 1, "ctime": 555, "member": False},
            {"ev": "gone", "ts": 110.0, "pid": 600},
            {"ev": "stop", "ts": 111.0},
        ]
        own.write_text("".join(json.dumps(l, ensure_ascii=False) + "\n"
                               for l in lines), encoding="utf-8")
        idx, interval, roots = join_flows.load_ownership(str(own))
        ivs = idx.get(100) or []
        ok &= _check("归属时间线: 复用前区间 (msedge/member=True)",
                     len(ivs) == 2 and ivs[0][2] == "msedge.exe" and ivs[0][3] is True)
        ok &= _check("归属时间线: 复用后区间 (notepad/member=False)",
                     len(ivs) == 2 and ivs[1][2] == "notepad.exe" and ivs[1][3] is False)
        ok &= _check("归属时间线: 根集与间隔加载", roots == [100] and interval == 3.0)

        target_pids, target_names = {100}, ["msedge.exe"]
        # [a] PID 复用: 复用前 target, 复用后降级
        ok &= _check("复用前窗口 → target",
                     join_flows._pid_is_target(100, "msedge.exe", 102, 103,
                                               target_pids, target_names, idx, True))
        ok &= _check("复用后窗口 → background (pid 在目标集也降级)",
                     not join_flows._pid_is_target(100, "notepad.exe", 106, 107,
                                                   target_pids, target_names, idx, True))
        # [b] 中途新进程: 树成员收编 (pid/名字都不在目标)
        ok &= _check("中途新进程 (树成员) → target",
                     join_flows._pid_is_target(300, "msedgewebview2.exe", 102, 103,
                                               {100}, ["msedge.exe"], idx, True))
        # [c] 名字兜底: 无归属数据时按时间线 proc 匹配
        ok &= _check("名字兜底 → target",
                     join_flows._pid_is_target(400, "msedge.exe", 102, 103,
                                               set(), ["msedge.exe"], None, False))
        # [d] 树未激活: roots 空 → 成员标志不生效, 退回 PID 集合
        own2 = td / "own_notree.jsonl"
        lines2 = [
            {"ev": "start", "ts": 100.0, "interval": 3.0, "roots": []},
            {"ev": "seen", "ts": 101.0, "pid": 500, "name": "msedge.exe",
             "ppid": 1, "ctime": 444, "member": False},
            {"ev": "stop", "ts": 111.0},
        ]
        own2.write_text("".join(json.dumps(l, ensure_ascii=False) + "\n"
                                for l in lines2), encoding="utf-8")
        idx2, _, roots2 = join_flows.load_ownership(str(own2))
        ok &= _check("树未激活 → 归属文件 roots 为空", roots2 == [])
        ok &= _check("树未激活 → 退回 PID 集合判定",
                     join_flows._pid_is_target(500, "msedge.exe", 102, 103,
                                               {500}, [], idx2, False))
        # [e] 默认语义 (名字即归属): 非目标树同名进程 → target
        ok &= _check("默认语义: 非目标树同名 (chrome.exe, member=False) → target",
                     join_flows._pid_is_target(600, "chrome.exe", 102, 103,
                                               {100}, ["chrome.exe"], idx, True))
        # [f] 实例精度: 同一场景 → background
        ok &= _check("实例精度: 非目标树同名 → background",
                     not join_flows._pid_is_target(600, "chrome.exe", 102, 103,
                                                   {100}, ["chrome.exe"], idx, True,
                                                   instance_precise=True))
    return ok


def _synthetic_join_e2e_check() -> bool:
    """合成数据 join() 全链路单测 (无抓包): 时间线 + 归属时间线 + 伪造流 → 标签

    覆盖 join() 的接线正确性 (load_timeline → _best_interval → 时感知标签):
      [A] 树成员收编: pid 9999 (msedgewebview2.exe) 不在目标 PID/名字 → target
      [B] PID 复用降级: pid 8888 复用后 (notepad, 非成员) → background
          即使 8888 ∈ 目标集 — 回归 2026-08-28 抓出的"归属容差=6s 致复用边界
          交叠平局、_best_interval 取旧区间 → 误标 target"的接线 bug
      [C] 复用前: 8888 (msedge, 树成员) → target
      [D] 名字兜底: pid 7777 无归属数据, proc=python.exe 命中 target_names → target
      [E] 无时间线匹配 → unattributed
    """
    import tempfile
    from pathlib import Path
    from tools.etljoin import join_flows
    ok = True

    # 五元组 (规范序: 小端点在前 — 与 canonical_key 一致)
    EP_A = ("TCP", "10.0.0.5", 52001, "93.184.216.34", 443)   # 8888 复用场景
    EP_B = ("TCP", "10.0.0.5", 52002, "93.184.216.34", 443)   # 9999 树成员
    EP_C = ("TCP", "10.0.0.5", 52003, "93.184.216.34", 80)    # 7777 名字兜底
    EP_D = ("TCP", "10.0.0.5", 52004, "93.184.216.34", 53)    # 无时间线

    def tl_line(ev, ts, ep, pid, proc=""):
        d = {"ev": ev, "ts": ts, "proto": ep[0], "lip": ep[1], "lport": ep[2],
             "rip": ep[3], "rport": ep[4], "pid": pid, "status": "ESTABLISHED"}
        if proc:
            d["proc"] = proc
        return json.dumps(d, ensure_ascii=False) + "\n"

    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        # 合成连接时间线
        tl = td / "conns.jsonl"
        tl.write_text(
            json.dumps({"ev": "start", "ts": 100.0, "interval": 0.5}) + "\n"
            + tl_line("open", 101.0, EP_A, 8888, "msedge.exe")
            + tl_line("close", 104.0, EP_A, 8888)
            + tl_line("open", 105.0, EP_A, 8888, "notepad.exe")
            + tl_line("close", 106.0, EP_A, 8888)
            + tl_line("open", 101.0, EP_B, 9999, "msedgewebview2.exe")
            + tl_line("close", 106.0, EP_B, 9999)
            + tl_line("open", 101.0, EP_C, 7777, "python.exe")
            + tl_line("close", 106.0, EP_C, 7777)
            + json.dumps({"ev": "stop", "ts": 107.0}) + "\n",
            encoding="utf-8")

        # 合成归属时间线: 根 = [8888]; 8888 于 104.5 复用 (member False)
        own = td / "own.jsonl"
        own.write_text("".join(json.dumps(l, ensure_ascii=False) + "\n" for l in [
            {"ev": "start", "ts": 100.0, "interval": 3.0, "roots": [8888]},
            {"ev": "seen", "ts": 101.0, "pid": 8888, "name": "msedge.exe",
             "ppid": 1, "ctime": 111, "member": True},
            {"ev": "chg", "ts": 104.5, "pid": 8888, "name": "notepad.exe",
             "ppid": 1, "ctime": 222, "member": False},
            {"ev": "gone", "ts": 107.0, "pid": 8888},
            {"ev": "seen", "ts": 101.0, "pid": 9999, "name": "msedgewebview2.exe",
             "ppid": 8888, "ctime": 333, "member": True},
            {"ev": "gone", "ts": 107.0, "pid": 9999},
            {"ev": "stop", "ts": 108.0},
        ]), encoding="utf-8")

        def flow(ep, first, last):
            return {"proto": ep[0], "a_ip": ep[1], "a_port": ep[2],
                    "b_ip": ep[3], "b_port": ep[4],
                    "pkts": 2, "bytes": 100, "first_ts": first, "last_ts": last}

        # monkeypatch extract_flows 绕过 tshark (join 其余链路全真)
        flows_in = [
            flow(EP_A, 102.0, 103.0),   # 8888 复用前 (msedge, 树成员)
            flow(EP_A, 105.2, 105.9),   # 8888 复用后 (notepad, 非成员)
            flow(EP_B, 102.0, 103.0),   # 9999 树成员
            flow(EP_C, 102.0, 103.0),   # 7777 名字兜底
            flow(EP_D, 102.0, 103.0),   # 无时间线
        ]
        orig = join_flows.extract_flows
        join_flows.extract_flows = lambda pcap: (
            [dict(f) for f in flows_in],
            {"packets": 10, "skipped_v6": 0, "skipped_other": 0,
             "flows": len(flows_in)})
        try:
            result = join_flows.join(
                "<synthetic.pcap>", timeline_path=str(tl),
                target_pids={8888}, target_names=["python.exe"],
                ownership_path=str(own))
        finally:
            join_flows.extract_flows = orig

        flows_a = [f for f in result["flows"]
                   if (f["proto"], f["a_ip"], f["a_port"], f["b_ip"], f["b_port"])
                   == EP_A]
        msedge_f = next((f for f in flows_a if f["proc"] == "msedge.exe"), None)
        notepad_f = next((f for f in flows_a if f["proc"] == "notepad.exe"), None)
        by_ep = {(f["proto"], f["a_ip"], f["a_port"], f["b_ip"], f["b_port"]): f["label"]
                 for f in result["flows"]}
        ok &= _check("e2e: 树成员收编 (9999, 不在pid/名字) → target",
                     by_ep.get(EP_B) == "target")
        ok &= _check("e2e: PID 复用后 (8888→notepad, 非成员) → background",
                     notepad_f is not None and notepad_f["label"] == "background",
                     "label=%s" % (notepad_f["label"] if notepad_f else "?"))
        ok &= _check("e2e: 复用前 (8888→msedge, 树成员) → target",
                     msedge_f is not None and msedge_f["label"] == "target",
                     "label=%s" % (msedge_f["label"] if msedge_f else "?"))
        ok &= _check("e2e: 名字兜底 (7777, python.exe) → target",
                     by_ep.get(EP_C) == "target")
        ok &= _check("e2e: 无时间线匹配 → unattributed",
                     by_ep.get(EP_D) == "unattributed")
        ok &= _check("e2e: meta 含 ownership/target_names",
                     result["meta"]["ownership"] == str(own)
                     and result["meta"]["target_names"] == ["python.exe"])
    return ok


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

    # ── 6) 合成数据 join 级单测 (无抓包): 时感知标签 — 中途新进程收编 /
    #    PID 复用降级 / 名字兜底 / 树未激活 ──
    ok &= _synthetic_join_check()
    # ── 7) 合成数据 join() 全链路单测 (无抓包): 时间线+归属时间线+伪造流 ──
    ok &= _synthetic_join_e2e_check()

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
