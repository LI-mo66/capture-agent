#!/usr/bin/env python3
"""五元组 Join 引擎 — pcap 流聚合 ↔ 连接时间线 → flows_labeled.json (进程级归因)

输入:
  - pcap/pcapng (tshark -T fields 抽流, 只处理 IPv4 TCP/UDP; IPv6 计数后跳过, 如实上报)
  - conns_timeline.jsonl (conn_recorder 产物, 首选)
  - 或 capture_controller 旧版 <prefix>_processes.json (降级: 无远端地址, 只能按
    本地端点+pid 回退匹配, 可能误配 — 优先用新时间线)

匹配规则:
  1. 流按 canonical 五元组聚合 (端点 (ip,port) 数值序, 小端点在前)
  2. 时间线重建为 同键覆盖区间列表 [(t_open, t_close, pid, proc)]
  3. 流 [first_ts, last_ts] 与区间求交 (容差 tol = max(1s, 2×轮询间隔)):
     有交 → 覆盖交叠最长的 pid 胜出 (同五元组端口复用消歧)
  4. 五元组无匹配 → 本地端点回退索引 (仅降级数据源场景)
  5. 仍无 → unattributed (如实上报, 不猜)

标签: target (pid ∈ 目标集) / background (归因到其他进程) / unattributed

用法:
  python -m tools.etljoin join <pcap> --timeline conns_timeline.jsonl \
      --name python.exe -o flows_labeled.json
"""

import argparse
import ipaddress
import json
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.platform_compat import find_tshark  # noqa: E402

if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

PROTO_NAMES = {6: "TCP", 17: "UDP"}


# ─── 端点工具 ──────────────────────────────────────────────────

def _ep_sort_key(ip: str, port) -> tuple:
    """端点数值排序键 (ip 字符串比较对 '9.x' vs '10.x' 是错的)"""
    try:
        addr = ipaddress.ip_address(ip)
        return (int(addr), int(port))
    except ValueError:
        return (2**128, 0)


def canonical_flow(proto: str, ip1: str, port1: str, ip2: str, port2: str):
    """规范化流键: 小端点在前; 返回 (key, e1, e2)"""
    e1, e2 = (ip1, int(port1)), (ip2, int(port2))
    if _ep_sort_key(*e2) < _ep_sort_key(*e1):
        e1, e2 = e2, e1
    key = (proto, e1[0], e1[1], e2[0], e2[1])
    return key, e1, e2


def canonical_key(proto: str, lip: str, lport, rip: str, rport):
    """时间线行的同规范键 (与 canonical_flow 同序)"""
    e1, e2 = (lip, int(lport)), (rip, int(rport))
    if _ep_sort_key(*e2) < _ep_sort_key(*e1):
        e1, e2 = e2, e1
    return (proto, e1[0], e1[1], e2[0], e2[1])


# ─── pcap 抽流 (tshark) ────────────────────────────────────────

FIELDS = ["frame.time_epoch", "frame.len", "ip.proto",
          "ip.src", "ip.dst", "ipv6.src", "ipv6.dst",
          "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport"]


def extract_flows(pcap_path: str) -> tuple:
    """tshark 抽包 → 流聚合; 返回 (flows, stats)"""
    cmd = [find_tshark(), "-r", pcap_path, "-T", "fields", "-E", "separator=|"]
    for fld in FIELDS:
        cmd += ["-e", fld]
    proc = subprocess.run(cmd, capture_output=True, text=True,
                          encoding="utf-8", errors="replace")
    if proc.returncode != 0:
        raise RuntimeError(f"tshark 失败: {proc.stderr.strip()[:300]}")

    stats = {"packets": 0, "skipped_v6": 0, "skipped_other": 0}
    agg = {}
    for line in proc.stdout.splitlines():
        parts = line.split("|")
        if len(parts) < len(FIELDS):
            continue
        stats["packets"] += 1
        (ts_s, ln, proto_s, src4, dst4, src6, dst6,
         tsp, tdp, usp, udp_) = parts
        if src6 or dst6:
            stats["skipped_v6"] += 1
            continue
        try:
            proto_num = int(proto_s) if proto_s else -1
        except ValueError:
            proto_num = -1
        proto = PROTO_NAMES.get(proto_num)
        if proto is None:
            stats["skipped_other"] += 1
            continue
        sport, dport = (tsp, tdp) if proto == "TCP" else (usp, udp_)
        if not (src4 and dst4 and sport and dport):
            stats["skipped_other"] += 1
            continue
        try:
            ts, length = float(ts_s), int(ln)
        except ValueError:
            continue
        key, e1, e2 = canonical_flow(proto, src4, sport, dst4, dport)
        f = agg.get(key)
        if f is None:
            f = agg[key] = {"proto": proto, "a_ip": e1[0], "a_port": e1[1],
                            "b_ip": e2[0], "b_port": e2[1],
                            "pkts": 0, "bytes": 0,
                            "first_ts": ts, "last_ts": ts}
        f["pkts"] += 1
        f["bytes"] += length
        f["first_ts"] = min(f["first_ts"], ts)
        f["last_ts"] = max(f["last_ts"], ts)
    stats["flows"] = len(agg)
    return list(agg.values()), stats


# ─── 时间线加载 ────────────────────────────────────────────────

def load_timeline(path: str) -> tuple:
    """conns_timeline.jsonl → ({canonical_key: [(t0,t1,pid,proc)]}, 轮询间隔)"""
    interval = 0.5
    cur = {}                                  # (key, pid) → (t_open, proc)
    done = defaultdict(list)                  # key → [(t0, t1, pid, proc)]
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            kind = ev.get("ev")
            if kind == "start":
                interval = float(ev.get("interval") or 0.5)
                continue
            if kind not in ("open", "close", "chg"):
                continue
            key = canonical_key(ev["proto"], ev["lip"], ev["lport"],
                                ev["rip"], ev["rport"])
            fkey = (key, ev["pid"])
            if kind == "open":
                cur[fkey] = (ev["ts"], ev.get("proc", ""))
            elif kind == "close":
                t0, proc = cur.pop(fkey, (ev["ts"], ev.get("proc", "")))
                done[key].append((t0, ev["ts"], ev["pid"], proc))
            # chg: 仍在覆盖区间内, 不动
    for (key, pid), (t0, proc) in cur.items():  # 未闭合 (异常停止) — 收在最后观测
        done[key].append((t0, t0, pid, proc))
    return dict(done), interval


def load_legacy(path: str) -> dict:
    """旧版 _processes.json 降级加载 → {(proto,lip,lport): [(t0,t1,pid,proc)]}

    旧快照无远端地址, 只能按本地端点回退匹配 (有误配风险, 仅降级用)。
    """
    with open(path, encoding="utf-8") as fh:
        snaps = json.load(fh)
    cur, done = {}, defaultdict(list)
    for snap in snaps:                        # [{"ts", "connections":[{...}]}]
        ts = snap.get("ts", 0)
        seen = set()
        for c in snap.get("connections", []):
            local = str(c.get("local", ""))
            if ":" not in local:
                continue
            lip, _, lport = local.rpartition(":")
            try:
                lport_i = int(lport)
            except ValueError:
                continue
            proto = str(c.get("protocol", "TCP")).upper()
            pid = int(c.get("pid") or 0)
            k = ((proto, lip, lport_i), pid)
            seen.add(k)
            cur.setdefault(k, ts)
        for k, t0 in list(cur.items()):
            if k not in seen:
                done[k[0]].append((t0, ts, k[1], ""))
                del cur[k]
    for k, t0 in cur.items():
        done[k[0]].append((t0, t0, k[1], ""))
    return dict(done)


def load_proc_registry(path: str) -> dict:
    """proc_registry.jsonl → {pid: [(t_start, t_end, name, ppid)] 生命周期区间}

    pstart/pend 事件对重建; 同 PID 多段 (复用) 自然分段。
    """
    cur = {}                                  # pid → (t_start, name, ppid)
    done = defaultdict(list)
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            kind = ev.get("ev")
            if kind == "pstart":
                cur[ev["pid"]] = (ev["ts"], ev.get("name", ""),
                                  ev.get("ppid", 0))
            elif kind == "pend":
                st = cur.pop(ev["pid"], None)
                if st is not None:
                    done[ev["pid"]].append((st[0], ev["ts"], st[1], st[2]))
    for pid, st in cur.items():               # 未闭合 — 收在最后观测
        done[pid].append((st[0], st[0], st[1], st[2]))
    return dict(done)


def _registry_ok(registry: dict, pid: int, first: float, last: float,
                 expect_names: set) -> tuple:
    """PID 注册表门控: (pid, 时间窗) 命中且名字 ∈ 期望名 → True

    expect_names 为空 (调用方没给 --target-name) 时退化为纯时间窗命中。
    名字不符 = PID 复用给了非目标进程 → False (调用方降级)。
    无注册表/时间窗不在注册表内时不加门, 保持一期语义 (不因缺数据误杀)。
    """
    if not registry or pid not in registry:
        return True, ""
    best = _best_interval(registry[pid], first, last, 0.0)
    if best is None:
        return True, ""
    name = best[2] or ""
    if expect_names and name and name.lower() not in expect_names:
        return False, name
    return True, name


def load_etw(path: str) -> dict:
    """etw_parse 产物 events.jsonl → {canonical_key: [(ts, pid)] 列表}

    pass2 补归因索引: 同流多事件 (send/connect) 全保留, 匹配时取时间窗内
    任意命中即归因 (事件方向已归一化为 lip=本机侧)。
    proto 推断: connect 事件仅 TCP 有 (含 mss 握手签名), 其余 (send/recv)
    UDP/TCP 均可能 — 两种 proto 键都索引, 匹配侧按流的 proto 取。
    """
    idx = defaultdict(list)
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            for proto in ("TCP", "UDP"):
                key = canonical_key(proto, ev["lip"], ev["lport"],
                                    ev["rip"], ev["rport"])
                idx[key].append((ev["ts"], ev["pid"]))
    return dict(idx)


# ─── Join ──────────────────────────────────────────────────────

def _best_interval(intervals: list, first: float, last: float, tol: float):
    """区间列表中与流窗口交叠最长的胜出; 返回 (t0,t1,pid,proc) 或 None

    单包流 (first==last) 的交叠恒为 0 — 用 ov >= 0 接纳 (瞬时点落在扩展区
    间内即算命中), 以 best_ov=-1 起步保证首个候选可被选中。
    """
    best, best_ov = None, -1.0
    for iv in intervals:
        t0, t1 = iv[0] - tol, iv[1] + tol
        ov = min(last, t1) - max(first, t0)
        if ov >= 0 and ov > best_ov:
            best, best_ov = iv, ov
    return best


def join(pcap_path: str, timeline_path: str = None, legacy_path: str = None,
         target_pids: set = None, legacy_index: dict = None,
         interval: float = None, proc_registry: dict = None,
         expect_names: set = None, etw_events: dict = None) -> dict:
    """join 主入口; legacy_index/interval/proc_registry/etw_events 可由调用方预加载

    proc_registry: load_proc_registry() 的产物 — (pid, name, 时间窗) 门控用;
    expect_names: 目标进程名小写集 (--target-name), 注册表名字不在此集 → 降级 background
    etw_events: load_etw() 的产物 — pass2 补归因 (pass1 unattributed 的流用
                ETW 事件按五元组+时间窗再归因, via=etw; 主要覆盖 psutil 盲区
                的 UDP sendto/QUIC 流)
    """
    target_pids = target_pids or set()
    expect_names = expect_names or set()
    flows, pcap_stats = extract_flows(pcap_path)

    index = {}
    if timeline_path:
        index, interval_loaded = load_timeline(timeline_path)
        if interval is None:
            interval = interval_loaded
    legacy_index = legacy_index if legacy_index is not None else (
        load_legacy(legacy_path) if legacy_path else {})
    tol = max(1.0, 2 * (interval or 0.5))
    # pass2 宽容窗: ETW SystemTime 有常数偏移 (spike 实测), 用宽窗吸收
    etw_tol = max(5.0, tol)

    out_flows = []
    pid_reuse_downgraded = 0
    etw_rescued = 0
    for f in flows:
        key = (f["proto"], f["a_ip"], f["a_port"], f["b_ip"], f["b_port"])
        iv = _best_interval(index.get(key, []), f["first_ts"], f["last_ts"], tol)
        via = "5tuple"
        if iv is None and legacy_index:       # 降级回退: 本地端点 (两端都试)
            for lip, lport in ((f["a_ip"], f["a_port"]), (f["b_ip"], f["b_port"])):
                iv = _best_interval(legacy_index.get(("TCP", lip, lport), [])
                                    + legacy_index.get(("UDP", lip, lport), []),
                                    f["first_ts"], f["last_ts"], tol)
                if iv is not None:
                    via = "local-fallback"
                    break
        if iv is None and etw_events:         # pass2: ETW 事件补归因 (宽窗)
            for ts_e, pid_e in etw_events.get(key, []):
                if (f["first_ts"] - etw_tol) <= ts_e <= (f["last_ts"] + etw_tol):
                    pid, proc = pid_e, ""
                    label = "target" if pid in target_pids else "background"
                    ok, reg_name = _registry_ok(proc_registry, pid,
                                                f["first_ts"], f["last_ts"],
                                                expect_names)
                    if not ok:
                        label = "background"
                        pid_reuse_downgraded += 1
                    elif label == "target":
                        etw_rescued += 1
                    out_flows.append(dict(f, pid=pid, proc=proc, label=label, via="etw"))
                    break
            else:
                out_flows.append(dict(f, pid=None, proc="", label="unattributed", via=via))
            continue
        if iv is None:
            pid, proc, label = None, "", "unattributed"
        else:
            pid, proc = iv[2], iv[3]
            label = "target" if pid in target_pids else "background"
        if iv is not None and label == "target":
            # 门控只约束 target 流 (background 降无可降, 且 PID 复用计数只对
            # "本应是目标却被复用"的流才有意义 — 否则统计被无关进程污染)
            ok, reg_name = _registry_ok(proc_registry, pid,
                                        f["first_ts"], f["last_ts"],
                                        expect_names)
            if not ok:
                # PID 复用给了非目标进程 — 降级并如实计数, 不静默
                label = "background"
                pid_reuse_downgraded += 1
                if reg_name and not proc:
                    proc = reg_name
        out_flows.append(dict(f, pid=(iv[2] if iv else None), proc=proc,
                              label=label, via=via))

    # ── 汇总阶段 (2026-09-01 调整): 在整个管线合并完成后, 基于最终 flows
    #    统一计算 target/background/unattributed 比例 — psutil(pass1) 与 ETW(pass2)
    #    不再各自构成整体, 比例只取最终合并结果 (via 区分可信度, 标签口径不变)。
    by_label = defaultdict(int)
    by_proc = defaultdict(int)
    for rec in out_flows:
        by_label[rec["label"]] += rec["bytes"]
        if rec["pid"] is not None:
            by_proc["%s(%d)" % (rec["proc"] or "?", rec["pid"])] += rec["bytes"]
    total = sum(by_label.values()) or 1
    unattr_ratio = by_label["unattributed"] / total
    flows_sorted = sorted(out_flows, key=lambda x: -x["bytes"])
    return {
        "meta": {
            "pcap": str(pcap_path), "timeline": str(timeline_path or ""),
            "legacy": str(legacy_path or ""), "target_pids": sorted(target_pids),
            "poll_interval_s": interval, "tolerance_s": tol,
            "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "pcap_stats": pcap_stats,
            "etw_pass2": bool(etw_events),
            "ratio_computed_on": "final_merged_psutil_etw",
        },
        "flows": flows_sorted,
        "summary": {
            "total_bytes": sum(by_label.values()),
            "bytes_by_label": dict(by_label),
            "unattributed_ratio": round(unattr_ratio, 4),
            "top_processes": sorted(by_proc.items(), key=lambda x: -x[1])[:10],
            "pid_reuse_downgraded": pid_reuse_downgraded,
            "etw_rescued": etw_rescued,
            "etw_phase2_trigger": unattr_ratio > 0.02,
        },
    }


# ─── CLI ───────────────────────────────────────────────────────

def main(argv=None):
    ap = argparse.ArgumentParser(description="pcap ↔ 连接时间线 join")
    ap.add_argument("pcap")
    ap.add_argument("--timeline", help="conns_timeline.jsonl (首选)")
    ap.add_argument("--legacy", help="旧版 *_processes.json (降级)")
    ap.add_argument("--pid", type=int, action="append", default=[],
                    help="目标 PID (可多次)")
    ap.add_argument("--name", action="append", default=[],
                    help="目标进程名 (可多次, 解析为当前 PID — 抓包后进程已退场时不准, 优先 --pid)")
    ap.add_argument("--proc-registry", default=None,
                    help="proc_registry.jsonl (ProcWatcher 产物) — (pid,name,时间窗) 门控, "
                         "PID 复用名字不符降级 background")
    ap.add_argument("--etw-events", default=None,
                    help="etw_parse 产物 events.jsonl — pass2 补归因: pass1 unattributed "
                         "的流 (psutil 盲区的 UDP sendto/QUIC) 用 ETW 事件再归因")
    ap.add_argument("-o", "--out", default=None, help="输出 flows_labeled.json")
    args = ap.parse_args(argv)

    target_pids = set(args.pid)
    if args.name:
        from tools.etljoin.conn_recorder import resolve_pids
        resolved = resolve_pids(args.name)
        if not resolved:
            print("[warn] 进程名 %s 当前无实例, 仅用 --pid 集合" % (args.name,),
                  file=sys.stderr)
        target_pids |= resolved

    registry = load_proc_registry(args.proc_registry) if args.proc_registry else None
    etw_idx = load_etw(args.etw_events) if args.etw_events else None
    result = join(args.pcap, args.timeline, args.legacy, target_pids,
                  proc_registry=registry,
                  expect_names={n.lower() for n in args.name} if args.name else None,
                  etw_events=etw_idx)
    out = args.out or str(Path(args.pcap).with_suffix(".flows_labeled.json"))
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(result, fh, ensure_ascii=False, indent=2)

    s, m = result["summary"], result["meta"]
    print("\n=== Join Report: %s ===" % Path(args.pcap).name)
    print("包 %d (跳过 v6=%d, 其他=%d) → 流 %d" % (
        m["pcap_stats"]["packets"], m["pcap_stats"]["skipped_v6"],
        m["pcap_stats"]["skipped_other"], len(result["flows"])))
    for lbl in ("target", "background", "unattributed"):
        b = s["bytes_by_label"].get(lbl, 0)
        print("  %-13s %12d B  (%5.1f%%)" % (lbl, b, b / s["total_bytes"] * 100))
    print("  进程 TopN:")
    for proc, b in s["top_processes"]:
        print("    %-40s %12d B" % (proc, b))
    if s["etw_phase2_trigger"]:
        print("  [!] unattributed > 2%% — 触发 ETW 二期条件")
    print("→ %s" % out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
