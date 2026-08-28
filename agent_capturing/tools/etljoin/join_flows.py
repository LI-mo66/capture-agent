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

标签 (时感知, join_flows._pid_is_target):
  - 默认"名字即归属": 时间线该区间的 proc (流发生时该 pid 的进程名) 命中
    target_names → target, 早出现/晚出现的同名进程一律收编, 与实例无关
  - 树成员兜底: proc 缺失/改名子进程 (如 msedgewebview2.exe) 属目标树 → target
  - PID 复用降级: 归属时间线显示该 pid 此刻已不属于 target 名 → background
  - --instance-precise (可选): 仅目标树成员 target, 非目标树同名进程排除
  - pid ∈ 目标集 (--pid) 兜底; 其余归因到的进程 → background

用法:
  python -m tools.etljoin join <pcap> --timeline conns_timeline.jsonl \
      --name python.exe -o flows_labeled.json
  python -m tools.etljoin join <pcap> --timeline conns_timeline.jsonl \
      --name msedge.exe --pid 1234 --ownership x_proc_ownership.jsonl -o out.json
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


def load_ownership(path: str) -> tuple:
    """proc_ownership.jsonl → ({pid: [(t0,t1,name,member)]}, 扫描间隔, 目标根集)

    归属时间线事件模型 (capture_controller 进程监控线程产出, change-driven):
      {"ev":"start","ts":...,"interval":3,"roots":[...]}  目标根 PID 集 (空=树未激活)
      {"ev":"seen","ts":...,"pid":..,"name":..,"ppid":..,"ctime":..,"member":bool}
      {"ev":"chg", ...}  同 pid 属性/成员关系变化 → 旧区间闭合, 新区间开启
      {"ev":"gone","ts":...,"pid":..}                    进程消失 → 区间闭合
      {"ev":"stop","ts":...}

    member = 该 pid 是否目标树成员 (ppid 祖先链含任一 root) — 时感知 target 判定
    的主证据: 中途新进程 (树成员) 收编 / PID 复用 (非树成员) 降级。
    """
    interval = 3.0
    roots: list[int] = []
    stop_ts = None
    cur = {}                            # pid → (t0, name, member)
    done = defaultdict(list)            # pid → [(t0, t1, name, member)]
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            kind = ev.get("ev")
            if kind == "start":
                interval = float(ev.get("interval") or 3.0)
                roots = list(ev.get("roots") or [])
                continue
            if kind == "stop":
                stop_ts = ev.get("ts")
                continue
            pid = ev.get("pid")
            if pid is None or kind not in ("seen", "chg", "gone"):
                continue
            name, member = ev.get("name", ""), bool(ev.get("member", False))
            if kind == "seen":
                cur[pid] = (ev["ts"], name, member)
            elif kind == "chg":
                t0, old_name, old_member = cur.pop(pid, (ev["ts"], name, member))
                done[pid].append((t0, ev["ts"], old_name, old_member))
                cur[pid] = (ev["ts"], name, member)
            else:                       # gone
                t0, old_name, old_member = cur.pop(pid, (ev["ts"], name, False))
                done[pid].append((t0, ev["ts"], old_name, old_member))
    for pid, (t0, name, member) in cur.items():   # 未闭合: 收在 stop ts (无则退化为点)
        done[pid].append((t0, stop_ts if stop_ts is not None else t0, name, member))
    return dict(done), interval, roots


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


def _pid_is_target(pid, proc, first: float, last: float,
                   target_pids: set, target_names: list,
                   ownership_index=None, tree_active: bool = False,
                   own_tol: float = 0.0,
                   instance_precise: bool = False) -> bool:
    """时感知 target 判定 — 默认"名字即归属" (用户确认的语义)

    核心定义: 流窗口内该 pid 属于 target_names 即 target, 与实例/出现早晚无关
    (早出现/晚出现的 chrome.exe 一律收编; chrome 的子进程都叫 chrome.exe,
    天然同属; 与打开什么网页无关)。

    默认判定顺序:
      1. 时间线区间 proc ∈ target_names → target    (主判据, 时间感知: 区间 proc
         在 open 时取自 psutil, 经 create_time 失效检测, 即"流发生时该 pid 的名字")
      2. 树成员 member=True → target                 (兜底收编: proc 缺失(权限)或
         改名子进程如 msedgewebview2.exe; 不排除任何名字匹配的进程)
      3. 归属时间线 member=False 且 pid ∈ 目标集 → background
                                                     (PID 复用降级: 该 pid 此刻已
                                                     不属于 target 名, 静态集合不作数)
      4. pid ∈ target_pids → target                  (无归属数据时兜底)
      否则 background

    instance_precise=True (可选, 实例精度): 树成员恢复双向权威 — 非目标树的同名
      进程 (如用户自己开的 chrome, 独立 user-data-dir) 即使名字匹配也降级
      background; 归属数据缺失时回退到 1/4 的 名字/pid 判定。

    归属区间用 tol=0 (纯交叠): 归属事件与连接事件同机同钟, 无时钟偏差;
    且归属区间连续覆盖 pid 生命周期, 展开容差反而会在复用边界产生歧义。
    """
    # 实例精度模式: 树成员双向权威 (归属数据缺失时落到下面名字/pid 判定)
    if instance_precise and ownership_index is not None and tree_active and pid:
        ivs = ownership_index.get(pid)
        if ivs:
            best = _best_interval(ivs, first, last, own_tol)
            if best is not None:
                return bool(best[3])
    # 1) 名字即归属 (默认主判据)
    if target_names and proc and proc.lower() in target_names:
        return True
    # 2/3) 树成员: 只收编 (member=True), 复用降级 (member=False 且 pid 在目标集)
    if ownership_index is not None and tree_active and pid:
        ivs = ownership_index.get(pid)
        if ivs:
            best = _best_interval(ivs, first, last, own_tol)
            if best is not None:
                if best[3]:
                    return True
                if pid in target_pids:
                    return False
    # 4) PID 集合兜底
    return pid in target_pids


def join(pcap_path: str, timeline_path: str = None, legacy_path: str = None,
         target_pids: set = None, legacy_index: dict = None,
         interval: float = None, target_names: list = None,
         ownership_path: str = None, instance_precise: bool = False) -> dict:
    """join 主入口; legacy_index/interval 可由调用方预加载 (selftest 复用)

    instance_precise: 默认 False = 名字即归属 (任何 chrome.exe 都 target);
                      True = 实例精度 (仅目标树成员 target, 非目标树同名进程排除)
    """
    target_pids = target_pids or set()
    flows, pcap_stats = extract_flows(pcap_path)

    index = {}
    if timeline_path:
        index, interval_loaded = load_timeline(timeline_path)
        if interval is None:
            interval = interval_loaded
    legacy_index = legacy_index if legacy_index is not None else (
        load_legacy(legacy_path) if legacy_path else {})
    tol = max(1.0, 2 * (interval or 0.5))

    # 归属时间线 (时感知标签): 目标树成员标志 / 目标根集
    # 归属容差固定 0 (见 _pid_is_target 注释): 归属区间连续覆盖 pid 生命周期,
    # 展开容差会让相邻区间在复用边界交叠平局, _best_interval 最长交叠取旧区间
    # → 复用后的流被误判 target (e2e 实测抓出的接线 bug)。
    ownership_index = None
    tree_active = False
    if ownership_path:
        ownership_index, _, own_roots = load_ownership(ownership_path)
        tree_active = bool(own_roots)

    out_flows = []
    by_label = defaultdict(int)
    by_proc = defaultdict(int)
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
        if iv is None:
            pid, proc, label = None, "", "unattributed"
        else:
            pid, proc = iv[2], iv[3]
            label = ("target" if _pid_is_target(
                pid, proc, f["first_ts"], f["last_ts"],
                target_pids, target_names, ownership_index, tree_active,
                instance_precise=instance_precise,
            ) else "background")
        rec = dict(f, pid=pid, proc=proc, label=label, via=via)
        out_flows.append(rec)
        by_label[label] += f["bytes"]
        if pid is not None:
            by_proc["%s(%d)" % (proc or "?", pid)] += f["bytes"]

    total = sum(by_label.values()) or 1
    unattr_ratio = by_label["unattributed"] / total
    flows_sorted = sorted(out_flows, key=lambda x: -x["bytes"])
    return {
        "meta": {
            "pcap": str(pcap_path), "timeline": str(timeline_path or ""),
            "legacy": str(legacy_path or ""), "ownership": str(ownership_path or ""),
            "target_pids": sorted(target_pids),
            "target_names": sorted(target_names or []),
            "instance_precise": instance_precise,
            "poll_interval_s": interval, "tolerance_s": tol,
            "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "pcap_stats": pcap_stats,
        },
        "flows": flows_sorted,
        "summary": {
            "total_bytes": sum(by_label.values()),
            "bytes_by_label": dict(by_label),
            "unattributed_ratio": round(unattr_ratio, 4),
            "top_processes": sorted(by_proc.items(), key=lambda x: -x[1])[:10],
            "etw_phase2_trigger": unattr_ratio > 0.02,
        },
    }


# ─── CLI ───────────────────────────────────────────────────────

def main(argv=None):
    ap = argparse.ArgumentParser(description="pcap ↔ 连接时间线 join")
    ap.add_argument("pcap")
    ap.add_argument("--timeline", help="conns_timeline.jsonl (首选)")
    ap.add_argument("--legacy", help="旧版 *_processes.json (降级)")
    ap.add_argument("--ownership", default=None,
                    help="proc_ownership.jsonl (进程树归属时间线, capture_controller "
                         "产物) — 兜底收编 / PID 复用降级 / 实例精度判定")
    ap.add_argument("--instance-precise", action="store_true",
                    help="实例精度模式: 仅目标树成员算 target, 非目标树的同名进程 "
                         "(如用户自己开的 chrome) 排除为 background; 默认关闭 = "
                         "名字即归属 (任何 chrome.exe 都算 target)")
    ap.add_argument("--pid", type=int, action="append", default=[],
                    help="目标 PID (可多次)")
    ap.add_argument("--name", action="append", default=[],
                    help="目标进程名 (可多次; 直传 join 按时间线区间 proc 匹配, "
                         "覆盖抓包中途新拉起的进程; 另会解析为当前存活 PID 并入 "
                         "--pid — 进程已退场时解析部分不准, 但名字匹配仍生效)")
    ap.add_argument("-o", "--out", default=None, help="输出 flows_labeled.json")
    args = ap.parse_args(argv)

    target_pids = set(args.pid)
    if args.name:
        from tools.etljoin.conn_recorder import resolve_pids
        resolved = resolve_pids(args.name)
        if not resolved:
            print("[warn] 进程名 %s 当前无实例, 名字匹配仍生效 (时间线 proc 判定)" % (
                ",".join(args.name),), file=sys.stderr)
        target_pids |= resolved

    result = join(args.pcap, args.timeline, args.legacy, target_pids,
                  target_names=list(args.name) or None,
                  ownership_path=args.ownership,
                  instance_precise=args.instance_precise)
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
