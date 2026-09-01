#!/usr/bin/env python3
"""盲考评价 — 标签来自进程归因 (flows_labeled.json), 切断 classify_sni 循环论证

与 test_rules.py 的本质区别:
  test_rules:  规则从数据学出 → 标签又由规则定义 → 在原数据上考 (双重循环)
  blind_eval:  标签 = flows_labeled 的 target/background (PID 归因, 与规则无关)
               通过 DNS 应答桥接 IP→域名; 规则只做预测方

三种考法:
  1. held-out 盲考:   规则 ← 会话A, 考卷 = 会话B 的 flows_labeled + SNI
  2. 跨应用负例:      规则 vs 其他应用 pcap (全部 SNI 都是负例, 任何命中=FP)
  3. 字节加权:        P/R 按流量字节加权 (漏视频 CDN 与漏 beacon 代价不同);
                      计数口径同时报告 (域名级)

SNI 标签判定 (诚实口径):
  - SNI → DNS 应答 IP 集 → 落在 target 流的字节 vs background 流的字节, 大者胜
  - 无 DNS 桥接的 SNI → "unmapped" 单独计数, 不计入 P/R (不猜)
  - 多 SNI 解析到同 IP (CDN 共享) 时按字节主导, 若五五开 (min/max>0.8) 标 ambiguous

用法:
  # held-out 盲考
  python tools/generate/blind_eval.py --rules rules/优酷_20260825_AI.xml \
      --pcap pcaps/优酷/20260821/电视剧/优酷_20260821_142204_00001_20260821142210.pcap \
      --flows-labeled pcaps/优酷/20260821/电视剧/优酷_20260821_flows_labeled_legacy.json

  # 跨应用负例 (考卷 pcap 全为负例)
  python tools/generate/blind_eval.py --rules rules/优酷_20260825_AI.xml \
      --pcap pcaps/bilibili/xxx.pcap --cross-app

输出: 字节加权 P/R + 计数 P/R + FP/FN top + unmapped/ambiguous 计数; JSON 报告
"""

import argparse
import json
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.platform_compat import find_tshark  # noqa: E402
from tools.generate.rule_optimization_loop import parse_rules  # noqa: E402

if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")


# ─── SNI 提取 + DNS 桥 ─────────────────────────────────────────

def extract_sni_and_dns(pcap_path: str) -> tuple:
    """一次 tshark 扫描: (sni 计数, ip→host 映射)

    桥接过滤 (腾讯视频轮实测教训): mDNS/LLMNR 的 .local/.in-addr.arpa 应答会把
    局域网 IP 全标成 UUID.local 污染映射; 只收全局单播 IP 的正向应答。
    """
    import ipaddress
    fields = ["tls.handshake.extensions_server_name",
              "dns.resp.name", "dns.a", "dns.cname"]
    cmd = [find_tshark(), "-r", pcap_path, "-T", "fields",
           "-E", "separator=|", "-E", "occurrence=a"]
    for f in fields:
        cmd += ["-e", f]
    r = subprocess.run(cmd, capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=600)
    if r.returncode != 0:
        raise RuntimeError("tshark: " + r.stderr[:200])
    sni_counts = defaultdict(int)
    ip2host = {}
    for line in r.stdout.splitlines():
        parts = line.split("|")
        if len(parts) < 4:
            continue
        sni_raw, resp, a, cname = parts[0], parts[1], parts[2], parts[3]
        for sni in [s.strip().lower() for s in sni_raw.split(",") if s.strip()]:
            sni_counts[sni] += 1
        name = (resp.split(",")[0].strip().lower() if resp.strip()
                else cname.split(",")[0].strip().lower())
        if not name or name.endswith((".local", ".in-addr.arpa", ".")):
            continue
        for ip in a.split(","):
            ip = ip.strip()
            if not ip:
                continue
            try:
                if ipaddress.ip_address(ip).is_global:
                    ip2host.setdefault(ip, name)
            except ValueError:
                continue
    return dict(sni_counts), ip2host


# ─── 标签 (进程归因 + DNS 桥) ─────────────────────────────────

def label_snis(flows_labeled_path: str, ip2host: dict,
               local_ip: str = None) -> tuple:
    """flows_labeled + ip→host → 每个 host 的 {target_bytes, background_bytes}

    local_ip 缺省时从流自身推断: 出现在流端点频次最高的 IP 即本机
    (held-out 考卷往往是历史会话, 当时本机 IP 不一定等于今天 — 实测踩坑)。
    """
    fl = json.loads(Path(flows_labeled_path).read_text(encoding="utf-8"))
    if not local_ip:
        freq = defaultdict(int)
        for f in fl["flows"]:
            freq[f["a_ip"]] += 1
            freq[f["b_ip"]] += 1
        local_ip = max(freq, key=freq.get) if freq else ""
    host_bytes = defaultdict(lambda: {"target": 0, "background": 0})
    unmapped_ip_bytes = 0
    for f in fl["flows"]:
        if f["label"] not in ("target", "background"):
            continue
        # peer = 非本机端 (a/b 任一是本机取另一端; 两端都不是本机取 b — 不该发生)
        if f["a_ip"] == local_ip:
            peer = f["b_ip"]
        elif f["b_ip"] == local_ip:
            peer = f["a_ip"]
        else:
            peer = f["b_ip"]
        host = ip2host.get(peer)
        if host is None:
            unmapped_ip_bytes += f["bytes"]
            continue
        host_bytes[host][f["label"]] += f["bytes"]
    return dict(host_bytes), unmapped_ip_bytes, fl


def sni_label(host: str, host_bytes: dict):
    """host 标签: 字节主导; 接近五五开 (min/max>0.8) → ambiguous"""
    hb = host_bytes.get(host)
    if hb is None:
        return "unmapped", 0
    t, b = hb["target"], hb["background"]
    total = t + b
    if total == 0:
        return "unmapped", 0
    label = "target" if t >= b else "background"
    if t > 0 and b > 0 and min(t, b) / max(t, b) > 0.8:
        return "ambiguous", total
    return label, total


# ─── 评价 ─────────────────────────────────────────────────────

def rule_match(sni: str, rules: list) -> bool:
    ss = sni.lower()
    for rule in rules:
        for pat in rule["ssl_servers"] + rule["urls"]:
            ps = pat.lower()
            if ss == ps or ss.endswith("." + ps):
                return True
    return False


def evaluate(rules: list, sni_counts: dict, host_bytes: dict,
             cross_app: bool) -> dict:
    """cross_app=True: 所有 SNI 视为负例 (考卷属其他应用)"""
    tp_b = fn_b = fp_b = 0            # 字节加权
    tp_c = fn_c = fp_c = 0            # 域名计数
    unmapped = ambiguous = 0
    fn_list, fp_list = [], []

    for sni, cnt in sni_counts.items():
        if cross_app:
            label, weight = "background", cnt      # 跨应用: 唯一负例来源
        else:
            label, weight = sni_label(sni, host_bytes)
            if label == "unmapped":
                unmapped += 1
                continue
            if label == "ambiguous":
                ambiguous += 1
                continue
        hit = rule_match(sni, rules)
        if label == "target":
            if hit:
                tp_b += weight; tp_c += 1
            else:
                fn_b += weight; fn_c += 1
                fn_list.append((sni, weight))
        else:  # background
            if hit:
                fp_b += weight; fp_c += 1
                fp_list.append((sni, weight))

    def _p(t, f): return t / (t + f) * 100 if (t + f) else 0.0
    def _r(t, n): return t / (t + n) * 100 if (t + n) else 0.0
    return {
        "byte_weighted": {
            "precision": round(_p(tp_b, fp_b), 2),
            "recall": round(_r(tp_b, fn_b), 2),
            "f1": round(2 * tp_b / (2 * tp_b + fp_b + fn_b) * 100, 2)
                  if (2 * tp_b + fp_b + fn_b) else 0.0,
            "tp_bytes": tp_b, "fn_bytes": fn_b, "fp_bytes": fp_b,
        },
        "domain_count": {
            "precision": round(_p(tp_c, fp_c), 2),
            "recall": round(_r(tp_c, fn_c), 2),
            "tp": tp_c, "fn": fn_c, "fp": fp_c,
        },
        "unmapped_snis": unmapped, "ambiguous_snis": ambiguous,
        "false_negatives": sorted(fn_list, key=lambda x: -x[1])[:15],
        "false_positives": sorted(fp_list, key=lambda x: -x[1])[:15],
        "cross_app_mode": cross_app,
    }


# ─── CLI ──────────────────────────────────────────────────────

def main(argv=None):
    ap = argparse.ArgumentParser(description="盲考评价 (标签=进程归因)")
    ap.add_argument("--rules", required=True)
    ap.add_argument("--pcap", required=True, help="考卷 pcap (held-out 会话或跨应用)")
    ap.add_argument("--flows-labeled", default=None,
                    help="flows_labeled.json (held-out 模式必填; --cross-app 时忽略)")
    ap.add_argument("--cross-app", action="store_true",
                    help="跨应用负例模式: 考卷所有 SNI 均为负例")
    ap.add_argument("-o", "--out", default=None, help="JSON 报告输出")
    args = ap.parse_args(argv)

    if not args.cross_app and not args.flows_labeled:
        print("❌ held-out 模式需要 --flows-labeled (或用 --cross-app)",
              file=sys.stderr)
        return 2

    rules = parse_rules(Path(args.rules).read_text(encoding="utf-8"))
    sni_counts, ip2host = extract_sni_and_dns(args.pcap)

    if args.cross_app:
        res = evaluate(rules, sni_counts, {}, cross_app=True)
        res["meta"] = {"rules": args.rules, "pcap": args.pcap, "mode": "cross-app"}
    else:
        host_bytes, unmapped_ip_b, _ = label_snis(args.flows_labeled, ip2host)
        res = evaluate(rules, sni_counts, host_bytes, cross_app=False)
        res["meta"] = {"rules": args.rules, "pcap": args.pcap,
                       "flows_labeled": args.flows_labeled,
                       "mode": "held-out",
                       "unmapped_ip_bytes": unmapped_ip_b}

    b = res["byte_weighted"]; c = res["domain_count"]
    print("\n=== 盲考报告 [%s] ===" % res["meta"]["mode"])
    print("规则: %s | 考卷: %s" % (Path(args.rules).name, Path(args.pcap).name))
    print("SNI: %d 唯一 (unmapped=%d ambiguous=%d)" % (
        len(sni_counts), res["unmapped_snis"], res["ambiguous_snis"]))
    print("字节加权: P=%.1f%% R=%.1f%% F1=%.1f%%  (TP=%dB FN=%dB FP=%dB)" % (
        b["precision"], b["recall"], b["f1"], b["tp_bytes"], b["fn_bytes"],
        b["fp_bytes"]))
    print("域名计数: P=%.1f%% R=%.1f%%  (TP=%d FN=%d FP=%d)" % (
        c["precision"], c["recall"], c["tp"], c["fn"], c["fp"]))
    if res["false_negatives"]:
        print("漏报 top (字节):")
        for s, w in res["false_negatives"][:8]:
            print("   %10d B  %s" % (w, s))
    if res["false_positives"]:
        print("误报 top (字节):")
        for s, w in res["false_positives"][:8]:
            print("   %10d B  %s" % (w, s))

    if args.out:
        Path(args.out).write_text(
            json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
        print("→ %s" % args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
