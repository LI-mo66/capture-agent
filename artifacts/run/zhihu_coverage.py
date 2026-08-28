#!/usr/bin/env python3
"""知乎抓包覆盖测试 — 流粒度: 归因 ground truth × 规则命中 → TP/FP/FN + 漏报/误报清单

数据源:
  - flows_labeled.json  (etljoin 进程归因: label=target/background/unattributed)
  - zhihu_merged.pcap   (tshark 抽 TLS/QUIC SNI + DNS A 记录 → 连接→域名映射)

规则: 父域精确匹配 {zhihu.com, zhimg.com}
  (zhihu.com: www/api/mqtt-web/datahub/sugar/apm/zhuanlan/zhstatic/crash2/zhihu-web-analytics
   zhimg.com: pica/pic1/pic2/pic3/pic4/picx/unpkg 图片/静态 CDN)
"""
import json
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, r"E:\clone_capture_process\capture-agent\agent_capturing")
from tools.platform_compat import find_tshark
from tools.etljoin.join_flows import canonical_flow

TSHARK = find_tshark()
RULES = ["zhihu.com", "zhimg.com"]
P = Path(r"E:\clone_capture_process\capture-agent\agent_capturing\pcaps\zhihu\20260828")
MERGED = P / "zhihu_merged.pcap"
FLOWS = P / "zhihu_flows_labeled.json"

def parent_of(domain: str):
    d = domain.lower()
    for r in RULES:
        if d == r or d.endswith("." + r):
            return r
    return None

def run_tshark(fields, yfilter):
    cmd = [TSHARK, "-r", str(MERGED), "-T", "fields", "-E", "separator=|",
           "-Y", yfilter, "-n", "-q"]
    for f in fields:
        cmd += ["-e", f]
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                       errors="replace", timeout=120)
    return r.stdout.splitlines()

# ── 1) 连接 → SNI (TLS 明文 + QUIC 内层 TLS; tshark 对 UDP/QUIC 同样暴露
#      tls.handshake.extensions_server_name, 故不再单独取 quic.sni) ──
conn_sni = defaultdict(set)
for line in run_tshark(
        ["ip.src", "ip.dst", "tcp.srcport", "tcp.dstport", "udp.srcport",
         "udp.dstport", "tls.handshake.extensions_server_name"],
        "tls.handshake.extensions_server_name"):
    p = line.split("|")
    if len(p) < 7:
        continue
    ip1, ip2, tsp, tdp, usp, udp_, sni = p[:7]
    sni = (sni or "").strip()
    if not sni:
        continue
    if tsp and tdp:
        key, e1, e2 = canonical_flow("TCP", ip1, tsp, ip2, tdp)
    elif usp and udp_:
        key, e1, e2 = canonical_flow("UDP", ip1, usp, ip2, udp_)
    else:
        continue
    conn_sni[key].add(sni)

# ── 2) IP → 域名 (DNS A 记录) ──
ip_domain = defaultdict(set)
for line in run_tshark(["dns.qry.name", "dns.a"],
                       "dns.flags.response == 1 and dns.a"):
    p = line.split("|")
    if len(p) >= 2 and p[1]:
        ip_domain[p[1].strip()].add(p[0].strip())

# ── 3) 流 → 域名 (SNI 优先, DNS 兜底) ──
flows = json.loads(FLOWS.read_text(encoding="utf-8"))
rows = []
for f in flows["flows"]:
    key = (f["proto"], f["a_ip"], f["a_port"], f["b_ip"], f["b_port"])
    snis = conn_sni.get(key, set())
    domain = None
    if snis:
        domain = sorted(snis)[0]
    else:
        # 无直接 SNI: 用服务器端 IP 的 DNS 记录判断 (覆盖连接复用/QUIC 无 SNI 抽取)
        for ip in (f["a_ip"], f["b_ip"]):
            doms = ip_domain.get(ip, set())
            if doms:
                domain = sorted(doms)[0]
                break
    parent = parent_of(domain) if domain else None
    rows.append({
        "proto": f["proto"], "a": f"{f['a_ip']}:{f['a_port']}",
        "b": f"{f['b_ip']}:{f['b_port']}", "label": f["label"],
        "proc": f.get("proc"), "bytes": f["bytes"], "pkts": f["pkts"],
        "domain": domain, "parent": parent, "via_sni": bool(snis),
    })

# ── 4) 指标 ──
def classify(rows, ground_truth="label", hit_key="parent"):
    tp = fp = fn = 0
    miss = []   # target 流但未命中规则
    false = []  # 命中规则但非 target
    tn = 0
    for r in rows:
        hit = r[hit_key] is not None
        is_target = r[ground_truth] == "target"
        if hit and is_target:
            tp += r["bytes"];
        elif hit and not is_target:
            fp += r["bytes"]; false.append(r)
        elif not hit and is_target:
            fn += r["bytes"]; miss.append(r)
        else:
            tn += r["bytes"]
    return tp, fp, fn, tn, miss, false

print("=== 流粒度覆盖测试 (规则: %s) ===" % ", ".join(RULES))
print("(ground truth = etljoin 进程归因 label; 命中 = 流域名父域匹配规则)")
for gt_name in ("label",):
    tp, fp, fn, tn, miss, false = classify(rows, gt_name)
    prec = tp / (tp + fp) * 100 if (tp + fp) else 0
    rec = tp / (tp + fn) * 100 if (tp + fn) else 0
    f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0
    print(f"字节加权: TP={tp:,}B  FP={fp:,}B  FN={fn:,}B  TN={tn:,}B")
    print(f"  精确率={prec:.2f}%  召回率={rec:.2f}%  F1={f1:.2f}%")
    # 流计数
    tp_c = fp_c = fn_c = tn_c = 0
    for r in rows:
        hit = r["parent"] is not None
        tg = r["label"] == "target"
        if hit and tg: tp_c += 1
        elif hit and not tg: fp_c += 1
        elif not hit and tg: fn_c += 1
        else: tn_c += 1
    prec_c = tp_c / (tp_c + fp_c) * 100 if (tp_c + fp_c) else 0
    rec_c = tp_c / (tp_c + fn_c) * 100 if (tp_c + fn_c) else 0
    f1_c = 2 * prec_c * rec_c / (prec_c + rec_c) if (prec_c + rec_c) else 0
    print(f"流计数:   TP={tp_c}  FP={fp_c}  FN={fn_c}  TN={tn_c}")
    print(f"  精确率={prec_c:.2f}%  召回率={rec_c:.2f}%  F1={f1_c:.2f}%")
    print(f"\n漏报清单 (target 流但规则未命中) 共 {len(miss)} 条 / {fn:,}B:")
    for r in sorted(miss, key=lambda x: -x["bytes"])[:20]:
        print(f"  [{r['proto']}] {r['a']} ⇄ {r['b']}  {r['bytes']:,}B  proc={r['proc']}  domain={r['domain']}")
    print(f"\n误报清单 (规则命中但非 target) 共 {len(false)} 条 / {fp:,}B:")
    for r in sorted(false, key=lambda x: -x["bytes"])[:20]:
        print(f"  [{r['proto']}] {r['a']} ⇄ {r['b']}  {r['bytes']:,}B  label={r['label']}  domain={r['domain']}")

# ── 5) SNI 级覆盖率 (规则是否覆盖所有 zhihu 父域 SNI) ──
all_sni = defaultdict(int)
for snis in conn_sni.values():
    for s in snis:
        all_sni[s] += 1
zh_sni = {s: c for s, c in all_sni.items() if parent_of(s)}
nonzh_sni = {s: c for s, c in all_sni.items() if not parent_of(s)}
print("\n=== SNI 级覆盖 ===")
print(f"zhihu 父域 SNI: {len(zh_sni)} 个 / {sum(zh_sni.values())} 次 — 规则命中率 100% (规则即按父域归纳)")
print(f"非 zhihu SNI: {len(nonzh_sni)} 个 / {sum(nonzh_sni.values())} 次")
print("非 zhihu SNI 明细:")
for s, c in sorted(nonzh_sni.items(), key=lambda x: -x[1]):
    print(f"  {c:>4}  {s}")
