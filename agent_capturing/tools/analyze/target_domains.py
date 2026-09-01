#!/usr/bin/env python3
"""target 流域名提取 — 三源归因 flows_labeled × SNI/QUIC SNI/DNS 证据 → 规则候选域

把 2026-08-31 腾讯轮手写三遍的提取逻辑固化为工具:
  证据 1: ClientHello 的 SNI, 包的源/目的 IP ∈ target 流远端 IP 集
  证据 2: QUIC Initial 的 SNI (quic.version 标记 + 通用 tls 字段), 同上命中
  证据 3: DNS 应答 (resp.name/cname → dns.a), 解析 IP ∈ target 远端 IP 集
  过滤: mDNS/LLMNR (.local/.in-addr.arpa) 一律不进桥 (腾讯轮实测污染源)
  本机 IP 从流端点频次推断 (历史会话不依赖当前网卡 — 腾讯轮踩坑)

输出 JSON: {target_domains: {域: 证据次数}, quic_domains: [域],
            background_domains: {…}, target_ip_count,
            target_bytes_domain_mapped_ratio}

用法:
  python tools/analyze/target_domains.py --pcap <主pcap> \
      --flows-labeled <…_flows_labeled.json> [-o out.json]

  (AI 规则生成时读此 JSON — 只收录 target_domains; background 是负参考)
"""

import argparse
import ipaddress
import json
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.platform_compat import find_tshark  # noqa: E402

if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="target 流域名证据提取")
    ap.add_argument("--pcap", required=True)
    ap.add_argument("--flows-labeled", required=True)
    ap.add_argument("-o", "--out", default=None)
    args = ap.parse_args(argv)

    fl = json.loads(Path(args.flows_labeled).read_text(encoding="utf-8"))

    # 本机 IP: 流端点频次最高者
    freq = Counter()
    for f in fl["flows"]:
        freq[f["a_ip"]] += 1
        freq[f["b_ip"]] += 1
    local_ip = freq.most_common(1)[0][0] if freq else ""

    def peer_of(f):
        if f["a_ip"] == local_ip:
            return f["b_ip"]
        if f["b_ip"] == local_ip:
            return f["a_ip"]
        return f["b_ip"]

    tgt_ips, bg_ips = set(), set()
    tgt_bytes, bg_bytes = defaultdict(int), defaultdict(int)
    for f in fl["flows"]:
        peer = peer_of(f)
        if peer == local_ip:
            continue
        if f["label"] == "target":
            tgt_ips.add(peer); tgt_bytes[peer] += f["bytes"]
        elif f["label"] == "background":
            bg_ips.add(peer); bg_bytes[peer] += f["bytes"]

    cmd = [find_tshark(), "-r", args.pcap, "-T", "fields",
           "-E", "separator=|", "-E", "occurrence=a",
           "-e", "ip.src", "-e", "ip.dst",
           "-e", "tls.handshake.extensions_server_name",
           "-e", "quic.version",
           "-e", "dns.resp.name", "-e", "dns.cname", "-e", "dns.a"]
    r = subprocess.run(cmd, capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=600)
    if r.returncode != 0:
        raise RuntimeError("tshark: " + r.stderr[:200])

    tgt_hits, bg_hits = Counter(), Counter()
    quic_domains = set()
    ip2host = {}

    for line in r.stdout.splitlines():
        p = line.split("|")
        if len(p) < 7:
            continue
        src, dst, tls_sni, quic_v, resp, cname, a = p
        sni = next((s.strip().lower() for s in (tls_sni or "").split(",") if s.strip()), "")
        if sni and (src in tgt_ips or dst in tgt_ips):
            tgt_hits[sni] += 1
            if quic_v:
                quic_domains.add(sni)
        elif sni and (src in bg_ips or dst in bg_ips):
            bg_hits[sni] += 1
        name = (resp.split(",")[0].strip().lower() if resp.strip()
                else cname.split(",")[0].strip().lower())
        if not name or name.endswith((".local", ".in-addr.arpa", ".")):
            continue
        for ip in a.split(","):
            ip = ip.strip()
            if not ip:
                continue
            try:
                if not ipaddress.ip_address(ip).is_global:
                    continue
            except ValueError:
                continue
            ip2host.setdefault(ip, name)
            if ip in tgt_ips:
                tgt_hits[name] += 1
            elif ip in bg_ips:
                bg_hits[name] += 1

    mapped = sum(b for ip, b in tgt_bytes.items() if ip in ip2host)
    total = sum(tgt_bytes.values())
    result = {
        "pcap": args.pcap, "flows_labeled": args.flows_labeled,
        "local_ip": local_ip,
        "target_ip_count": len(tgt_ips),
        "target_domains": dict(tgt_hits.most_common()),
        "quic_domains": sorted(quic_domains),
        "background_domains": dict(bg_hits.most_common(30)),
        "target_bytes_domain_mapped_ratio": round(mapped / total, 4) if total else 0.0,
    }
    out = args.out or str(Path(args.pcap).with_suffix(".target_domains.json"))
    Path(out).write_text(json.dumps(result, ensure_ascii=False, indent=2),
                         encoding="utf-8")

    print("target 远端 IP: %d | 域名证据: %d (QUIC %d) | background 域名: %d" % (
        len(tgt_ips), len(tgt_hits), len(quic_domains), len(bg_hits)))
    print("target 字节的域名映射率: %.1f%%" % (result["target_bytes_domain_mapped_ratio"] * 100))
    print("\n=== target 域名 top 20 ===")
    for h, n in list(tgt_hits.most_common(20)):
        tag = " [QUIC]" if h in quic_domains else ""
        print("  %-48s 证据 %d 次%s" % (h, n, tag))
    print("→ %s" % out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
