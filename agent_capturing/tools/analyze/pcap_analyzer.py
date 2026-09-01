#!/usr/bin/env python3
"""
pcap 分析器 —— 解析 pcap 文件，提取协议特征

用法：
  python pcap_analyzer.py <pcap_file> [--output result.json]
  python pcap_analyzer.py pcaps/腾讯视频/ --batch  # 批量分析目录下所有 pcap

输出：结构化 JSON，包含：
  - flows: 按五元组聚合的流信息
  - http: HTTP 请求/响应摘要
  - tls: TLS ClientHello SNI
  - dns: DNS 查询/响应
  - stats: 流量统计概览
"""

import subprocess
import json
import sys
import os
import argparse
import re
from pathlib import Path
from collections import defaultdict
from datetime import datetime

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))  # 项目根 (支持直接脚本运行)

from tools.platform_compat import find_tshark

TSHARK_BIN = find_tshark()

# ─── tshark 字段定义 ────────────────────────────────────────

# 基础帧字段
FRAME_FIELDS = [
    "-e", "frame.number",
    "-e", "frame.time_epoch",
    "-e", "frame.protocols",
    "-e", "frame.len",
]

# IP 层
IP_FIELDS = [
    "-e", "ip.src",
    "-e", "ip.dst",
    "-e", "ip.proto",
]

# TCP 层
TCP_FIELDS = [
    "-e", "tcp.srcport",
    "-e", "tcp.dstport",
    "-e", "tcp.len",       # TCP payload 长度
    "-e", "tcp.flags.syn",
    "-e", "tcp.flags.fin",
    "-e", "tcp.flags.reset",
]

# UDP 层
UDP_FIELDS = [
    "-e", "udp.srcport",
    "-e", "udp.dstport",
    "-e", "udp.length",
]

# HTTP 层
HTTP_FIELDS = [
    "-e", "http.host",
    "-e", "http.user_agent",
    "-e", "http.referer",
    "-e", "http.request.method",
    "-e", "http.request.uri",
    "-e", "http.response.code",
    "-e", "http.content_type",
]

# TLS 层（只关注 ClientHello 的 SNI）
TLS_FIELDS = [
    "-e", "tls.handshake.type",
    "-e", "tls.handshake.extensions_server_name",
]

# QUIC 层 (ClientHello 只做头部保护, Initial 包的 SNI 可解 — 二期 M6)
# 注: 本机 tshark 4.6.6 无 quic.tls.* 字段 — Initial 的 CRYPTO 帧由通用
# tls.handshake.extensions_server_name 解出; quic.version 仅作 QUIC 包标记
# (long header Initial 才带 version)
QUIC_FIELDS = [
    "-e", "quic.version",
]

# DNS 层
DNS_FIELDS = [
    "-e", "dns.qry.name",
    "-e", "dns.qry.type",
    "-e", "dns.a",
    "-e", "dns.aaaa",
    "-e", "dns.flags.response",
]

ALL_FIELDS = (
    FRAME_FIELDS + IP_FIELDS + TCP_FIELDS + UDP_FIELDS
    + HTTP_FIELDS + TLS_FIELDS + QUIC_FIELDS + DNS_FIELDS
)

# ─── 流标识 ────────────────────────────────────────────────

def flow_key(pkt: dict) -> str | None:
    """根据五元组生成流标识"""
    src = pkt.get("ip_src", "")
    dst = pkt.get("ip_dst", "")
    proto = pkt.get("ip_proto", "")

    if not src or not dst:
        return None

    if proto == "6":  # TCP
        sport = pkt.get("tcp_srcport", "0")
        dport = pkt.get("tcp_dstport", "0")
    elif proto == "17":  # UDP
        sport = pkt.get("udp_srcport", "0")
        dport = pkt.get("udp_dstport", "0")
    else:
        return None

    # 双向归一化：较小的地址+端口对在前
    if (src, int(sport or 0)) < (dst, int(dport or 0)):
        return f"tcp:{src}:{sport}-{dst}:{dport}" if proto == "6" else f"udp:{src}:{sport}-{dst}:{dport}"
    else:
        return f"tcp:{dst}:{dport}-{src}:{sport}" if proto == "6" else f"udp:{dst}:{dport}-{src}:{sport}"


# ─── tshark 调用 ────────────────────────────────────────────

def parse_pcap(pcap_path: str) -> list[dict]:
    """调用 tshark 提取所有需要的字段，返回报文列表"""
    cmd = [
        TSHARK_BIN,
        "-r", pcap_path,
        "-T", "fields",
        "-E", "header=y",
        "-E", "separator=|",
        "-E", "quote=n",
        "-E", "occurrence=a",   # 所有值（对 DNS 多个回答有用）
    ] + ALL_FIELDS

    result = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300)
    if result.returncode != 0:
        raise RuntimeError(f"tshark 错误: {result.stderr}")

    packets = []
    lines = result.stdout.strip().split("\n")
    if not lines:
        return packets

    # 解析表头
    headers = lines[0].split("|")
    headers = [h.replace(".", "_") for h in headers]

    for line in lines[1:]:
        if not line.strip():
            continue
        values = line.split("|")
        pkt = {}
        for i, h in enumerate(headers):
            val = values[i] if i < len(values) else ""
            if val:
                pkt[h] = val
        if pkt:
            packets.append(pkt)

    return packets


# ─── 流聚合 ─────────────────────────────────────────────────

def aggregate_flows(packets: list[dict]) -> dict[str, dict]:
    """按五元组聚合流，统计流的元信息"""
    flows = defaultdict(lambda: {
        "flow_key": "",
        "src_ip": "",
        "dst_ip": "",
        "src_port": 0,
        "dst_port": 0,
        "protocol": "",
        "packet_count": 0,
        "total_bytes": 0,
        "payload_bytes": 0,
        "start_time": float("inf"),
        "end_time": 0,
        "tcp_flags": {"syn": 0, "fin": 0, "rst": 0},
        "payload_lengths": [],
    })

    for pkt in packets:
        key = flow_key(pkt)
        if not key:
            continue

        flow = flows[key]
        flow["flow_key"] = key

        proto_num = pkt.get("ip_proto", "")
        if proto_num == "6":
            flow["protocol"] = "tcp"
        elif proto_num == "17":
            flow["protocol"] = "udp"

        src = pkt.get("ip_src", "")
        dst = pkt.get("ip_dst", "")
        flow["src_ip"] = flow["src_ip"] or src
        flow["dst_ip"] = flow["dst_ip"] or dst

        if proto_num == "6":
            flow["src_port"] = int(pkt.get("tcp_srcport", 0)) or flow["src_port"]
            flow["dst_port"] = int(pkt.get("tcp_dstport", 0)) or flow["dst_port"]
        elif proto_num == "17":
            flow["src_port"] = int(pkt.get("udp_srcport", 0)) or flow["src_port"]
            flow["dst_port"] = int(pkt.get("udp_dstport", 0)) or flow["dst_port"]

        flow["packet_count"] += 1
        frame_len = int(pkt.get("frame_len", 0))
        flow["total_bytes"] += frame_len

        tcp_len = int(pkt.get("tcp_len", 0)) or int(pkt.get("udp_length", 0)) or 0
        flow["payload_bytes"] += tcp_len
        flow["payload_lengths"].append(tcp_len)

        ts = float(pkt.get("frame_time_epoch", 0))
        flow["start_time"] = min(flow["start_time"], ts)
        flow["end_time"] = max(flow["end_time"], ts)

        if pkt.get("tcp_flags_syn") == "1":
            flow["tcp_flags"]["syn"] += 1
        if pkt.get("tcp_flags_fin") == "1":
            flow["tcp_flags"]["fin"] += 1
        if pkt.get("tcp_flags_reset") == "1":
            flow["tcp_flags"]["rst"] += 1

    # 后处理：将 defaultdict 转为普通 dict
    result = {}
    for key, flow in flows.items():
        flow["duration"] = max(0, flow["end_time"] - flow["start_time"])
        flow["payload_lengths"] = flow["payload_lengths"][:100]  # 截断，节省空间
        result[key] = dict(flow)

    return result


# ─── HTTP 提取 ──────────────────────────────────────────────

def extract_http(packets: list[dict]) -> dict:
    """提取 HTTP 层信息"""
    hosts = defaultdict(int)           # Host 字段
    user_agents = defaultdict(int)     # User-Agent
    referers = defaultdict(int)        # Referer
    request_uris = defaultdict(int)    # 请求路径
    methods = defaultdict(int)         # 请求方法
    content_types = defaultdict(int)   # Content-Type

    for pkt in packets:
        host = pkt.get("http_host", "")
        if host:
            hosts[host] += 1

        ua = pkt.get("http_user_agent", "")
        if ua:
            user_agents[ua] += 1

        ref = pkt.get("http_referer", "")
        if ref:
            referers[ref] += 1

        uri = pkt.get("http_request_uri", "")
        if uri:
            request_uris[uri] += 1

        method = pkt.get("http_request_method", "")
        if method:
            methods[method] += 1

        ct = pkt.get("http_content_type", "")
        if ct:
            content_types[ct] += 1

    def sort_dict(d, limit=50):
        return [{"value": k, "count": v} for k, v in
                sorted(d.items(), key=lambda x: -x[1])[:limit]]

    return {
        "hosts": sort_dict(hosts),
        "user_agents": sort_dict(user_agents),
        "referers": sort_dict(referers),
        "request_uris": sort_dict(request_uris, 100),
        "methods": sort_dict(methods),
        "content_types": sort_dict(content_types),
    }


# ─── TLS SNI 提取 ───────────────────────────────────────────

def extract_tls(packets: list[dict]) -> dict:
    """提取 TLS ClientHello 中的 SNI"""
    sni_counts = defaultdict(int)
    client_hello_count = 0

    for pkt in packets:
        hs_type = pkt.get("tls_handshake_type", "")
        if hs_type == "1":  # Client Hello
            client_hello_count += 1
            sni = pkt.get("tls_handshake_extensions_server_name", "")
            if sni:
                sni_counts[sni] += 1

    return {
        "client_hello_total": client_hello_count,
        "sni_names": [
            {"value": k, "count": v}
            for k, v in sorted(sni_counts.items(), key=lambda x: -x[1])
        ],
    }


# ─── DNS 提取 ───────────────────────────────────────────────

def extract_dns(packets: list[dict]) -> dict:
    """提取 DNS 查询和响应"""
    queries = defaultdict(int)
    a_records = defaultdict(list)      # domain → [IPs]

    for pkt in packets:
        qname = pkt.get("dns_qry_name", "")
        if qname:
            queries[qname] += 1

        # 提取 A 记录（如果存在）
        dns_a = pkt.get("dns_a", "")
        if qname and dns_a:
            if dns_a not in a_records[qname]:
                a_records[qname].append(dns_a)

    return {
        "queries": [
            {"domain": k, "count": v, "ips": a_records.get(k, [])}
            for k, v in sorted(queries.items(), key=lambda x: -x[1])
        ],
        "total_unique_domains": len(queries),
    }


# ─── QUIC SNI 提取 ──────────────────────────────────────────

def extract_quic(packets: list[dict]) -> dict:
    """提取 QUIC (HTTP/3) Initial 包中的 SNI

    QUIC 包标记 = quic.version 非空 (Initial long header 才带 version);
    其中的 TLS CRYPTO 帧由通用 tls.handshake.extensions_server_name 解出
    (ClientHello 仅头部保护, 可解)。 occurrence=a 多值逗号分隔。
    """
    sni_counts = defaultdict(int)
    quic_pkts = 0
    for pkt in packets:
        if not pkt.get("quic_version"):
            continue
        quic_pkts += 1
        raw = pkt.get("tls_handshake_extensions_server_name", "")
        for sni in [s.strip() for s in raw.split(",") if s.strip()]:
            sni_counts[sni] += 1
    return {
        "quic_packets": quic_pkts,
        "sni_names": [
            {"value": k, "count": v}
            for k, v in sorted(sni_counts.items(), key=lambda x: -x[1])
        ],
    }


# ─── 流统计 ─────────────────────────────────────────────────

def compute_flow_stats(flows: dict) -> dict:
    """计算流的统计信息"""
    tcp_flows = [f for f in flows.values() if f["protocol"] == "tcp"]
    udp_flows = [f for f in flows.values() if f["protocol"] == "udp"]

    def pct(n, total):
        return f"{n / total * 100:.1f}%" if total > 0 else "0%"

    total_flows = len(flows)
    total_bytes = sum(f["total_bytes"] for f in flows.values())

    return {
        "total_flows": total_flows,
        "tcp_flows": len(tcp_flows),
        "udp_flows": len(udp_flows),
        "total_bytes": total_bytes,
        "total_mb": round(total_bytes / (1024 * 1024), 2),
        "avg_flow_bytes": total_bytes // max(total_flows, 1),
        "avg_flow_packets": sum(f["packet_count"] for f in flows.values()) // max(total_flows, 1),
        "top_flows_by_bytes": sorted(
            [{"key": k, "bytes": f["total_bytes"], "packets": f["packet_count"],
              "src": f["src_ip"], "dst": f["dst_ip"],
              "sport": f["src_port"], "dport": f["dst_port"],
              "proto": f["protocol"]}
             for k, f in flows.items()],
            key=lambda x: -x["bytes"]
        )[:20],
    }


# ─── 主入口 ─────────────────────────────────────────────────

def analyze_pcap(pcap_path: str) -> dict:
    """分析单个 pcap 文件，返回完整的分析结果"""
    file_path = Path(pcap_path)
    file_size = file_path.stat().st_size if file_path.exists() else 0

    print(f"  📦 解析 pcap: {file_path.name} ({file_size / (1024*1024):.1f} MB)")

    # Step 1: tshark 解析
    packets = parse_pcap(str(file_path))
    print(f"     报文总数: {len(packets)}")

    if not packets:
        return {"error": "no packets found", "file": str(file_path)}

    # Step 2: 流聚合
    flows = aggregate_flows(packets)
    print(f"     流总数: {len(flows)} (TCP: {sum(1 for f in flows.values() if f['protocol']=='tcp')}, "
          f"UDP: {sum(1 for f in flows.values() if f['protocol']=='udp')})")

    # Step 3: 各层特征提取
    http_info = extract_http(packets)
    tls_info = extract_tls(packets)
    dns_info = extract_dns(packets)
    quic_info = extract_quic(packets)
    flow_stats = compute_flow_stats(flows)

    print(f"     HTTP Hosts: {len(http_info['hosts'])} unique, "
          f"TLS SNI: {len(tls_info['sni_names'])} unique, "
          f"DNS: {dns_info['total_unique_domains']} queries")

    return {
        "file": str(file_path),
        "file_size_mb": round(file_size / (1024 * 1024), 2),
        "analyzed_at": datetime.now().isoformat(),
        "total_packets": len(packets),
        "flows": {k: v for k, v in list(flows.items())[:500]},  # 截断
        "flow_count": len(flows),
        "flow_stats": flow_stats,
        "http": http_info,
        "tls": tls_info,
        "dns": dns_info,
        "quic": quic_info,
    }


def load_extra_sources(pcap_dir: str) -> dict:
    """加载抓包工具产生的进程快照和DNS日志"""
    extra = {"processes": [], "dns_extra": [], "dns_pcap": None}
    dir_path = Path(pcap_dir)

    # 找进程快照
    for f in sorted(dir_path.glob("*_processes.json")):
        try:
            extra["processes"] = json.loads(f.read_text(encoding="utf-8"))
        except Exception:
            pass

    # 找 DNS JSON
    for f in sorted(dir_path.glob("*_dns.json")):
        try:
            extra["dns_extra"] = json.loads(f.read_text(encoding="utf-8"))
        except Exception:
            pass

    # 找 DNS pcap
    for f in sorted(dir_path.glob("dns_queries*.pcap")):
        if f.stat().st_size > 0:
            extra["dns_pcap"] = str(f)
            break

    return extra


def build_process_context(extra: dict) -> dict:
    """从进程快照构建进程上下文：哪些进程在运行，用什么端口"""
    processes = extra.get("processes", [])
    if not processes:
        return {"processes_seen": [], "port_to_process": {}, "summary": "无进程数据"}

    proc_ports = defaultdict(lambda: {"pids": set(), "ports": set(), "first_seen": None})
    for snap in processes:
        for conn in snap.get("connections", []):
            pname = conn.get("process", "?")
            proc_ports[pname]["pids"].add(conn.get("pid", 0))
            local = conn.get("local", "")
            if ":" in local:
                try:
                    proc_ports[pname]["ports"].add(int(local.split(":")[-1]))
                except ValueError:
                    pass
            if proc_ports[pname]["first_seen"] is None:
                proc_ports[pname]["first_seen"] = snap.get("ts", 0)

    port_map = {}
    for pname, info in proc_ports.items():
        for port in info["ports"]:
            port_map[port] = pname

    proc_list = sorted(proc_ports.items(), key=lambda x: -len(x[1]["ports"]))
    return {
        "processes_seen": [
            {"name": name, "pids": list(info["pids"]),
             "ports": sorted(info["ports"])[:10]}
            for name, info in proc_list[:20]
        ],
        "port_to_process": {str(k): v for k, v in port_map.items()},
        "summary": f"{len(proc_ports)} 个进程, "
                   f"top5: {', '.join(name for name, _ in proc_list[:5])}",
    }


def analyze_batch(pcap_dir: str, load_extras: bool = True) -> dict:
    """批量分析目录下所有 pcap 文件，合并结果"""
    pcap_files = sorted(Path(pcap_dir).rglob("*.pcap"))
    # 排除 DNS 专用 pcap (会被主分析重复计算)
    pcap_files = [f for f in pcap_files if "dns_queries" not in f.name]
    if not pcap_files:
        print(f"❌ 目录 {pcap_dir} 中没有找到 pcap 文件")
        return {}

    print(f"\n🔍 批量分析 {len(pcap_files)} 个 pcap 文件\n")

    all_results = []
    for pf in pcap_files:
        try:
            result = analyze_pcap(str(pf))
            all_results.append(result)
        except Exception as e:
            print(f"  ❌ 分析 {pf.name} 失败: {e}")
            all_results.append({"file": str(pf), "error": str(e)})

    # 合并特征（跨文件去重聚合）
    print(f"\n📊 合并 {len(all_results)} 个文件的分析结果...")
    merged = merge_results(all_results)

    # 加载额外数据源
    if load_extras:
        extra = load_extra_sources(pcap_dir)
        if extra["processes"]:
            proc_ctx = build_process_context(extra)
            merged["process_context"] = proc_ctx
            print(f"  📡 进程上下文: {proc_ctx['summary']}")

        if extra["dns_extra"]:
            merged["dns_extra"] = extra["dns_extra"]
            print(f"  📡 额外 DNS 记录: {len(extra['dns_extra'])} 条")

        if extra["dns_pcap"]:
            merged["dns_pcap_path"] = extra["dns_pcap"]
            print(f"  📡 DNS pcap: {extra['dns_pcap']}")

    # 高级维度扩展 (覆盖 PDF 全部 17 种规则类型)
    try:
        from tools.analyze.advanced_analyzer import enrich_analysis
        merged = enrich_analysis(merged, pcap_dir)
    except Exception as e:
        print(f"  ⚠️ 高级分析跳过: {e}")

    return merged


def merge_results(results: list[dict]) -> dict:
    """合并多个 pcap 文件的分析结果"""
    merged_http_hosts = defaultdict(int)
    merged_http_ua = defaultdict(int)
    merged_http_ref = defaultdict(int)
    merged_http_uris = defaultdict(int)
    merged_tls_sni = defaultdict(int)
    merged_dns = defaultdict(int)
    merged_dns_ips = defaultdict(set)
    merged_quic_sni = defaultdict(int)
    total_packets = 0
    total_flows = 0
    total_bytes = 0
    files_info = []

    for r in results:
        if "error" in r:
            files_info.append(r)
            continue

        files_info.append({"file": r["file"], "packets": r["total_packets"],
                           "size_mb": r["file_size_mb"]})

        total_packets += r.get("total_packets", 0)
        total_flows += r.get("flow_count", 0)
        total_bytes += r.get("flow_stats", {}).get("total_bytes", 0)

        for h in r.get("http", {}).get("hosts", []):
            merged_http_hosts[h["value"]] += h["count"]
        for ua in r.get("http", {}).get("user_agents", []):
            merged_http_ua[ua["value"]] += ua["count"]
        for ref in r.get("http", {}).get("referers", []):
            merged_http_ref[ref["value"]] += ref["count"]
        for uri in r.get("http", {}).get("request_uris", []):
            merged_http_uris[uri["value"]] += uri["count"]

        for sni in r.get("tls", {}).get("sni_names", []):
            merged_tls_sni[sni["value"]] += sni["count"]

        for q in r.get("dns", {}).get("queries", []):
            merged_dns[q["domain"]] += q["count"]
            for ip in q.get("ips", []):
                merged_dns_ips[q["domain"]].add(ip)

        for sni in r.get("quic", {}).get("sni_names", []):
            merged_quic_sni[sni["value"]] += sni["count"]

    def sort_dict(d, limit=100):
        return [{"value": k, "count": v} for k, v in
                sorted(d.items(), key=lambda x: -x[1])[:limit]]

    return {
        "merged_at": datetime.now().isoformat(),
        "files_analyzed": len([f for f in files_info if "error" not in f]),
        "files_failed": len([f for f in files_info if "error" in f]),
        "files": files_info,
        "total_packets": total_packets,
        "total_flows": total_flows,
        "total_bytes": total_bytes,
        "total_mb": round(total_bytes / (1024 * 1024), 2),
        "http": {
            "hosts": sort_dict(merged_http_hosts),
            "user_agents": sort_dict(merged_http_ua),
            "referers": sort_dict(merged_http_ref),
            "request_uris": sort_dict(merged_http_uris, 200),
        },
        "tls": {
            "sni_names": sort_dict(merged_tls_sni),
        },
        "dns": {
            "queries": [
                {"domain": k, "count": v, "ips": list(merged_dns_ips.get(k, []))}
                for k, v in sorted(merged_dns.items(), key=lambda x: -x[1])
            ],
            "total_unique_domains": len(merged_dns),
        },
        "quic": {
            "sni_names": sort_dict(merged_quic_sni),
        },
    }


# ─── CLI ─────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="pcap 分析器 —— 提取协议特征")
    parser.add_argument("target", help="pcap 文件或目录路径")
    parser.add_argument("--output", "-o", help="输出 JSON 文件路径")
    parser.add_argument("--batch", action="store_true", help="批量分析目录下所有 pcap")
    parser.add_argument("--pretty", action="store_true", help="JSON 美化输出")

    args = parser.parse_args()

    target = Path(args.target)
    if args.batch or target.is_dir():
        result = analyze_batch(str(target))
    elif target.is_file():
        result = analyze_pcap(str(target))
    else:
        print(f"❌ 路径不存在: {target}")
        sys.exit(1)

    # 输出
    json_str = json.dumps(result, ensure_ascii=False, indent=2 if args.pretty else None)

    if args.output:
        Path(args.output).write_text(json_str, encoding="utf-8")
        print(f"\n✅ 结果已保存到: {args.output}")
    else:
        # 默认输出文件名
        out_name = target.stem if target.is_file() else target.name
        out_path = f"{out_name}_analysis.json"
        Path(out_path).write_text(json_str, encoding="utf-8")
        print(f"\n✅ 结果已保存到: {out_path}")

    # 简要摘要
    print(f"\n📋 摘要:")
    print(f"   总报文: {result.get('total_packets', 'N/A')}")
    print(f"   总流: {result.get('total_flows', 'N/A')}")
    print(f"   总流量: {result.get('total_mb', 'N/A')} MB")
    http = result.get("http", {})
    tls = result.get("tls", {})
    dns = result.get("dns", {})
    print(f"   HTTP Hosts: {len(http.get('hosts', []))} unique")
    print(f"   TLS SNI: {len(tls.get('sni_names', []))} unique")
    print(f"   DNS Queries: {dns.get('total_unique_domains', 'N/A')} unique")


if __name__ == "__main__":
    main()
