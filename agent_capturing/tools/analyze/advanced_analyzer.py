#!/usr/bin/env python3
"""
高级分析器 —— 覆盖 PDF 规范中全部 17 种规则类型所需的特征提取

扩展 pcap_analyzer.py 的 7 个新维度:
  1. 负载长度分布 → min_plen/max_plen/payload_length
  2. IP + 端口聚合 → ip/port 规则
  3. 字节稳定度分析 → byte/string 规则 (私有协议)
  4. 数值-包长关系 → content_length 规则
  5. 相同数据检测 → content_content 规则
  6. IPv6 地址 → ipv6 规则
  7. 流状态机 → 状态规则 (多包交互)
"""

import subprocess, json, os, re, sys
from pathlib import Path
from collections import defaultdict, Counter
from statistics import median

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))  # 项目根 (支持直接脚本运行)

from tools.platform_compat import find_tshark

TSHARK = find_tshark()


# ─── 1. 负载长度分布 ────────────────────────────────────────

def extract_payload_stats(pcap_path: str) -> dict:
    """提取每个方向的 payload 长度分布"""
    result = subprocess.run(
        [TSHARK, "-r", pcap_path,
         "-T", "fields",
         "-e", "tcp.len", "-e", "udp.length",
         "-e", "ip.src", "-e", "ip.dst",
         "-e", "tcp.srcport", "-e", "tcp.dstport",
         "-e", "udp.srcport", "-e", "udp.dstport",
         "-Y", "tcp.len > 0 or udp.length > 0",
         "-n", "-q"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30
    )

    dir_lengths = defaultdict(list)
    for line in result.stdout.strip().split("\n"):
        parts = line.split("\t")
        if len(parts) < 8:
            continue
        tcp_len = int(parts[0]) if parts[0] else 0
        udp_len = int(parts[1]) if parts[1] else 0
        plen = tcp_len or udp_len
        if plen <= 0:
            continue

        src = parts[2]; dst = parts[3]
        if tcp_len:
            sport = parts[4]; dport = parts[5]
        else:
            sport = parts[6]; dport = parts[7]

        # c2s: 内网→外网 (简化: 按端口大小判断方向)
        try:
            if int(sport or 0) > int(dport or 0):
                dir_lengths["c2s"].append(plen)
            else:
                dir_lengths["s2c"].append(plen)
        except ValueError:
            dir_lengths["unknown"].append(plen)

    stats = {}
    for direction, lengths in dir_lengths.items():
        if not lengths:
            continue
        counter = Counter(lengths)
        most_common = counter.most_common(5)
        stats[direction] = {
            "min": min(lengths), "max": max(lengths),
            "median": int(median(lengths)), "mean": int(sum(lengths) / len(lengths)),
            "sample_count": len(lengths),
            "top5_exact": most_common,
            "range_0_100": sum(1 for l in lengths if l <= 100),
            "range_100_500": sum(1 for l in lengths if 100 < l <= 500),
            "range_500_1460": sum(1 for l in lengths if 500 < l <= 1460),
            "range_over_1460": sum(1 for l in lengths if l > 1460),
        }
    return stats


# ─── 2. IP + 端口聚合 ──────────────────────────────────────

def extract_ip_ports(pcap_path: str) -> dict:
    """聚合目标 IP 和端口"""
    result = subprocess.run(
        [TSHARK, "-r", pcap_path,
         "-T", "fields",
         "-e", "ip.dst", "-e", "tcp.dstport", "-e", "udp.dstport",
         "-n", "-q"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30
    )

    ip_counts = Counter()
    tcp_ports = Counter()
    udp_ports = Counter()

    for line in result.stdout.strip().split("\n"):
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        dst = parts[0]
        if dst:
            ip_counts[dst] += 1
        tcp_port = parts[1] if len(parts) > 1 else ""
        udp_port = parts[2] if len(parts) > 2 else ""
        if tcp_port:
            tcp_ports[int(tcp_port)] += 1
        if udp_port:
            udp_ports[int(udp_port)] += 1

    return {
        "top_ips": [{"ip": ip, "count": c} for ip, c in ip_counts.most_common(20)],
        "top_tcp_ports": [{"port": p, "count": c} for p, c in tcp_ports.most_common(15)],
        "top_udp_ports": [{"port": p, "count": c} for p, c in udp_ports.most_common(15)],
    }


# ─── 3. 字节稳定度分析 (私有协议核心) ─────────────────────────

def extract_byte_stability(pcap_path: str, max_packets: int = 200) -> dict:
    """
    提取前 N 个报文的 payload 前 64 字节,分析每个 offset 的字节稳定性
    稳定的 offset → 候选 byte/string 特征
    """
    result = subprocess.run(
        [TSHARK, "-r", pcap_path,
         "-T", "fields",
         "-e", "tcp.payload", "-e", "udp.payload",
         "-c", str(max_packets),
         "-Y", "tcp.len > 0 or udp.length > 0",
         "-n", "-q"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30
    )

    payloads = []
    for line in result.stdout.strip().split("\n"):
        parts = line.split("\t")
        hex_str = parts[0] or parts[1] if len(parts) > 1 else parts[0]
        if hex_str and len(hex_str) >= 4:
            try:
                payloads.append(bytes.fromhex(hex_str.replace(":", "")))
            except ValueError:
                continue

    if len(payloads) < 3:
        return {"error": "too few payloads", "count": len(payloads)}

    max_len = min(64, min(len(p) for p in payloads))
    stability = []

    for offset in range(max_len):
        values = Counter(p[offset] for p in payloads)
        most_common_byte, most_count = values.most_common(1)[0]
        ratio = most_count / len(payloads)

        stability.append({
            "offset": offset,
            "most_common": f"0x{most_common_byte:02x}",
            "stability": round(ratio, 2),
            "unique_values": len(values),
            "is_stable": ratio >= 0.9 and len(values) <= 2,
        })

    # 找连续稳定字节段 → 候选 string 特征
    stable_runs = []
    run_start = None
    for s in stability:
        if s["is_stable"]:
            if run_start is None:
                run_start = s["offset"]
        else:
            if run_start is not None:
                length = s["offset"] - run_start
                if length >= 2:
                    hex_str = " ".join(
                        p["most_common"] for p in stability[run_start:s["offset"]]
                    )
                    stable_runs.append({
                        "offset": run_start, "length": length,
                        "hex_value": hex_str,
                        "stability": round(sum(p["stability"] for p in stability[run_start:s["offset"]]) / length, 2),
                    })
                run_start = None

    return {
        "payloads_analyzed": len(payloads),
        "max_offset": max_len,
        "per_offset": stability,
        "stable_runs": stable_runs[:10],
        "most_stable_run": stable_runs[0] if stable_runs else None,
    }


# ─── 4. 数值-包长关系 ───────────────────────────────────────

def extract_content_length_relations(pcap_path: str) -> list[dict]:
    """
    寻找 payload 中某个位置的数值与 payload 长度的固定关系
    如: payload_len - field_at_offset_N = 固定差值 → content_length 规则
    """
    result = subprocess.run(
        [TSHARK, "-r", pcap_path,
         "-T", "fields",
         "-e", "tcp.len", "-e", "tcp.payload",
         "-Y", "tcp.len > 0",
         "-c", "300", "-n", "-q"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30
    )

    pairs = []
    for line in result.stdout.strip().split("\n"):
        parts = line.split("\t")
        if len(parts) < 2:
            continue
        try:
            plen = int(parts[0])
            payload_hex = parts[1].replace(":", "")
            if len(payload_hex) < 8:
                continue
            payload = bytes.fromhex(payload_hex)
            pairs.append((plen, payload))
        except (ValueError, IndexError):
            continue

    if len(pairs) < 3:
        return []

    # 检查前 8 个 offset 位置,看哪个与 plen 有固定关系
    relations = []
    for offset in range(min(8, min(len(p[1]) for p in pairs))):
        diffs = Counter()
        byte_vals = []
        word_vals = []
        for plen, payload in pairs:
            if offset >= len(payload):
                continue
            # 单字节
            bval = payload[offset]
            diff_1 = plen - bval
            byte_vals.append((bval, diff_1))
            diffs[diff_1] += 1
            # 双字节 (big-endian)
            if offset + 2 <= len(payload):
                wval = int.from_bytes(payload[offset:offset+2], "big")
                diff_2 = plen - wval
                word_vals.append((wval, diff_2))
                diffs[f"2byte_diff={diff_2}"] += 1

        most_common_diff, most_count = diffs.most_common(1)[0]
        if most_count >= len(pairs) * 0.8:  # 80% 的包满足这个关系
            relations.append({
                "offset": offset,
                "relation": f"plen - field = {most_common_diff}",
                "consistency": round(most_count / len(pairs), 2),
                "byte_number": "2" if isinstance(most_common_diff, str) and "2byte" in str(most_common_diff) else "1",
            })

    return relations[:5]


# ─── 5. 相同数据检测 ────────────────────────────────────────

def extract_content_content(pcap_path: str) -> list[dict]:
    """检测 payload 中两段相同数据 → content_content 规则候选"""
    result = subprocess.run(
        [TSHARK, "-r", pcap_path,
         "-T", "fields",
         "-e", "tcp.payload",
         "-Y", "tcp.len > 40",
         "-c", "100", "-n", "-q"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30
    )

    payloads = []
    for line in result.stdout.strip().split("\n"):
        hex_str = line.strip()
        if hex_str and len(hex_str) >= 80:
            try:
                payloads.append(bytes.fromhex(hex_str.replace(":", "")))
            except ValueError:
                continue

    if len(payloads) < 3:
        return []

    # 在 payload 中寻找重复的字节序列
    findings = []
    for pkt_idx, payload in enumerate(payloads[:10]):
        for off1 in range(0, min(30, len(payload) - 20)):
            chunk1 = payload[off1:off1 + 8]
            for off2 in range(off1 + 8, min(off1 + 30, len(payload) - 8)):
                chunk2 = payload[off2:off2 + 8]
                if chunk1 == chunk2:
                    findings.append({
                        "offset0": off1, "offset1": off2,
                        "length": 8,
                        "hex_sample": chunk1.hex(),
                        "found_in_packet": pkt_idx,
                    })
                    break
            if findings and findings[-1].get("found_in_packet") == pkt_idx:
                break  # 每包只取一个

    return findings[:5]


# ─── 6. IPv6 地址 ───────────────────────────────────────────

def extract_ipv6(pcap_path: str) -> list[dict]:
    """提取 IPv6 地址"""
    result = subprocess.run(
        [TSHARK, "-r", pcap_path,
         "-T", "fields",
         "-e", "ipv6.src", "-e", "ipv6.dst",
         "-Y", "ipv6",
         "-n", "-q"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15
    )

    ipv6_counts = Counter()
    for line in result.stdout.strip().split("\n"):
        for ip in line.split("\t"):
            ip = ip.strip()
            if ip and "::" in ip:
                ipv6_counts[ip] += 1

    return [{"ip": ip, "count": c} for ip, c in ipv6_counts.most_common(10)]


# ─── 7. 流状态机模式 ────────────────────────────────────────

def extract_flow_states(pcap_path: str) -> list[dict]:
    """识别多包交互模式 → 状态规则候选"""
    result = subprocess.run(
        [TSHARK, "-r", pcap_path,
         "-T", "fields",
         "-e", "tcp.stream", "-e", "tcp.len", "-e", "ip.src", "-e", "ip.dst",
         "-Y", "tcp.len > 0",
         "-c", "500", "-n", "-q"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30
    )

    flows = defaultdict(list)
    for line in result.stdout.strip().split("\n"):
        parts = line.split("\t")
        if len(parts) < 4:
            continue
        stream = parts[0]
        plen = int(parts[1]) if parts[1] else 0
        src = parts[2]
        dst = parts[3]
        if stream and plen > 0:
            flows[stream].append({
                "len": plen,
                "dir": "c2s" if src < dst else "s2c",
            })

    # 寻找重复出现的包长序列模式
    pattern_counts = Counter()
    for stream, packets in flows.items():
        if 3 <= len(packets) <= 10:
            # 编码为 (方向, 包长范围)
            seq = tuple(
                f"{p['dir'][0]}{'S' if p['len'] < 100 else 'M' if p['len'] < 1000 else 'L'}"
                for p in packets[:6]
            )
            pattern_counts[seq] += 1

    state_candidates = []
    for seq, count in pattern_counts.most_common(10):
        if count >= 2:
            state_candidates.append({
                "pattern": "→".join(seq),
                "packet_count": len(seq),
                "occurrences": count,
            })

    return state_candidates


# ─── 8. HTTP Content-Length 范围 ────────────────────────────

def extract_http_content_length_range(pcap_path: str) -> dict:
    """提取 HTTP Content-Length 范围"""
    result = subprocess.run(
        [TSHARK, "-r", pcap_path,
         "-T", "fields",
         "-e", "http.content_length",
         "-Y", "http.response and http.content_length",
         "-n", "-q"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15
    )

    lengths = []
    for line in result.stdout.strip().split("\n"):
        if line.strip():
            try:
                lengths.append(int(line.strip()))
            except ValueError:
                continue

    if not lengths:
        return {"has_http": False}

    return {
        "has_http": True,
        "min": min(lengths), "max": max(lengths),
        "median": int(median(lengths)),
        "sample_count": len(lengths),
        "range_0_1k": sum(1 for l in lengths if l <= 1000),
        "range_1k_10k": sum(1 for l in lengths if 1000 < l <= 10000),
        "range_10k_plus": sum(1 for l in lengths if l > 10000),
    }


# ─── 批量扩展 ────────────────────────────────────────────────

def enrich_analysis(analysis_result: dict, pcap_dir: str) -> dict:
    """
    给 pcap_analyzer 的输出添加高级维度。
    对目录下第一个 pcap 做采样分析 (全量太慢,采样代表性足够)
    """
    pcap_files = sorted(Path(pcap_dir).glob("*.pcap"))
    # 排除 DNS 专用 pcap
    pcap_files = [f for f in pcap_files if "dns_queries" not in f.name]
    if not pcap_files:
        return analysis_result

    sample = str(pcap_files[0])
    print(f"  🔬 高级分析 (采样: {Path(sample).name})")

    enriched = dict(analysis_result)

    # 1. 负载长度
    enriched["payload_stats"] = extract_payload_stats(sample)
    # 2. IP+端口
    enriched["ip_ports"] = extract_ip_ports(sample)
    # 3. 字节稳定度
    enriched["byte_stability"] = extract_byte_stability(sample)
    # 4. 数值-包长
    enriched["content_length_relations"] = extract_content_length_relations(sample)
    # 5. 相同数据
    enriched["content_content_candidates"] = extract_content_content(sample)
    # 6. IPv6
    enriched["ipv6_addresses"] = extract_ipv6(sample)
    # 7. 流状态
    enriched["flow_state_patterns"] = extract_flow_states(sample)
    # 8. HTTP Content-Length
    enriched["http_cl_range"] = extract_http_content_length_range(sample)

    return enriched
