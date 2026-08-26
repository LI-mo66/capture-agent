#!/usr/bin/env python3
"""
HTTP 深度分析器 —— 提取应用层指纹: 路径模式、响应头、Cookie、TLS指纹

弥补当前只提取 SNI 的不足，这些特征能唯一锁定应用:
  - HTTP 请求路径模式: /api/video/play, /x/search/ → URL/HDR 规则
  - HTTP 响应头: Server, X-Powered-By, 自定义 X- 标记
  - TLS JA3/JA4 指纹: 客户端 TLS 握手特征
  - Cookie/Authorization tokens: 应用特有的认证标记
"""

import subprocess, json, re, sys
from collections import defaultdict, Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))  # 项目根 (支持直接脚本运行)

from tools.platform_compat import find_tshark

TSHARK = find_tshark()


def extract_http_paths(pcap_path: str) -> list[dict]:
    """提取 HTTP 请求路径模式 → uri/hdr 规则候选"""
    result = subprocess.run(
        [TSHARK, "-r", pcap_path,
         "-T", "fields",
         "-e", "http.request.method",
         "-e", "http.request.uri.path",
         "-e", "http.host",
         "-Y", "http.request",
         "-n", "-q", "-c", "500"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30
    )

    paths = defaultdict(list)
    for line in result.stdout.strip().split("\n"):
        parts = line.split("\t")
        if len(parts) < 2:
            continue
        method = parts[0]
        path = parts[1] if len(parts) > 1 else ""
        host = parts[2] if len(parts) > 2 else ""
        if path:
            paths[path].append({"method": method, "host": host})

    # 聚合路径模式（去掉路径中的参数和 ID）
    path_patterns = []
    for path, instances in sorted(paths.items(), key=lambda x: -len(x[1])):
        # 归一化: /video/play/12345 → /video/play/{id}
        normalized = re.sub(r'/\d{3,}', '/{id}', path)
        normalized = re.sub(r'/[a-f0-9]{16,}', '/{hash}', normalized)
        hosts = list(set(i["host"] for i in instances if i["host"]))
        path_patterns.append({
            "path": path,
            "normalized": normalized,
            "count": len(instances),
            "methods": list(set(i["method"] for i in instances if i["method"])),
            "hosts": hosts[:5],
            "is_app_specific": _is_app_specific_path(path),
        })

    return path_patterns[:30]


def extract_response_headers(pcap_path: str) -> dict:
    """提取 HTTP 响应头特征 → Server, X-*, custom headers"""
    result = subprocess.run(
        [TSHARK, "-r", pcap_path,
         "-T", "fields",
         "-e", "http.server",
         "-e", "http.x_forwarded_for",
         "-e", "http.content_type",
         "-e", "http.cache_control",
         "-Y", "http.response",
         "-n", "-q", "-c", "300"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30
    )

    servers = Counter()
    content_types = Counter()
    cache_controls = Counter()

    for line in result.stdout.strip().split("\n"):
        parts = line.split("\t")
        if len(parts) >= 1 and parts[0]:
            servers[parts[0]] += 1
        if len(parts) >= 3 and parts[2]:
            content_types[parts[2]] += 1
        if len(parts) >= 4 and parts[3]:
            cache_controls[parts[3]] += 1

    return {
        "servers": [{"value": k, "count": v} for k, v in servers.most_common(10)],
        "content_types": [{"value": k, "count": v} for k, v in content_types.most_common(10)],
        "cache_controls": [{"value": k, "count": v} for k, v in cache_controls.most_common(10)],
    }


def extract_tls_fingerprints(pcap_path: str) -> dict:
    """提取 TLS JA3/JA4 指纹"""
    result = subprocess.run(
        [TSHARK, "-r", pcap_path,
         "-T", "fields",
         "-e", "tls.handshake.ja3",
         "-e", "tls.handshake.ja4",
         "-e", "tls.handshake.extensions_server_name",
         "-e", "tls.handshake.ja3s",
         "-e", "tls.handshake.ja4_r",
         "-Y", "tls.handshake.type == 1",
         "-n", "-q", "-c", "200"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30
    )

    ja3_list = Counter()
    ja4_list = Counter()
    ja3_sni_map = defaultdict(set)

    for line in result.stdout.strip().split("\n"):
        parts = line.split("\t")
        ja3 = parts[0] if len(parts) > 0 else ""
        ja4 = parts[1] if len(parts) > 1 else ""
        sni = parts[2] if len(parts) > 2 else ""
        if ja3:
            ja3_list[ja3] += 1
            if sni:
                ja3_sni_map[ja3].add(sni)
        if ja4:
            ja4_list[ja4] += 1

    return {
        "ja3": [{"fingerprint": k, "count": v, "snis": list(ja3_sni_map.get(k, set()))[:5]}
                for k, v in ja3_list.most_common(10)],
        "ja4": [{"fingerprint": k, "count": v}
                for k, v in ja4_list.most_common(10)],
        "unique_ja3": len(ja3_list),
        "unique_ja4": len(ja4_list),
    }


def extract_cookies_auth(pcap_path: str) -> dict:
    """提取 Cookie 和 Authorization 模式"""
    result = subprocess.run(
        [TSHARK, "-r", pcap_path,
         "-T", "fields",
         "-e", "http.cookie",
         "-e", "http.authorization",
         "-e", "http.host",
         "-Y", "http.request",
         "-n", "-q", "-c", "200"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30
    )

    cookie_names = Counter()
    auth_types = Counter()

    for line in result.stdout.strip().split("\n"):
        parts = line.split("\t")
        cookie = parts[0] if len(parts) > 0 else ""
        auth = parts[1] if len(parts) > 1 else ""

        if cookie:
            # 提取 cookie 名称 (key=value; key2=value2)
            names = re.findall(r'(\w+)=', cookie)
            for n in names:
                if len(n) >= 3 and n.lower() not in ('path', 'domain', 'expires', 'max-age', 'httponly', 'secure', 'samesite'):
                    cookie_names[n] += 1

        if auth:
            # Bearer, Basic, etc.
            auth_type = auth.split()[0] if auth.split() else auth[:20]
            auth_types[auth_type] += 1

    return {
        "top_cookie_keys": [{"key": k, "count": v} for k, v in cookie_names.most_common(20)],
        "auth_types": [{"type": k, "count": v} for k, v in auth_types.most_common(5)],
    }


def _is_app_specific_path(path: str) -> bool:
    """判断路径是否是应用专属的 (避免通用路径如 /favicon.ico)"""
    generic = {'/favicon.ico', '/robots.txt', '/', '/health', '/ping',
               '/status', '/metrics', '/sitemap.xml'}
    if path in generic:
        return False
    if path.startswith('/static/') or path.startswith('/assets/'):
        return False
    return True


# ─── 批量入口 ────────────────────────────────────────────────

def deep_http_analyze(pcap_path: str) -> dict:
    """一站式深度 HTTP 分析"""
    print(f"  🔍 深度 HTTP 分析: {pcap_path.split('/')[-1][:50]}")

    return {
        "http_paths": extract_http_paths(pcap_path),
        "response_headers": extract_response_headers(pcap_path),
        "tls_fingerprints": extract_tls_fingerprints(pcap_path),
        "cookies_auth": extract_cookies_auth(pcap_path),
    }
