# -*- coding: utf-8 -*-
"""Post-capture analysis: flows -> join timeline -> classify -> rules -> metrics -> reports."""
import json, os, sys, time, collections, ipaddress

def log(*a):
    print("[analyze]", *a, flush=True)

def parent_domain(host):
    host = (host or "").strip().lower()
    if host.startswith("["):
        host = host.strip("[]")
    elif ":" in host:
        host = host.rsplit(":", 1)[0]
    labels = [x for x in host.split(".") if x]
    if len(labels) <= 2:
        return host
    tld, sld = labels[-1], labels[-2]
    if tld in ("com", "cn") and sld in ("com", "net", "org", "gov", "edu", "ac"):
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])

def canon_key(proto, ip1, port1, ip2, port2):
    def sk(ip, port):
        if ip is None or port is None:
            return (0, "", 0)
        try:
            a = ipaddress.ip_address(str(ip))
            return (a.version, str(a), int(port))
        except Exception:
            return (0, str(ip), int(port or 0))
    a, b = sk(ip1, port1), sk(ip2, port2)
    if a <= b:
        return (proto, str(ip1), int(port1 or 0), str(ip2), int(port2 or 0))
    return (proto, str(ip2), int(port2 or 0), str(ip1), int(port1 or 0))

BUILTIN_OWNED = {"xiaohongshu.com", "xiaohongshu.cn", "xhscdn.com", "xhscdn.cn", "xhscdn.net",
                 "xhslib.com", "xhscdn.com.cn", "xhscdn.net.cn", "xhsstatic.com"}

def load_local_ips(path):
    ips = set()
    try:
        with open(path, encoding="utf-8-sig") as f:
            data = json.load(f)
        for it in data:
            ip = (it.get("IPAddress") or "").split("%")[0]
            if ip and not ip.startswith("127."):
                ips.add(ip)
    except Exception as e:
        log("local_ips load err", repr(e))
    return ips

def extract(run_dir, out_dir, local_ips):
    from scapy.all import PcapReader, DNS, IP, IPv6, TCP, UDP
    pcap = os.path.join(run_dir, "capture.pcap")
    acc = {}
    other = {"bytes": 0, "pkts": 0}
    dns_ip2domains = collections.defaultdict(set)
    with PcapReader(pcap) as rd:
        for pkt in rd:
            ts = float(pkt.time); n = len(pkt)
            proto = sport = dport = None
            if pkt.haslayer(IP):
                if pkt.haslayer(TCP): proto, sport, dport = "TCP", pkt[TCP].sport, pkt[TCP].dport
                elif pkt.haslayer(UDP): proto, sport, dport = "UDP", pkt[UDP].sport, pkt[UDP].dport
                else: proto = "OTHER"
                src, dst = pkt[IP].src, pkt[IP].dst
            elif pkt.haslayer(IPv6):
                if pkt.haslayer(TCP): proto, sport, dport = "TCP", pkt[TCP].sport, pkt[TCP].dport
                elif pkt.haslayer(UDP): proto, sport, dport = "UDP", pkt[UDP].sport, pkt[UDP].dport
                else: proto = "OTHER"
                src, dst = pkt[IPv6].src, pkt[IPv6].dst
            else:
                other["bytes"] += n; other["pkts"] += 1
                continue
            if proto == "OTHER":
                other["bytes"] += n; other["pkts"] += 1
                continue
            k = canon_key(proto, src, sport, dst, dport)
            e = acc.get(k)
            if e is None:
                e = {"key": list(k), "proto": proto, "ip1": k[1], "port1": k[2], "ip2": k[3], "port2": k[4],
                     "bytes": 0, "pkts": 0, "first": ts, "last": ts}
                acc[k] = e
            e["bytes"] += n; e["pkts"] += 1
            if ts < e["first"]: e["first"] = ts
            if ts > e["last"]: e["last"] = ts
            # DNS response parse (answers map ip->qname)
            if proto == "UDP" or proto == "TCP":
                l4 = pkt[UDP] if pkt.haslayer(UDP) else pkt[TCP]
                if (int(l4.dport) == 53 or int(l4.sport) == 53) and pkt.haslayer(DNS):
                    dns = pkt[DNS]
                    if dns.qr == 1:
                        try:
                            qname = dns.qd.qname.decode() if dns.qd else None
                        except Exception:
                            qname = None
                        an = dns.an; m = 0
                        while an is not None and m < 40:
                            try:
                                if hasattr(an, "type") and int(an.type) in (1, 28):
                                    ip = str(an.rdata)
                                    if qname:
                                        dns_ip2domains[ip].add(qname.rstrip("."))
                            except Exception:
                                pass
                            try:
                                an = an.payload
                            except Exception:
                                break
                            m += 1
    flows = sorted(acc.values(), key=lambda x: -x["bytes"])
    for e in flows:
        if e["ip1"] in local_ips:
            e["local_ip"], e["local_port"], e["remote_ip"], e["remote_port"] = e["ip1"], e["port1"], e["ip2"], e["port2"]
        elif e["ip2"] in local_ips:
            e["local_ip"], e["local_port"], e["remote_ip"], e["remote_port"] = e["ip2"], e["port2"], e["ip1"], e["port1"]
        else:
            e["local_ip"], e["local_port"], e["remote_ip"], e["remote_port"] = e["ip1"], e["port1"], e["ip2"], e["port2"]
            e["no_local_endpoint"] = True
    total_pkt = sum(e["pkts"] for e in flows) + other["pkts"]
    total_bytes = sum(e["bytes"] for e in flows) + other["bytes"]
    log(f"pcap flows={len(flows)} pkts={total_pkt} bytes={total_bytes} other={other}")

    # timeline
    timeline = os.path.join(run_dir, "conns_timeline.jsonl")
    intervals = collections.defaultdict(list)
    open_state = {}
    last_ts = 0.0
    with open(timeline, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line: continue
            try: ev = json.loads(line)
            except Exception: continue
            ts = ev.get("ts", 0.0); last_ts = max(last_ts, ts)
            if ev.get("ev") == "open":
                k = canon_key(ev["proto"], ev["lip"], ev["lport"], ev["rip"], ev["rport"])
                open_state[k] = (ts, ev.get("pid"), ev.get("proc"))
            elif ev.get("ev") == "close":
                k = canon_key(ev["proto"], ev["lip"], ev["lport"], ev["rip"], ev["rport"])
                o = open_state.pop(k, None)
                if o:
                    intervals[k].append((o[0], ts, o[1], o[2]))
    for k, o in open_state.items():
        intervals[k].append((o[0], last_ts, o[1], o[2]))
    n_iv = sum(len(v) for v in intervals.values())
    log(f"timeline intervals={n_iv}")

    tol = 2.0
    for e in flows:
        k = tuple(e["key"])
        ivs = intervals.get(k)
        best, best_ov = None, -1.0
        if ivs:
            for (t0, t1, pid, proc) in ivs:
                ov = min(e["last"], t1 + tol) - max(e["first"], t0 - tol)
                if ov >= 0 and ov > best_ov:
                    best, best_ov = (pid, proc), ov
        if best is None:
            e["pid"], e["proc"], e["via"] = None, None, "none"
        else:
            e["pid"], e["proc"], e["via"] = best[0], best[1], "5tuple"

    # cdp log
    cdp_path = os.path.join(run_dir, "cdp_requests.jsonl")
    cdp_ip2hosts = collections.defaultdict(set)
    host_stats = collections.defaultdict(lambda: {"bytes": 0, "count": 0, "parent": ""})
    cdp_recs = 0
    if os.path.exists(cdp_path):
        with open(cdp_path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line: continue
                try: r = json.loads(line)
                except Exception: continue
                cdp_recs += 1
                host = r.get("host", "")
                if not host: continue
                b = r.get("encodedDataLength") or 0
                host_stats[host]["bytes"] += b
                host_stats[host]["count"] += 1
                host_stats[host]["parent"] = parent_domain(host)
                rip = r.get("remoteIP")
                if rip:
                    cdp_ip2hosts[rip].add(host)
    log(f"cdp requests={cdp_recs} hosts={len(host_stats)}")
    ip2hosts = collections.defaultdict(set)
    for ip, ds in dns_ip2domains.items():
        ip2hosts[ip] |= ds
    for ip, hs in cdp_ip2hosts.items():
        ip2hosts[ip] |= hs

    os.makedirs(out_dir, exist_ok=True)
    def save(name, obj):
        with open(os.path.join(out_dir, name), "w", encoding="utf-8") as f:
            json.dump(obj, f, ensure_ascii=False, indent=1)
    save("flows_raw.json", flows)
    save("dns_map.json", {k: sorted(v) for k, v in dns_ip2domains.items()})
    save("cdp_hosts.json", {k: v for k, v in sorted(host_stats.items(), key=lambda x: -x[1]["bytes"])})
    save("ip2hosts.json", {k: sorted(v) for k, v in ip2hosts.items()})
    meta = {"pcap": pcap, "timeline": timeline, "local_ips": sorted(local_ips), "tol_s": tol,
            "total_bytes": total_bytes, "total_pkts": total_pkt, "other": other,
            "cdp_requests": cdp_recs, "cdp_hosts": len(host_stats),
            "timeline_intervals": n_iv, "flows": len(flows)}
    save("meta.json", meta)
    log("extract done ->", out_dir)

def load_json(path, default=None):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default

def finalize(run_dir, out_dir, owned_extra=None):
    meta = load_json(os.path.join(out_dir, "meta.json"), {})
    flows = load_json(os.path.join(out_dir, "flows_raw.json"), [])
    ip2hosts = load_json(os.path.join(out_dir, "ip2hosts.json"), {})
    cdp_hosts = load_json(os.path.join(out_dir, "cdp_hosts.json"), {})
    # owned parents: builtin + auto (host looks xhs) + extra
    owned = set(BUILTIN_OWNED)
    for host, st in cdp_hosts.items():
        h = host.lower()
        pd = parent_domain(h)
        if "xiaohongshu" in h or h.startswith("xhs") or "xhscdn" in pd or "xhslib" in pd:
            owned.add(pd)
    if owned_extra:
        owned |= {x.strip().lower() for x in owned_extra.split(",") if x.strip()}
    log("owned parent domains:", sorted(owned))

    # classify
    proc_chrome = {"chrome.exe"}
    for e in flows:
        e["label"] = "unattributed"; e["note"] = ""
        if e.get("pid") is None:
            continue
        proc = (e.get("proc") or "").lower()
        hosts = [h for h in ip2hosts.get(e["remote_ip"], [])]
        parents = {parent_domain(h) for h in hosts}
        if proc in proc_chrome:
            if parents & owned:
                e["label"] = "target"
            else:
                e["label"] = "background"
                e["note"] = "chrome non-xhs" + (f" hosts={hosts[:3]}" if hosts else " no-host-map")
        else:
            e["label"] = "background"
            e["note"] = "other process"
    labels = collections.Counter(e["label"] for e in flows)
    by_label_bytes = collections.Counter()
    for e in flows:
        by_label_bytes[e["label"]] += e["bytes"]
    total = sum(by_label_bytes.values())
    log("by label:", dict(labels), "bytes:", dict(by_label_bytes))

    # top background processes
    bg_proc = collections.Counter()
    for e in flows:
        if e["label"] == "background" and e.get("proc"):
            bg_proc[e["proc"]] += e["bytes"]

    # per owned-parent bytes (target flows)
    parent_stats = collections.Counter()
    parent_hosts = collections.defaultdict(set)
    for e in flows:
        if e["label"] != "target":
            continue
        for h in ip2hosts.get(e["remote_ip"], []):
            pd = parent_domain(h)
            if pd in owned:
                parent_stats[pd] += e["bytes"]
                parent_hosts[pd].add(h)
    log("parent stats:", dict(parent_stats))

    # rules: parent domains with any target bytes, priority by bytes
    rule_order = sorted(parent_stats.items(), key=lambda x: (-x[1], x[0]))
    rule_parents = {p for p, _ in rule_order}

    # metrics (flow level)
    def rule_hit(e):
        hosts = ip2hosts.get(e["remote_ip"], [])
        return any(parent_domain(h) in rule_parents for h in hosts)
    tp = fp = fn = tn = 0
    tp_b = fp_b = fn_b = tn_b = 0
    miss_list, fp_list = [], []
    for e in flows:
        gt = e["label"] == "target"
        pr = rule_hit(e)
        b = e["bytes"]
        if gt and pr: tp += 1; tp_b += b
        elif gt and not pr: fn += 1; fn_b += b; miss_list.append(e)
        elif not gt and pr: fp += 1; fp_b += b; fp_list.append(e)
        else: tn += 1; tn_b += b
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
    prec_b = tp_b / (tp_b + fp_b) if (tp_b + fp_b) else 0.0
    rec_b = tp_b / (tp_b + fn_b) if (tp_b + fn_b) else 0.0
    f1_b = 2 * prec_b * rec_b / (prec_b + rec_b) if (prec_b + rec_b) else 0.0
    log(f"F1={f1:.4f} P={prec:.4f} R={rec:.4f} (flows) TP={tp} FP={fp} FN={fn} TN={tn}")
    log(f"bytes: F1={f1_b:.4f} P={prec_b:.4f} R={rec_b:.4f} TP={tp_b} FP={fp_b} FN={fn_b}")

    # build deliverable structures
    summary = {
        "total_bytes": total,
        "total_pkts": meta.get("total_pkts", 0),
        "other": meta.get("other", {}),
        "bytes_by_label": {k: by_label_bytes.get(k, 0) for k in ("target", "background", "unattributed")},
        "flows_by_label": {k: labels.get(k, 0) for k in ("target", "background", "unattributed")},
        "unattributed_ratio": (by_label_bytes.get("unattributed", 0) / total) if total else 0.0,
        "top_background_processes": bg_proc.most_common(12),
        "parent_domains_bytes": dict(parent_stats),
        "etw_phase2_trigger": (by_label_bytes.get("unattributed", 0) / total > 0.02) if total else False,
        "metrics_flows": {"f1": f1, "precision": prec, "recall": rec, "tp": tp, "fp": fp, "fn": fn, "tn": tn},
        "metrics_bytes": {"f1": f1_b, "precision": prec_b, "recall": rec_b, "tp": tp_b, "fp": fp_b, "fn": fn_b},
        "rule_parents": sorted(rule_parents),
        "owned_parents": sorted(owned),
    }
    def save(name, obj):
        with open(os.path.join(out_dir, name), "w", encoding="utf-8") as f:
            json.dump(obj, f, ensure_ascii=False, indent=1)
    save("summary.json", summary)
    save("miss_list.json", [{k: e.get(k) for k in ("key", "bytes", "pkts", "first", "last", "remote_ip", "remote_port", "proc", "label", "note")} for e in sorted(miss_list, key=lambda x: -x["bytes"])])
    save("fp_list.json", [{k: e.get(k) for k in ("key", "bytes", "pkts", "first", "last", "remote_ip", "remote_port", "proc", "label", "note")} for e in sorted(fp_list, key=lambda x: -x["bytes"])])
    # flows_labeled (project schema)
    flows_labeled = {"meta": {"pcap": meta.get("pcap"), "timeline": meta.get("timeline"),
                              "local_ips": meta.get("local_ips"), "tolerance_s": meta.get("tol_s"),
                              "pcap_stats": {"packets": meta.get("total_pkts"), "bytes": meta.get("total_bytes")},
                              "rules": sorted(rule_parents)},
                     "flows": flows, "summary": summary}
    save("flows_labeled.json", flows_labeled)
    log("finalize done")

def main():
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    run_dir = sys.argv[1]
    out_dir = sys.argv[2]
    phase = sys.argv[3] if len(sys.argv) > 3 else "extract"
    if phase == "extract":
        local_ips = load_local_ips(os.path.join(run_dir, "local_ips.json"))
        extract(run_dir, out_dir, local_ips)
    elif phase == "finalize":
        owned = sys.argv[4] if len(sys.argv) > 4 else None
        finalize(run_dir, out_dir, owned)

if __name__ == "__main__":
    main()
