# -*- coding: utf-8 -*-
"""NIC capture sniffer via scapy/Npcap (non-admin OK: Npcap AdminOnly=0)."""
import json, os, sys, time

def log(*a):
    print("[sniffer]", *a, flush=True)

def main():
    iface, out, status_path, stop_flag = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
    limit = float(sys.argv[5])
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    from scapy.all import AsyncSniffer, RawPcapWriter

    class Counter:
        def __init__(self):
            self.bytes = 0; self.pkts = 0; self.first = None; self.last = None
            self.ip4 = 0; self.ip6 = 0; self.other = 0
    c = Counter()
    start_wall = time.time()

    writer = RawPcapWriter(out, linktype=1)
    def prn(pkt):
        n = len(pkt)
        c.bytes += n; c.pkts += 1
        t = float(pkt.time)
        if c.first is None: c.first = t
        c.last = t
        if pkt.haslayer("IP"): c.ip4 += 1
        elif pkt.haslayer("IPv6"): c.ip6 += 1
        else: c.other += 1
        writer.write(pkt)

    def write_status(stopped, reason):
        st = {"bytes": c.bytes, "packets": c.pkts, "duration_s": round(time.time() - start_wall, 2),
              "ip4": c.ip4, "ip6": c.ip6, "other": c.other, "threshold_bytes": limit,
              "first_ts": c.first, "last_ts": c.last, "stopped": stopped, "reason": reason, "ts": time.time()}
        tmp = status_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f: json.dump(st, f)
        os.replace(tmp, status_path)

    hb = os.path.join(os.path.dirname(os.path.abspath(__file__)), "driver.heartbeat")
    write_status(False, "starting")
    log(f"start iface={iface} out={out} limit={int(limit)}B")
    reason = "unknown"
    sniffer = None
    try:
        sniffer = AsyncSniffer(iface=iface, prn=prn, store=False, promisc=False)
        sniffer.start()
        t_ready = time.time()
        while time.time() - t_ready < 15 and c.pkts == 0:
            time.sleep(0.5)
        if c.pkts == 0:
            reason = "no_packets"
            raise RuntimeError("no packets captured on interface")
        log(f"ready: {c.pkts} pkts in {time.time()-start_wall:.1f}s")
        last_status = 0.0
        while True:
            time.sleep(2)
            if os.path.exists(stop_flag):
                reason = "external_stop"; break
            if c.bytes >= limit:
                reason = "threshold"; break
            if os.path.exists(hb):
                try:
                    age = time.time() - os.path.getmtime(hb)
                    if age > 90:
                        reason = "driver_dead"; break
                except Exception:
                    pass
            if time.time() - last_status >= 2:
                last_status = time.time()
                write_status(False, "running")
                log(f"{c.bytes} B / {c.pkts} pkts ({round(c.bytes/limit*100,1)}% of limit)")
    except Exception as e:
        reason = f"error:{type(e).__name__}:{e}" if reason == "unknown" else reason
        log("ERROR", repr(e))
    finally:
        if sniffer is not None:
            try: sniffer.stop()
            except Exception: pass
        try: writer.close()
        except Exception: pass
        write_status(True, reason)
        with open(stop_flag, "w", encoding="utf-8") as f: f.write(reason)
        log(f"stopped reason={reason} total={c.bytes}B pkts={c.pkts}")

if __name__ == "__main__":
    main()
