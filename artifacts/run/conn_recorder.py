# -*- coding: utf-8 -*-
"""psutil connection-table timeline recorder (project etljoin convention)."""
import json, os, sys, time, ipaddress, socket
import psutil

def canon_key(proto, lip, lport, rip, rport):
    def sk(ip, port):
        if ip is None or port is None:
            return (0, "", 0)
        try:
            a = ipaddress.ip_address(str(ip))
            return (a.version, str(a), int(port))
        except Exception:
            return (0, str(ip), int(port or 0))
    a = sk(lip, lport); b = sk(rip, rport)
    if a <= b:
        return (proto, str(lip), int(lport or 0), str(rip), int(rport or 0))
    return (proto, str(rip), int(rport or 0), str(lip), int(lport or 0))

def main():
    out, stop_flag = sys.argv[1], sys.argv[2]
    interval = float(sys.argv[3]) if len(sys.argv) > 3 else 1.0
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    f = open(out, "w", encoding="utf-8")
    def emit(ev):
        f.write(json.dumps(ev, ensure_ascii=False) + "\n"); f.flush()

    def proc_name(pid):
        try:
            n = psutil.Process(pid).name()
            return n or "?"
        except Exception:
            return "?"

    emit({"ev": "start", "ts": time.time(), "interval": interval, "psutil": psutil.__version__})
    prev = {}
    t0 = time.time(); poll_i = 0
    while True:
        if os.path.exists(stop_flag):
            break
        try:
            conns = psutil.net_connections(kind="all")
        except Exception as e:
            emit({"ev": "err", "ts": time.time(), "msg": repr(e)[:200]})
            conns = []
        cur = {}; n_anon = 0
        for co in conns:
            try:
                lip = co.laddr.ip if co.laddr else None
                lport = co.laddr.port if co.laddr else None
                rip = co.raddr.ip if co.raddr else None
                rport = co.raddr.port if co.raddr else None
                if rip is None or rport is None:
                    n_anon += 1
                    continue
                proto = "TCP" if co.type == socket.SOCK_STREAM else "UDP"
                k = canon_key(proto, lip, lport, rip, rport)
                pid = co.pid if co.pid is not None else 0
                cur[k] = (pid, proto, lip, lport, rip, rport, co.status or "")
            except Exception:
                pass
        now = time.time()
        for k, v in cur.items():
            if k not in prev:
                pid, proto, lip, lport, rip, rport, st = v
                emit({"ev": "open", "ts": now, "proto": proto, "lip": lip, "lport": lport, "rip": rip, "rport": rport, "pid": pid, "proc": proc_name(pid), "status": st})
            elif prev[k][0] != v[0]:
                opid, proto, lip, lport, rip, rport, st = prev[k]
                emit({"ev": "close", "ts": now, "proto": proto, "lip": lip, "lport": lport, "rip": rip, "rport": rport, "pid": opid, "proc": proc_name(opid), "status": st})
                pid, proto, lip, lport, rip, rport, st = v
                emit({"ev": "open", "ts": now, "proto": proto, "lip": lip, "lport": lport, "rip": rip, "rport": rport, "pid": pid, "proc": proc_name(pid), "status": st})
        for k, v in prev.items():
            if k not in cur:
                pid, proto, lip, lport, rip, rport, st = v
                emit({"ev": "close", "ts": now, "proto": proto, "lip": lip, "lport": lport, "rip": rip, "rport": rport, "pid": pid, "proc": proc_name(pid), "status": st})
        prev = cur
        poll_i += 1
        if poll_i % 10 == 0:
            emit({"ev": "poll", "ts": now, "n": len(cur), "n_anon": n_anon})
        time.sleep(interval)
    now = time.time()
    for k, v in prev.items():
        pid, proto, lip, lport, rip, rport, st = v
        emit({"ev": "close", "ts": now, "proto": proto, "lip": lip, "lport": lport, "rip": rip, "rport": rport, "pid": pid, "proc": proc_name(pid), "status": st})
    emit({"ev": "stop", "ts": now, "duration": round(now - t0, 2)})
    f.close()
    print("[recorder] stopped", flush=True)

if __name__ == "__main__":
    main()
