#!/usr/bin/env python3
"""ETW ETL 解析 — tracerpt XML → events.jsonl 归一化 (二期 M1)

输入契约 (M0 spike 2026-08-28 实测钉死, tracerpt -of XML):
  每事件 <Event>…<System><TimeCreated SystemTime="ISO"/></System>
         <EventData><Data Name="PID">…</Data> …</EventData></Event>
  Kernel-Network 字段: PID size daddr saddr dport sport seqnum connid
    - connect 类: 额外 mss/sackopt/tsopt/wsopt/rcvwin… (size=0)
    - data 类:   size>0; 部分带 startime/endtime (批量汇聚)
  事件方向: ETW 不直接标 send/recv — saddr==本机 → send, daddr==本机 → recv
  (按本机 IP 判方向; join 只需五元组+PID, 方向仅作参考字段)

输出 events.jsonl 每行 (合成示例):
  {"ts":1787627900.6,"kind":"connect","lip":"10.0.0.5","lport":52341,
   "rip":"93.184.216.34","rport":80,"pid":4242,"size":0}

过滤 (解析侧收敛, 弥补 keyword 无法收窄):
  - 只保留 Kernel-Network 提供者 (EventData 含 PID+daddr+saddr+dport+sport 者)
  - meta 汇总丢弃计数 (不静默): 非 KN 事件 / v6 事件 / 缺字段 / 坏时间戳

时间戳: SystemTime ISO 串解析为 epoch 秒 (tracerpt 无 QPC)。
  spike 实测 SystemTime 时区偏移不可靠 (+07:59 错位) — 因此 meta 记录
  首末事件时间, join 侧用同流双源 (TCP connect) 自标定常数偏移。

用法:
  python tools/etljoin/etw_parse.py <in.etl> [out.jsonl]   # 自动跑 tracerpt
  from tools.etljoin.etw_parse import parse_etl             # 库调用
"""

import json
import re
import subprocess
import sys
import tempfile
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

# Kernel-Network 事件签名: EventData 同时含这些字段 (M0 实测)
_KN_FIELDS = ("PID", "daddr", "saddr", "dport", "sport")
_IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

_EVENT_RE = re.compile(r"<Event\b.*?</Event>", re.S)
_DATA_RE = re.compile(r'<Data Name="([^"]+)">\s*([^<]*?)\s*</Data>')
_TS_RE = re.compile(r'TimeCreated SystemTime="([^"]+)"')


def _parse_systemtime(s: str) -> float:
    """ISO 串 → epoch 秒; 失败返回 0 (事件仍丢弃计数, 不静默)"""
    try:
        # "2026-08-28T19:39:19.088888000+07:59" — 截掉错误偏移按本地时解析,
        # 偏移误差是常数, join 自标定吸收
        core = s[: s.find("+")] if "+" in s[10:] else s
        return datetime.fromisoformat(core).timestamp()
    except ValueError:
        return 0.0


def parse_etl_xml(xml_path: str, out_jsonl: str, local_ips: set | None = None) -> dict:
    """tracerpt XML → events.jsonl; local_ips 用于 send/recv 方向参考字段"""
    xml = Path(xml_path).read_text(encoding="utf-8", errors="replace")
    local_ips = local_ips or set()
    n = {"kn": 0, "non_kn": 0, "v6": 0, "bad_fields": 0, "bad_ts": 0}
    first_ts = last_ts = None
    kinds = {}

    with open(out_jsonl, "w", encoding="utf-8") as out:
        for ev in _EVENT_RE.finditer(xml):
            block = ev.group(0)
            data = dict(_DATA_RE.findall(block))
            if not all(f in data for f in _KN_FIELDS):
                n["non_kn"] += 1
                continue
            saddr, daddr = data["saddr"], data["daddr"]
            if not (_IPV4_RE.match(saddr) and _IPV4_RE.match(daddr)):
                n["v6"] += 1
                continue
            ts_match = _TS_RE.search(block)
            ts = _parse_systemtime(ts_match.group(1)) if ts_match else 0.0
            if ts <= 0:
                n["bad_ts"] += 1
                continue
            first_ts = ts if first_ts is None else min(first_ts, ts)
            last_ts = ts if last_ts is None else max(last_ts, ts)
            try:
                pid = int(data["PID"])
                size = int(data.get("size") or 0)
                sport_, dport_ = int(data["sport"]), int(data["dport"])
            except ValueError:
                n["bad_fields"] += 1
                continue
            # kind: connect 签名 (含 mss 握手参数) / 其余按方向
            if "mss" in data:
                kind = "connect"
            elif saddr in local_ips:
                kind = "send"
            elif daddr in local_ips:
                kind = "recv"
            else:
                kind = "?"
            kinds[kind] = kinds.get(kind, 0) + 1
            rec = {"ts": round(ts, 3), "kind": kind,
                   "lip": saddr if kind != "recv" else daddr,
                   "lport": sport_ if kind != "recv" else dport_,
                   "rip": daddr if kind != "recv" else saddr,
                   "rport": dport_ if kind != "recv" else sport_,
                   "pid": pid, "size": size}
            out.write(json.dumps(rec, ensure_ascii=False) + "\n")
            n["kn"] += 1

    meta = {"events": n["kn"], "dropped": n, "kinds": kinds,
            "first_ts": first_ts, "last_ts": last_ts,
            "xml": str(xml_path)}
    with open(str(out_jsonl) + ".meta.json", "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False, indent=2)
    return meta


def parse_etl(etl_path: str, out_jsonl: str, local_ips: set | None = None) -> dict:
    """ETL → (tracerpt) → XML → events.jsonl 全流程"""
    etl = Path(etl_path)
    if not etl.exists():
        raise FileNotFoundError(etl)
    with tempfile.NamedTemporaryFile(suffix=".xml", delete=False,
                                     dir=str(etl.parent)) as tf:
        xml_path = tf.name
    try:
        r = subprocess.run(["tracerpt", str(etl), "-of", "XML", "-o", xml_path, "-y"],
                           capture_output=True, timeout=600)
        if not Path(xml_path).exists() or Path(xml_path).stat().st_size == 0:
            raise RuntimeError("tracerpt 无输出: " +
                               (r.stderr or b"").decode("gbk", errors="replace")[:200])
        return parse_etl_xml(xml_path, out_jsonl, local_ips)
    finally:
        Path(xml_path).unlink(missing_ok=True)


def main(argv=None) -> int:
    if not argv or len(argv) < 1:
        print(__doc__)
        return 2
    etl = argv[0]
    out = argv[1] if len(argv) > 1 else str(Path(etl).with_suffix(".events.jsonl"))
    from tools.platform_compat import get_default_interface, get_interface_ip
    local = {get_interface_ip(get_default_interface())}
    meta = parse_etl(etl, out, local)
    print(json.dumps(meta, ensure_ascii=False, indent=2))
    print("→", out)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
