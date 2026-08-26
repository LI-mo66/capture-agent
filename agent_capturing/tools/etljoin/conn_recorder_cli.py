#!/usr/bin/env python3
"""record 子命令 — 独立录制连接时间线 (与外部 tshark 抓包并行跑)

用法:
  python -m tools.etljoin record --out conns_timeline.jsonl [--interval 0.5] [--duration 60]
"""

import argparse
import sys
from pathlib import Path


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="python -m tools.etljoin record",
        description="录制系统连接时间线 (psutil 轮询 → conns_timeline.jsonl)")
    ap.add_argument("--out", required=True, help="输出 jsonl 路径")
    ap.add_argument("--interval", type=float, default=0.5, help="轮询间隔秒 (默认 0.5)")
    ap.add_argument("--duration", type=float, default=60, help="录制时长秒 (默认 60)")
    args = ap.parse_args(argv)

    from tools.etljoin.conn_recorder import ConnRecorder
    rec = ConnRecorder(args.out, interval=args.interval)
    rec.start()
    print("录制中 %.0fs → %s (Ctrl+C 提前结束)" % (args.duration, args.out))
    try:
        import time
        time.sleep(args.duration)
    except KeyboardInterrupt:
        pass
    summary = rec.stop()
    print("停止: %s" % summary)
    out = Path(args.out)
    print("→ %s (%d bytes)" % (out, out.stat().st_size if out.exists() else 0))
    return 0


if __name__ == "__main__":
    sys.exit(main())
