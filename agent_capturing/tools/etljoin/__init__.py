"""tools.etljoin — 进程级抓包归因工具 (pcap ↔ 连接时间线 join)

用法:
  python -m tools.etljoin record --out <dir>/conns_timeline.jsonl [--interval 0.5] [--duration 60]
  python -m tools.etljoin join <pcap> --timeline <timeline.jsonl> [--pid P] [--name N] [-o out.json]
  python -m tools.etljoin selftest [--keep]
"""

import sys

if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    cmd, rest = argv[0], argv[1:]
    if cmd == "record":
        from tools.etljoin.conn_recorder_cli import main as run
    elif cmd == "join":
        from tools.etljoin.join_flows import main as run
    elif cmd == "selftest":
        from tools.etljoin.selftest import main as run
    else:
        print("未知子命令: %s\n%s" % (cmd, __doc__), file=sys.stderr)
        return 2
    return run(rest)


if __name__ == "__main__":
    sys.exit(main())
