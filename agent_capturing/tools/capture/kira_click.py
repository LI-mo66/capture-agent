#!/usr/bin/env python3
"""kira mouse_click 直调助手: 绝对屏幕坐标点击.

用法: kira_click.py <x> <y> [--double]
坐标来源: kira_perceive.py 输出的 cx/cy (绝对屏幕像素).
"""
import argparse
import sys


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("x", type=int)
    ap.add_argument("y", type=int)
    ap.add_argument("--double", action="store_true")
    args = ap.parse_args()

    from kira_mcp.tools.mouse import mouse_click, mouse_double_click

    if args.double:
        r = mouse_double_click(x=args.x, y=args.y)
    else:
        r = mouse_click(x=args.x, y=args.y)
    print(r if isinstance(r, str) else str(r))
    return 0


if __name__ == "__main__":
    sys.exit(main())
