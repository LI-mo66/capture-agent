#!/usr/bin/env python3
"""kira perceive_screen 直调助手 (Hermes 会话内使用, 无需重启接 MCP).

用法:
  python kira_perceive.py [--region x,y,w,h] [--no-ocr] [--no-image] [--min-conf 0.2]

输出: perceive_screen 的 JSON (elements: id/bbox/cx/cy/confidence/text)
首次调用含 YOLO 模型加载 (~10-40s), 之后每次 ~0.3-2s。
"""
import argparse
import contextlib
import io
import json
import sys


def _silence_ultralytics_stdout():
    """ultralytics 的 WARNING 打到 stdout 会污染 JSON 输出, 重定向到 stderr."""
    return contextlib.redirect_stdout(sys.stderr)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--region", help="x,y,w,h 只感知屏幕区域(如模拟器窗口)")
    ap.add_argument("--no-image", action="store_true", help="不返回标注图(base64)")
    ap.add_argument("--no-ocr", action="store_true", help="跳过 OCR, 只要 bbox")
    ap.add_argument("--min-conf", type=float, default=0.0)
    args = ap.parse_args()

    # 注册工具 + 加载 YOLO (与 kira-mcp 服务端同路径)
    from kira_mcp.tools.parse import initialize, perceive_screen
    from kira_mcp.tools.parse import _bundled_weights_path

    w = _bundled_weights_path()
    if w is None:
        print(json.dumps({"error": "kira weights 缺失"}, ensure_ascii=False))
        return 2
    print("[kira] 加载 YOLO 模型...", file=sys.stderr, flush=True)
    with _silence_ultralytics_stdout():
        initialize(w)

    region = None
    if args.region:
        x, y, rw, rh = (int(v) for v in args.region.split(","))
        from kira_mcp.tools.screen import Region
        region = Region(x=x, y=y, width=rw, height=rh)

    with _silence_ultralytics_stdout():
        res = perceive_screen(
            region=region,
            return_image=not args.no_image,
            ocr=not args.no_ocr,
            min_confidence=args.min_conf,
        )
    # CallToolResult -> 提取文本部分
    texts = []
    for c in getattr(res, "content", []) or []:
        txt = getattr(c, "text", None)
        if txt:
            texts.append(txt)
    payload = "\n".join(texts)
    try:
        data = json.loads(payload)
    except Exception:
        print(payload)
        return 0
    # 精简输出: CallToolResult 提取时 image(base64) 已被丢弃, 显式打标志
    if isinstance(data, dict):
        if args.no_image:
            data["image_omitted"] = True
        elif "image" in data:
            data = {k: v for k, v in data.items() if k != "image"}
            data["image_omitted"] = True
    # ultralytics/torch 的 WARNING 会打到 stdout (C 层, redirect 拦不住),
    # 用标记行让消费端可靠截取 JSON。
    print("KIRA_JSON_BEGIN", flush=True)
    print(json.dumps(data, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
