#!/usr/bin/env python3
"""
视频播放计时器 — 不靠 sleep，靠轮询视频状态

用法:
  python tools/capture/video_timer.py [--max-sec 60] [--check-interval 3]

逻辑:
  1. 每 --check-interval 秒通过 JS 轮询视频状态
  2. 视频播完 (ended=true) → 立即返回
  3. 视频暂停 (paused=true, 非 ended) → 可能是用户操作, 返回
  4. 超过 --max-sec → 返回
  5. 返回时打印 "ended|timeout|paused"
"""

import argparse
import json
import socket
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))  # 项目根 (支持直接脚本运行)

# Windows GBK 控制台无法输出 ▶ 等符号, 强制 UTF-8 (与 platform_compat 同策略)
if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

DRIVER_SERVER = ("127.0.0.1", 9322)  # chrome_driver.py 的 TCP 服务


def _driver_eval(js: str):
    """向 chrome_driver TCP 服务发 eval 命令, 返回 result 字段; 服务不在线返回 None"""
    try:
        with socket.create_connection(DRIVER_SERVER, timeout=5) as s:
            cmd = json.dumps({"op": "eval", "js": js}, ensure_ascii=False)
            s.sendall((cmd + "\n").encode())
            s.shutdown(socket.SHUT_WR)
            data = b""
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                data += chunk
        resp = json.loads(data.decode("utf-8", errors="replace").strip() or "{}")
        if resp.get("ok"):
            return resp.get("result")
    except Exception:
        pass
    return None


def get_video_state() -> dict:
    """获取视频状态: 优先 chrome_driver TCP 服务 (跨平台); 回退 macOS Safari AppleScript"""
    js = """
    (function() {
        var v = document.querySelector('video');
        if (!v) return JSON.stringify({found: false});
        return JSON.stringify({
            found: true,
            ended: v.ended,
            paused: v.paused,
            currentTime: Math.floor(v.currentTime),
            duration: Math.floor(v.duration) || 0,
            readyState: v.readyState
        });
    })()
    """
    result = _driver_eval(js)
    if result is not None:
        if isinstance(result, str):
            try:
                return json.loads(result)
            except ValueError:
                return {"found": False}
        return result if isinstance(result, dict) else {"found": False}

    # 回退: macOS Safari AppleScript (Windows 上自然跳过)
    if sys.platform == "darwin":
        try:
            r = subprocess.run([
                "osascript", "-e",
                f'tell application "Safari" to do JavaScript "{js}" in current tab of front window'
            ], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=5)
            return json.loads(r.stdout.strip() or '{"found":false}')
        except Exception:
            return {"found": False}
    return {"found": False}


def main():
    parser = argparse.ArgumentParser(description="视频播放计时器")
    parser.add_argument("--max-sec", type=int, default=60, help="最大等待秒数")
    parser.add_argument("--check-interval", type=int, default=3, help="轮询间隔秒")
    args = parser.parse_args()

    elapsed = 0
    last_time = 0
    stall_count = 0  # 进度不动 = 可能卡住了

    while elapsed < args.max_sec:
        time.sleep(args.check_interval)
        elapsed += args.check_interval

        state = get_video_state()
        if not state.get("found"):
            # 没有 video 元素 — 可能页面不是播放页
            if elapsed >= 10:
                print("no_video")
                return
            continue

        if state.get("ended"):
            print("ended")
            return

        if state.get("paused") and not state.get("ended"):
            # 暂停了 — 可能是用户手动暂停, 等一会看会不会恢复
            time.sleep(5)
            state2 = get_video_state()
            if state2.get("paused") and not state2.get("ended"):
                print("paused")
                return

        # 进度不动检测
        ct = state.get("currentTime", 0)
        if ct == last_time and ct > 0:
            stall_count += 1
            if stall_count >= 3:  # 9秒没动
                print("stalled")
                return
        else:
            stall_count = 0
            last_time = ct

        dur = state.get("duration", 0)
        if dur > 0:
            print(f"\r  ▶ {ct}s / {dur}s  ", end="", flush=True)

    print("timeout")


if __name__ == "__main__":
    main()
