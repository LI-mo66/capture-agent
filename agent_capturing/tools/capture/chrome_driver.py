#!/usr/bin/env python3
"""Playwright 驱动可见 Chrome 的 TCP 控制服务.

服务端: 监听 127.0.0.1:9322, 每连接可发多行 JSON 命令 (一行一命令),
        每行返回一行 JSON 响应, 连接关闭即结束.
客户端: chrome_driver.py --cmd '{"op":"goto","url":...}'  (发一条命令并打印响应)

命令:
  {"op":"goto","url":...}           导航 (等待 domcontentloaded)
  {"op":"eval","js":...}            执行 JS 返回结果
  {"op":"rects","selector":...}     返回匹配元素 {x,y,w,h,text}
  {"op":"click","selector":...}     点击匹配的第一个元素
  {"op":"video"}                    video 元素状态 {paused,t,d,rs,src}
  {"op":"manifest"}                 本次会话 request 清单 [{host,count,bytes,method,sample}]
  {"op":"close"}                    关闭浏览器与服务

channel="chrome" → 真实 Chrome 应用, headless=False → 可见窗口。
"""
import argparse
import json
import socket
import sys
import threading

SERVER = ("127.0.0.1", 9322)


def _screen_size() -> tuple | None:
    """检测真实屏幕分辨率 (逻辑像素). 返回 (width, height) 或 None (非 Windows/失败)"""
    try:
        import ctypes
        u = ctypes.windll.user32
        return u.GetSystemMetrics(0), u.GetSystemMetrics(1)  # SM_CXSCREEN / SM_CYSCREEN
    except Exception:
        return None


def _process_cmd(cmd, ctx):
    op = cmd.get("op")
    resp = {"ok": True, "op": op}
    if op == "close":
        resp["closed"] = True
        return resp, True
    if op == "kill":
        # 彻底退出: 服务退出时 main() 的 finally 只 browser.close() — Chrome
        # NetworkService 等子进程可能残留 (腾讯轮实测第二轮流量仍走残留进程)。
        # kill op 在 close 语义上追加进程树强杀。
        resp["closed"] = True
        try:
            import psutil, os
            me = psutil.Process(os.getpid())
            for child in me.children(recursive=True):
                child.kill()
        except Exception:
            pass
        return resp, True

    def get_page():
        usable = [p for p in ctx.pages
                  if p.url and not p.url.startswith(("about:", "chrome://"))]
        if usable:
            return usable[-1]  # 最新标签 (卡片点击常开新标签)
        return ctx.pages[-1] if ctx.pages else ctx.new_page()

    page = get_page()
    if op == "pages":
        resp["result"] = [{"idx": i, "url": p.url[:80], "title": p.title()[:40]}
                          for i, p in enumerate(ctx.pages)]
    elif op == "goto":
        # 慢页首载超时假阴性 (腾讯频道页实测): 超时后查 URL — 已跳转即算成功
        url = cmd["url"]
        try:
            page.goto(url, timeout=45000, wait_until="domcontentloaded")
        except Exception:
            try:
                if url.rstrip("/") in (page.url or "").rstrip("/"):
                    pass  # 实际已导航, 只是 load 事件慢 — 不算失败
                else:
                    raise
            except Exception:
                # 二次尝试 (commit 即返回, 等待页面自行加载)
                page.goto(url, timeout=30000, wait_until="commit")
        resp["url"] = page.url
    elif op == "eval":
        resp["result"] = page.evaluate(cmd["js"])
    elif op == "rects":
        resp["result"] = page.evaluate(
            """sel => Array.from(document.querySelectorAll(sel)).map(el => {
                const r = el.getBoundingClientRect();
                return {x: Math.round(r.x), y: Math.round(r.y),
                        w: Math.round(r.width), h: Math.round(r.height),
                        text: (el.textContent || "").trim().slice(0, 30)};
            })""",
            cmd["selector"],
        )
    elif op == "click":
        page.click(cmd["selector"], timeout=10000)
        resp["clicked"] = cmd["selector"]
    elif op == "video":
        resp["result"] = page.evaluate(
            """() => { const v = document.querySelector('video');
                return v ? {paused: v.paused, t: Math.round(v.currentTime),
                            d: Math.round(v.duration || 0), rs: v.readyState,
                            src: (v.currentSrc || '').slice(0, 40)} : null; }"""
        )
    elif op == "pause_all":
        for p in ctx.pages:
            try:
                p.evaluate("document.querySelectorAll('video').forEach(v=>v.pause())")
            except Exception:
                pass
        resp["paused"] = True
    elif op == "manifest":
        # 语义真值快照: 本次会话所有 request 的 host 去重聚合
        # — 与 etljoin 归因的 host 集合做交叉验证 (双验证用)
        manifest = getattr(ctx, "_manifest", {})
        resp["result"] = [
            {"host": h, "count": c["count"], "bytes": c["bytes"],
             "method": sorted(c["methods"]), "sample": c["sample"]}
            for h, c in sorted(manifest.items(), key=lambda kv: -kv[1]["count"])
        ]
    elif op == "close_all_but":
        keep = int(cmd.get("keep", 1))
        to_close = ctx.pages[:-keep] if keep > 0 else list(ctx.pages)
        for p in to_close:
            try:
                p.close()
            except Exception:
                pass
        resp["closed"] = len(to_close)
        resp["remaining"] = len(ctx.pages)
    else:
        resp = {"ok": False, "err": f"unknown op: {op}"}
    return resp, False


def server(ctx) -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(SERVER)
    srv.listen(5)
    print(f"[chrome_driver] listening on {SERVER[0]}:{SERVER[1]}", flush=True)
    closing = False

    def handle(conn):
        # Playwright sync API 只能主线程用: 读完连接全部命令后逐条处理
        buf = b""
        while True:
            data = conn.recv(4096)
            if not data:
                break
            buf += data
        for line in buf.split(b"\n"):
            line = line.strip()
            if not line:
                continue
            try:
                cmd = json.loads(line)
                resp, done = _process_cmd(cmd, ctx)
                conn.sendall((json.dumps(resp, ensure_ascii=False) + "\n").encode())
                if done:
                    closing = True
                    break
            except Exception as e:
                conn.sendall((json.dumps(
                    {"ok": False, "err": f"{type(e).__name__}: {str(e)[:200]}"}
                ) + "\n").encode())

    while not closing:
        try:
            conn, _ = srv.accept()
        except OSError:
            break
        try:
            handle(conn)
        finally:
            conn.close()


def client(cmd_str: str) -> None:
    with socket.create_connection(SERVER, timeout=30) as s:
        s.sendall((cmd_str + "\n").encode())
        s.shutdown(socket.SHUT_WR)
        data = b""
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
    print(data.decode("utf-8", errors="replace").strip())


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cmd", help="发一条命令给运行中的驱动服务")
    args = ap.parse_args()

    if args.cmd:
        client(args.cmd)
        return

    from playwright.sync_api import sync_playwright

    pw = sync_playwright().start()
    browser = pw.chromium.launch(
        channel="chrome",
        headless=False,
        args=["--start-maximized", "--disable-blink-features=AutomationControlled"],
    )
    # 视口跟随真实屏幕分辨率 — 替代 Playwright 默认写死的 1280x720, 保证页面完整显示
    # (窗口 --start-maximized 但默认 context 视口仍是 1280x720; 新建带屏幕尺寸视口的
    # context, 使所有标签页(含新开 tab)都按真实分辨率渲染, 不被右侧截断)
    _scr = _screen_size()
    if _scr:
        ctx = browser.new_context(viewport={"width": _scr[0], "height": _scr[1]})
        print(f"[chrome_driver] 视口已对齐屏幕分辨率 {_scr[0]}x{_scr[1]}", flush=True)
    else:
        ctx = browser.contexts[0] if browser.contexts else browser.new_context()

    # request 清单聚合 — {"op":"manifest"} 导出, 供 etljoin 双验证交叉比对
    ctx._manifest = {}

    def _on_request(req):
        try:
            host = req.url.split("//", 1)[-1].split("/", 1)[0].split(":")[0]
            ent = ctx._manifest.setdefault(
                host, {"count": 0, "bytes": 0, "methods": set(), "sample": ""})
            ent["count"] += 1
            ent["methods"].add(req.method)
            if not ent["sample"]:
                ent["sample"] = req.url[:120]
        except Exception:
            pass

    ctx.on("request", _on_request)

    try:
        server(ctx)
    finally:
        try:
            browser.close()
        except Exception:
            pass
        pw.stop()


if __name__ == "__main__":
    main()
