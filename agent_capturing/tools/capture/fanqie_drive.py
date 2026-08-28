#!/usr/bin/env python3
"""番茄小说 (fanqienovel.com) 交互浏览抓包驱动 — 整条链路一体化

流程:
  1. playwright 拉起真实 Chrome (可见窗口, channel=chrome, 无 user-data-dir)
  2. 子进程起 capture_controller: --target-name chrome.exe --target-root <本脚本pid>
     --total-size 60 (整机网卡累计 60MB 自动停)
  3. 等 tshark 就绪 → 交互浏览番茄小说: 首页 → 选书 → 开始阅读 → 滚到底 →
     下一章 → 换不同题材的书 (搜索) → 全程自动关广告/登录弹窗
  4. 抓包达 60MB → capture_controller 退出 → 关浏览器
  5. 动作日志 + CDP request 清单 (host→bytes) 落盘供事后交叉验证

用法:
  python tools/capture/fanqie_drive.py [--out pcaps/番茄小说/20260828] \
      [--duration 900] [--stall-timeout 40]
"""
import argparse
import json
import os
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

PROJECT_ROOT = Path(__file__).resolve().parents[3]

HOME = "https://fanqienovel.com/"
SOURCES = [HOME, HOME + "library", HOME + "rank"]
NEXT_TEXTS = ["下一章"]
CLOSE_TEXTS = ["关闭", "我知道了", "暂不登录", "暂不", "跳过", "取消", "以后再说", "不了"]


def ev(js):
    return f"""() => {{{js}}}"""


def click_text_js(texts):
    """JS: 按文本找可见可点元素并 click; 返回 {clicked, tag, text, href}"""
    t = json.dumps([x for x in texts])
    return ev(f"""
      const texts = {t};
      const els = Array.from(document.querySelectorAll(
          'a,button,[role="button"],span,div,li'));
      for (const el of els) {{
        const txt = (el.textContent||'').trim();
        if (!txt || txt.length > 40) continue;
        if (texts.some(x => txt === x)) {{
          const r = el.getBoundingClientRect();
          if (r.width > 0 && r.height > 0) {{
            try {{ el.scrollIntoView({{block:'center'}}); }} catch(e) {{}}
            el.click();
            return {{clicked:true, tag:el.tagName, text:txt.slice(0,20),
                     href:(el.getAttribute('href')||'').slice(0,80)}};
          }}
        }}
      }}
      return {{clicked:false}};
    """)


def close_popups_js():
    return ev("""
      const sel = 'a,button,[role="button"],span,div';
      // 1) 弹层容器内的关闭型按钮优先
      for (const wrap of document.querySelectorAll(
          '[class*="mask"],[class*="modal"],[class*="popup"],[class*="dialog"],'
          '[class*="Modal"],[class*="Mask"],[class*="Pop"],[class*="login"]')) {
        for (const child of wrap.querySelectorAll(sel)) {
          const t = (child.textContent||'').trim();
          if (t && t.length <= 12 &&
              ['关闭','我知道了','暂不登录','暂不','跳过','取消','以后再说','不了','X']
                .some(x => t === x)) {
            const r = child.getBoundingClientRect();
            if (r.width > 0 && r.height > 0) { child.click(); return {closed:true, text:t}; }
          }
        }
      }
      // 2) 全页精确文本匹配 (短文本, 避免误点正文)
      for (const el of document.querySelectorAll(sel)) {
        const t = (el.textContent||'').trim();
        if (t && t.length <= 12 &&
            ['关闭','我知道了','暂不登录','跳过','以后再说','不了','取消']
              .some(x => t === x)) {
          const r = el.getBoundingClientRect();
          if (r.width > 0 && r.height > 0) { el.click(); return {closed:true, text:t}; }
        }
      }
      // 3) 通用关闭图标
      const ic = document.querySelector(
        '[class*="close"],[class*="Close"],.close,[aria-label="关闭"]');
      if (ic) { const r = ic.getBoundingClientRect();
        if (r.width > 0) { ic.click(); return {closed:true, text:'icon'}; } }
      return {closed:false};
    """)


def scroll_step_js():
    return ev("""
      const h = Math.max(document.body.scrollHeight, document.documentElement.scrollHeight);
      const before = window.scrollY;
      const vh = window.innerHeight;
      const remain = h - before - vh;
      const step = Math.min(Math.max(remain, 0), vh * 0.85);
      window.scrollBy(0, step);
      return {y: window.scrollY, h, done: remain <= 0};
    """)


def novel_links_js():
    return ev("""
      const out = [];
      for (const a of document.querySelectorAll('a[href*="/page/"],a[href*="/book/"]')) {
        const href = a.getAttribute('href') || '';
        if (!/^https?:\\/\\//.test(href) && !href.startsWith('/')) continue;
        const full = href.startsWith('http') ? href : (location.origin + href);
        if (!out.includes(full)) out.push(full);
      }
      return out.slice(0, 30);
    """)


def reader_links_js():
    """详情页所有阅读器链接: 优先"第1章"开头, 否则首个非"最近更新"的 /reader/"""
    return ev("""
      const as = Array.from(document.querySelectorAll('a[href*="/reader/"]'));
      const byTxt = as.find(a => (a.textContent||'').trim().startsWith('第1章'));
      const pick = byTxt || as.find(a => !(a.textContent||'').includes('最近更新')) || as[0];
      if (!pick) return null;
      const h = pick.getAttribute('href') || '';
      return h.startsWith('http') ? h : (location.origin + h);
    """)


class Driver:
    def __init__(self, out_dir: Path, cap_cmd: list):
        self.out_dir = out_dir
        self.log_fh = open(out_dir / "fanqie_session.jsonl", "a", encoding="utf-8")
        self.actions = []
        self.manifest = {}
        self.cap_proc = subprocess.Popen(
            cap_cmd, stdout=(out_dir / "capture.log").open("w", encoding="utf-8"),
            stderr=subprocess.STDOUT)

    def log(self, **kw):
        rec = {"ts": time.time(), **kw}
        self.actions.append(rec)
        self.log_fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        self.log_fh.flush()

    def on_request(self, req):
        try:
            host = req.url.split("//", 1)[-1].split("/", 1)[0].split(":")[0]
            ent = self.manifest.setdefault(host, {"count": 0, "bytes": 0, "methods": set()})
            ent["count"] += 1
            ent["methods"].add(req.method)
        except Exception:
            pass

    def cap_done(self):
        return self.cap_proc.poll() is not None

    def close(self, browser, pw):
        try:
            self.log_fh.write(json.dumps({
                "ts": time.time(), "manifest": [
                    {"host": h, "count": c["count"], "bytes": c["bytes"],
                     "methods": sorted(c["methods"])}
                    for h, c in sorted(self.manifest.items(), key=lambda kv: -kv[1]["bytes"])
                ]}, ensure_ascii=False) + "\n")
        finally:
            self.log_fh.close()
        try:
            browser.close()
        except Exception:
            pass
        try:
            pw.stop()
        except Exception:
            pass


def safe(fn, default=None):
    try:
        return fn()
    except Exception as e:
        return default


def browse(page, d: Driver):
    stats = {"novels": 0, "chapters": 0, "popups": 0, "sources": 0}
    visited = set()
    src_idx = 0

    def goto(url, label):
        d.log(op="goto", label=label, url=url)
        try:
            page.goto(url, timeout=40000, wait_until="domcontentloaded")
        except Exception as e:
            d.log(op="goto_fail", url=url, err=str(e)[:120])

    def close_popups(times=3):
        n = 0
        for _ in range(times):
            r = safe(lambda: page.evaluate(close_popups_js()), {})
            if r and r.get("closed"):
                n += 1
                time.sleep(0.5)
            else:
                break
        if n:
            stats["popups"] += n
            d.log(op="close_popups", count=n)
        return n

    def scroll_bottom(max_steps=45):
        steps = 0
        for _ in range(max_steps):
            r = safe(lambda: page.evaluate(scroll_step_js()), {})
            if not r:
                break
            steps += 1
            if r.get("done"):
                break
            time.sleep(0.35)
        return steps

    def click_text(texts):
        r = safe(lambda: page.evaluate(click_text_js(texts)), {})
        if r and r.get("clicked"):
            time.sleep(0.8)
            return r
        return None

    def find_novels():
        links = safe(lambda: page.evaluate(novel_links_js()), []) or []
        seen = set()
        out = []
        for u in links:
            if u in visited or u in seen:
                continue
            seen.add(u)
            out.append(u)
        return out

    def read_chapters(max_ch=8):
        ch = 0
        while ch < max_ch and not d.cap_done():
            close_popups(2)
            scroll_bottom(40)
            close_popups(2)
            stats["chapters"] += 1
            ch += 1
            d.log(op="chapter", ch=stats["chapters"], url=page.url)
            nxt = click_text(NEXT_TEXTS)
            if not nxt:
                d.log(op="no_next", url=page.url)
                break
            d.log(op="next_chapter", hit=(nxt or {}).get("text"))
            time.sleep(1.2)

    # ── 主循环: 首页/书库/排行榜轮流取书, 每本读若干章; 抓包结束即停 ──
    while not d.cap_done():
        src = SOURCES[src_idx % len(SOURCES)]
        src_idx += 1
        stats["sources"] += 1
        goto(src, f"source_{src_idx}")
        close_popups(2)
        scroll_bottom(6)
        links = find_novels()
        if not links:
            continue

        for url in links[:5]:
            if d.cap_done():
                break
            visited.add(url)
            if "/reader/" in url:                       # 榜单页直达阅读器
                goto(url, "reader_direct")
                close_popups(2)
                time.sleep(1.0)
                read_chapters()
                stats["novels"] += 1
                d.log(op="novel_done", stats=dict(stats))
                continue
            goto(url, "novel_detail")                   # 详情页 → 第1章阅读器
            close_popups(2)
            rd = safe(lambda: page.evaluate(reader_links_js()), None)
            if not rd:
                d.log(op="no_reader_link", url=page.url)
                continue
            goto(rd, "reader_first_chapter")
            close_popups(2)
            time.sleep(1.0)
            read_chapters()
            stats["novels"] += 1
            d.log(op="novel_done", stats=dict(stats))
        goto(HOME, "home_round")                        # 一轮读完回首页
        close_popups()
        scroll_bottom(4)

    return stats


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=None, help="输出目录 (默认 pcaps/番茄小说/20260828)")
    ap.add_argument("--duration", type=int, default=900, help="抓包硬上限秒 (默认 900)")
    ap.add_argument("--stall-timeout", type=int, default=40, help="停滞秒数 (默认 40)")
    ap.add_argument("--python", default=sys.executable)
    args = ap.parse_args()

    out_dir = Path(args.out) if args.out else (
        PROJECT_ROOT / "pcaps" / "番茄小说" / datetime.now().strftime("%Y%m%d"))
    out_dir.mkdir(parents=True, exist_ok=True)

    from playwright.sync_api import sync_playwright

    pw = None
    browser = None
    d = None
    try:
        # ── 1) 拉起可见 Chrome (先于抓包, 但未导航 — 登录/首屏流量都在抓包窗内) ──
        pw = sync_playwright().start()
        browser = pw.chromium.launch(
            channel="chrome", headless=False,
            args=["--start-maximized", "--disable-blink-features=AutomationControlled"])
        ctx = browser.new_context(no_viewport=True)  # 页面自适应真实窗口, 避免固定 1280 视口白屏
        page = ctx.pages[0] if ctx.pages else ctx.new_page()

        # ── 2) 起抓包 (整网卡 60MB 阈值) ──
        cap_cmd = [
            args.python,
            str(PROJECT_ROOT / "agent_capturing" / "tools" / "capture" / "capture_controller.py"),
            "--app", "番茄小说", "--output", str(out_dir),
            "--duration", str(args.duration), "--stall-timeout", str(args.stall_timeout),
            "--total-size", "60",
            "--target-name", "chrome.exe",
            "--target-root", str(os.getpid()),
        ]
        d = Driver(out_dir, cap_cmd)
        print(f"[capture] {' '.join(cap_cmd)}", flush=True)

        # CDP request 清单 (host→bytes, 事后域名交叉验证)
        ctx.on("request", d.on_request)

        # ── 3) 等 tshark 就绪 (首包落盘) ──
        ready = False
        t0 = time.time()
        while time.time() - t0 < 40:
            if any(p.suffix == ".pcap" and p.stat().st_size > 0 and not p.name.startswith("dns_")
                   for p in out_dir.iterdir()):
                ready = True
                break
            time.sleep(0.5)
        print(f"[capture] tshark ready={ready}", flush=True)
        time.sleep(1)

        # ── 4) 交互浏览番茄小说 ──
        stats = browse(page, d)
        print(f"[browse] 读完 {stats['novels']} 本书 / {stats['chapters']} 章 / "
              f"来源 {stats['sources']} 个 / 关弹窗 {stats['popups']} 次", flush=True)

        # ── 5) 等抓包自然结束 (60MB 阈值 / 时长 / 停滞) ──
        print("[capture] 等待抓包结束 (60MB 阈值)...", flush=True)
        try:
            d.cap_proc.wait(timeout=args.duration + 90)
        except subprocess.TimeoutExpired:
            subprocess.run(["taskkill", "/PID", str(d.cap_proc.pid), "/T", "/F"],
                           capture_output=True)
        print(f"[capture] capture exit={d.cap_proc.returncode}", flush=True)
    finally:
        if d is not None and d.cap_proc.poll() is None:
            subprocess.run(["taskkill", "/PID", str(d.cap_proc.pid), "/T", "/F"],
                           capture_output=True)
        if d is not None:
            d.close(browser, pw) if browser is not None and pw is not None else d.close(None, None)
        elif browser is not None and pw is not None:
            try:
                browser.close()
            except Exception:
                pass
            try:
                pw.stop()
            except Exception:
                pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
