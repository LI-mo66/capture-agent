# -*- coding: utf-8 -*-
"""Chrome driver v3: JS card clicks, new-tab handling, input search, robust playback."""
import json, os, sys, time, urllib.parse, re

RUN = os.path.dirname(os.path.abspath(__file__))
PROFILE = os.path.join(RUN, "chrome_profile")
SCREENS = os.path.join(RUN, "screens")
STOP_FLAG = os.path.join(RUN, "stop.flag")
RECORDER_STOP = os.path.join(RUN, "recorder.stop.flag")
DRIVER_DONE = os.path.join(RUN, "driver.done")
HEARTBEAT = os.path.join(RUN, "driver.heartbeat")
CDP_LOG = os.path.join(RUN, "cdp_requests.jsonl")
SNIFFER_STATUS = os.path.join(RUN, "sniffer_status.json")
LOG_FILE = os.path.join(RUN, "driver.log")

LOGIN_WAIT_SEC = int(os.environ.get("LOGIN_WAIT_SEC", "1200"))
MAX_RUN_SEC = int(os.environ.get("MAX_RUN_SEC", "2700"))
PLAY_SECONDS = int(os.environ.get("PLAY_SECONDS", "8"))
SEARCH_QUERIES = ["数码好物", "美食探店", "科普知识", "生活日常", "手机测评", "美食教程"]

os.makedirs(SCREENS, exist_ok=True)
_logf = open(LOG_FILE, "a", encoding="utf-8")
def log(*a):
    line = time.strftime("%H:%M:%S") + " [driver] " + " ".join(str(x) for x in a)
    print(line, flush=True)
    try:
        _logf.write(line + "\n"); _logf.flush()
    except Exception:
        pass

def parent_domain(host):
    host = (host or "").strip().lower()
    if host.startswith("["):
        host = host.strip("[]")
    elif ":" in host:
        host = host.rsplit(":", 1)[0]
    labels = [x for x in host.split(".") if x]
    if len(labels) <= 2:
        return host
    tld, sld = labels[-1], labels[-2]
    if tld in ("com", "cn") and sld in ("com", "net", "org", "gov", "edu", "ac"):
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])

class CdpLogger:
    def __init__(self):
        self.f = open(CDP_LOG, "a", encoding="utf-8")
        self.pending = {}
    def on_request(self, params):
        req = params.get("request", {})
        self.pending[params.get("requestId", "")] = {"ts": time.time(), "url": req.get("url", ""), "method": req.get("method", "")}
    def on_response(self, params):
        rid = params.get("requestId", "")
        if rid in self.pending:
            resp = params.get("response", {})
            self.pending[rid].update({"remoteIP": resp.get("remoteIPAddress"), "remotePort": resp.get("remotePort"),
                                      "protocol": resp.get("protocol"), "mimeType": resp.get("mimeType"),
                                      "status": resp.get("status")})
    def on_loading(self, params):
        rid = params.get("requestId", "")
        if rid in self.pending:
            rec = self.pending.pop(rid)
            rec["encodedDataLength"] = params.get("encodedDataLength", 0)
            rec["finTs"] = time.time()
            self.emit(rec)
    def emit(self, rec):
        url = rec.get("url", "")
        try:
            host = urllib.parse.urlparse(url).netloc or ""
        except Exception:
            host = ""
        rec["host"] = host
        rec["parentDomain"] = parent_domain(host)
        self.f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        self.f.flush()
    def close(self):
        for rid, rec in list(self.pending.items()):
            rec["encodedDataLength"] = 0; rec["finTs"] = time.time()
            self.emit(rec)
        self.f.close()

cdp_logger = CdpLogger()

def attach_cdp(ctx, page):
    try:
        cdp = ctx.new_cdp_session(page)
        cdp.on("Network.requestWillBeSent", cdp_logger.on_request)
        cdp.on("Network.responseReceived", cdp_logger.on_response)
        cdp.on("Network.loadingFinished", cdp_logger.on_loading)
        cdp.send("Network.enable")
        return cdp
    except Exception as e:
        log("attach_cdp error", repr(e)[:120])
        return None

JS_CLOSE_ADS = """() => {
  const selectors = ['[class*="close"]','[class*="Close"]','[aria-label*="关闭"]','[aria-label*="close"]'];
  let clicked = 0;
  for (const sel of selectors) {
    const els = document.querySelectorAll(sel);
    for (const el of els) {
      if (!el.offsetParent) continue;
      const r = el.getBoundingClientRect();
      if (r.width < 2 || r.height < 2) continue;
      try { el.click(); clicked++; } catch(e) {}
      if (clicked >= 3) break;
    }
    if (clicked >= 3) break;
  }
  return clicked;
}"""
JS_EXPAND = """() => {
  let n = 0;
  const els = document.querySelectorAll('span,div,button');
  for (const el of els) {
    if (el.children.length === 0) {
      const t = (el.textContent || '').trim();
      if (t.indexOf('展开') === 0 && el.offsetParent) {
        try { el.click(); n++; } catch(e) {}
      }
    }
  }
  return n;
}"""
JS_CARDS = """() => {
  const anchors = Array.from(document.querySelectorAll('a[href*="/explore/"], a[href*="/discovery/item/"]'));
  const divs = Array.from(document.querySelectorAll('section.note-item, div.note-item, li.note-item'));
  window.__cards = anchors.concat(divs);
  const out = [];
  const hrefSeen = new Set();
  const cellSeen = new Set();
  for (let i = 0; i < window.__cards.length; i++) {
    const el = window.__cards[i];
    const href = (el.getAttribute && el.getAttribute('href')) || '';
    const isVideo = !!(el.querySelector('video') || el.querySelector('[class*="play"]') || el.querySelector('svg[class*="play"]'));
    if (el.tagName === 'A') {
      const path = href.split('?')[0];
      if (!path || hrefSeen.has(path)) continue;
      hrefSeen.add(path);
      const r = el.getBoundingClientRect();
      out.push({idx: i, href, isVideo, x: Math.round(r.x + r.width/2), y: Math.round(r.y + r.height/2),
                visible: !!(r.width >= 60 && r.height >= 60)});
    } else {
      const r = el.getBoundingClientRect();
      if (r.width < 60 || r.height < 60) continue;
      const cell = Math.round(r.x/60) + ',' + Math.round(r.y/60);
      if (cellSeen.has(cell)) continue;
      cellSeen.add(cell);
      out.push({idx: i, href: '', isVideo, x: Math.round(r.x + r.width/2), y: Math.round(r.y + r.height/2), visible: true});
    }
  }
  // anchors with hrefs first (they can be opened by goto), then divs
  return out;
}"""
JS_SCROLL_INTO_VIEW = """(idx) => {
  try {
    const el = window.__cards && window.__cards[idx];
    if (!el) return 'no-element';
    el.scrollIntoView({block: 'center', inline: 'center'});
    const r = el.getBoundingClientRect();
    return {x: Math.round(r.x + r.width/2), y: Math.round(r.y + r.height/2), w: Math.round(r.width), h: Math.round(r.height)};
  } catch(e) { return 'js-err:' + String(e); }
}"""
JS_RAW_CLICK = """(idx) => {
  try {
    const el = window.__cards && window.__cards[idx];
    if (!el) return false;
    el.click();
    return true;
  } catch(e) { return false; }
}"""
JS_VIDEO_INFO = """() => {
  const v = document.querySelector('video');
  if (!v) return {ok:false};
  const r = v.getBoundingClientRect();
  return {ok:true, x: r.x + r.width/2, y: r.y + r.height/2, w: r.width, h: r.height,
          paused: v.paused, duration: v.duration || 0, currentTime: v.currentTime || 0, ended: !!v.ended};
}"""
JS_PLAY_JS = """() => {
  const v = document.querySelector('video');
  if (!v) return false;
  try { v.muted = true; v.play().catch(()=>{}); return true; } catch(e) { return false; }
}"""
JS_STATE = """() => {
  const q = s => document.querySelectorAll(s).length;
  return {
    url: location.href,
    title: document.title,
    noteItems: q('section.note-item, div.note-item'),
    anchors: q('a[href*="/explore/"], a[href*="/discovery/item/"]'),
    videos: q('video'),
    imgs: q('img'),
    textLen: (document.body ? document.body.innerText.length : 0),
    loggedDom: !!document.querySelector('.user-info, .user-avatar, img[class*="avatar"]'),
    hasLoginWall: (document.body ? document.body.innerText.indexOf('登录后查看') >= 0 : false)
  };
}"""

NOTE_URL_RE = re.compile(r"/(explore|discovery/item)/[0-9a-f]{20,}")

def touch_heartbeat():
    try:
        with open(HEARTBEAT, "w", encoding="utf-8") as f:
            f.write(str(time.time()))
    except Exception:
        pass

def is_logged_in(ctx, page):
    try:
        names = {c["name"] for c in ctx.cookies()}
        for k in ("web_session", "customer-sso-sid"):
            if k in names:
                return "cookie:" + k
    except Exception:
        pass
    return None

def page_state(page):
    try:
        return page.evaluate(JS_STATE)
    except Exception as e:
        return {"err": repr(e)[:100]}

def log_state(page, tag, context=None):
    try:
        st = page_state(page)
        pages = len(context.pages) if context else "?"
        log("STATE", tag, "pages=" + str(pages), json.dumps(st, ensure_ascii=False)[:400])
        return st
    except Exception:
        return {}

def shot(page, name):
    try:
        p = os.path.join(SCREENS, name + ".png")
        page.screenshot(path=p, timeout=10000)
        return p
    except Exception:
        return None

def close_ads(page):
    try:
        n = page.evaluate(JS_CLOSE_ADS)
        if n:
            log("closed ad elements:", n)
            try: page.keyboard.press("Escape")
            except Exception: pass
            time.sleep(0.6)
        return n
    except Exception:
        return 0

def scroll_to_bottom(page, steps=8, pause=0.45):
    for i in range(steps):
        if os.path.exists(STOP_FLAG):
            return
        try:
            page.evaluate("window.scrollBy(0, window.innerHeight * 0.8)")
        except Exception:
            return
        time.sleep(pause)

def pick_cards(page):
    try:
        return page.evaluate(JS_CARDS)
    except Exception:
        return []

def pick_note(page, want_video, tag=""):
    for attempt in range(3):
        cards = pick_cards(page)
        log(f"pick_note[{tag}] attempt={attempt} cards={len(cards)}")
        if cards:
            for c in cards[:3]:
                log("  card sample:", c.get("href", "")[:80], "video=", c.get("isVideo"))
            if want_video is None:
                return cards[0]
            for c in cards:
                if c["isVideo"]:
                    return c
            if not want_video:
                return cards[0]
        scroll_to_bottom(page, steps=3)
    return None

def open_note(page, context, card):
    before = len(context.pages)
    href = card.get("href", "") or ""
    log("open_note idx=", card["idx"], "href=", href[:100], "isVideo=", card.get("isVideo"))
    # 1) fast path: direct goto of the card href (contains xsec_token)
    if href:
        url = href if href.startswith("http") else "https://www.xiaohongshu.com" + href
        try:
            page.goto(url, timeout=30000, wait_until="domcontentloaded")
            time.sleep(2.5)
            log("goto-href ok:", page.url[:110])
            if NOTE_URL_RE.search(page.url):
                return page
        except Exception as e:
            log("goto-href err", repr(e)[:100])
    # 2) click fallback: scroll into view + trusted mouse click
    try:
        pos = page.evaluate(JS_SCROLL_INTO_VIEW, card["idx"])
        log("scrolled-to:", pos)
        if isinstance(pos, dict) and pos.get("x") is not None:
            time.sleep(0.6)
            page.mouse.click(pos["x"], pos["y"])
            log("trusted mouse click done")
    except Exception as e:
        log("scroll/click err", repr(e)[:120])
    np = None
    note_url = None
    seen_urls = []
    for _ in range(16):
        time.sleep(0.5)
        if os.path.exists(STOP_FLAG):
            break
        try:
            if len(context.pages) > before:
                np = context.pages[-1]
                try:
                    np.wait_for_load_state("domcontentloaded", timeout=8000)
                except Exception:
                    pass
                break
        except Exception:
            pass
        try:
            u = page.url
            seen_urls.append(u)
            if NOTE_URL_RE.search(u):
                note_url = u
                np = page
                break
        except Exception:
            pass
    log("urls-seen:", seen_urls[:5])
    if np is None and note_url:
        # page bounced back; retry by direct goto of the captured note URL
        try:
            log("bounce retry goto:", note_url[:110])
            page.goto(note_url, timeout=30000, wait_until="domcontentloaded")
            time.sleep(2.5)
            np = page
        except Exception as e:
            log("bounce retry err", repr(e)[:100])
            np = page
    if np is None:
        np = page
    time.sleep(1.5)
    return np

def go_back(page, context, np):
    try:
        if np is not page:
            np.close()
            log("closed note tab")
            time.sleep(1.0)
        else:
            page.go_back(timeout=15000)
            time.sleep(2.0)
    except Exception:
        try:
            page.goto("https://www.xiaohongshu.com/explore", timeout=25000)
            time.sleep(2.0)
        except Exception:
            pass
    # close any leftover extra tabs
    try:
        while len(context.pages) > 1:
            context.pages[-1].close()
            time.sleep(0.4)
    except Exception:
        pass

def play_video(note_page, seconds=PLAY_SECONDS):
    info = None
    for _ in range(6):
        if os.path.exists(STOP_FLAG):
            return False
        try:
            info = note_page.evaluate(JS_VIDEO_INFO)
            if info.get("ok") and info.get("w", 0) > 50:
                break
        except Exception:
            pass
        time.sleep(1)
    if not info or not info.get("ok"):
        log("no video element")
        return False
    try:
        note_page.mouse.click(info["x"], info["y"])
    except Exception:
        pass
    time.sleep(1.0)
    try:
        paused = note_page.evaluate("document.querySelector('video') ? document.querySelector('video').paused : true")
        if paused:
            note_page.evaluate(JS_PLAY_JS)
            log("js-play fallback used")
    except Exception:
        pass
    t0 = time.time(); last_ct = None; played = 0.0
    while time.time() - t0 < seconds:
        if os.path.exists(STOP_FLAG):
            break
        time.sleep(1)
        try:
            vi = note_page.evaluate(JS_VIDEO_INFO)
            ct = vi.get("currentTime", 0)
            if vi.get("ended"):
                log("video ended")
                break
        except Exception:
            ct = None
        if ct is not None:
            if last_ct is not None and ct - last_ct > 0.05:
                played += ct - last_ct
            last_ct = ct
    log(f"video wall={time.time()-t0:.1f}s played~{played:.1f}s")
    return played > 0.5

def do_search(page, query):
    import urllib.parse as _up
    # method A: direct URL variants until results render
    for url in (
        "https://www.xiaohongshu.com/search_result?keyword=" + _up.quote(query),
        "https://www.xiaohongshu.com/search_result?keyword=" + _up.quote(query) + "&source=web_explore_feed",
        "https://www.xiaohongshu.com/search_result?keyword=" + _up.quote(query) + "&source=web_search_result_notes",
    ):
        try:
            page.goto(url, timeout=30000, wait_until="domcontentloaded")
            time.sleep(4)
            st = page_state(page)
            log("search url:", url, "->", page.url, "items=", st.get("noteItems"), "imgs=", st.get("imgs"))
            if st.get("noteItems", 0) > 0 or st.get("imgs", 0) > 10:
                return True
        except Exception as e:
            log("search url err", repr(e)[:120])
    # method B: input-based
    try:
        inp = page.locator('input[placeholder*="搜索"], input[placeholder*="搜"]').first
        if inp.count() == 0 or not inp.is_visible():
            for sel in ('[class*="search-icon"]', '[class*="search"] svg', 'div[class*="search-box"]'):
                try:
                    loc = page.locator(sel).first
                    if loc.count() > 0 and loc.is_visible():
                        loc.click(timeout=3000)
                        time.sleep(1.2)
                        break
                except Exception:
                    pass
            inp = page.locator('input[placeholder*="搜索"], input[placeholder*="搜"]').first
        inp.click(timeout=5000)
        inp.fill(query)
        page.keyboard.press("Enter")
        time.sleep(3.5)
        log("search input ok url=", page.url)
        return True
    except Exception as e:
        log("search input err", repr(e)[:120])
    return False

def do_hot(page):
    for sel in ['div:has-text("热门")', '[class*="nav"] :text-is("热门")', '[class*="side"] :text-is("热门")']:
        try:
            loc = page.locator(sel).first
            if loc.count() > 0 and loc.is_visible():
                loc.click(timeout=4000); time.sleep(2.5)
                return "nav:" + sel
        except Exception:
            pass
    try:
        loc = page.locator('[class*="hot"] a, [class*="hot-search"] span, [class*="hot"] span').first
        if loc.count() > 0 and loc.is_visible():
            loc.click(timeout=4000); time.sleep(2.5)
            return "hotword"
    except Exception:
        pass
    try:
        page.goto("https://www.xiaohongshu.com/explore?channel_id=homefeed_video", timeout=25000)
        time.sleep(2.5)
        return "video-channel"
    except Exception:
        pass
    return None

def build_actions():
    base = [
        {"name": "scroll_explore", "type": "scroll_feed"},
        {"name": "open_video", "type": "open_video_note"},
        {"name": "video_channel", "type": "video_channel"},
        {"name": "open_image", "type": "open_image_note"},
    ]
    out = []
    idx = 0
    for q in SEARCH_QUERIES:
        out.append(dict(base[idx % len(base)])); idx += 1
        out.append({"name": f"search:{q}", "type": "search_video", "query": q})
    out.append({"name": "hot_board", "type": "hot"})
    return out

def run_action(page, context, a, shot_i):
    typ = a["type"]
    if typ == "scroll_feed":
        scroll_to_bottom(page, steps=8)
        return True
    if typ == "open_video_note":
        card = pick_note(page, True, "feed-video")
        if not card:
            return False
        np = open_note(page, context, card)
        log_state(np, "after-open-video", context)
        if page_state(np).get("videos", 0) > 0 or NOTE_URL_RE.search(np.url):
            shot(np, f"video_{shot_i}")
        played = play_video(np, PLAY_SECONDS)
        go_back(page, context, np)
        return played
    if typ == "open_image_note":
        card = pick_note(page, False, "feed-image")
        if not card:
            return False
        np = open_note(page, context, card)
        log_state(np, "after-open-image", context)
        scroll_to_bottom(np, steps=10)
        try:
            n = np.evaluate(JS_EXPAND)
            if n:
                log("expanded", n, "long-text sections")
                time.sleep(2)
        except Exception:
            pass
        scroll_to_bottom(np, steps=4)
        go_back(page, context, np)
        return True
    if typ == "video_channel":
        try:
            page.goto("https://www.xiaohongshu.com/explore?channel_id=homefeed_video", timeout=25000, wait_until="domcontentloaded")
            time.sleep(3.5)
        except Exception as e:
            log("video channel goto err", repr(e)[:100])
        log_state(page, "video-channel", context)
        close_ads(page)
        card = pick_note(page, True, "video-channel")
        if not card:
            card = pick_note(page, None, "video-channel-any")
        if not card:
            return False
        np = open_note(page, context, card)
        log_state(np, "after-open-vchannel", context)
        played = play_video(np, PLAY_SECONDS)
        go_back(page, context, np)
        return played
    if typ == "search_video":
        if not do_search(page, a["query"]):
            return False
        close_ads(page)
        log_state(page, "search-results", context)
        card = pick_note(page, True, "search-video")
        if not card:
            card = pick_note(page, None, "search-any")
        if not card:
            return False
        np = open_note(page, context, card)
        log_state(np, "after-open-search-note", context)
        if page_state(np).get("videos", 0) > 0 or NOTE_URL_RE.search(np.url):
            shot(np, f"svideo_{shot_i}")
        played = play_video(np, PLAY_SECONDS)
        go_back(page, context, np)
        return played
    if typ == "hot":
        r = do_hot(page)
        log_state(page, "hot-board", context)
        close_ads(page)
        scroll_to_bottom(page, steps=6)
        card = pick_note(page, None, "hot")
        if card:
            np = open_note(page, context, card)
            play_video(np, min(PLAY_SECONDS, 6))
            go_back(page, context, np)
        return r is not None
    return False

def main():
    log("=== driver v3 starting ===")
    from playwright.sync_api import sync_playwright
    with sync_playwright() as p:
        context = p.chromium.launch_persistent_context(
            PROFILE, channel="chrome", headless=False, viewport=None,
            args=["--disable-blink-features=AutomationControlled", "--start-maximized"],
            ignore_default_args=["--enable-automation"],
        )
        for pg in list(context.pages):
            attach_cdp(context, pg)
        context.on("page", lambda np: attach_cdp(context, np))
        page = context.pages[0]
        try:
            page.goto("https://www.xiaohongshu.com/", timeout=45000, wait_until="domcontentloaded")
        except Exception as e:
            log("initial goto err", repr(e)[:150])
        logged = is_logged_in(context, page)
        t_login = time.time()
        log("waiting for manual login if needed (cookies) ...")
        while not logged and time.time() - t_login < LOGIN_WAIT_SEC:
            touch_heartbeat()
            if os.path.exists(STOP_FLAG):
                break
            time.sleep(3)
            if int(time.time() - t_login) % 30 < 4:
                log(f"still waiting for manual login... {int(time.time()-t_login)}s")
            logged = is_logged_in(context, page)
        if logged:
            log("login detected via", logged)
        else:
            log("login NOT detected within wait; continuing unauthenticated")
        try:
            page.reload(timeout=30000)
            time.sleep(3)
        except Exception:
            pass
        log_state(page, "post-login", context)
        shot(page, "post_login")
        for i in range(3):
            st = page_state(page)
            if st.get("noteItems", 0) > 0 or st.get("imgs", 0) > 10:
                break
            time.sleep(3)
            try:
                page.mouse.wheel(0, 1200)
            except Exception:
                pass
        actions = build_actions()
        t0 = time.time(); action_i = 0; shot_i = 0
        while True:
            touch_heartbeat()
            if os.path.exists(STOP_FLAG):
                log("stop flag seen; closing browser")
                break
            if time.time() - t0 > MAX_RUN_SEC:
                log("max run time reached")
                break
            a = actions[action_i % len(actions)]
            action_i += 1
            shot_i += 1
            log("action:", a["name"])
            close_ads(page)
            # recover from broken tourist_search state
            try:
                st0 = page_state(page)
                if "tourist_search" in st0.get("url", "") and st0.get("noteItems", 0) == 0:
                    log("recovering from tourist_search state")
                    page.goto("https://www.xiaohongshu.com/explore", timeout=25000, wait_until="domcontentloaded")
                    time.sleep(3)
            except Exception:
                pass
            try:
                ok = run_action(page, context, a, shot_i)
            except Exception as e:
                log("action failed:", a["name"], repr(e)[:150])
                ok = False
            log("action done:", a["name"], "ok=", ok)
            try:
                with open(SNIFFER_STATUS, "r", encoding="utf-8") as f:
                    st = json.load(f)
                log(f"captured {st.get('bytes',0)} B / {st.get('packets',0)} pkts")
            except Exception:
                pass
            time.sleep(1)
        close_ads(page)
        try:
            cdp_logger.close()
        except Exception:
            pass
        try:
            context.close()
        except Exception as e:
            log("context close err", repr(e)[:100])
        log("browser closed")
        with open(RECORDER_STOP, "w", encoding="utf-8") as f:
            f.write("driver-done")
        with open(DRIVER_DONE, "w", encoding="utf-8") as f:
            f.write(json.dumps({"ts": time.time()}))
        log("driver done")

if __name__ == "__main__":
    main()
