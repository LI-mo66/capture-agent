#!/usr/bin/env python3
"""
Safari 网页链接提取/点击工具 —— 替代 computer_use 大 AX 树(每次 100KB+)的轻量方案。

用法:
  safari_links.py --url https://...       导航 Safari 到 URL
  safari_links.py [--limit 30]            列出当前页链接: 索引 标题 (x,y,w,h)
  safari_links.py --pattern "video|bangumi"  只列匹配标题/URL 的链接
  safari_links.py --click 7               点击第 N 个链接 (AXPress, 失败时打印坐标供 computer_use 点击)

原理: pyobjc 直接调 macOS AX API (C 接口), 秒级遍历 Safari 网页链接树,
      不依赖 cua-driver, 且用户可见真实浏览器。
"""
import argparse
import subprocess
import sys

try:
    import ApplicationServices as AS
    AXUIElementCreateApplication = AS.AXUIElementCreateApplication
    AXUIElementCopyAttributeValue = AS.AXUIElementCopyAttributeValue
    AXUIElementPerformAction = AS.AXUIElementPerformAction
    kAXChildrenAttribute = AS.kAXChildrenAttribute
    kAXRoleAttribute = AS.kAXRoleAttribute
    kAXTitleAttribute = AS.kAXTitleAttribute
    kAXDescriptionAttribute = AS.kAXDescriptionAttribute
    kAXURLAttribute = AS.kAXURLAttribute
    kAXPositionAttribute = AS.kAXPositionAttribute
    kAXSizeAttribute = AS.kAXSizeAttribute
    # 角色/动作常量在 pyobjc 中不全, 直接用 AX 规范字符串
    AX_WEB_AREA = "AXWebArea"
    AX_LINK = "AXLink"
    AX_PRESS = "AXPress"
except ImportError:
    print("需要 pyobjc-framework-ApplicationServices: .venv/bin/pip install pyobjc-framework-ApplicationServices",
          file=sys.stderr)
    sys.exit(2)

VIDEO_PATTERN = ("video", "bangumi", "live.bilibili", "/ss", "/ep", "play/")


def get_attr(elem, attr):
    err, val = AXUIElementCopyAttributeValue(elem, attr, None)
    return val if err == 0 else None


def role(elem):
    return get_attr(elem, kAXRoleAttribute) or ""


def safari_pid():
    import subprocess as sp
    out = sp.run(["pgrep", "-x", "Safari"], capture_output=True, text=True).stdout.strip()
    return int(out.split("\n")[0]) if out else None


def find_web_area(elem):
    """定位网页区域 (跳过工具栏/菜单, 只遍历网页内容)"""
    if role(elem) == AX_WEB_AREA:
        return elem
    for child in (get_attr(elem, kAXChildrenAttribute) or []):
        r = find_web_area(child)
        if r:
            return r
    return None


def collect_links(web_area):
    """收集 (标题, url, 元素) 列表"""
    out = []

    def walk(elem):
        r = role(elem)
        if r == AX_LINK:
            title = get_attr(elem, kAXTitleAttribute)
            if not title:
                title = get_attr(elem, kAXDescriptionAttribute)
            url = get_attr(elem, kAXURLAttribute) or ""
            # 收集所有 AXLink (腾讯视频卡片常无 title/url, 靠坐标定位点击)
            t = str(title).strip() if title and str(title).strip() else "(no-title)"
            out.append((t, str(url), elem))
        for child in (get_attr(elem, kAXChildrenAttribute) or []):
            walk(child)

    walk(web_area)
    return out


def elem_geometry(elem):
    """返回 (x, y, w, h) 屏幕坐标, 失败返回 None"""
    pos = get_attr(elem, kAXPositionAttribute)
    size = get_attr(elem, kAXSizeAttribute)
    if pos is None or size is None:
        return None
    try:
        ok_p, pt = AS.AXValueGetValue(pos, AS.kAXValueCGPointType, None)
        ok_s, sz = AS.AXValueGetValue(size, AS.kAXValueCGSizeType, None)
        if not ok_p or not ok_s:
            return None
        return (int(pt.x), int(pt.y), int(sz.width), int(sz.height))
    except Exception:
        return None


def list_links(limit, pattern):
    pid = safari_pid()
    if not pid:
        print("Safari 未运行", file=sys.stderr)
        sys.exit(1)
    app = AXUIElementCreateApplication(pid)
    wa = find_web_area(app)
    if wa is None:
        print("未找到网页区域 (Safari 无窗口?)", file=sys.stderr)
        sys.exit(1)
    links = collect_links(wa)
    shown = 0
    for i, (title, url, elem) in enumerate(links):
        if pattern and not any(p.lower() in (title + " " + url).lower() for p in pattern.split("|")):
            continue
        geo = elem_geometry(elem)
        geo_s = f"({geo[0]},{geo[1]},{geo[2]}x{geo[3]})" if geo else "(no-geo)"
        url_s = url.split("?")[0][:50]
        print(f"{i:4d}  {title[:30]:<30} {url_s:<50} {geo_s}")
        shown += 1
        if limit and shown >= limit:
            break
    print(f"--- {shown} 个链接 (共 {len(links)} 个) ---", file=sys.stderr)


def click_link(idx):
    pid = safari_pid()
    app = AXUIElementCreateApplication(pid)
    wa = find_web_area(app)
    links = collect_links(wa)
    if idx >= len(links):
        print(f"索引 {idx} 超出范围 (共 {len(links)} 个)", file=sys.stderr)
        sys.exit(1)
    title, url, elem = links[idx]
    err = AXUIElementPerformAction(elem, AX_PRESS)
    if err == 0:
        print(f"✅ AXPress {idx}: {title[:44]}")
    else:
        geo = elem_geometry(elem)
        if geo:
            print(f"⚠️ AXPress 失败(err={err}), 坐标供 computer_use 点击: [{geo[0]},{geo[1]}]")
        else:
            print(f"⚠️ AXPress 失败(err={err}) 且无坐标")


def navigate(url):
    # osascript 设置 URL (已验证可靠, 用户可见)
    script = f'tell application "Safari" to set URL of front document to "{url}"'
    r = subprocess.run(["osascript", "-e", script], capture_output=True, text=True)
    if r.returncode != 0:
        print(f"导航失败: {r.stderr.strip()}", file=sys.stderr)
        sys.exit(1)
    print(f"➡️ Safari → {url}")


def main():
    p = argparse.ArgumentParser(description="Safari 链接提取/点击 (AX API)")
    p.add_argument("--url", default=None, help="导航到 URL")
    p.add_argument("--limit", type=int, default=30, help="最多列出 N 个链接")
    p.add_argument("--pattern", default=None, help="过滤: 标题包含的 pattern, | 分隔")
    p.add_argument("--click", type=int, default=None, help="点击第 N 个链接")
    args = p.parse_args()

    if args.url:
        navigate(args.url)
    elif args.click is not None:
        click_link(args.click)
    else:
        list_links(args.limit, args.pattern)


if __name__ == "__main__":
    main()
