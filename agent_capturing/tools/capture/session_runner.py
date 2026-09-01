#!/usr/bin/env python3
"""会话一键运行器 — 菜谱驱动: 采集→驱动播放→按序停止→归因→域名提取 全自动

把 2026-08-31 腾讯轮 ~30 次手工编排压缩成一条命令。用户只需 (可选) 点一次 UAC
(ETW 增强时)。所有踩坑处置内建:
  - 9322 端口残留预检 + kill (chrome_driver 残留旧服务偷答)
  - chrome 进程树强杀 (close 后 NetworkService 残留 — 多轮流量串台根因)
  - PID 差集 (不用 --target-name, 避免混入用户自己的 chrome)
  - goto 慢页假阴性自动重试 (chrome_driver 已内建)
  - 停止顺序铁律: tshark → ProcWatcher/ConnRecorder → ETW → 浏览器 kill
  - pcap 截断自动 editcap 修复
  - join 三源 (timeline+registry+可选 ETW) + target_domains 一气呵成

菜谱 JSON (--recipe, 已实测站点可直接固化复用):
  {
    "app": "腾讯视频",
    "channel": "电视剧",
    "entry_url": "https://v.qq.com/channel/tv",
    "card_selector": "div.focus-list__item",
    "card_filter_js": "r.width>50 && r.height>50 && r.y>60 && r.y<900",
    "ensure_play_js": "v.muted=true; v.play();",
    "total_mb": 60,
    "stall_timeout": 90
  }

用法:
  python tools/capture/session_runner.py --recipe recipes/腾讯视频.json   # ETW 默认开启 (三项并行)
  python tools/capture/session_runner.py --app X --entry-url URL --total-mb 60
  python tools/capture/session_runner.py --recipe recipes/腾讯视频.json --no-etw   # 显式关闭 ETW
"""

import argparse
import json
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import psutil

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.platform_compat import find_tshark  # noqa: E402
if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

DRIVER = ("127.0.0.1", 9322)
# editcap 与 tshark 同目录 (旧硬编码 E:\internet_tools\... 是本机无关路径, 2026-09-01 修复)
EDITCAP = str(Path(find_tshark()).parent / "editcap.exe")
DEFAULT_FILTER = "r.width>50 && r.height>50 && r.y>60 && r.y<900"


def log(msg: str):
    print("[runner] " + msg, flush=True)


def driver_cmd(cmd, timeout=60):
    with socket.create_connection(DRIVER, timeout=timeout) as s:
        s.sendall((json.dumps(cmd, ensure_ascii=False) + "\n").encode())
        s.shutdown(socket.SHUT_WR)
        data = b""
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
    return json.loads(data.decode("utf-8", errors="replace"))


def _chrome_pids():
    return {p.pid for p in psutil.process_iter(["name"])
            if (p.info["name"] or "").lower() == "chrome.exe"}


def _kill_stale_driver():
    """9322 残留旧服务 + 上轮 playwright chrome 清理 (只杀 driver 系, 不动用户浏览器)"""
    try:
        socket.create_connection(DRIVER, timeout=1).close()
    except (ConnectionRefusedError, OSError):
        return
    log("9322 被占用 — 清理残留 chrome_driver/chrome")
    try:
        driver_cmd({"op": "kill"}, timeout=10)
    except Exception:
        pass
    time.sleep(1)
    for p in psutil.process_iter(["name", "cmdline"]):
        if (p.info["name"] or "").lower() != "chrome.exe":
            continue
        cl = " ".join(p.info.get("cmdline") or [])
        if "playwright_chromiumdev_profile" in cl:
            try:
                p.kill()
            except psutil.NoSuchProcess:
                pass
    time.sleep(1)
    try:
        socket.create_connection(DRIVER, timeout=1).close()
        # kill op 不奏效 — 强杀残留的 chrome_driver python 进程
        for p in psutil.process_iter(["name", "cmdline"]):
            if (p.info["name"] or "").lower() != "python.exe":
                continue
            cl = " ".join(p.info.get("cmdline") or [])
            if "chrome_driver.py" in cl and p.pid != __import__("os").getpid():
                try:
                    p.kill()
                    log("已强杀残留 driver pid=%d" % p.pid)
                except psutil.NoSuchProcess:
                    pass
        time.sleep(2)
    except (ConnectionRefusedError, OSError):
        log("端口已释放")


def start_browser():
    """起 chrome_driver + PID 差集; 返回 (drv_proc, driver_pids)"""
    before = _chrome_pids()
    drv = subprocess.Popen(
        [sys.executable, "tools/capture/chrome_driver.py"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(60):
        try:
            socket.create_connection(DRIVER, timeout=1).close()
            break
        except OSError:
            time.sleep(1)
    else:
        drv.kill()
        raise RuntimeError("chrome_driver 60s 未就绪")
    probe = driver_cmd({"op": "manifest"})       # 探活: 必须是新代码
    if not probe.get("ok"):
        drv.kill()
        raise RuntimeError("旧服务偷答 9322: %s" % probe)
    time.sleep(4)                                 # 等 chrome 子进程全起
    pids = sorted(_chrome_pids() - before)
    if not pids:
        raise RuntimeError("PID 差集为空 — 浏览器未起?")
    return drv, pids


def drive_site(recipe: dict):
    """goto → 滚动 → JS 点击视口内卡片 → 静音播放。返回 bool(成功播放)

    每步 try 保护: 页面导航中的 eval 可能超时, 单步失败不炸整个会话。
    """
    try:
        driver_cmd({"op": "goto", "url": recipe["entry_url"]}, timeout=120)
        log("已导航 %s" % recipe["entry_url"])
        time.sleep(6)
    except Exception as exc:
        log("[!] goto 异常(页面慢): %s — 继续" % exc)
    try:
        driver_cmd({"op": "eval", "js": "window.scrollTo(0, 600); 'ok'"},
                   timeout=15)
    except Exception:
        pass
    time.sleep(3)
    sel = recipe.get("card_selector", "div.focus-list__item")
    js = """
    (function() {
      var items = document.querySelectorAll(%s);
      var usable = [];
      for (var i = 0; i < items.length; i++) {
        var r = items[i].getBoundingClientRect();
        if (%s) usable.push(items[i]);
      }
      if (!usable.length) {
        // 放宽兜底: 任何尺寸>0 的候选 (首页轮播常 y 偏移大, scrollIntoView 带回)
        for (var j = 0; j < items.length; j++) {
          var r2 = items[j].getBoundingClientRect();
          if (r2.width > 0 && r2.height > 0) { usable.push(items[j]); break; }
        }
      }
      if (!usable.length) return 'NO-CARD; total=' + items.length;
      var pick = usable[Math.floor(Math.random() * usable.length)];
      pick.scrollIntoView({block: 'center'});
      var img = pick.querySelector('img');
      pick.click();
      return 'CLICKED; ' + ((img && img.alt) || '').slice(0, 30);
    })()
    """ % (json.dumps(sel), recipe.get("card_filter_js", DEFAULT_FILTER))
    try:
        r = driver_cmd({"op": "eval", "js": js}, timeout=30).get("result", "")
    except Exception as exc:
        log("[!] 点击 eval 异常: %s" % exc)
        r = ""
    log("点击: %s" % r)
    if not str(r).startswith("CLICKED"):
        return False
    play_js = recipe.get("ensure_play_js", "v.muted=true; v.play();")
    r2 = {"result": "no-video"}
    for attempt in range(4):   # 播放器挂载有延迟, 轮询等待 video 元素 (2026-09-01 上一轮 no-video 根因)
        try:
            r2 = driver_cmd({"op": "eval", "js":
                "(function(){var v=document.querySelector('video'); if(!v) return 'no-video'; "
                + play_js + " return 'paused='+v.paused+' t='+v.currentTime})()"}, timeout=30)
        except Exception as exc:
            log("[!] 播放 eval 异常(第%d次): %s" % (attempt + 1, exc))
            r2 = {"result": "no-video"}
        if "no-video" not in str(r2.get("result")):
            break
        time.sleep(6)
    log("播放: %s" % r2.get("result"))
    return "paused=false" in str(r2.get("result"))


def run(recipe: dict, use_etw: bool) -> dict:
    _kill_stale_driver()

    # ── 三项采集器并行启动 (2026-09-01 要求: 抓包/psutil/ETW 同时启动, 不做先后区分) ──
    # ETW 用后台线程启动 (不阻塞浏览器与抓包); 抓包与 psutil 在 capture_controller 内
    # 并行启动 (tshark 就绪不再 gate psutil)。停止顺序铁律不受影响 (仍先停 tshark
    # 后停 recorder), 保证 pcap 窗 ⊆ 时间线窗。
    etw = None
    etw_ok = [False]
    etw_ready = threading.Event()
    if use_etw:
        try:
            from tools.etljoin.etw_session import EtwSession
            etw = EtwSession("pcaps/%s/etw/etw.etl" % recipe["app"],
                             max_size_mb=256)
        except Exception as exc:
            log("[!] ETW 初始化失败, 降级双源继续: %s" % exc)
            etw = None
    if etw is not None:
        def _start_etw():
            try:
                log("并行起 ETW trace … (如弹 UAC 请点确认)")
                etw.start(timeout=150)
                etw_ok[0] = True
                log("ETW trace 已启动 (与抓包/psutil 并行)")
            except Exception as exc:
                log("[!] ETW 起不来, 降级双源继续: %s" % exc)
            finally:
                etw_ready.set()
        threading.Thread(target=_start_etw, daemon=True).start()
    else:
        etw_ready.set()

    drv, pids = start_browser()
    log("driver chrome pids: %s" % pids)

    out = recipe.get("output") or "pcaps/%s/%s/%s" % (
        recipe["app"], time.strftime("%Y%m%d"),
        recipe.get("channel", "default") + ("_etw轮" if etw else ""))
    pid_args = []
    for p in pids:
        pid_args += ["--target-pid", str(p)]
    ctl = subprocess.Popen(
        [sys.executable, "tools/capture/capture_controller.py",
         "--app", recipe["app"], "--channel", recipe.get("channel", ""),
         "--total-size", str(recipe.get("total_mb", 60)),
         "--count", "3", "--stall-timeout", str(recipe.get("stall_timeout", 90)),
         "--output", out] + pid_args,
        stdout=open("pcaps/runner_ctl.log", "w", encoding="utf-8"),
        stderr=subprocess.STDOUT)

    try:
        t0 = time.time()                          # 等抓包就绪 (时间线启动行) + ETW 就绪
        while time.time() - t0 < 60:
            try:
                log_txt = open("pcaps/runner_ctl.log", encoding="utf-8",
                               errors="replace").read()
            except FileNotFoundError:
                log_txt = ""
            cap_ready = "时间线" in log_txt
            etw_ready_now = etw_ready.is_set()    # ETW 启动完成(含失败降级)即算就绪
            if cap_ready and etw_ready_now:
                break
            time.sleep(1)
        ok_play = drive_site(recipe)
        if not ok_play:                           # 一次重试
            log("首次驱动未播放, 重试一次")
            ok_play = drive_site(recipe)
        ctl.wait(timeout=recipe.get("total_mb", 60) * 60)   # 等达标自停
    finally:
        if ctl.poll() is None:
            ctl.terminate()

    # manifest + kill 浏览器 (彻底, 防下轮串台)
    manifest = []
    try:
        m = driver_cmd({"op": "manifest"})
        if m.get("ok"):
            manifest = m.get("result", [])
    except Exception:
        pass
    try:
        driver_cmd({"op": "kill"}, timeout=10)
    except Exception:
        pass
    drv.kill()

    # ETW 停止 + 解析 (只在 trace 真正启动过时执行, 避免停一个未启动的会话)
    etw_events = None
    if etw and etw_ok[0]:
        try:
            etw.stop(timeout=150)
            log("ETW 已停止, 解析中 …")
            from tools.etljoin.etw_parse import parse_etl
            from tools.platform_compat import get_default_interface, get_interface_ip
            parse_etl("pcaps/%s/etw/etw.etl" % recipe["app"],
                      "pcaps/%s/etw/etw.events.jsonl" % recipe["app"],
                      {get_interface_ip(get_default_interface())})
            etw_events = "pcaps/%s/etw/etw.events.jsonl" % recipe["app"]
        except Exception as exc:
            log("[!] ETW 停止/解析失败 (数据仍在 etl): %s" % exc)

    # join (截断自动 editcap 修复)
    from tools.etljoin import join_flows
    d = Path(out)
    pcaps = sorted(d.glob("*_00001_*.pcap"))
    pcap = str(pcaps[0])
    prefix = pcaps[0].name.split("_00001_")[0]
    try:
        join_flows.extract_flows(pcap)
    except RuntimeError as e:
        if "cut short" in str(e):
            subprocess.run([EDITCAP, pcap, str(d / "fixed.pcap")], check=True)
            pcap = str(d / "fixed.pcap")
            log("pcap 截断已 editcap 修复")
        else:
            raise
    reg = join_flows.load_proc_registry(str(d / f"{prefix}_proc_registry.jsonl"))
    etw_idx = join_flows.load_etw(etw_events) if etw_events else None
    result = join_flows.join(pcap, str(d / f"{prefix}_conns_timeline.jsonl"),
                             None, target_pids=set(pids),
                             proc_registry=reg, etw_events=etw_idx)
    fl_out = d / f"{prefix}_flows_labeled.json"
    json.dump(result, open(fl_out, "w", encoding="utf-8"),
              ensure_ascii=False, indent=2)
    s = result["summary"]
    log("join: target=%.1f%% background=%.1f%% unattr=%.1f%% etw_rescued=%d" % (
        s["bytes_by_label"].get("target", 0) / s["total_bytes"] * 100,
        s["bytes_by_label"].get("background", 0) / s["total_bytes"] * 100,
        s["bytes_by_label"].get("unattributed", 0) / s["total_bytes"] * 100,
        s["etw_rescued"]))

    # 域名证据
    td = subprocess.run([sys.executable, "tools/analyze/target_domains.py",
                         "--pcap", pcap, "--flows-labeled", str(fl_out)],
                        capture_output=True, text=True, encoding="utf-8",
                        errors="replace")
    print(td.stdout[-1500:])

    json.dump({"output_dir": out, "pcap": pcap, "flows_labeled": str(fl_out),
               "driver_pids": pids, "manifest_hosts": len(manifest),
               "etw": bool(etw)},
              open(d / "session_summary.json", "w", encoding="utf-8"),
              ensure_ascii=False, indent=2)
    log("完成. 产物目录: %s (session_summary.json 记录全部路径)" % out)
    return {"output_dir": out, "manifest": manifest}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="会话一键运行器")
    ap.add_argument("--recipe", help="菜谱 JSON (app/entry_url/card_selector/…)")
    ap.add_argument("--app", help="现场参数模式")
    ap.add_argument("--entry-url")
    ap.add_argument("--card-selector", default="div.focus-list__item")
    ap.add_argument("--channel", default="default")
    ap.add_argument("--total-mb", type=int, default=60)
    ap.add_argument("--no-etw", action="store_true",
                    help="关闭 ETW (默认开启 — 抓包/psutil/ETW 三项并行启动, 需 UAC)")
    args = ap.parse_args(argv)

    if args.recipe:
        recipe = json.loads(Path(args.recipe).read_text(encoding="utf-8"))
    elif args.app and args.entry_url:
        recipe = {"app": args.app, "entry_url": args.entry_url,
                  "card_selector": args.card_selector,
                  "channel": args.channel, "total_mb": args.total_mb}
    else:
        print("需要 --recipe 或 --app + --entry-url", file=sys.stderr)
        return 2
    recipe.setdefault("total_mb", args.total_mb)
    run(recipe, use_etw=not args.no_etw)
    return 0


if __name__ == "__main__":
    sys.exit(main())
