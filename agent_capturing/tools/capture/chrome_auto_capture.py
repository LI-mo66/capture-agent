#!/usr/bin/env python3
"""真实 Chrome 自动化抓包 + 归属验证 (固化脚本)

把「拉起真实 Chrome → capture_controller 抓包 → 中途开新标签(新进程) →
自动 join → 归属验证摘要」整条链路自动化, 供后续所有 Chrome 场景 (4700 应用
的 web/桌面形态) 复用, 避免每次手工编排。

流程:
  1. playwright 拉起真实 Chrome (channel=chrome, 可见窗口), 开 tab1 → url1
  2. 子进程跑 capture_controller: --target-name chrome.exe [--target-root 本脚本pid]
  3. 等 tshark 就绪 (pcap size>0) → 开 tab2 → url2 (中途新进程, 验证树成员收编)
  4. 可选 --second-instance-url: 再用独立 --user-data-dir 拉起第二个 chrome 实例
     (默认 --no-self-root 时它是"同名但非目标树"进程 → 应标 background, 验证实例精度)
  5. 等抓包自然结束 (--duration/--stall-timeout)
  6. 读 metadata → 按提示命令同参跑 join → 输出验证摘要 + report JSON

用法:
  # 常规生产: agent 自己拉浏览器 → 把自身 pid 作树根, 浏览器中途(重)启动也收编
  python tools/capture/chrome_auto_capture.py --app xx --urls "https://a.com/" \
      --duration 90

  # 排除测试: 验证"同名但非目标实例 → background"
  python tools/capture/chrome_auto_capture.py --app xx --no-self-root \
      --urls "https://a.com/" --second-instance-url "https://b.com/" --duration 90

发现与约定 (2026-08-28 实测):
  - Chrome 网络服务在 browser 进程内: 新标签的渲染进程几乎不产生网络流量,
    中途新进程收编主要靠"进程树成员"而非 PID 名字扫描 — 目标根含"拉浏览器的
    agent/脚本自身 pid"可覆盖"浏览器在抓包开始后才启动/重启"的时序竞态
    (Edge13 target=0B 的根因之一)。
  - 同名非目标实例排除: 只要该实例不在目标树 (独立 user-data-dir、抓包开始后
    才启动、且未用 self-root), 名字是 chrome.exe 也标 background — 树成员判定
    优先于名字兜底。
  - 本机实测 Npcap 允许非管理员抓包; 若抓不到流量先检查默认网卡 (Get-NetRoute)。
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

PROJECT_ROOT = Path(__file__).resolve().parents[3]  # tools/capture/ → ../../.. = 仓库根 (含 agent_capturing/)


def find_chrome() -> str:
    for cand in (
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        os.path.expandvars(r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe"),
    ):
        if os.path.exists(cand):
            return cand
    raise FileNotFoundError("未找到 chrome.exe, 请用 --chrome 指定")


def wait_tshark_ready(out_dir: Path, app: str, timeout: float = 30.0) -> bool:
    """tshark 就绪判定: 主抓包 pcap size>0 (排除 dns_queries.pcap; Npcap 打开接口
    有 1-3s 延迟, 起了≠在抓)"""
    prefix = app.replace(" ", "_").replace("/", "_") + "_"
    t0 = time.time()
    while time.time() - t0 < timeout:
        for p in out_dir.glob("*.pcap"):
            if p.name.startswith(prefix) and p.stat().st_size > 0:
                return True
        time.sleep(0.3)
    return False


def main():
    ap = argparse.ArgumentParser(description="真实 Chrome 自动化抓包 + 归属验证")
    ap.add_argument("--app", default="chrome_auto", help="应用名 (目录/前缀用)")
    ap.add_argument("--urls", required=True,
                    help="逗号分隔 URL 列表: 第 1 个抓包前打开, 其余抓包开始后逐个打开 (中途新进程)")
    ap.add_argument("--second-instance-url", default=None,
                    help="第二个独立 Chrome 实例 (不同 user-data-dir) 要打开的 URL — 验证同名非目标实例排除")
    ap.add_argument("--duration", type=int, default=90, help="抓包时长秒 (默认 90)")
    ap.add_argument("--stall-timeout", type=int, default=15, help="流量停滞秒数自动停止 (默认 15)")
    ap.add_argument("--no-self-root", action="store_true",
                    help="不把本脚本 pid 作为目标树根 (默认加 — agent 拉起的浏览器整树都算 target)")
    ap.add_argument("--instance-precise", action="store_true",
                    help="实例精度模式 (透传 join --instance-precise): 仅目标树成员算 "
                         "target, 非目标树同名 chrome (如用户自己开的) 排除为 background; "
                         "默认关闭 = 名字即归属, 任何 chrome.exe 都算 target")
    ap.add_argument("--out", default=None, help="输出目录 (默认 pcaps/<app>/<date>)")
    ap.add_argument("--chrome", default=None, help="chrome.exe 路径 (默认自动探测)")
    ap.add_argument("--python", default=sys.executable, help="python 解释器 (跑 capture/join)")
    ap.add_argument("--keep-browsers", action="store_true", help="结束后不关浏览器 (调试用)")
    args = ap.parse_args()

    chrome = args.chrome or find_chrome()
    urls = [u.strip() for u in args.urls.split(",") if u.strip()]
    if not urls:
        ap.error("--urls 至少一个 URL")

    out_dir = Path(args.out) if args.out else (
        PROJECT_ROOT / "pcaps" / args.app.replace(" ", "_") / datetime.now().strftime("%Y%m%d"))
    out_dir.mkdir(parents=True, exist_ok=True)

    from playwright.sync_api import sync_playwright

    cap_proc = None
    chrome_b_proc = None
    pw = None
    browser_a = None
    prefix = f"{args.app}_{datetime.now().strftime('%H%M%S')}"
    report_stem = prefix
    report = {"ok": False, "steps": {}}
    try:
        # ── 1) 实例 A: playwright 拉真实 Chrome (可见窗口), 开 tab1 ──
        pw = sync_playwright().start()
        browser_a = pw.chromium.launch(
            channel="chrome", headless=False,
            args=["--start-maximized", "--disable-blink-features=AutomationControlled"])
        ctx_a = browser_a.new_context(no_viewport=True)  # 页面自适应真实窗口, 避免固定 1280 视口白屏
        page1 = ctx_a.pages[0] if ctx_a.pages else ctx_a.new_page()
        page1.goto(urls[0], timeout=30000, wait_until="domcontentloaded")
        time.sleep(2)  # 等首屏流量稳定
        report["steps"]["tab1"] = {"url": urls[0], "page": page1.url}
        print(f"[1] 实例 A 已启动并打开: {page1.url}", flush=True)

        # ── 2) 起抓包 (子进程 CLI, 目标树根含本脚本 pid 可覆盖浏览器重启竞态) ──
        stamp = datetime.now().strftime("%H%M%S")
        prefix = f"{args.app}_{stamp}"
        log_path = out_dir / f"{prefix}_capture.log"
        cap_cmd = [
            args.python, str(PROJECT_ROOT / "agent_capturing" / "tools" / "capture" / "capture_controller.py"),
            "--app", args.app, "--output", str(out_dir),
            "--duration", str(args.duration), "--stall-timeout", str(args.stall_timeout),
            "--target-name", "chrome.exe",
        ]
        if not args.no_self_root:
            cap_cmd += ["--target-root", str(os.getpid())]
        with open(log_path, "w", encoding="utf-8") as logf:
            cap_proc = subprocess.Popen(cap_cmd, stdout=logf, stderr=subprocess.STDOUT)
        print(f"[2] 抓包已启动: {' '.join(cap_cmd)}\n    日志: {log_path}", flush=True)

        # ── 3) 等 tshark 就绪 → 逐个打开剩余 URL (中途新进程) ──
        ready = wait_tshark_ready(out_dir, args.app)
        report["steps"]["tshark_ready"] = ready
        if not ready:
            print("[!] 警告: tshark 30s 未产出数据, 继续但可能漏包", flush=True)
        time.sleep(2)
        for i, url in enumerate(urls[1:], start=2):
            page = ctx_a.new_page()
            try:
                page.goto(url, timeout=30000, wait_until="domcontentloaded")
                ok_url = page.url
            except Exception as exc:  # 页面超时/不可达: 记录并继续, 不崩整次抓包
                ok_url = f"<timeout: {type(exc).__name__}>"
                print(f"    [!] tab{i} 导航失败 ({url}): {type(exc).__name__}", flush=True)
            report["steps"][f"tab{i}"] = {"url": url, "page": ok_url}
            print(f"[3] 中途新标签 tab{i}: {ok_url}", flush=True)
            time.sleep(3)

        # ── 4) 可选: 第二个独立实例 B (默认 no-self-root 时 = 同名非目标树) ──
        if args.second_instance_url:
            profile_b = out_dir / f"{prefix}_profile_b"
            profile_b.mkdir(exist_ok=True)
            chrome_b_proc = subprocess.Popen(
                [chrome, f"--user-data-dir={profile_b}", args.second_instance_url],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            report["steps"]["instance_b"] = {"url": args.second_instance_url, "pid": chrome_b_proc.pid}
            print(f"[4] 第二实例 B (独立 profile, 非目标树): {args.second_instance_url}", flush=True)

        # ── 5) 等抓包结束 ──
        print(f"[5] 等待抓包结束 (时长 {args.duration}s / 停滞 {args.stall_timeout}s)...", flush=True)
        cap_proc.wait(timeout=args.duration + 60)
        report["steps"]["capture_exit"] = cap_proc.returncode

        # ── 6) metadata → join (与提示命令同参) → 验证摘要 ──
        meta_path = out_dir / f"{prefix}_metadata.json"
        if not meta_path.exists():
            # capture_controller 用带时间戳前缀, 但 stamp 可能不同 — 取最新 metadata
            metas = sorted(out_dir.glob("*_metadata.json"), key=os.path.getmtime)
            meta_path = metas[-1] if metas else None
        if meta_path is None:
            raise RuntimeError("未找到 metadata, 抓包可能失败 — 见 capture.log")
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        report_stem = meta["file_prefix"]  # 报告用抓包真实前缀 (非脚本时钟前缀)
        report["metadata"] = {k: meta.get(k) for k in (
            "file_prefix", "target_names", "target_pids", "target_roots",
            "proc_ownership", "conn_timeline", "exit_status")}

        main_pcaps = [f for f in meta["files"] if f["name"].startswith(meta["file_prefix"])]
        pcap = main_pcaps[0]["path"] if main_pcaps else None
        if not pcap or not os.path.exists(pcap):
            raise RuntimeError(f"主 pcap 缺失: {pcap}")

        out_json = out_dir / f"{meta['file_prefix']}_flows_labeled.json"
        join_cmd = [
            args.python, "-m", "tools.etljoin", "join", pcap,
            "--timeline", meta["conn_timeline"], "--name", "chrome.exe",
            *[a for p in meta["target_pids"] for a in ("--pid", str(p))],
            "--ownership", meta["proc_ownership"],
        ]
        if args.instance_precise:
            join_cmd.append("--instance-precise")
        join_cmd += ["-o", str(out_json)]
        print(f"[6] join: {' '.join(join_cmd)}", flush=True)
        subprocess.run(join_cmd, check=True, cwd=PROJECT_ROOT / "agent_capturing")

        # ── 验证摘要 ──
        flows = json.loads(out_json.read_text(encoding="utf-8"))
        target_pids = set(meta["target_pids"])
        target_flows = [f for f in flows["flows"] if f["label"] == "target"]
        newproc_flows = [f for f in target_flows
                         if f["pid"] not in target_pids]        # 不在启动快照但被收编
        chrome_flows = [f for f in flows["flows"]
                        if f.get("proc") == "chrome.exe"]

        own_events = []
        if os.path.exists(meta["proc_ownership"]):
            with open(meta["proc_ownership"], encoding="utf-8") as fh:
                own_events = [json.loads(ln) for ln in fh if ln.strip()]
        own_stats = {"roots": next((e.get("roots") for e in own_events
                                    if e.get("ev") == "start"), []),
                     "member_chrome_pids": len({e["pid"] for e in own_events
                                                if e.get("ev") in ("seen", "chg")
                                                and e.get("member")
                                                and (e.get("name") or "").lower() == "chrome.exe"}),
                     "nonmember_chrome_pids": len({e["pid"] for e in own_events
                                                   if e.get("ev") in ("seen", "chg")
                                                   and not e.get("member")
                                                   and (e.get("name") or "").lower() == "chrome.exe"})}

        if args.instance_precise:
            # 实例精度模式: 同名 chrome 中非目标树的应被排除为 background
            bg_chrome = [f for f in chrome_flows if f["label"] == "background"]
            mode_metric = {"bg_chrome_flows": len(bg_chrome)}
            mode_line = (f"  同名 chrome 但=background (实例精度, 非目标树) : "
                         f"{len(bg_chrome)} 条流")
        else:
            # 默认名字语义: 所有 chrome.exe 都应收编为 target
            tg_chrome = [f for f in chrome_flows if f["label"] == "target"]
            mode_metric = {"all_chrome_target": len(tg_chrome),
                           "chrome_flows": len(chrome_flows)}
            mode_line = (f"  同名 chrome 全部收编为 target (名字语义) : "
                         f"{len(tg_chrome)}/{len(chrome_flows)} 条流")

        summary = {
            "bytes_by_label": flows["summary"]["bytes_by_label"],
            "top_processes": flows["summary"]["top_processes"][:5],
            "flows_total": len(flows["flows"]),
            "target_flows": len(target_flows),
            "collected_new_procs": len(newproc_flows),        # 中途新进程收编证据
            "ownership": own_stats,
            "mode": "instance-precise" if args.instance_precise else "name-based",
            **mode_metric,
        }
        report["summary"] = summary
        report["ok"] = True
        print("\n═══ 验证摘要 ═══")
        print(f"  模式: {summary['mode']} | bytes_by_label: {summary['bytes_by_label']}")
        print(f"  流总数 {summary['flows_total']} | target {summary['target_flows']} 条")
        print(f"  中途新进程收编 (pid∉启动快照但=target) : {summary['collected_new_procs']} 条流")
        print(mode_line)
        print(f"  归属时间线: roots={own_stats['roots']} "
              f"成员chrome={own_stats['member_chrome_pids']} 非成员chrome={own_stats['nonmember_chrome_pids']}")
        print(f"  Top进程: {summary['top_processes']}")
        print(f"  report: {out_dir / (report_stem + '_auto_report.json')}")
    finally:
        if cap_proc and cap_proc.poll() is None:
            # 关键: 必须杀整棵进程树 (capture_controller 的 tshark/DNS tshark 是子进程,
            # 只 terminate 父进程会留下孤儿 tshark 继续抓包 — 2026-08-28 实测 8.6MB 噪音)
            subprocess.run(["taskkill", "/PID", str(cap_proc.pid), "/T", "/F"],
                           capture_output=True)
        if not args.keep_browsers:
            if chrome_b_proc:
                subprocess.run(["taskkill", "/PID", str(chrome_b_proc.pid), "/T", "/F"],
                               capture_output=True)
                profile_b = out_dir / f"{prefix}_profile_b"
                shutil.rmtree(profile_b, ignore_errors=True)  # 临时 profile 清理
            if browser_a is not None:
                try:
                    browser_a.close()
                except Exception:
                    pass
        if pw:
            try:
                pw.stop()
            except Exception:
                pass
    report_path = out_dir / (report_stem + "_auto_report.json")
    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\n{'✅ 验证通过' if report['ok'] else '❌ 验证失败'} — {report_path}")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
