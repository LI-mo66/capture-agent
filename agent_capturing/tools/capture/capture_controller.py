#!/usr/bin/env python3
"""
自动化抓包控制器

基于 tshark 实现自动化流量采集：
  - 自动检测活跃网卡
  - 按文件大小自动轮转（ring buffer）
  - 抓包元信息记录
  - 实时进度显示

使用：
  python capture_controller.py --app "腾讯视频" --max-size 100 --count 10
  python capture_controller.py --app "腾讯视频" --duration 300 --count 5
"""

import subprocess
import json
import time
import os
import sys
import argparse
import signal
import threading
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))  # 项目根 (支持直接脚本运行)

from tools.platform_compat import (
    find_tshark,
    get_connections,
    get_default_interface,
    get_interface_ip,
)


# ─── 配置 ───────────────────────────────────────────────────

TSHARK_BIN = find_tshark()
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent  # tools/capture/ → ../../ = 项目根


def format_size(bytes_val: int) -> str:
    """格式化文件大小"""
    for unit in ["B", "KB", "MB", "GB"]:
        if bytes_val < 1024:
            return f"{bytes_val:.1f} {unit}"
        bytes_val /= 1024
    return f"{bytes_val:.1f} TB"


def format_duration(seconds: float) -> str:
    """格式化时长"""
    if seconds < 60:
        return f"{seconds:.0f}s"
    elif seconds < 3600:
        return f"{int(seconds // 60)}m {int(seconds % 60)}s"
    else:
        hours = int(seconds // 3600)
        minutes = int((seconds % 3600) // 60)
        return f"{hours}h {minutes}m"


def _disp_width(s: str) -> int:
    """估算终端显示宽度: CJK 全角字符按 2 列计算 (用于自适应对齐, 防止内容截断)"""
    w = 0
    for ch in s:
        o = ord(ch)
        if (0x1100 <= o <= 0x115F or 0x2E80 <= o <= 0xA4CF or 0xAC00 <= o <= 0xD7A3
                or 0xF900 <= o <= 0xFAFF or 0xFE30 <= o <= 0xFE4F
                or 0xFF00 <= o <= 0xFF60 or 0xFFE0 <= o <= 0xFFE6):
            w += 2
        else:
            w += 1
    return w


def box_print(lines: list[str], title: str = "", pad: int = 2) -> None:
    """自适应宽度框线输出: 宽度按内容显示宽度动态计算, 内容完整展示不被截断

    title 非空时首行作标题, 标题下画分隔线。内容为多行 list, 每行按显示宽度
    右补空格到同宽 (CJK 感知), 长内容自动撑宽而非截断。
    """
    content = ([title] if title else []) + lines
    cw = max(_disp_width(l) for l in content)
    W = cw + pad * 2
    print("┌" + "─" * W + "┐")
    for i, l in enumerate(content):
        print("│" + " " * pad + l + " " * max(0, cw - _disp_width(l)) + " " * pad + "│")
        if i == 0 and title:
            print("├" + "─" * W + "┤")
    print("└" + "─" * W + "┘")


# ─── 进度监控 ───────────────────────────────────────────────

class CaptureMonitor:
    """实时监控抓包进度（只统计当前会话产生的文件）"""

    def __init__(self, output_dir: str, session_start: float,
                 total_size_mb: int | None = None, stall_timeout: int | None = None,
                 stall_min_growth: int = 512 * 1024):
        self.output_dir = Path(output_dir)
        self.session_start = session_start  # epoch 时间戳，用于过滤旧文件
        self.total_size_mb = total_size_mb  # 累计达到后触发停止
        self.stall_timeout = stall_timeout  # 流量连续 N 秒无增长 → 视为停滞
        self.stall_min_growth = stall_min_growth  # 累计增长≥该字节才算活流量(滤掉keepalive心跳)
        self._stop = threading.Event()
        self._threshold_reached = threading.Event()
        self._stalled = threading.Event()
        self._thread = None

    def threshold_reached(self) -> bool:
        """总量阈值是否已达到 (主线程轮询)"""
        return self._threshold_reached.is_set()

    def stalled(self) -> bool:
        """流量是否已停滞 (主线程轮询)"""
        return self._stalled.is_set()

    def _current_files(self) -> list[Path]:
        """获取当前会话产生的 pcap 文件（按修改时间过滤旧文件）"""
        all_pcaps = sorted(
            self.output_dir.glob("*.pcap"),
            key=os.path.getmtime,
        )
        # 只统计本次会话启动之后创建/修改的文件
        return [
            f for f in all_pcaps
            if f.stat().st_mtime >= self.session_start - 1  # -1s 容错
        ]

    def start(self):
        self._thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2)

    def _monitor_loop(self):
        """每秒刷新显示; 达到总量阈值/流量停滞时设置停止事件"""
        last_state = ""
        last_total = 0
        last_growth_ts = time.time()
        while not self._stop.is_set():
            time.sleep(1)
            files = self._current_files()
            total_size = sum(f.stat().st_size for f in files)

            # 总量控制: 累计 >= 阈值 → 触发停止 (tshark -a files:N 不可靠, 改 Python 监控)
            if self.total_size_mb and total_size >= self.total_size_mb * 1024 * 1024:
                self._threshold_reached.set()
                state = f"  已达到总量 {self.total_size_mb}MB, 正在停止..."
                print(f"\r{state}          ", end="", flush=True)
                break

            # 停滞检测: 累计增长 < stall_min_growth 视为无流量, 持续 stall_timeout 秒 → 触发
            # (字节级比较会被 keepalive/心跳流量骗过——腾讯视频播放器每秒发小包)
            if self.stall_timeout:
                if total_size - last_total >= self.stall_min_growth:
                    last_growth_ts = time.time()
                    last_total = total_size
                elif time.time() - last_growth_ts >= self.stall_timeout:
                    self._stalled.set()
                    state = f"  流量 {self.stall_timeout}s 无显著增长, 判定停滞, 停止抓包..."
                    print(f"\r{state}          ", end="", flush=True)
                    break

            state = f"  已生成 {len(files)} 个文件, 累计 {format_size(total_size)}"
            if state != last_state:
                print(f"\r{state}", end="", flush=True)
                last_state = state

        # 最终状态
        files = self._current_files()
        total_size = sum(f.stat().st_size for f in files)
        print(f"\r  完成! 共 {len(files)} 个文件, 累计 {format_size(total_size)}          ")


# ─── 进程监控 ───────────────────────────────────────────────

def take_process_snapshot() -> list[dict]:
    """采集当前进程+端口连接快照 (跨平台: lsof / netstat+tasklist)"""
    connections = get_connections()
    for conn in connections:
        conn.setdefault("ts", time.time())
    return connections


def start_process_monitor(output_path: Path, interval: int = 3,
                          stop_event: threading.Event = None) -> tuple:
    """启动进程监控后台线程, 返回 (thread, snapshots_list)"""
    if stop_event is None:
        stop_event = threading.Event()
    snapshots = []

    def _loop():
        while not stop_event.is_set():
            snap = take_process_snapshot()
            if snap:
                snapshots.append({"ts": time.time(), "connections": snap})
            stop_event.wait(interval)

    t = threading.Thread(target=_loop, daemon=True)
    t.start()
    return t, snapshots, stop_event


# ─── DNS 监控 ────────────────────────────────────────────────

def start_dns_monitor(iface: str, output_path: Path,
                      stop_event: threading.Event = None) -> tuple:
    """
    启动 DNS 监控 (独立 tshark 进程只抓 DNS)
    返回 (process, dns_file_path, stop_event)
    """
    if stop_event is None:
        stop_event = threading.Event()

    dns_path = output_path / "dns_queries.pcap"
    dns_cmd = [
        TSHARK_BIN, "-i", iface,
        "-f", "udp port 53",
        "-w", str(dns_path),
        "-n", "-q",
    ]
    proc = subprocess.Popen(dns_cmd, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    return proc, dns_path, stop_event


def parse_dns_pcap(dns_pcap_path: str) -> list[dict]:
    """从 DNS pcap 中提取域名查询记录"""
    try:
        result = subprocess.run(
            [TSHARK_BIN, "-r", dns_pcap_path,
             "-T", "fields",
             "-e", "frame.time_epoch",
             "-e", "dns.qry.name",
             "-e", "dns.qry.type",
             "-e", "dns.a",
             "-Y", "dns.flags.response == 0",  # 只取查询
             "-n", "-q"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30
        )
        queries = []
        for line in result.stdout.strip().split("\n"):
            parts = line.split("\t")
            if len(parts) >= 2 and parts[1]:
                queries.append({
                    "ts": float(parts[0]) if parts[0] else 0,
                    "domain": parts[1],
                    "type": parts[2] if len(parts) > 2 else "?",
                })
        return queries
    except Exception:
        return []


# ─── 核心抓包 ───────────────────────────────────────────────

def run_capture(
    app_name: str,
    iface: str,
    output_dir: str,
    max_size_mb: int = 100,
    file_count: int = 10,
    total_size_mb: int | None = None,
    stall_timeout: int | None = None,
    capture_filter: str | None = None,
    duration_seconds: int | None = None,
    target_names: list[str] | None = None,
    target_pids: set[int] | None = None,
    timeline_interval: float = 0.02,
) -> dict:
    """
    执行抓包

    Args:
        app_name: 应用名称（用于目录和文件名）
        iface: 网卡名
        output_dir: 输出目录
        max_size_mb: 每个文件最大大小 (MB)
        file_count: 最大文件数（tshark ring buffer）
        total_size_mb: 总流量达到后自动停止 (MB)，None 表示不限
        capture_filter: BPF 过滤表达式
        duration_seconds: 抓包总时长（秒），None 表示不限
        target_names: 目标进程名列表 (如 ["chrome.exe"]) — 启动时解析为 PID 集,
                      存入 metadata 供 etljoin join --pid 使用; 连接时间线同步录制
        target_pids: 显式目标 PID 集 (优先于 target_names)
        timeline_interval: 连接时间线轮询间隔秒 (默认 0.02 = 20ms, 实测最优)

    Returns:
        metadata dict
    """
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    # 如果设置了 total_size_mb，清理同前缀的旧 pcap（避免多 session 堆积导致总量不准）
    if total_size_mb:
        for old in output_path.glob("*.pcap"):
            old.unlink()
        for old in output_path.glob("*.json"):
            old.unlink()

    # 生成文件名前缀（含时间戳）
    # 注意：tshark ring buffer 会自动追加 _00001_YYYYMMDDHHMMSS 序列号
    # 模板中不要用 %04d，tshark 不解析 printf 格式
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_name = app_name.replace(" ", "_").replace("/", "_")
    file_prefix = f"{safe_name}_{timestamp}"
    output_template = str(output_path / f"{file_prefix}.pcap")

    # 构建 tshark 命令
    # -b filesize: 按文件大小轮转 (单位: KB)
    # -b files: 最多保留 N 个文件
    # -a files: 达到 N 个文件后自动停止 (配合 -b filesize 实现总量控制)
    # -w: 输出文件模板

    filesize_kb = max_size_mb * 1000  # tshark 用 1000-based KB

    cmd = [
        TSHARK_BIN,
        "-i", iface,
        "-b", f"filesize:{filesize_kb}",
        "-b", f"files:{file_count}",
        "-w", output_template,
        "-n", "-q",
    ]

    # 总量控制: tshark -a files:N 语义不可靠(实测超抓), 改由 Python 监控累计字节触发停止
    # 文件轮转仍用 -b filesize/files (ring buffer)

    if duration_seconds:
        cmd.extend(["-a", f"duration:{duration_seconds}"])

    if capture_filter:
        cmd.extend(["-f", capture_filter])

    # ── 进程归因支持: 解析目标 PID + 连接时间线路径 ──
    # target_names 在启动时解析 (进程名→PID 只对"当前存活"成立; 抓完后进程退场
    # 就解析不到正确的实例了 — 需要事后解析时用启动前后 PID 差集)
    resolved_pids: set[int] = set(target_pids or [])
    if target_names:
        from tools.etljoin.conn_recorder import resolve_pids
        resolved_pids |= resolve_pids(target_names)
    conn_timeline_path = output_path / f"{file_prefix}_conns_timeline.jsonl"

    metadata = {
        "app_name": app_name,
        "interface": iface,
        "interface_ip": get_interface_ip(iface),
        "start_time": datetime.now().isoformat(),
        "max_size_per_file_mb": max_size_mb,
        "max_file_count": file_count,
        "duration_limit_seconds": duration_seconds,
        "capture_filter": capture_filter,
        "tshark_command": " ".join(cmd),
        "output_dir": str(output_path),
        "file_prefix": file_prefix,
        "target_names": target_names or [],
        "target_pids": sorted(resolved_pids),
        "conn_timeline": str(conn_timeline_path),
        "files": [],
        "total_bytes": 0,
        "exit_status": None,  # None=进行中; 结束时: completed|stalled|interrupted|error
        "error_message": None,
    }

    box_print(
        [
            f"  目标应用:  {app_name}",
            f"  网    卡:  {iface} ({metadata['interface_ip']})",
            f"  输出目录:  {str(output_path)}",
            f"  文件大小:  每个 {max_size_mb}MB, 最多 {file_count} 个文件",
            f"  总    量:  {'达到 '+str(total_size_mb)+'MB 自动停止' if total_size_mb else '不限'}",
            f"  过滤规则:  {capture_filter or '(无)'}",
            f"  ⚠  抓包需要管理员权限(Npcap/管理员运行)",
            f"  ⚠  请在抓包期间使用目标应用产生流量",
            f"  ⚠  按 Ctrl+C 停止抓包",
        ],
        title="自动化抓包工具 v1.0",
    )

    start_time = time.time()

    # 启动进度监控（传入 start_time 用于过滤旧文件; total_size_mb/stall_timeout 用于自动停止）
    monitor = CaptureMonitor(str(output_path), start_time,
                             total_size_mb=total_size_mb, stall_timeout=stall_timeout)
    monitor.start()

    # 启动进程监控
    proc_stop = threading.Event()
    proc_thread, proc_snapshots, _ = start_process_monitor(
        output_path, interval=3, stop_event=proc_stop
    )
    print(f"  📡 进程监控已启动 (每 3s 采集)")

    # 启动 DNS 监控 (独立 tshark 抓 DNS)
    dns_proc, dns_pcap_path, _ = start_dns_monitor(iface, output_path)
    print(f"  📡 DNS 监控已启动 (udp port 53)")

    process = None
    recorder = None
    watcher = None

    try:
        process = subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )

        # ── 抓包(tshark) 与 psutil(时间线/注册表) 并行启动 ──
        # (2026-09-01 要求: 抓包/psutil/ETW 同时启动, 不做先后区分 — psutil 不再等
        # tshark 就绪。停止顺序铁律不受影响: 仍是先停 tshark 后停 recorder, 保证
        # pcap 窗 ⊆ 时间线窗; psutil 提前起只是让时间线窗更宽, 无副作用。)
        if resolved_pids:
            from tools.etljoin.conn_recorder import ConnRecorder, ProcWatcher
            recorder = ConnRecorder(str(conn_timeline_path),
                                    interval=timeline_interval)
            recorder.start()
            watcher = ProcWatcher(str(output_path / f"{file_prefix}_proc_registry.jsonl"),
                                  interval=0.2)
            watcher.start()
            print(f"  📡 连接时间线录制中 (psutil {timeline_interval * 1000:.0f}ms) → {conn_timeline_path.name}")
            print(f"     目标 PID: {sorted(resolved_pids)}")

        # tshark 就绪判定: pcap 文件有数据才算真正开抓 (Npcap 打开接口 1-3s 延迟,
        # 进程启动 ≠ 在抓 — 早于此发流量会漏; 仅告警, 不 gate psutil)
        t_ready = time.time()
        ready = False
        while time.time() - t_ready < 20:
            if any(p.stat().st_size > 0 for p in output_path.glob(f"{file_prefix}*.pcap")):
                ready = True
                break
            time.sleep(0.2)
        if not ready:
            print("  [!] 警告: tshark 20s 未产出数据, 继续但可能漏包")

        # 轮询等待: tshark 自然退出 / 累计达到 total_size_mb / 流量停滞 (stall_timeout)
        while True:
            rc = process.poll()
            if rc is not None:
                break  # tshark 自然退出
            if total_size_mb and monitor.threshold_reached():
                print(f"\n\n  总量已达 {total_size_mb}MB, 停止抓包...")
                break
            if stall_timeout and monitor.stalled():
                print(f"\n\n  流量 {stall_timeout}s 无增长(停滞), 停止抓包...")
                metadata["exit_status"] = "stalled"
                break
            time.sleep(1)

        # 统一终止 tshark (若尚未退出) — 必须先于 recorder 停止
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        metadata["exit_status"] = metadata.get("exit_status") or "completed"

    except KeyboardInterrupt:
        print(f"\n\n  收到中断信号，正在停止抓包...")
        if process:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        metadata["exit_status"] = "interrupted"

    except Exception as e:
        metadata["exit_status"] = "error"
        metadata["error_message"] = str(e)
        print(f"\n  错误: {e}")
        if process:
            process.kill()
            process.wait()

    finally:
        monitor.stop()
        # 停止顺序 (顺序错 = 假性 unattributed): 先 tshark (上面已停) → 再进程
        # 监控 → 再 recorder → 最后 DNS。pcap 窗必须完整落在时间线窗内。
        proc_stop.set()
        proc_thread.join(timeout=2)
        if recorder:
            try:
                summary = recorder.stop()
                metadata["conn_timeline_events"] = summary.get("events", 0)
                print(f"  📡 时间线已停止 ({summary.get('events', 0)} 事件)")
            except Exception as exc:
                print(f"  [!] 时间线停止异常: {exc}")
        if watcher:
            try:
                wsummary = watcher.stop()
                metadata["proc_registry_events"] = wsummary.get("events", 0)
                print(f"  📡 PID 注册表已停止 ({wsummary.get('events', 0)} 事件, "
                      f"{wsummary.get('pmissed', 0)} 极短进程漏记)")
            except Exception as exc:
                print(f"  [!] PID 注册表停止异常: {exc}")
        # 停止 DNS 监控
        if dns_proc:
            dns_proc.terminate()
            try:
                dns_proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                dns_proc.kill()

    elapsed = time.time() - start_time
    metadata["elapsed_seconds"] = round(elapsed, 1)

    # 收集输出文件信息（只收集本次会话产生的文件）
    output_files = sorted(
        [f for f in output_path.glob("*.pcap")
         if f.stat().st_mtime >= start_time - 1],
        key=os.path.getmtime,
    )
    for f in output_files:
        size = f.stat().st_size
        metadata["files"].append({
            "name": f.name,
            "path": str(f),
            "size_bytes": size,
            "size_human": format_size(size),
            "mtime": datetime.fromtimestamp(f.stat().st_mtime).isoformat(),
        })
        metadata["total_bytes"] += size

    # 解析 DNS 查询
    dns_queries = []
    if dns_pcap_path.exists():
        dns_queries = parse_dns_pcap(str(dns_pcap_path))
        print(f"  📡 DNS 查询: {len(dns_queries)} 条")

    # 汇总进程信息
    unique_procs = set()
    for snap in proc_snapshots:
        for c in snap.get("connections", []):
            unique_procs.add(c.get("process", ""))
    print(f"  📡 进程快照: {len(proc_snapshots)} 次, {len(unique_procs)} 个进程")

    # 保存元信息（包含多源数据）
    metadata["process_snapshots_count"] = len(proc_snapshots)
    metadata["processes_seen"] = sorted(unique_procs)
    metadata["dns_queries_count"] = len(dns_queries)
    metadata["dns_pcap"] = str(dns_pcap_path) if dns_pcap_path.exists() else None

    meta_path = output_path / f"{file_prefix}_metadata.json"
    with open(meta_path, "w", encoding="utf-8") as f:
        json.dump(metadata, f, ensure_ascii=False, indent=2)

    # 保存进程快照
    proc_path = output_path / f"{file_prefix}_processes.json"
    with open(proc_path, "w", encoding="utf-8") as f:
        json.dump(proc_snapshots[-100:], f, ensure_ascii=False, indent=2)  # 最近100条

    # 保存 DNS 查询
    dns_path_json = output_path / f"{file_prefix}_dns.json"
    with open(dns_path_json, "w", encoding="utf-8") as f:
        json.dump(dns_queries, f, ensure_ascii=False, indent=2)

    # 打印总结
    box_print(
        [
            f"  状    态:  {metadata['exit_status']}",
            f"  持    续:  {format_duration(elapsed)}",
            f"  抓包文件:  {len(output_files)} 个, {format_size(metadata['total_bytes'])}",
            f"  进程快照:  {len(proc_snapshots)} 次, {len(unique_procs)} 个进程",
            f"  DNS 查询:  {len(dns_queries)} 条",
            f"  元 信 息:  {meta_path}",
        ],
        title="抓包结果总结",
    )
    if resolved_pids:
        # hint 用主抓包文件 (按 file_prefix 过滤, 排除 dns_queries.pcap 等副产物)
        main_pcaps = [f for f in output_files if f.name.startswith(file_prefix)]
        hint_pcap = main_pcaps[0] if main_pcaps else "<pcap>"
        pid_args = " ".join(f"--pid {p}" for p in resolved_pids)
        print(f"""
  ⏭  下一步 — 进程归因 (只取 target 流做规则):
  python -m tools.etljoin join "{hint_pcap}" \\
      --timeline "{conn_timeline_path}" {pid_args} \\
      -o "{output_path / (file_prefix + '_flows_labeled.json')}"
  注意: 若 tshark 被 terminate 截断尾包 (tshark 报 cut short), 先用 editcap 修复:
  editcap "{hint_pcap}" "{output_path / (file_prefix + '_fixed.pcap')}"
""")

    return metadata


# ─── 批量抓包（多次独立会话）─────────────────────────────────

def run_multi_session(
    app_name: str,
    iface: str,
    output_dir: str,
    sessions: int = 10,
    max_size_mb: int = 100,
    capture_filter: str | None = None,
    pause_between: int = 5,
) -> list[dict]:
    """
    执行多次独立抓包会话

    每次会话启动一个新 tshark 进程，抓满目标大小后自动停止。
    会话之间有 pause_between 秒间隔，方便切换操作场景。
    """
    results = []
    session_dir = Path(output_dir) / "sessions"
    session_dir.mkdir(parents=True, exist_ok=True)

    for i in range(1, sessions + 1):
        print(f"\n{'='*60}")
        print(f"  会话 {i}/{sessions}")
        print(f"{'='*60}")

        s_dir = session_dir / f"session_{i:02d}"
        s_dir.mkdir(parents=True, exist_ok=True)

        # 每个会话：抓满 max_size_mb 后自动停止
        # file_count=2 防止旋转时旧文件被覆盖（tshark 在创建新文件前需要保留旧文件）
        result = run_capture(
            app_name=f"{app_name}_session{i:02d}",
            iface=iface,
            output_dir=str(s_dir),
            max_size_mb=max_size_mb,
            file_count=2,
            capture_filter=capture_filter,
            duration_seconds=None,
        )

        # 如果用户中断了当前会话，不再继续后面的会话
        if result["exit_status"] == "interrupted":
            results.append(result)
            print(f"\n  用户中断，停止后续会话")
            break

        results.append(result)

        if i < sessions:
            print(f"\n  ⏸  下一个会话将在 {pause_between}s 后开始...")
            print(f"  💡 可以切换应用操作场景（如从'浏览首页'切换到'搜索'）")
            try:
                for remaining in range(pause_between, 0, -1):
                    print(f"\r  倒计时: {remaining}s ", end="", flush=True)
                    time.sleep(1)
                print(f"\r  开始会话 {i+1}...{' '*20}")
            except KeyboardInterrupt:
                print(f"\n\n  用户中断批量抓包")
                break

    # 汇总
    total_bytes = sum(r["total_bytes"] for r in results)
    total_files = sum(len(r["files"]) for r in results)
    print(f"""
┌──────────────────────────────────────────────────────────────┐
│                    批量抓包汇总                                │
├──────────────────────────────────────────────────────────────┤
│  完成会话:  {len(results)}/{sessions:<50} │
│  总文件数:  {total_files:<50} │
│  总 大 小:  {format_size(total_bytes):<50s} │
└──────────────────────────────────────────────────────────────┘
""")

    # 保存汇总元信息
    summary_path = session_dir / "batch_summary.json"
    with open(summary_path, "w", encoding="utf-8") as f:
        json.dump({
            "app_name": app_name,
            "total_sessions": sessions,
            "completed_sessions": len(results),
            "total_files": total_files,
            "total_bytes": total_bytes,
            "total_size_human": format_size(total_bytes),
            "sessions": results,
        }, f, ensure_ascii=False, indent=2)

    return results


# ─── CLI 入口 ────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="自动化抓包工具 - 基于 tshark 的流量采集控制器",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  # 单次抓包：10 个文件，每个 100MB
  python capture_controller.py --app "腾讯视频" --max-size 100 --count 10

  # 多次独立会话：10 次会话，每次抓 100MB
  python capture_controller.py --app "腾讯视频" --max-size 100 --sessions 10

  # 按时间抓包：抓 5 分钟
  python capture_controller.py --app "腾讯视频" --duration 300 --count 1

  # 指定网卡和过滤规则
  python capture_controller.py --app "QQ" --iface en1 --filter "tcp port 80 or tcp port 443"
        """
    )

    parser.add_argument("--app", required=True, help="目标应用名称")
    parser.add_argument("--channel", "-c", default=None, help="频道/场景名 (默认无，自动编入路径)")
    parser.add_argument("--iface", default=None, help="网卡名 (默认自动检测)")
    parser.add_argument("--output", "-o", default=None, help="输出目录 (默认 pcaps/<app>/<date>/<channel>)")
    parser.add_argument("--max-size", type=int, default=100, help="每个文件最大大小 MB (默认 100)")
    parser.add_argument("--count", type=int, default=10, help="文件数量 (默认 10)")
    parser.add_argument("--sessions", type=int, default=None, help="独立会话数 (每次会话抓一个文件)")
    parser.add_argument("--duration", type=int, default=None, help="抓包总时长 秒 (默认不限)")
    parser.add_argument("--total-size", type=int, default=None, help="总流量达到后自动停止 MB")
    parser.add_argument("--stall-timeout", type=int, default=None,
                        help="流量连续 N 秒无增长视为停滞并自动停止 (如视频播完)")
    parser.add_argument("--filter", "-f", default=None, help="BPF 过滤器表达式")
    parser.add_argument("--pause", type=int, default=10, help="多会话时每次间隔秒数 (默认 10)")
    parser.add_argument("--target-name", action="append", default=None,
                        help="目标进程名 (可多次, 如 --target-name chrome.exe) — 启动时解析为 "
                             "PID 并同步录制连接时间线, 供事后 etljoin 归因; 浏览器需先启动")
    parser.add_argument("--target-pid", type=int, action="append", default=None,
                        help="目标 PID 直传 (可多次) — 优先于 --target-name; 推荐用启动前后 "
                             "PID 差集获得, 避免同名进程 (如用户自己开的 chrome) 混入 target")
    parser.add_argument("--timeline-interval", type=float, default=0.02,
                        help="连接时间线轮询间隔秒 (默认 0.02=20ms; 低配机可退 0.5)")

    args = parser.parse_args()

    # 自动检测网卡
    iface = args.iface or get_default_interface()
    if not iface:
        print("❌ 未找到可用网卡，请用 --iface 指定")
        sys.exit(1)

    # 输出目录: pcaps/<app>/<date>/<channel>/
    today = datetime.now().strftime("%Y%m%d")
    safe_app = args.app.replace(" ", "_").replace("/", "_")
    if args.output:
        output_dir = args.output
    elif args.channel:
        safe_ch = args.channel.replace(" ", "_").replace("/", "_")
        output_dir = str(PROJECT_ROOT / "pcaps" / safe_app / today / safe_ch)
    else:
        output_dir = str(PROJECT_ROOT / "pcaps" / safe_app / today)

    # 多会话模式
    if args.sessions:
        run_multi_session(
            app_name=args.app,
            iface=iface,
            output_dir=output_dir,
            sessions=args.sessions,
            max_size_mb=args.max_size,
            capture_filter=args.filter,
            pause_between=args.pause,
        )
    else:
        # 单次抓包模式
        run_capture(
            app_name=args.app,
            iface=iface,
            output_dir=output_dir,
            max_size_mb=args.max_size,
            file_count=args.count,
            total_size_mb=args.total_size,
            stall_timeout=args.stall_timeout,
            capture_filter=args.filter,
            duration_seconds=args.duration,
            target_names=args.target_name,
            target_pids=set(args.target_pid) if args.target_pid else None,
            timeline_interval=args.timeline_interval,
        )


if __name__ == "__main__":
    main()
