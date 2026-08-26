#!/usr/bin/env python3
"""
进程监控器 —— 关联网络流量到具体进程

作用:
  1. 抓包期间周期性采集进程+端口信息
  2. 生成 进程→端口→流量 映射
  3. 帮助后续分析区分目标应用流量 vs 背景噪音

用法:
  python process_monitor.py --duration 60 --interval 5 --output proc_snapshots.json
"""

import argparse
import json
import sys
import time
from collections import defaultdict
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))  # 项目根 (支持直接脚本运行)

from tools.platform_compat import get_chrome_tabs, get_connections, get_network_stats


def get_process_ports() -> list[dict]:
    """获取当前所有进程的网络连接 (跨平台: lsof / netstat+tasklist)"""
    return get_connections()


def get_chrome_tabs_list() -> list[dict]:
    """获取 Chrome 打开的标签页 (macOS AppleScript; Windows 由 chrome_driver 服务替代)"""
    return get_chrome_tabs()


def take_snapshot() -> dict:
    """采集当前时刻的系统快照"""
    return {
        "timestamp": datetime.now().isoformat(),
        "unix_ts": time.time(),
        "connections": get_process_ports(),
        "chrome_tabs": get_chrome_tabs_list(),
    }


def monitor(duration_sec: int = 60, interval_sec: int = 5,
            output_path: str = None) -> list[dict]:
    """
    持续监控进程+端口状态

    Args:
        duration_sec: 监控总时长(秒)
        interval_sec: 采集间隔(秒)
        output_path: 输出 JSON 文件路径

    Returns:
        快照列表
    """
    snapshots = []
    start = time.time()

    print(f"🔍 进程监控启动 (每 {interval_sec}s 采集一次, 持续 {duration_sec}s)")

    while time.time() - start < duration_sec:
        snap = take_snapshot()
        snapshots.append(snap)

        # 简要显示
        conns = snap["connections"]
        chrome_tabs = snap.get("chrome_tabs", [])
        unique_procs = len(set(c["process"] for c in conns if "process" in c))

        elapsed = int(time.time() - start)
        print(f"\r  [{elapsed}s/{duration_sec}s] {len(conns)} 个连接, "
              f"{unique_procs} 个进程, {len(chrome_tabs)} 个Chrome标签",
              end="", flush=True)

        time.sleep(interval_sec)

    print()  # 换行

    # 汇总分析
    summary = analyze_snapshots(snapshots)
    print(f"\n📊 监控汇总:")
    print(f"  快照数: {len(snapshots)}")
    print(f"  发现进程: {len(summary['processes'])}")
    print(f"  监听端口: {len(summary['ports'])}")
    for proc, info in sorted(summary["processes"].items(),
                             key=lambda x: -len(x[1]["ports"]))[:10]:
        pids_str = ",".join(str(p) for p in list(info["pid"])[:3])
        ports_str = ",".join(str(p) for p in list(info["ports"])[:5])
        print(f"  {proc:<20s} PID:{pids_str:<12s} 端口:{ports_str}")

    if output_path:
        output = {
            "snapshots": snapshots,
            "summary": summary,
            "monitor_config": {
                "duration_sec": duration_sec,
                "interval_sec": interval_sec,
            },
        }
        Path(output_path).write_text(json.dumps(output, ensure_ascii=False, indent=2))
        print(f"\n✅ 保存到: {output_path}")

    return snapshots


def analyze_snapshots(snapshots: list[dict]) -> dict:
    """汇总分析监控快照"""
    processes = defaultdict(lambda: {"pid": set(), "ports": set(), "first_seen": None})
    ports = defaultdict(lambda: {"processes": set(), "count": 0})

    for snap in snapshots:
        for conn in snap.get("connections", []):
            proc = conn.get("process", "unknown")
            pid = conn.get("pid", 0)
            local = conn.get("local", "")

            # 提取端口
            port = None
            if ":" in local:
                try:
                    port = int(local.split(":")[-1])
                except ValueError:
                    pass

            processes[proc]["pid"].add(pid)
            if port:
                processes[proc]["ports"].add(port)
                ports[port]["processes"].add(proc)
                ports[port]["count"] += 1
            if processes[proc]["first_seen"] is None:
                processes[proc]["first_seen"] = snap.get("timestamp", "")

    # 转换为可序列化的格式
    return {
        "processes": {
            proc: {
                "pid": list(info["pid"]),
                "ports": sorted(list(info["ports"])),
                "first_seen": info["first_seen"],
            }
            for proc, info in processes.items()
        },
        "ports": {
            port: {
                "processes": list(info["processes"]),
                "count": info["count"],
            }
            for port, info in sorted(ports.items())
        },
    }


# ─── 与抓包 Agent 集成的轻量版本 ────────────────────────────

class ProcessMonitor:
    """轻量级进程监控器,与 CaptureAgent 协作用"""

    def __init__(self):
        self._baseline = None  # 基线快照 (抓包开始前)

    def take_baseline(self):
        """在抓包前拍基线快照"""
        self._baseline = take_snapshot()
        return self._baseline

    def get_new_connections(self) -> list[dict]:
        """获取新增的网络连接 (相对基线)"""
        current = take_snapshot()
        if not self._baseline:
            return current["connections"]

        baseline_addrs = set()
        for c in self._baseline["connections"]:
            baseline_addrs.add((c.get("process", ""), c.get("local", "")))

        new = []
        for c in current["connections"]:
            key = (c.get("process", ""), c.get("local", ""))
            if key not in baseline_addrs:
                new.append(c)
        return new

    def find_target_ports(self, process_pattern: str) -> list[int]:
        """查找目标进程使用的端口"""
        current = take_snapshot()
        ports = set()
        for c in current["connections"]:
            if process_pattern.lower() in c.get("process", "").lower():
                local = c.get("local", "")
                if ":" in local:
                    try:
                        ports.add(int(local.split(":")[-1]))
                    except ValueError:
                        pass
        return sorted(ports)


# ─── CLI ─────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="进程监控器")
    parser.add_argument("--duration", "-d", type=int, default=30,
                        help="监控时长 秒 (默认 30)")
    parser.add_argument("--interval", "-i", type=int, default=5,
                        help="采集间隔 秒 (默认 5)")
    parser.add_argument("--output", "-o", default="process_snapshot.json")
    parser.add_argument("--find-ports", default=None,
                        help="查找指定进程的端口 (如 'Chrome')")

    args = parser.parse_args()

    if args.find_ports:
        pm = ProcessMonitor()
        ports = pm.find_target_ports(args.find_ports)
        print(f"进程 '{args.find_ports}' 使用的端口: {ports}")
    else:
        monitor(args.duration, args.interval, args.output)


if __name__ == "__main__":
    main()
