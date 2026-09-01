#!/usr/bin/env python3
"""连接时间线录制器 — psutil.net_connections() 连续轮询 → conns_timeline.jsonl

与 tshark pcap 并行运行, 事后由 join_flows.py 按 canonical 五元组+时间窗关联,
给 pcap 里的每条流打 PID 标签 (进程级抓包归因)。

事件模型 (不做每轮全量快照, 只落状态转移 — 文件小且可重建覆盖区间):
  {"ev":"open",  ...}  首次观测到该 (五元组, pid) — 覆盖区间起点
  {"ev":"close", ...}  该 (五元组, pid) 从连接表消失, 或录制停止 (区间终点)
  {"ev":"chg",   ...}  同键 status 变化 (如 ESTABLISHED → CLOSE_WAIT)
  {"ev":"poll",  ts, n, n_anon}  心跳: 本轮见 n 条可关联连接 (n_anon=无远端被跳过)
  {"ev":"err",   msg}  单轮查询失败 (权限等) — 如实上报, 不静默

公共字段: ts(epoch 秒) proto lip lport rip rport pid status proc

用法 (库):
    from tools.etljoin.conn_recorder import ConnRecorder, resolve_pids
    rec = ConnRecorder(out_path, interval=0.5)
    rec.start()
    ...  # 目标应用运行 (期间 tshark 并行抓包)
    rec.stop()

用法 (CLI):
    python -m tools.etljoin record --out <dir>/conns_timeline.jsonl [--interval 0.5] [--duration 60]

已知边界 (如实记录, 不猜测):
  - 轮询间隙内建立并消亡的短连接完全不可见 (interval < 1s 时窗口很小但非零)
    → join 时如实标 unattributed
  - 无远端地址的 UDP 行 (未 connect 的 sendto 型, 含部分 QUIC) 无法按五元组关联, 跳过
    (计入心跳的 n_anon, 让漏网程度可量化)
  - 录制停止时发出的 close 只表示"覆盖区间结束", 不代表连接真的断开
"""

import json
import socket
import sys
import threading
import time
from pathlib import Path

import psutil

# Windows GBK 控制台兼容 (与 platform_compat / video_timer 同策略)
if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")


def resolve_pids(names: list[str]) -> set[int]:
    """进程名列表 → 当前 PID 集合 (大小写不敏感; join 时判定 target 标签用)"""
    wanted = {n.lower() for n in names}
    pids: set[int] = set()
    for proc in psutil.process_iter(["pid", "name"]):
        try:
            if (proc.info.get("name") or "").lower() in wanted:
                pids.add(proc.info["pid"])
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return pids


class ProcWatcher:
    """后台线程轮询进程表, PID 生命周期事件落 proc_registry.jsonl

    解决两个二期缺口:
      1. 中途出生的子进程 (Chrome 新 renderer / native helper / 游戏子进程)
         不在启动时静态 target 集 → 注册表让 join 能按 (pid, name, 时间窗) 门控
      2. PID 复用同名进程 → join 校验名字一致性, 不符降级 background

    事件模型:
      {"ev":"pstart","ts":<epoch>,"pid":<int>,"name":"chrome.exe","ppid":<int>}
      {"ev":"pend",  "ts":<epoch>,"pid":<int>,"name":"chrome.exe"}
      {"ev":"pstop", ...}  收尾标记
    极短进程 (< 扫描间隔) 不可见 — 与连接轮询同一盲区口径, 如实计数 pmiss。
    """

    def __init__(self, out_path: str, interval: float = 0.2):
        self.out_path = Path(out_path)
        self.interval = interval
        self._stop_evt = threading.Event()
        self._thread = None
        self._fh = None
        self._live = {}              # pid → name
        self._events_written = 0
        self._missed = 0             # 出现即消失 (两次扫描间生灭), 无法归因名字

    def start(self):
        if self._thread is not None:
            raise RuntimeError("ProcWatcher 已在运行")
        self.out_path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = self.out_path.open("w", encoding="utf-8")
        self._thread = threading.Thread(target=self._loop, name="proc-watcher", daemon=True)
        self._thread.start()

    def stop(self) -> dict:
        if self._thread is None:
            raise RuntimeError("ProcWatcher 未运行")
        self._stop_evt.set()
        self._thread.join(timeout=10)
        t_stop = time.time()
        with self._fh:
            for pid, name in self._live.items():
                self._fh.write(json.dumps(
                    {"ev": "pend", "ts": t_stop, "pid": pid, "name": name},
                    ensure_ascii=False) + "\n")
                self._events_written += 1
            summary = {"ev": "pstop", "ts": t_stop,
                       "events": self._events_written, "pmissed": self._missed}
            self._fh.write(json.dumps(summary, ensure_ascii=False) + "\n")
        self._fh = None
        self._thread = None
        return summary

    def _loop(self) -> None:
        deadline = time.monotonic()
        while not self._stop_evt.is_set():
            now = time.time()
            seen = {}
            for proc in psutil.process_iter(["pid", "name", "ppid"]):
                try:
                    info = proc.info
                    if info["pid"] is None:
                        continue
                    seen[info["pid"]] = (info.get("name") or "",
                                         info.get("ppid") or 0)
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
            lines = []
            for pid, (name, ppid) in seen.items():
                if pid not in self._live:
                    lines.append({"ev": "pstart", "ts": now, "pid": pid,
                                  "name": name, "ppid": ppid})
            for pid, old_name in self._live.items():
                if pid not in seen:
                    lines.append({"ev": "pend", "ts": now, "pid": pid,
                                  "name": old_name})
                elif seen[pid][0] != old_name and old_name:
                    # 同 PID 名字变了 = 复用; 记一死一生, 不静默
                    lines.append({"ev": "pend", "ts": now, "pid": pid,
                                  "name": old_name})
                    lines.append({"ev": "pstart", "ts": now, "pid": pid,
                                  "name": seen[pid][0],
                                  "ppid": seen[pid][1]})
                elif not old_name and seen[pid][0]:
                    # 首扫时名字没拿到, 后续补上
                    lines.append({"ev": "pstart", "ts": now, "pid": pid,
                                  "name": seen[pid][0],
                                  "ppid": seen[pid][1]})
            if lines:
                for rec in lines:
                    self._fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
                    self._events_written += 1
                self._fh.flush()
            self._live = {pid: nm for pid, (nm, _) in seen.items()}
            deadline += self.interval
            sleep_for = deadline - time.monotonic()
            if sleep_for > 0:
                self._stop_evt.wait(sleep_for)
            else:
                deadline = time.monotonic()


def _proto_name(sock_type: int) -> str:
    if sock_type == socket.SOCK_STREAM:
        return "TCP"
    if sock_type == socket.SOCK_DGRAM:
        return "UDP"
    return "?"


class ConnRecorder:
    """后台线程轮询系统连接表, 状态转移事件落 JSONL"""

    def __init__(self, out_path: str, interval: float = 0.02, name_lookup: bool = True):
        self.out_path = Path(out_path)
        self.interval = interval
        self.name_lookup = name_lookup
        self._stop_evt = threading.Event()
        self._thread = None
        self._fh = None
        self._lock = threading.Lock()       # 保护 _live / _events_written / _fh
        self._live = {}                      # key → 最后一次记录的字段
        self._proc_names = {}                # pid → 进程名缓存
        self._events_written = 0
        self._t_start = 0.0
        self._last_poll_ts = 0.0             # poll 心跳节流 (20ms 轮询下防文件膨胀)
        self._last_poll_state = None         # (n, n_anon) 变化检测

    # ── 生命周期 ────────────────────────────────────────────

    def start(self):
        if self._thread is not None:
            raise RuntimeError("ConnRecorder 已在运行")
        self.out_path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = self.out_path.open("w", encoding="utf-8")
        self._t_start = time.time()
        self._emit({"ev": "start", "ts": self._t_start, "interval": self.interval,
                    "psutil": psutil.__version__})
        self._thread = threading.Thread(target=self._loop, name="conn-recorder", daemon=True)
        self._thread.start()

    def stop(self) -> dict:
        """停止录制并收尾; 返回统计摘要"""
        if self._thread is None:
            raise RuntimeError("ConnRecorder 未运行")
        self._stop_evt.set()
        self._thread.join(timeout=10)
        t_stop = time.time()
        # 收尾: 所有仍存活的键发 close (语义=覆盖区间结束)
        with self._lock:
            for fields in self._live.values():
                self._emit({"ev": "close", "ts": t_stop, **fields})
            self._live.clear()
        summary = {"ev": "stop", "ts": t_stop,
                   "duration": round(t_stop - self._t_start, 3),
                   "events": self._events_written}
        self._emit(summary)
        self._fh.close()
        self._fh = None
        self._thread = None
        return summary

    # ── 查询 (selftest 用) ──────────────────────────────────

    def snapshot(self) -> dict:
        """当前观测到的存活 (五元组, pid) → 字段 副本"""
        with self._lock:
            return dict(self._live)

    # ── 内部 ────────────────────────────────────────────────

    def _proc_name(self, pid: int) -> str:
        if pid not in self._proc_names:
            try:
                self._proc_names[pid] = psutil.Process(pid).name()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                self._proc_names[pid] = ""
        return self._proc_names[pid]

    def _emit(self, rec: dict) -> None:
        self._fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        self._events_written += 1

    def _loop(self) -> None:
        deadline = time.monotonic()
        while not self._stop_evt.is_set():
            now = time.time()
            try:
                conns = psutil.net_connections(kind="inet")
                err = None
            except Exception as exc:  # 权限/驱动异常: 单轮失败不影响后续轮
                conns, err = [], f"{type(exc).__name__}: {exc}"
            if err:
                with self._lock:
                    self._emit({"ev": "err", "ts": now, "msg": err})

            seen = {}
            n_anon = 0
            for conn in conns:
                if not conn.laddr or not conn.raddr:
                    n_anon += 1  # 监听 socket / 未 connect 的 UDP: 无法关联, 但量化漏网
                    continue
                proto = _proto_name(conn.type)
                if proto == "?":
                    continue
                pid = conn.pid or 0
                fields = {
                    "proto": proto,
                    "lip": conn.laddr.ip, "lport": conn.laddr.port,
                    "rip": conn.raddr.ip, "rport": conn.raddr.port,
                    "pid": pid, "status": conn.status or "",
                }
                key = (proto, fields["lip"], fields["lport"],
                       fields["rip"], fields["rport"], pid)
                seen[key] = fields

            with self._lock:
                # 新出现 → open
                for key, fields in seen.items():
                    prev = self._live.get(key)
                    if prev is None:
                        rec = {"ev": "open", "ts": now, **fields}
                        if self.name_lookup and fields["pid"]:
                            proc = self._proc_name(fields["pid"])
                            if proc:
                                rec["proc"] = proc
                        self._emit(rec)
                    elif prev["status"] != fields["status"]:
                        self._emit({"ev": "chg", "ts": now, **fields})
                # 消失 → close
                for key, fields in self._live.items():
                    if key not in seen:
                        self._emit({"ev": "close", "ts": now, **fields})
                self._live = seen
                self._fh.flush()
                # poll 心跳节流: 距上次心跳 ≥2s, 或 (n, n_anon) 有变化才落
                # (20ms 高频轮询下若每轮都落, jsonl 体积 ×8~22 膨胀 — 4 平台实测)
                state = (len(seen), n_anon)
                if (now - self._last_poll_ts >= 2.0
                        or state != self._last_poll_state):
                    self._emit({"ev": "poll", "ts": now, "n": len(seen),
                                "n_anon": n_anon})
                    self._last_poll_ts = now
                    self._last_poll_state = state

            deadline += self.interval
            sleep_for = deadline - time.monotonic()
            if sleep_for > 0:
                self._stop_evt.wait(sleep_for)
            else:
                deadline = time.monotonic()  # 轮询超时: 重新对齐节拍, 不累积漂移
