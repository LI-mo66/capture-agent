#!/usr/bin/env python3
"""ETW 窄会话包装 — netsh trace 起/停 + ETL 落盘 (二期 M1)

设计 (M0 spike 实测钉死):
  - provider: Microsoft-Windows-Kernel-Network, keyword 只有 IPV4/IPV6 两档,
    无法在采集侧收窄到 connect — 全量录, 解析侧过滤 (etw_parse)
  - netsh trace 起停均需管理员: 非管理员时弹 UAC 提权 helper (用户点一次)
  - 体量 (M0 实测): 空闲系统 76 ev/s ≈ 3.7MB/30s; 视频会话预估 <1MB/min
  - 停止后 netsh 还会写 .cab 与校验文件, ETL 释放有延迟 — helper 内等句柄

时间戳契约 (etw_parse 消费):
  tracerpt XML 只有 SystemTime (ISO 本地时区, spike 实测偏移不可靠)。
  join 侧对齐用宽松窗 + 同流双源事件 (TCP connect 在 psutil/ETW 都可见)
  自标定常数偏移 (etw_parse 输出 ts 保留 SystemTime 解析值 + 原始串)。

用法 (库):
    from tools.etljoin.etw_session import EtwSession
    s = EtwSession("pcaps/x/etw.etl")
    s.start()          # 非管理员时弹 UAC (用户点一次)
    ...                # 抓包 + 流量
    s.stop()           # 阻塞直到 ETL 落盘完成
    s.parse("pcaps/x/etw_events.jsonl")   # 顺手解析

CLI:
    python tools/etljoin/etw_session.py record --out x.etl --duration 30
"""

import argparse
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

HELPER_PS_TEMPLATE = r"""
$ErrorActionPreference = 'Stop'
# 参数经 Base64 UTF-8 传输, 免疫控制台代码页 — 中文路径不再被 PS 5.1 按 GBK 读歪
$etl      = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($args[0]))
$flagFile = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($args[1]))
$mode     = $args[2]
$maxSize  = $args[3]
if ($mode -eq 'start') {
    $p = Split-Path -Parent $etl
    if (-not (Test-Path $p)) { New-Item -ItemType Directory -Path $p | Out-Null }
    netsh trace start capture=no provider=Microsoft-Windows-Kernel-Network `
        tracefile="$etl" maxSize=$maxSize filemode=single | Out-Null
    'STARTED' | Set-Content -Path $flagFile
} elseif ($mode -eq 'stop') {
    netsh trace stop | Out-Null
    $deadline = (Get-Date).AddSeconds(20)
    while ((Get-Date) -lt $deadline) {
        try { [IO.File]::OpenWrite($etl).Close(); break } catch { Start-Sleep -m 500 }
    }
    'STOPPED' | Set-Content -Path $flagFile
}
"""


def is_admin() -> bool:
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _wait_flag(flag: Path, timeout: float, what: str) -> None:
    t0 = time.time()
    while time.time() - t0 < timeout:
        if flag.exists():
            return
        time.sleep(0.5)
    raise TimeoutError(f"ETW {what} 等待超时 {timeout}s "
                       f"(UAC 未确认或 netsh 失败; flag={flag})")


class EtwSession:
    """netsh trace 起停包装; 非管理员自动弹 UAC 提权 helper

    ETL 全程在 ASCII 安全的暂存目录 (%%TEMP%%\\etw_work) 工作 — netsh/PS 侧只见
    ASCII 路径, 彻底规避"中文路径被 PS 5.1 按 GBK 读成乱码→脚本静默失败"的坑
    (2026-08-31 腾讯轮四次 UAC 折腾的根因)。stop() 后把 ETL 移到用户指定路径。
    """

    def __init__(self, etl_path: str, max_size_mb: int = 256):
        self.etl_path = Path(etl_path)
        self.max_size_mb = max_size_mb
        self._work = Path(tempfile.gettempdir()) / "etw_work"
        self._work.mkdir(parents=True, exist_ok=True)
        self._work_etl = self._work / f"session_{os.getpid()}_{int(time.time())}.etl"
        self._flag = self._work / (self._work_etl.name + ".flag")

    @staticmethod
    def _b64(s: str) -> str:
        import base64
        return base64.b64encode(s.encode("utf-8")).decode("ascii")

    def _run_helper(self, mode: str, timeout: float) -> None:
        with tempfile.NamedTemporaryFile(
                "w", suffix=".ps1", delete=False, encoding="utf-8-sig") as fh:
            fh.write(HELPER_PS_TEMPLATE)
            helper = fh.name
        self._flag.unlink(missing_ok=True)
        try:
            args_b64 = [self._b64(str(self._work_etl)), self._b64(str(self._flag)),
                        mode, str(self.max_size_mb)]
            if is_admin():
                subprocess.run(
                    ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
                     "-File", helper] + args_b64,
                    capture_output=True, timeout=timeout)
            else:
                ps_args = ",".join(f"'{a}'" for a in args_b64)
                subprocess.run(
                    ["powershell", "-NoProfile", "-Command",
                     "Start-Process powershell -Verb RunAs -ArgumentList "
                     f"'-NoProfile','-ExecutionPolicy','Bypass','-File','{helper}',"
                     f"{ps_args}"],
                    capture_output=True, timeout=30)
            _wait_flag(self._flag, timeout, mode)
        finally:
            os.unlink(helper)

    def start(self, timeout: float = 120) -> None:
        self.etl_path.unlink(missing_ok=True)
        self._work_etl.unlink(missing_ok=True)
        self._flag.unlink(missing_ok=True)
        self._run_helper("start", timeout)

    def stop(self, timeout: float = 120) -> Path:
        self._run_helper("stop", timeout)
        if not self._work_etl.exists():
            raise FileNotFoundError(f"ETW stop 后 ETL 不存在: {self._work_etl}")
        # 移回用户路径 (Python 侧处理中文路径, 无编码问题)
        import shutil
        self.etl_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(self._work_etl), self.etl_path)
        return self.etl_path

    def parse(self, out_jsonl: str) -> dict:
        from tools.etljoin.etw_parse import parse_etl
        return parse_etl(str(self.etl_path), out_jsonl)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="etw_session")
    ap.add_argument("cmd", choices=["record"])
    ap.add_argument("--out", required=True)
    ap.add_argument("--duration", type=float, default=30)
    ap.add_argument("--max-size", type=int, default=256)
    args = ap.parse_args(argv)
    s = EtwSession(args.out, max_size_mb=args.max_size)
    print("起 ETW trace …" + ("" if is_admin() else " (将弹 UAC, 请确认)"))
    s.start()
    print(f"录制中 {args.duration}s → {args.out}")
    time.sleep(args.duration)
    s.stop()
    print(f"完成: {args.out} ({os.path.getsize(args.out)} B)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
