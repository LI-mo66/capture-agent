# 采集阶段

## 采集循环（完整版）

```
FOR each 频道:
  browser_navigate(url)
  sleep 3s
  perceive_screen() → 查登录
    ├─ 需登录 → 暂停, 等用户说"继续"
    └─ 正常 → 进入视频循环

  WHILE 流量 < 目标:
    browser_navigate(channel_url)     → 回到频道页 (如果在视频页)
    perceive_screen() → 找视频卡片
    mouse_click(cx, cy) → 点击
    sleep 5s
    perceive_screen() → 验证播放器?
      ├─ 否 → 关标签, 换位置(>50px), 重试≤3次
      └─ 是 → video_timer.py --max-sec 60
               timer结束 → 自动回到循环开头
    检查流量: 30s不涨 → 提前切
```

## 关键规则

1. **先验证再计时**：perceive 确认播放器出现后，才跑 `video_timer.py`
2. **点击失败处理**：perceive 没看到播放器 → `browser_close_tab` → 重开频道页 → 换坐标(>50px) → 最多 3 次 → 跳过
3. **timer 返回后回到频道页**：timer 结束 → `browser_navigate(channel_url)` 回到频道 → 重新找视频 → 点下一个
4. **不盲等**：用 `video_timer.py` 轮询 JS，不用 `sleep 60`
5. **新标签 = 新 TLS**：每频道新标签页，SNI 才可见
6. **只设 total-size**：用户说"X MB"就只传 `--total-size X`，不自动加 --duration
7. **流量监控**：30s 不涨 → 视频播完了 → 提前切下一个，不等 timer 返回
8. **应用专属知识优先**：操作前先 `Read knowledge/apps/<app>.md`。卡片选择、播放器判定等具体规则在应用专属知识中。

## 工具

```bash
# 抓包 (含连接时间线录制 — 浏览器/目标进程须已启动, 进程名启动时解析为 PID)
python tools/capture/capture_controller.py --app <app> --channel <channel> --total-size 150 \
    --target-name chrome.exe

# 视频计时器（确认播放后调用）
python tools/capture/video_timer.py --max-sec 60
# 返回: ended|timeout|stalled|paused|no_video
```

## 进程归因 (etljoin, 抓包完成后)

```bash
# 抓包结束时 metadata 已存 target_pids + 时间线路径; 控制器会打印现成命令
python -m tools.etljoin join <pcap> --timeline <...>_conns_timeline.jsonl \
    --pid <P1> --pid <P2> -o <...>_flows_labeled.json
```

- **分析/生成规则只用 label=target 的流** — background 流是 claude/discord 等杂包,
  unattributed 是存疑区 (多播噪音或轮询间隙短连接)
- 时序铁律: tshark 就绪(等 pcap 有数据) → recorder 启动; 停止时 tshark 先、recorder 后
  (capture_controller 已内置, 勿手动颠倒)
- `--target-name` 在抓包启动时解析 PID — 目标进程必须先于抓包启动

## 文件管理

```
pcaps/<app>/<date>/<channel>/
  ├── xxx.pcap              主抓包
  ├── dns_queries.pcap      DNS
  ├── xxx_dns.json          DNS 解析
  ├── xxx_processes.json    进程快照
  └── xxx_metadata.json     元信息
```

## 播放监控

1. 优先 `video_timer.py`（JS 检测 video.ended）
2. JS 无效时降级为 perceive 轮询（每 10s，最大 120s）
3. 流量 30s 不涨 → 提前切

## 抓包

tshark 原生 autostop（`-a files:N`），不自行监控。
