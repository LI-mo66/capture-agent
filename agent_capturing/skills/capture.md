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
# ★ 一键会话 (推荐): 清残留→浏览器+PID差集→抓包→驱动→按序停→join→域名提取 全自动
#   已有菜谱 (recipes/*.json) 的站点一条命令跑完; --etw 加三源增强 (点一次 UAC)
python tools/capture/session_runner.py --recipe recipes/腾讯视频.json [--etw]
python tools/capture/session_runner.py --app X --entry-url URL --card-selector "div.focus-list__item"  # 新站现场模式

# 手动分步 (排查/特殊场景才用):
python tools/capture/capture_controller.py --app <app> --channel <channel> --total-size 150 \
    --target-pid <P>…   # 浏览器须先启动; PID 差集获取, 勿用 --target-name (混入用户 chrome)

# 视频计时器（确认播放后调用）
python tools/capture/video_timer.py --max-sec 60
```

## 进程归因与规则生成 (抓包完成后)

```bash
# 一键 runner 已自动完成 join; 手动时:
python -m tools.etljoin join <pcap> --timeline <…>_conns_timeline.jsonl \
    --proc-registry <…>_proc_registry.jsonl [--etw-events <…>.events.jsonl] \
    --pid <P1> --pid <P2> -o <…>_flows_labeled.json

# 域名证据 (规则候选 — AI 读此 JSON 写规则, 不再手抄 SNI 列表):
python tools/analyze/target_domains.py --pcap <主pcap> --flows-labeled <flows_labeled.json>
```

- **规则只收录 target_domains.json 里的域名**; background_domains 是负参考
- 新站探索后把菜谱固化到 recipes/<app>.json (下次一键复跑)
- ETW 增强: etw_session 内建 ASCII 暂存 + Base64 传参 (中文路径免疫), 失败自动降级双源
- 收尾必杀浏览器: `driver_cmd({"op": "kill"})` (close 不杀进程, 下轮流量会串台)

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
