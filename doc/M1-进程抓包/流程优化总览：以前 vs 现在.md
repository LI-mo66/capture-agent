# 流程优化总览：以前 vs 现在

## 一、流程形态对比（一张图看懂）

**旧流程（腾讯轮，2026-08-31）——手工编排 ~30 步：**

```
[我手写 python 内联脚本] 起 chrome_driver + PID 差集快照     ← 1 次调用
[我手写] 写 ps1 提权脚本 → 手动 Start-Process → 等 flag      ← UAC×4 折腾
[我手写] 起 capture_controller (后台)                        ← 1 次
[我手写] goto 频道页 → 假阴性 → 我诊断 → 重试               ← 2-3 次排查
[我手写] 探测卡片选择器 → 写点击 JS → 播放                   ← 2 次
[我手写] 轮询视频状态等抓包达标                               ← 1 次
[我手写] 导 manifest → close 浏览器（漏杀进程）              ← 后面返工的根因
[我手写] 停 ETW → 发现 debug 脚本没停循环 → 再写停止脚本     ← 2 次
[我手写] etw_parse → join → 发现 target=0%                   ← 诊断 1 次
[我手写] 查 PID 归属 → 发现浏览器残留 → PID 并集重跑 join     ← 3 次返工
[我手写] 域名提取脚本（peer 写反）→ 修复重跑                  ← 2 次返工
[我手写] 又写 mDNS 过滤版 → 再重跑                           ← 1 次返工
写规则 XML → test_rules → blind_eval ×4                     ← 正常步骤
knowledge 回写
```

**新流程（爱奇艺轮，2026-09-01）——1 条命令：**

```
python tools/capture/session_runner.py --recipe recipes/爱奇艺.json [--etw]
  │
  ├─ 自动: 清残留(端口预检+进程树强杀+python残留兜底)
  ├─ 自动: 起 chrome_driver + manifest 探活 + PID 差集
  ├─ 自动: (可选) ETW 起停 — ASCII 暂存+Base64传参, UAC 只点一次, 失败自动降级
  ├─ 自动: capture_controller 抓包(就绪判定+20ms时间线+ProcWatcher+顺序停止)
  ├─ 自动: 驱动站点(goto容错+滚动+scrollIntoView兜底点击+静音播放+失败重试)
  ├─ 自动: pcap 截断 editcap 修复
  ├─ 自动: join 三源归因
  ├─ 自动: target_domains 域名证据提取
  └─ 产物: session_summary.json 记录全部路径

之后只剩 AI 判断步骤: 读 target_domains.json → 写规则 XML → 评价三连 → 回写 knowledge
```

## 二、逐项改动清单（旧痛点 → 修法）

| #    | 旧流程的问题（实测踩坑）                                     | 改动                                                         | 现在的行为                         |
| :--- | :----------------------------------------------------------- | :----------------------------------------------------------- | :--------------------------------- |
| 1    | **ETW UAC 四次折腾**：ps1 无 BOM，PowerShell 5.1 把中文路径按 GBK 读成乱码，脚本静默失败——“点了确认却没起来” | etw_session.py：ETL 全程在 `%TEMP%\etw_work`（纯 ASCII）工作，参数 Base64 传输，停止后 Python 移回中文路径 | 中文项目路径彻底免疫；UAC 一次成功 |
| 2    | **ETW 起停要写两个 ps1**：debug 脚本没停循环，trace 停不掉又写一个停止脚本 | EtwSession 类统一 start()/stop()，runner 自动调用            | 无手工脚本，trace 起停一条龙       |
| 3    | **goto 假阴性**：腾讯/爱奇艺慢页 30s 超时报 ok=False 但页面实际已加载，我误判排查 | chrome_driver goto 加固：超时后查 URL 已跳转则不算失败，否则二次 `wait_until=commit` | 慢页自动恢复，不再误判             |
| 4    | **浏览器残留串台**：close 只关服务不杀进程，第二轮流量走第一轮残留 chrome，target=0% 返工三次才定位 | chrome_driver 新增 `kill` op（psutil 杀整个进程树）；runner 收尾必调 kill；起跑前清残留（含 python driver 残留兜底强杀） | 多轮采集不串台                     |
| 5    | **eval 超时炸 runner**：页面导航中 eval 卡死，整个会话崩（爱奇艺第 2 轮） | drive_site 每步 try 保护 + eval 显式 timeout；点击失败自动重试一次 | 单步失败不炸会话                   |
| 6    | **卡片不在视口**：爱奇艺首页 /v_ 链接只有 6 个且 y 偏移大，严格过滤全滤掉，target=1.3% | 点击 JS 加 scrollIntoView 兜底 + 菜谱可放宽过滤条件          | 轮播区卡片可点                     |
| 7    | **域名提取手写三遍、两次出 bug**：peer 方向写反（target IP 集=0）+ mDNS 污染（65 SNI 全 unmapped） | 固化为 target_domains.py：peer=显式非本机侧、.local/.in-addr.arpa 过滤、仅全局 IP、本机 IP 从流频次推断 | 爱奇艺轮映射率 100%（手写时 0%）   |
| 8    | **PID 集不准**：--target-name 把用户自己的 18 个 chrome 混进 target | runner 一律 PID 差集；SOP 标注勿用 --target-name             | target 纯净                        |
| 9    | **每站从零探索**：选择器/入口/播放策略每次重找               | recipes/*.json 菜谱（腾讯/优酷/爱奇艺已存），knowledge/apps/*.md 同步沉淀 | 已测站点一键复跑                   |
| 10   | **编排靠我手写内联脚本**：~30 次工具调用，token 大头         | session_runner.py 把全部编排固化                             | 1 条命令                           |

## 三、量化对比

| 维度                     | 腾讯轮（旧）                        | 爱奇艺轮（新）                                    |
| :----------------------- | :---------------------------------- | :------------------------------------------------ |
| 墙钟                     | ~1.5 小时                           | **50.6 秒**（首跑通后；含 2 轮调试全程 ~10 分钟） |
| 我的工具调用轮次         | ~30 次                              | 6 次（探测 1 + 修工具 2 + 重跑 3）                |
| 用户介入                 | UAC×4 + 多次屏幕确认                | **0**（--etw 时也只 1 次 UAC）                    |
| 归因质量                 | target 41.3%→68.3%（三轮返工后）    | target 90.6%（首成）                              |
| 域名证据                 | 手写踩坑，映射率一度 0%             | 100%                                              |
| token 消耗（同阶段估算） | ~$25-30                             | **~$10**                                          |
| 返工次数                 | 5 次（ETW×2、PID 归属、peer、mDNS） | 2 次（且每次都固化成了工具修复）                  |

## 四、现在的标准流程（三层分工）

1. **一键层（session_runner）**：已测站点 `--recipe recipes/X.json [--etw]`，一条命令到 flows_labeled + target_domains。人只可能在 ETW 时点一次 UAC。
2. **AI 判断层**：读 target_domains.json 写规则 XML → test_rules 冒烟 → blind_eval 盲考（held-out + 跨应用负例）→ knowledge 回写。这是唯一需要模型的地方，也正是 AGENTS.md“你就是 AI，Python 只做数据提取”哲学的落实。
3. **新站探索层**（爱奇艺演示的成本结构）：1 次选择器探测 + 1-2 轮菜谱调试 → 固化 recipes/X.json → 之后归入第一层。

一句话总结：**把“每次都要临场手写的 30 步编排 + 已知坑的临场处置”全部下沉进工具和菜谱，把模型留在域名判断和规则创作上**——返工从 5 次降到 0，用户介入从多次降到 0-1 次，token 省约 2/3。