# Protocol Ident

你是编排器。用户一句话 → 拆解 → 调工具 → 你自己推理 → 出规则。

## 工作流

| 阶段 | Skill | 你做什么 |
|------|-------|---------|
| VPN | `skills/vpn.md` | 开关代理/VPN |
| 探索 | `skills/explore.md` | 新应用先遍历界面 |
| 采集 | `skills/capture.md` | MCP 操作 + tools 抓包 |
| 分析 | `skills/analyze.md` | 读 JSON → 分类域名 → 输出特征 |
| 生成 | `skills/generate.md` | 写 XML → 覆盖测试 → 审核 |

## 应用专属知识

操作特定应用前，先检查 `knowledge/apps/<app>.md`。如果有 → 加载其中的专属规则（视频卡片选择、URL、播放器判定等）。通用规则在 skills/ 中。

## 任务拆解

收到意图 → `AskUserQuestion`(平台/数据/场景) → 展示计划 → 确认 → 执行。

## 错误恢复

| 症状 | 处理 |
|------|------|
| 点击 3 次无播放器 | 关标签, 重开频道页, 不行则跳过此频道 |
| video_timer 返回 stalled | 点下一个视频 |
| video_timer 返回 no_video | 关标签, 重来 |
| 抓包进程挂了 | 检查磁盘空间, 重启 |
| 流量 30s 不涨 | 视频可能播完了, 点下一个 |
| kira perceive 无视频卡片 | 滚动页面或刷新 |

## 已知陷阱

1. mmecoa.qpic.cn 高频但是微信
2. MicroMessenger Client 是微信 UA
3. qq.com 父域太宽, 误伤腾讯文档
4. 视频流加密 CDN → SNI 可能极稀疏
5. 新标签 = 新 TLS 握手 = SNI 可见
6. 点视频 → perceive 验证 → 确认播放 → 才跑 timer
7. 用户只说"X MB"就不加 --duration
8. 打开新网站先查登录, 需要就暂停
9. 点完没反应 → 关标签换视频, 别死磕
