# Protocol Ident — AI 协议识别系统 项目文档（Hermes 版）

> 用户说一句话 → 从抓包到 XML 识别规则全自动。编排与推理由 **Hermes Agent** 承担，Python 只做数据提取与覆盖测试。当前验收口径：F1 ≥ 90%，腾讯视频 / 哔哩哔哩均已达标。

---

## 1. 项目是什么

**目标**：为任意应用自动生成流量识别规则（XML 格式，供 DPI 系统使用），替代"人工抓包 → 肉眼比对十六进制 → 手写规则"的流程。

**核心思想**：把需要专家知识的工作流环节交给 AI 编排与推理，用 Skill 固化可复用行为，用内置工具操控真实设备。

**关键原则**（AGENTS.md 原文）：
- **你就是 AI**——Python 只做数据提取和覆盖测试
- 不需要 Python 脚本帮你推理——**你读 JSON、你分类域名、你写 XML**
- 工作流以 `~/.hermes/skills/` 下的 protocol-* skill 为准（`skills/` 内为旧版 Claude Code 源文档，仅存档）

**演进历史**：人工流程 → Claude Code 版（v1，MCP 操控设备）→ **Hermes 版（当前，内置 browser/computer_use 替代 MCP）**

---

## 2. 系统架构

```
用户一句话："生成哔哩哔哩的识别规则"
        ↓
   Hermes Agent（编排 + 推理）
        │
   ┌────┼──────────────────────────────────────────┐
   │    │            │              │              │
 protocol-*     内置设备操控      tools/         knowledge/
 skills/        browser_*      数据工具         知识库
 (5个工作流)    computer_use    (Python)       (6类)
   │    │            │              │              │
   │    │            │              │              │
   ▼    ▼            ▼              ▼              ▼
 采集  分析      真实浏览器     抓包/解析/测试    域名归属/探索记录
 生成  探索      + 真实网卡      (tshark 可见)    规则编写经验
  VPN 管理
```

| 层次 | 组件 | 职责 |
|---|---|---|
| 编排层 | Hermes Agent | 任务拆解、推理、决策、异常处理 |
| 工作流层 | protocol-capture / analyze / generate / explore / vpn | 各阶段"怎么做"的规约 |
| 操控层 | 内置 browser_* / computer_use | 驱动真实浏览器与桌面（**不再需要 MCP**，旧 MacControlMCP/kira 已废弃） |
| 数据层 | tools/（capture / analyze / generate / vpn） | 抓包、pcap 解析、覆盖测试、代理切换 |
| 知识层 | knowledge/ | 应用专属知识、探索记录、域名归属、规则经验 |
| 产物层 | rules/ + reports/ | XML 规则 + SNI 统计报告 |

---

## 3. 核心流水线：采集 → 分析 → 生成

| 阶段 | Skill | Hermes 做什么 | 配套工具 |
|---|---|---|---|
| 采集 | protocol-capture | 操控浏览器打开频道页 → 点视频 → 确认播放 → 计时抓包 | `tools/capture/capture_controller.py` + `video_timer.py` |
| 分析 | protocol-analyze | 提取 SNI/域名 → **读 JSON 推理**：分类归属、排除噪音、识别目标域 | `tools/analyze/pcap_analyzer.py` |
| 生成 | protocol-generate | **亲自写 XML** → 覆盖测试 → 按 F1 迭代优化 → 审核 | `tools/generate/rule_optimization_loop.py` |
| 探索 | protocol-explore | 新应用预研：搜索 → 界面遍历 → 记录到 knowledge/exploration/ | — |
| 网络 | protocol-vpn | Clash 全局/规则/直连切换、系统代理开关，与抓包集成 | `tools/vpn/controller.py` |

```
采集 5 个频道 × 每频道 2 分钟
        ↓
pcap → SNI/域名 JSON（含 DoH 等噪音）
        ↓
AI 分类：专属域名 / 共用 CDN / 噪音 → 写 XML 规则
        ↓
覆盖测试 → F1 不达标 → 迭代（加域、调 priority、noletter...）
        ↓
交付：rules/XXX.xml + F1 报告
```

---

## 4. 工具速查

```bash
# 抓包（--app 指定应用，--sessions 频道数）
python tools/capture/capture_controller.py --app "XX" --sessions 5

# pcap 分析（批量输出 JSON，AI 读它推理）
python tools/analyze/pcap_analyzer.py pcaps/XX/ --batch --output /tmp/a.json

# 覆盖测试 + F1 优化循环
python tools/generate/rule_optimization_loop.py --pcap-dir pcaps/XX/ --app "XX" --max-iterations 3

# 视频播放计时器（确认播放后调用）
python tools/capture/video_timer.py --max-sec 60

# VPN 管理
python tools/vpn/controller.py status              # 查看状态
python tools/vpn/controller.py mode global|rule|direct   # 代理模式
python tools/vpn/controller.py proxy on|off        # 系统代理开关
```

---

## 5. 知识库结构（knowledge/）

| 目录 | 内容 | 用途 |
|---|---|---|
| `apps/<app>.md` | 应用专属操作知识：视频卡片选择、URL、播放器判定 | 操作前必查（bilibili / 腾讯视频 已有） |
| `exploration/` | 新应用探索记录（video / shopping / game / social / tools） | 预研结果沉淀 |
| `expert/domain-map.md` | 域名归属速查表 | 分析时不确定就查 |
| `expert/rule-writing-guide.md` | 规则编写规范 | 生成规则时遵循 |
| `auto/run_history.json` | 自动运行历史 | 追溯迭代 |

---

## 6. 当前成果

| 应用 | 平台 | F1 | 规则数 | 数据规模 | 备注 |
|---|---|---|---|---|---|
| 腾讯视频 | Web | 97.3%（README 记录，从 85.3% 迭代而来） | 19 | 5 频道 762MB / 78 万报文 / 100 SNI | 2026-08-08 最新迭代 |
| 哔哩哔哩 | Web | 100% | 6 | 32 个 B 站专属 SNI | 2026-08-06 |

**腾讯视频 2026-08-08 迭代要点**（见规则 XML 注释）：
- 移除 mmecoa.qpic.cn（微信电商 CDN 噪音，domain-map 确认）
- 新增 video.qpic.cn 父域（合并 image/vip.image/live.image/community.image）
- 新增 ltsyd.qq.com（证书 CN=flvtxycdn.video.qq.com 验证为腾讯视频 CDN，27 次高频漏网）
- 新增 apdcdn.tc.qq.com（直播流 CDN）、cache.wuji.qq.com（播放器配置缓存）

---

## 7. 关键经验（踩坑沉淀）

**规则设计**
- 专属域名 priority 1-2；共用 CDN priority 3 + `noletter`（短域名必加）
- 域名 ≤ 8 字节加 `noletter`；子域合并到父域覆盖率提升 4 倍
- `classify_sni()` 必须传 app_name；classify_sni 域名列表必须与规则同步（不同步 → 新域被归 noise → FP）
- test_coverage 是子串匹配，target_cats 按 app_name 过滤——规则驱动后共用服务（beacon/qpic.cn）不算目标漏网

**流量与噪音**
- 视频流加密 CDN → SNI 可能极稀疏 → 补 DNS+IP
- 高频噪音源：DoH（doh-pure.onedns.net）、PostHog（eu.i.posthog.com）、网宿（*.smtcdns.net）、飞书（*.feishu.cn）、腾讯遥测（beacon.qq.com/tpstelemetry）、api.deepseek.com（本机 AI 工具）
- mmecoa.qpic.cn / mmbiz.qpic.cn 高频但是微信/公众号；MicroMessenger Client 是微信 UA；qq.com 父域太宽会误伤腾讯文档
- 域名归属不明时用证书 CN 验证：`openssl s_client -connect 域:443 -servername 域 2>/dev/null | openssl x509 -noout -subject`

**抓包操作**
- 新标签 = 新 TLS 握手 = SNI 可见；会话内导航可能复用连接 → SNI 稀疏时用 computer_use 驱动真实浏览器
- 点视频 → snapshot 验证 → 确认播放 → 才跑 video_timer
- 桌面端 Electron → 改用 Web 端；macOS curl 本机 IP 走 lo0 不走 en0

---

## 8. 已知陷阱（AGENTS.md 速查）

1. mmecoa.qpic.cn 高频但是微信；MicroMessenger Client 是微信 UA
2. qq.com 父域太宽，误伤腾讯文档
3. HTTPS 加密 → 只有 SNI；HTTP 明文需 mitmproxy
4. 点击 3 次无播放器 → 关标签重开频道页，不行跳过
5. video_timer 返回 stalled → 点下一个视频；no_video → 关标签重来
6. 流量 30s 不涨 → 视频可能播完，点下一个
7. snapshot 无视频卡片 → 滚动页面或刷新
8. 抓包进程挂了 → 检查磁盘空间重启
9. 打开新网站先查登录，需要就暂停；用户只说"X MB"就不加 --duration

---

## 9. 快速上手（Hermes）

在项目目录 `/Users/licktonli/Codes/agent_capturing` 下直接对 Hermes 说话（AGENTS.md 会被自动加载）：

```
"帮我生成哔哩哔哩的识别规则"        → 交互确认平台/数据 → 自动执行
"帮我分析这个 pcap，有哪些可用特征"
"给这些规则跑个覆盖测试，看 F1"
"腾讯视频的规则漏了很多流量，帮我优化"
"这个 pcap 里有哪些不是腾讯视频的噪音？"
```

流程：收到意图 → clarify 问清（平台/数据/场景）→ 展示计划 → 确认 → 执行。

## 10. 相关文档索引

| 文档 | 内容 |
|---|---|
| `AGENTS.md` | Hermes 编排指令（原则/工具/错误恢复/陷阱） |
| `docs/design.md` | 自动化方案设计 v2.0（七大 Agent 模块、端到端 Pipeline） |
| `docs/rule-spec.md` | XML 规则规范（特征类型、优先级、schema） |
| `docs/experiment-report.md` | 实验报告 |
| `docs/next-steps.md` | 下一步工作：视频网站自动化分类与模板化（分类标准 + 类型定义 + 实施步骤） |
| `skills/` | 旧版 Claude Code skill 源文档（以 ~/.hermes/skills/ 的 protocol-* 为准） |
| `examples/` | 参考产物（规则/报告/审核清单） |

## 11. 维护与扩展

- **新应用**：protocol-explore 预研 → knowledge/apps/<app>.md 沉淀 → capture → analyze → generate
- **规则优化**：跑 rule_optimization_loop.py，按 F1 缺口加域/调 priority/补 noletter
- **噪音治理**：新噪音源记入 knowledge/expert/domain-map.md，并同步 classify_sni 列表
