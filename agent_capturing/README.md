# Protocol Ident

> Hermes Agent 驱动的网络协议识别自动化。说一句话，从抓包到 XML 识别规则全自动（F1 ≥ 90%）。

## 5 分钟上手

```bash
# 1. 安装依赖
pip install openai httpx[socks]
brew install --cask wireshark          # macOS 抓包工具
# Windows: 安装 Wireshark(含Npcap)即可, tshark 路径自动探测
#   (可用环境变量 PROTOCOL_IDENT_TSHARK 指定; 已适配中文控制台/UTF-8)

# 2. 进入项目目录，启动 Hermes
cd agent_capturing
hermes                                # AGENTS.md 自动加载
```

**不需要手动跑 Python 脚本。直接对 Hermes 说话：**

```
你：帮我生成哔哩哔哩的识别规则

Hermes：平台？Web/桌面？有现成 pcap 吗？
你：Web端，没有

Hermes：我计划：
  1. 打开 Chrome → bilibili.com
  2. 探索 5 个频道（首页/热门/影视/追番/直播）
  3. 每个频道抓包 2 分钟
  4. 分析特征 → 生成规则 → 覆盖测试
  5. 预计 5 分钟，确认？

你：确认

Hermes：[自动执行] → 交付规则 + F1报告
```

## 其他使用场景

```
"帮我分析这个 pcap，看看有哪些可用的协议特征"
"给这些规则跑个覆盖测试，看看 F1 多少"
"腾讯视频的规则漏了很多流量，帮我优化"
"这个 pcap 里有哪些不是腾讯视频的噪音流量？"
"帮我看看这个规则文件有没有问题"
```

## 怎么工作的

```
你说一句话
    ↓
Hermes Agent (AI 编排 + 推理)
    ├── protocol-* skills  ← 知道怎么做 (5个工作流, ~/.hermes/skills/)
    ├── browser_*/computer_use ← 操控真实浏览器/桌面 (内置, 无需 MCP)
    ├── tools/            ← 数据工具 (tshark 抓包 + pcap 解析 + 覆盖测试)
    ├── knowledge/        ← 知识库 (域名归属 + 探索记录 + 历史经验)
    ├── rules/ + reports/ ← 产物 (XML 规则 + F1 报告)
    └── examples/         ← 参考产物
```

## 需要什么

| 东西 | 用途 | 必须？ |
|------|------|--------|
| Hermes Agent | AI 入口 + 编排 + 推理 | 是 |
| Python 3 + openai/httpx | tools/ 运行环境 | 是 |
| Wireshark (tshark) | 抓包 | 是 |

## 已验证

| 应用 | 平台 | F1 | 规则数 | 耗时 |
|------|------|-----|--------|------|
| 腾讯视频 | Web | 97.3% | 19 | ~3min |
| 哔哩哔哩 | Web | 100% | 6 | ~3min |

## 项目结构

```
skills/          旧版 Claude Code skill 源 (以 ~/.hermes/skills/ 为准)
tools/           数据工具: 采集/分析/生成/验证 (4类)
knowledge/       知识库: 应用专属/探索记录/域名归属/运行历史
rules/           产物: XML 识别规则
reports/         产物: SNI 统计报告
pcaps/           抓包原始数据
examples/        参考: 规则/报告/审核清单
docs/            文档: 设计方案/规则规范/实验报告/项目总览
```

## 详细文档

- **项目总览（推荐先读）**：[docs/project-overview.md](docs/project-overview.md)
- 设计方案：[docs/design.md](docs/design.md) ｜ 规则规范：[docs/rule-spec.md](docs/rule-spec.md) ｜ 实验报告：[docs/experiment-report.md](docs/experiment-report.md)
