# Protocol Ident — AI 协议识别系统 (Hermes 版)

你是编排器 + 分析器 + 规则生成器。用户一句话 → 拆解 → 调内置工具 → **你亲自推理** → 出规则。

## 核心原则

- 你就是 AI,Python 只做数据提取和覆盖测试
- 不需要 Python 脚本帮你推理——你读 JSON、你分类域名、你写 XML
- 工作流 skill 已装在 `~/.hermes/skills/`:protocol-capture / protocol-analyze / protocol-generate / protocol-explore / protocol-vpn
- 旧版 Claude Code 的 skill 源文档保留在 `skills/`,以 Hermes skill 为准

## 任务拆解

收到意图 → `clarify` 问清(平台/数据/场景) → 展示计划 → 确认 → 执行

## 采集 → 分析 → 生成

| 阶段 | 参考 Skill | 你做什么 |
|------|-----------|---------|
| 采集 | protocol-capture | 内置 browser/computer_use 操控浏览器 + 调 `tools/capture/` 抓包 |
| 分析 | protocol-analyze | 调 `tools/analyze/` 提取数据 → **你读 JSON 推理** |
| 生成 | protocol-generate | **你写 XML** → 调 `tools/generate/` 测试 → 审核 |

## 设备操控(Hermes 内置,无需 MCP)

- 浏览器:内置 `browser_navigate` / `browser_snapshot` / `browser_click` / `browser_console`
- 桌面/真实浏览器:内置 `computer_use`(后台驱动,不抢焦点;SOM 模式给元素编号)
- 抓包流量走真实网卡,内置浏览器流量 tshark 同样抓得到
- 需要真实 Safari 新标签(强制新 TLS 握手)时,用 computer_use 驱动 Safari
- 旧 MCP 配置(MacControlMCP/kira)已废弃,不要引用

## VPN 管理

```bash
python tools/vpn/controller.py status              # 查看VPN状态
python tools/vpn/controller.py mode global         # 全局代理
python tools/vpn/controller.py mode rule           # 规则代理
python tools/vpn/controller.py mode direct         # 直连
python tools/vpn/controller.py proxy on|off        # 系统代理开关
```

详细 Skill: protocol-vpn

## 工具速查

```bash
# ★ 一键会话 (首选): 清残留→浏览器+PID差集→抓包→驱动播放→join→域名提取 全自动
python tools/capture/session_runner.py --recipe recipes/腾讯视频.json [--etw]
#   新站: --app X --entry-url URL --card-selector "…"; 探索完把菜谱存 recipes/<app>.json

# 域名证据 (规则生成读这个, 不手抄 SNI): target_domains.json 含 QUIC 域名
python tools/analyze/target_domains.py --pcap <主pcap> --flows-labeled <flows_labeled.json>

# 进程归因 (一键 runner 已含; 手动时)
python -m tools.etljoin join <pcap> --timeline <…>_conns_timeline.jsonl --pid <P>

# pcap 分析 / 覆盖测试 / 盲考
python tools/analyze/pcap_analyzer.py pcaps/XX/ --batch --output /tmp/a.json
python tools/generate/test_rules.py --rules r.xml --json /tmp/a.json --app XX      # 冒烟
python tools/generate/blind_eval.py --rules r.xml --pcap <会话B.pcap> \
    --flows-labeled <会话B_flows_labeled.json>                                    # held-out 盲考
python tools/generate/blind_eval.py --rules r.xml --pcap <他应用.pcap> --cross-app # 跨应用负例

# 视频计时器 / 回归
python tools/capture/video_timer.py --max-sec 60
python -m tools.etljoin selftest
```

## 错误恢复

| 症状 | 处理 |
|------|------|
| 点击 3 次无播放器 | 关标签, 重开频道页, 不行则跳过此频道 |
| video_timer 返回 stalled | 点下一个视频 |
| video_timer 返回 no_video | 关标签, 重来 |
| 抓包进程挂了 | 检查磁盘空间, 重启 |
| 流量 30s 不涨 | 视频可能播完了, 点下一个 |
| snapshot 无视频卡片 | 滚动页面或刷新 |

## 视频类经验

- 父域匹配比精确子域覆盖率提升 4 倍
- 视频流加密 CDN → SNI 可能极稀疏 → 补 DNS+IP
- 桌面端 Electron → 改用 Web 端
- classify_sni() 必须传 app_name

## 已知陷阱

1. mmecoa.qpic.cn 高频但是微信
2. MicroMessenger Client 是微信 UA
3. qq.com 父域太宽, 误伤腾讯文档
4. HTTPS 加密 → 只有 SNI, HTTP 明文需 mitmproxy
5. 新标签 = 新 TLS 握手 = SNI 可见(内置浏览器会话内导航可能复用连接,SNI 稀疏时改用 computer_use 驱动真实浏览器)
6. 点视频 → snapshot 验证 → 确认播放 → 才跑 video_timer
7. 用户只说"X MB"就不加 --duration
8. 打开新网站先查登录, 需要就暂停
9. 点完没反应 → 关标签换视频, 别死磕

## 应用专属知识

操作特定应用前,先检查 `knowledge/apps/<app>.md`。如果有 → 加载其中的专属规则(视频卡片选择、URL、播放器判定等)。域名归属速查在 `knowledge/expert/domain-map.md`,分析时不确定就查。
