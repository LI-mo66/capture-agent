# 进程级抓包二期工具完整说明

> 对象：`tools/etljoin/` + 协作工具（capture_controller / etw_session / etw_parse / pcap_analyzer / blind_eval）
> 版本：二期 v3 计划全部落地（2026-08-31，M0-M8；M7 飞行记录仪为选做未实施）
> 一期说明见 [process-attribution.md](process-attribution.md)（保留作历史）；运维速查见 [../knowledge/tools/etljoin.md](../knowledge/tools/etljoin.md)

---

## 1. 整体说明

### 1.1 解决的问题

宿主机 tshark 抓的 pcap **没有进程信息（PID）**：开发机背景流量（claude/discord/输入法遥测…）与目标应用流量混在同一份数据包里，无法归因、无法剔除。二期在"事后归因"路线上把归因覆盖从 TCP 长连接扩展到**全流量形态**：

```
pcap (包平面, 无 PID)
   × psutil 连接时间线 (状态平面, PID+五元组)     ← 一期已有, 二期 20ms 高频化
   × PID 注册表 (进程平面, PID 生命周期)          ← 二期新增: 防中途子进程漏 / PID 复用误配
   × ETW Kernel-Network 事件 (事件平面, PID+五元组)← 二期新增: 补 UDP sendto/QUIC 盲区
   ⇒ flows_labeled.json: 每条流带 (pid, proc, label, via)
```

三值标签（核心设计，**如实上报永不猜测**）：

| 标签 | 含义 | 数据集用途 |
|---|---|---|
| `target` | 目标进程的流量 | 直接进训练数据集 |
| `background` | 归因到其他进程的杂包 | 剔除（有 PID 依据，非 AI 猜域名） |
| `unattributed` | 无法归因 | 存疑区/量化盲区；join 会给出原因线索 |

### 1.2 二期实测基线数字

| 指标 | 一期 (500ms) | 二期 (20ms+ETW) |
|---|---|---|
| unattributed 中 TCP 流 | 5~21 条/会话 | **0~2 条**（4 平台实测） |
| unattributed 构成 | 短连接 + QUIC 混杂 | 收敛为纯 UDP/QUIC 底板，再由 **ETW pass2 救回**（M2 闭环实测） |
| target 字节占比 | 82~95% | 目标 ≥95%（残留全部可解释） |
| 时间线文件 | poll 心跳占 14% | 心跳节流后占 **6.5%**（未节流的 20ms 会占 65%） |
| 规则评价 | F1=100%（循环论证） | 盲考：P=100% R=50.3%（真实成绩，暴露真实缺口） |

### 1.3 已知边界（诚实声明）

- 多播/SSDP/mDNS 是系统级流量，永远无 PID（不算漏网，pcap 里可按地址类识别剔除）；
- IPv6 流量当前跳过（计数上报，不静默）；
- 轮询间隙（<2×interval=40ms）内生灭的连接原理上不可见——20ms 下已收敛到近零；
- ETW SystemTime 有常数偏移（实测 +07:59 错位），用宽容窗（max(5s, 2×interval)）吸收；
- ETW keyword 只有 IPV4/IPV6 两档（无法在采集侧收窄到 connect 类），靠解析侧过滤 + maxSize 兜底。

---

## 2. 相较一期的改进点

| # | 一期 | 二期改进 | 落点 | 驱动证据 |
|---|---|---|---|---|
| 1 | 500ms 轮询 | **20ms 默认** + `--timeline-interval` 可调 | conn_recorder / capture_controller | 4 平台对比：unattributed TCP 流 5~21→0~2，"漏归因"变"正确归因" |
| 2 | poll 心跳每轮落盘 | **心跳节流**（≥2s 一条或 n/n_anon 变化才落，累计计数保留） | conn_recorder._loop | 未节流 20ms 的 jsonl 膨胀 8~22 倍（poll 占 65%） |
| 3 | UDP sendto（QUIC）完全盲区 | **ETW Kernel-Network 补盲**：pass2 只对 pass1 unattributed 的流用 ETW 事件再归因（via=etw） | etw_session / etw_parse / join_flows | M0 spike 实测 UDP sendto 事件含远端五元组+PID；M2 闭环盲区流救回 |
| 4 | 目标 PID 是启动时静态快照 | **ProcWatcher PID 注册表**：进程表轮询落 pstart/pend；join 门控 (pid, name, 时间窗) 三元组 | conn_recorder.ProcWatcher / join_flows._registry_ok | 中途出生的子进程（Chrome renderer/helper）漏在 target 外；PID 复用误配 |
| 5 | QUIC SNI 恒空 | **QUIC SNI 提取**：quic.version 标记 + tls.handshake.extensions_server_name 解 Initial | pcap_analyzer | 优酷 pcap 67 个 QUIC 包解出 5 个 SNI；注意本机 tshark 4.6.6 无 quic.tls.* 字段 |
| 6 | F1 循环论证（标签由规则自打） | **盲考评价 blind_eval**：标签来自进程归因（DNS 桥接），字节加权 P/R、FP/FN 分列、unmapped/ambiguous 单列；held-out + 跨应用负例两模式 | tools/generate/blind_eval.py | 优酷规则盲考 P=100% R=50.3%，暴露 image.9xsecndns.cn 9.1MB 真实缺口 |
| 7 | 归因只有 5tuple/local-fallback 两路 | via 三值：**5tuple / local-fallback / etw**，可信度可区分 | join_flows | — |

**未做（计划内选做）**：M7 飞行记录仪（tshark 常驻守护 + 事件标注 + 事后切片，治启动时机漏包）；capture_controller 的 `--etw` 一键开关（当前 ETW 采集走独立入口 etw_session.py，见 4.2）。

---

## 3. 工具整体工作流程图

### 3.1 采集 → 归因 → 分析 → 评价 全链路

```
━━ 准备阶段 ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  chrome_driver.py 起专属浏览器            (可选: 启动前后 PID 差集 → --target-pid)
  vpn controller 直连确认                   (Clash 类代理会触发优酷 0502 风控)
        │
━━ 采集阶段 (capture_controller.py) ━━━━━━━━━━━━━━━━━━━━
  python tools/capture/capture_controller.py --app X --channel C \
         --total-size 60 --target-name chrome.exe [--target-pid P …] \
         [--timeline-interval 0.02]
        │
        ├─ t0  tshark 起盘 ──轮询 pcap size>0 才算就绪 (Npcap 开接口 1-3s)
        ├─ t1  ConnRecorder  (psutil.net_connections, 20ms, 心跳节流)
        │       └────────────────────────→ <前缀>_conns_timeline.jsonl
        ├─ t1' ProcWatcher   (psutil.process_iter 进程表轮询)
        │       └────────────────────────→ <前缀>_proc_registry.jsonl
        ├─ t1'' DNS 监控     (独立 tshark, udp port 53)
        │       └────────────────────────→ dns_queries.pcap → <前缀>_dns.json
        ├─ (可选, 独立入口) etw_session.py record   [需管理员, 弹一次 UAC]
        │       └────────────────────────→ etw.etl
        │
        │   [目标应用运行: goto 频道页 → 点卡片 → v.play() → 播放 …]
        │
        └─ t2  停止 (顺序铁律: tshark 先停, ProcWatcher/ConnRecorder 后停
                      → 保证 pcap 窗 ⊆ 时间线窗, 否则尾部流量假性 unattributed)
              (若 tshark 被 terminate 截断尾包 → editcap 修复)

━━ 归因阶段 (python -m tools.etljoin join) ━━━━━━━━━━━━
  python -m tools.etljoin join <主pcap> \
      --timeline <前缀>_conns_timeline.jsonl \
      --proc-registry <前缀>_proc_registry.jsonl \
      [--etw-events etw.events.jsonl] --pid P1 --pid P2 … -o <前缀>_flows_labeled.json
        │
        │  (可选前置) python tools/etljoin/etw_parse.py etw.etl etw.events.jsonl
        │             (tracerpt XML → 归一化事件流)
        │
        ├─ pass1: pcap 流聚合(canonical 五元组) × psutil 时间线区间
        │          容差 tol = max(1s, 2×interval) ──命中──→ target / background (via=5tuple)
        │                        │未命中
        │                        ├─ 有 legacy 快照 → 本地端点回退 (via=local-fallback)
        │                        │未命中
        ├─ pass2: × ETW 事件 (宽容窗 max(5s, tol) 吸收 SystemTime 常数偏移)
        │          ──命中──→ target / background (via=etw)   ← QUIC/sendto 救回
        │                        │未命中
        └─ unattributed (如实上报)
        │
        │  门控 (对每条 target): (pid, name, 时间窗) 三元组须命中 PID 注册表;
        │  名字不符 = PID 复用给了非目标进程 → 降级 background + 计数
        └──→ <前缀>_flows_labeled.json  (报告: 三值字节占比/进程 TopN/
                    etw_rescued/pid_reuse_downgraded/etw_phase2_trigger)

━━ 分析阶段 (pcap_analyzer.py) ━━━━━━━━━━━━━━━━━━━━━━━
  python tools/analyze/pcap_analyzer.py <pcap 或目录 --batch> --output a.json
  提取: TLS SNI + QUIC SNI (M6) + DNS 查询/应答 + HTTP Host + 流统计
        └──→ analysis JSON

━━ 规则生成 (AI = 模型本人) ━━━━━━━━━━━━━━━━━━━━━━━━━
  读 analysis JSON + flows_labeled (只取 label=target 的流对应的域名)
  → 写 rules/<app>_<date>_AI.xml (tier/noletter 取舍)

━━ 评价阶段 ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  test_rules.py  : 集成回归 (规则↔分析JSON; 循环论证, 仅作冒烟)
  blind_eval.py  : 盲考 (标签=进程归因, 切断循环)
      ├─ held-out : 规则 ← 会话A, 考卷 = 会话B 的 pcap + flows_labeled
      └─ --cross-app : 考卷为其他应用 pcap, 全部 SNI 皆负例, 命中即 FP
        └──→ reports/blind_eval_*.json (字节加权 P/R + 计数 P/R + FP/FN top)
```

### 3.2 停止顺序铁律（时序错一次数据就废）

```
就绪: tshark 进程起 ≠ 在抓 — 必须等 pcap 文件 size>0
停止: tshark → ProcWatcher → ConnRecorder → DNS 监控
      (pcap 窗 ⊆ 时间线窗; 颠倒 = pcap 尾部流量全部假性 unattributed)
```

---

## 4. 技术架构图

```
┌──────────────────────── 数据源层 (系统/内核) ────────────────────────┐
│  Npcap/NDIS 网卡驱动 ──→ tshark pcap            [包平面]  无 PID    │
│  Win32 连接表 (GetExtendedTcpTable/UdpTable)                          │
│        ──→ psutil.net_connections()             [状态平面] PID+五元组 │
│            盲区: 未 connect 的 UDP sendto (Chrome QUIC) 无 raddr       │
│  ETW Microsoft-Windows-Kernel-Network           [事件平面] PID+五元组  │
│            含 UDP sendto 远端地址端口; SystemTime 有常数偏移           │
│  Win32 进程表 ──→ psutil.process_iter()         [进程平面] PID 生命周期│
└───────────────────────────────────────────────────────────────────────┘
        │                    │                    │               │
┌───────▼───────┐   ┌────────▼────────┐   ┌───────▼──────┐  ┌─────▼─────┐
│ 采集层         │   │ ConnRecorder     │   │ ProcWatcher  │  │ etw_session│
│ capture_       │   │ 20ms 轮询+diff   │   │ 进程表轮询    │  │ netsh trace│
│ controller     │   │ 只落状态转移     │   │ pstart/pend  │  │ UAC helper │
│ (编排+顺序纪律)│   │ +节流心跳        │   │              │  │ (管理员)   │
└───────┬───────┘   └────────┬────────┘   └───────┬──────┘  └─────┬─────┘
        │                    │                    │               │
        │  ┌─────────────────▼────────────────────▼───────────────▼──────┐
        │  │                    归因层 (join_flows.py)                    │
        │  │  extract_flows: tshark -T fields → canonical 五元组聚合      │
        │  │  pass1: 流 × psutil 区间表 (容差 max(1s,2×interval))         │
        │  │  pass2: 仅 unattributed × ETW 事件 (宽容窗 max(5s,tol))      │
        │  │  门控: _registry_ok (pid,name,时间窗) 三元组                  │
        │  │  etw_parse: ETL → tracerpt XML → events.jsonl (丢弃计数)     │
        │  └───────────────────────┬─────────────────────────────────────┘
        │                          │ flows_labeled.json
┌───────▼──────────┐   ┌───────────▼────────────┐   ┌────────────────────┐
│ 分析层            │   │ 评价层                  │   │ 验证层             │
│ pcap_analyzer    │   │ blind_eval (盲考,        │   │ selftest           │
│ TLS SNI/QUIC SNI │   │  标签=进程归因)          │   │ 金标准 6 断言:      │
│ /DNS/HTTP/流统计 │   │ test_rules (回归冒烟)    │   │ HTTP金标准/target/  │
└──────────────────┘   └─────────────────────────┘   │ 5tuple/proc名/零漏网│
                                                     └────────────────────┘
```

分层原则：**PID 证据永远来自系统 API（psutil/ETW），与站点内容无关**——目标进程新建的任何连接（任何 CDN、任何 QUIC 流）都能被正确打标；AI/域名启发式只出现在规则生成与解释层，不参与归因判定。

---

## 5. 文件功能与输入输出说明

### 5.1 `tools/etljoin/` 包（归因核心）

| 文件 | 功能 | 输入 | 输出 | 关键符号 |
|---|---|---|---|---|
| `conn_recorder.py` | **ConnRecorder**：连接表轮询线程（20ms 默认），diff 出状态转移事件落盘；**ProcWatcher**：进程表轮询线程，落 PID 生命周期；**resolve_pids**：进程名→当前 PID 集 | 系统 API（psutil） | `conns_timeline.jsonl` / `proc_registry.jsonl` | `ConnRecorder(out, interval=0.02)` start/stop/snapshot；`ProcWatcher`；`resolve_pids(names)` |
| `conn_recorder_cli.py` | `record` 子命令：独立录制时间线（与外部抓包并行跑） | `--out --interval --duration` | 同上 | `main(argv)` |
| `join_flows.py` | **归因引擎**：canonical 五元组 + 双 pass + 门控 + 报告 | 主 pcap + conns_timeline + proc_registry + etw events（均可选组合） | `flows_labeled.json` | `extract_flows` / `load_timeline` / `load_legacy` / `load_proc_registry` / `load_etw` / `_best_interval` / `_registry_ok` / `join()` / `main()` |
| `etw_session.py` | ETW 会话包装：netsh trace 起停；非管理员自动弹 UAC 提权 helper（一次），flag 文件等待 | `--out x.etl --duration --max-size` | `x.etl` + `x.etl.flag` | `EtwSession.start()/stop()/parse()`；`is_admin()` |
| `etw_parse.py` | ETL 解析：tracerpt→XML→归一化事件流；非 KN 事件/v6/坏时间戳**计数上报不静默** | `x.etl`（自动跑 tracerpt） | `x.events.jsonl` + `x.events.jsonl.meta.json` | `parse_etl()` / `parse_etl_xml()` |
| `etw_spike.py` | M0 一次性可行性验证脚本（管理员终端直跑；保留作环境自检） | 系统 | `pcaps/etw_spike/spike_report.json` | `main()` |
| `selftest.py` | 金标准回归：起 tshark+时间线→python 发已知 HTTP→join→6 断言 | 系统 | `pcaps/selftest_conns/selftest_<ts>*.{pcapng,jsonl,report.json}` | `main(argv)` |
| `__init__.py` / `__main__.py` | CLI 分发：`python -m tools.etljoin record / join / selftest` | — | — | — |

**join CLI 全参数**：

```
python -m tools.etljoin join <pcap>
    --timeline <conns_timeline.jsonl>       # pass1 首选数据源
    --legacy  <旧版 *_processes.json>       # 降级: 本地端点回退 (via=local-fallback)
    --proc-registry <proc_registry.jsonl>   # (pid,name,时间窗) 门控
    --etw-events <events.jsonl>             # pass2 补归因 (via=etw)
    --pid P (可多次) / --name N (可多次)    # 目标集 (--name 抓包后解析不准, 优先 --pid)
    -o out.json
```

### 5.2 协作工具（包外）

| 文件 | 二期角色 | 输入 | 输出 |
|---|---|---|---|
| `tools/capture/capture_controller.py` | **采集编排器**：`--target-name/--target-pid` 解析目标 PID 存 metadata；tshark 就绪判定；自动启动 ConnRecorder+ProcWatcher；停止顺序固化；结束打印现成 join 命令 | CLI 参数 | pcap 环 + `_conns_timeline.jsonl` + `_proc_registry.jsonl` + `_dns.json` + `_metadata.json` + `_processes.json`(legacy) |
| `tools/analyze/pcap_analyzer.py` | QUIC SNI 提取（M6）：`quic.version` 标记 QUIC 包，Initial 的 SNI 由通用 `tls.handshake.extensions_server_name` 解出（本机 tshark 4.6.6 无 `quic.tls.*` 字段） | pcap / 目录 | analysis JSON（`quic.quic_packets` + `quic.sni_names`） |
| `tools/generate/blind_eval.py` | **盲考评价**（M8）：标签来自 flows_labeled 进程归因（DNS 应答桥接 IP→域名，本机 IP 从流端点频次推断）；held-out / --cross-app 两模式 | 规则 XML + 考卷 pcap + (--flows-labeled 或 --cross-app) | stdout 报告 + `reports/blind_eval_*.json` |
| `tools/generate/test_rules.py` | 集成回归（循环论证版，仅冒烟用——"规则能解析能匹配"） | 规则 XML + analysis JSON | F1 报告，exit 1 告警 |
| `tools/capture/chrome_driver.py` | `{"op":"manifest"}`：CDP request 级语义真值（一期加，e2e 交叉验证仍用） | TCP :9322 | manifest host 聚合 |
| `tools/platform_compat.py` | `find_tshark()` / `get_default_interface()` / `get_interface_ip()`（全工具只读复用） | — | — |

---

## 6. 输出文件总表（位置 / 来源 / 作用）

目录约定：`pcaps/<app>/<date>/<channel>/`，文件前缀 `<app>_<date>_<HHMMSS>`（tshark ring buffer 会再插 `_00001_<ts>` 段）。

| 文件 | 来源工具 | 格式 | 作用 | 后续消费者 |
|---|---|---|---|---|
| `<前缀>_00001_<ts>.pcap` | capture_controller (tshark ring buffer) | pcap | **包平面**主数据（无 PID） | join_flows / pcap_analyzer |
| `dns_queries.pcap` | capture_controller DNS 监控 | pcap | 独立 DNS 捕获（防止主 pcap 轮转丢失） | `_dns.json` 解析源 |
| `<前缀>_dns.json` | capture_controller | JSON 数组 `[{ts,domain,type}]` | DNS 查询清单（域名发现；注意 Chrome DoH 不走这里） | 规则生成参考 |
| `<前缀>_conns_timeline.jsonl` | ConnRecorder | JSONL 事件流 | **状态平面**：连接五元组↔PID 覆盖区间（pass1 主数据源） | join_flows.load_timeline |
| `<前缀>_proc_registry.jsonl` | ProcWatcher | JSONL 事件流 | **进程平面**：PID 生命周期（门控防复用/防漏子进程） | join_flows.load_proc_registry |
| `<前缀>_processes.json` | capture_controller 旧进程监控 | JSON 快照数组 | **legacy 降级数据源**（一期数据兼容，本地端点回退） | join_flows.load_legacy |
| `<前缀>_metadata.json` | capture_controller | JSON | 会话元信息：含 `target_names / target_pids / conn_timeline / proc_registry_events` 等 | 归因命令拼装/审计 |
| `<前缀>_flows_labeled.json` | join_flows | JSON | **归因产物**（数据集原子单元的核心标注文件） | 规则生成（只取 target）/ blind_eval / 数据集入库 |
| `etw.etl` | etw_session | ETL 二进制 | **事件平面**原始数据（需管理员采集） | etw_parse |
| `etw.events.jsonl` (+`.meta.json`) | etw_parse | JSONL + 元信息 | 归一化 ETW 事件流（pass2 数据源）+ 丢弃计数 | join_flows.load_etw |
| `<pcap>.flows_labeled.json` | join CLI 默认输出 | JSON | 同上（默认落 pcap 同名） | 同上 |
| `reports/blind_eval_*.json` | blind_eval | JSON | 盲考报告（字节加权/计数 P/R、FP/FN top、unmapped/ambiguous） | 规则迭代裁决 |
| `pcaps/selftest_conns/selftest_<ts>_*` | selftest | pcapng/jsonl/JSON | 金标准回归产物（6 断言报告） | CI/改动后回归 |
| `pcaps/driver_pids.json` | 人工/编排脚本 | JSON 数组 | driver 专属浏览器 PID 差集（避免 --target-name 混入用户自己的 chrome） | join --pid |

### 关键 JSONL schema（合成示例）

**conns_timeline.jsonl**：
```json
{"ev":"start","ts":1787627900.1,"interval":0.02,"psutil":"7.2.2"}
{"ev":"open","ts":1787627900.62,"proto":"TCP","lip":"10.0.0.5","lport":52341,"rip":"93.184.216.34","rport":80,"pid":4242,"status":"ESTABLISHED","proc":"chrome.exe"}
{"ev":"chg","ts":1787627905.1,"proto":"TCP",...,"status":"CLOSE_WAIT"}
{"ev":"close","ts":1787627910.3,"proto":"TCP",...}
{"ev":"poll","ts":1787627902.0,"n":37,"n_anon":12}
{"ev":"err","ts":1787627901.1,"msg":"AccessDenied: ..."}
{"ev":"stop","ts":1787627960.0,"duration":59.9,"events":1204}
```

**proc_registry.jsonl**：
```json
{"ev":"pstart","ts":1787627900.5,"pid":4242,"name":"chrome.exe","ppid":3001}
{"ev":"pend","ts":1787627950.2,"pid":4242,"name":"chrome.exe"}
```

**etw.events.jsonl**：
```json
{"ts":1787627900.6,"kind":"connect","lip":"10.0.0.5","lport":52341,"rip":"93.184.216.34","rport":80,"pid":4242,"size":0}
{"ts":1787627900.7,"kind":"send","lip":"10.0.0.5","lport":58124,"rip":"8.8.8.8","rport":443,"pid":4242,"size":1152}
```
（kind: connect=含 mss 握手签名 / send/recv 按本机 IP 判方向；meta 里 dropped 计数：non_kn/v6/bad_fields/bad_ts）

**flows_labeled.json**：
```json
{"meta":{"pcap":"x.pcap","timeline":"x_conns_timeline.jsonl","target_pids":[4242],
  "poll_interval_s":0.02,"tolerance_s":1.0,"etw_pass2":true,"pcap_stats":{...}},
 "flows":[{"proto":"UDP","a_ip":"8.8.8.8","a_port":443,"b_ip":"10.0.0.5","b_port":63442,
   "pkts":8,"bytes":9552,"first_ts":1787627900.7,"last_ts":1787627901.6,
   "pid":4242,"proc":"","label":"target","via":"etw"}],
 "summary":{"total_bytes":62700000,"bytes_by_label":{"target":51621195,"background":6181730,"unattributed":436562},
   "unattributed_ratio":0.007,"top_processes":[["chrome.exe(24276)",51621195]],
   "pid_reuse_downgraded":0,"etw_rescued":1,"etw_phase2_trigger":false}}
```
（via 三值：`5tuple`=psutil 精确 / `local-fallback`=legacy 降级 / `etw`=pass2 救回——可信度可区分）

---

## 7. 快速参考

```bash
# ① 采集 (浏览器先启动; 目标 PID 差集更稳)
python tools/capture/capture_controller.py --app 优酷 --channel 电视剧 \
    --total-size 60 --target-name chrome.exe            # 时间线+注册表自动录

# ② (可选) ETW 补盲 — 独立入口, 需管理员 (弹一次 UAC)
python tools/etljoin/etw_session.py record --out pcaps/X/etw.etl --duration 90
python tools/etljoin/etw_parse.py pcaps/X/etw.etl pcaps/X/etw.events.jsonl

# ③ 归因 (①结束时控制器会打印现成命令)
python -m tools.etljoin join <主pcap> --timeline …_conns_timeline.jsonl \
    --proc-registry …_proc_registry.jsonl --etw-events etw.events.jsonl \
    --pid P1 --pid P2 -o …_flows_labeled.json

# ④ 分析 + 规则
python tools/analyze/pcap_analyzer.py <pcap> --output a.json     # 含 QUIC SNI
#   AI 读 a.json + flows_labeled (只取 target) → rules/<app>_<date>_AI.xml

# ⑤ 评价
python tools/generate/test_rules.py --rules r.xml --json a.json --app X   # 冒烟
python tools/generate/blind_eval.py --rules r.xml --pcap <会话B.pcap> \
    --flows-labeled <会话B_flows_labeled.json>                           # held-out 盲考
python tools/generate/blind_eval.py --rules r.xml --pcap <他应用.pcap> --cross-app

# ⑥ 回归
python -m tools.etljoin selftest
```

**权限需求速查**：tshark 抓包=Npcap 驱动（装 Npcap 时勾 WinPcap 兼容即可，普通权限可抓）；psutil 时间线/注册表=普通权限；ETW(netsh trace)=**管理员**（etw_session 自动弹 UAC，一次会话点一次）。
