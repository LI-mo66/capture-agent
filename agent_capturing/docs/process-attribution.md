# 进程级流量归因工具完整说明（psutil 连接时间线 × tshark pcap）

> 对象：`tools/etljoin/`（进程级抓包归因工具，2026-08-25 上线）
> 用途：背景 / 流程 / 问题与解决 / 风险规避 / 验收测试 / 代码架构 一站式说明。
> 配套：[knowledge/tools/etljoin.md](../knowledge/tools/etljoin.md)（运维速查）、selftest.py（金标准回归）。

> **关于命名**：代码包名 `tools/etljoin` 沿用自最早的 v1 计划（ETW/ETL 双平面 join 路线）。
> 实际一期实现**与 ETL 无关**——技术组合是 **psutil 连接表轮询 × tshark pcap**；
> ETL（ETW Kernel-Network 事件）属二期升级路线（触发条件：unattributed >2% 且影响
> 数据质量），届时这个包名才名副其实。包名保留是历史遗留，功能以本文档为准。

---

## 1. 需求背景与功能

### 1.1 背景问题

抓包项目要为 **4700 个应用**生产高质量流量数据集（web/桌面/native/游戏四形态）。当前采集用 tshark 在宿主机网卡全量抓 pcap，两个致命缺陷：

| 缺陷 | 实测证据 |
|------|----------|
| **pcap 无 PID**：Npcap/NDIS 层看不到进程，杂包无法归因 | 优酷 60MB 抓包里混入 claude.com / discord / msn 等开发机背景流量 |
| **启动时机漏包**：tshark 起慢了，目标应用先发的流量丢失 | e2e 首测：pcap 最早包在 T+5.6s，python 请求 T+3.5s 已发完 |

Windows 上内核级带 PID 的来源只有 ETW Kernel-Network 提供者，但工程量大（原 v1 计划 3-4 天）。评估知乎《Npcap+Scapy 进程流量监控》方案后确定 **v2 轻量路线**：只借其 psutil 归因机制，否掉 scapy 在线计数（Mbps 视频流会丢包）和一次性端口快照（浏览器全程开新连接，静态假设不成立）。

### 1.2 功能定位

**事后归因**，不改变抓包本身：

```
tshark 全量抓 pcap (不动)  ⊕  psutil 500ms 轮询连接表 → 时间线
                     ↓ 离线 join
        flows_labeled.json — 每条流打 PID 标签
```

三值标签（核心设计：**如实上报，永不猜测**）：

| 标签 | 含义 | 判定 |
|------|------|------|
| `target` | 目标进程的流量 | canonical 五元组+时间窗 命中时间线且 pid ∈ 目标集 |
| `background` | 归因到了别的进程 | 命中时间线但 pid ∉ 目标集 |
| `unattributed` | 无法归因 | 无匹配——漏网告警对象，ETW 二期升级的量化依据 |

产出 report：三值字节占比、进程流量 TopN、`etw_phase2_trigger` 布尔（unattributed >2%）。

---

## 2. 工作流程

### 2.1 采集时序（时序错一次，数据就废）

```
t0: tshark 启动 ──等 pcap size>0 才算就绪 (Npcap 开接口 1-3s)──► 真正开抓
t1: ConnRecorder.start()   ← 晚于 tshark 就绪
    [目标应用运行 / goto 站点 …]
t2: (可选) {"op":"manifest"} 导出 chrome request 语义真值
t3: tshark.stop()          ← 先停抓包
t4: ConnRecorder.stop()    ← 后停录制 —— 保证 pcap 窗 ⊆ 时间线窗
```

### 2.2 归因流程（join_flows.join）

```
pcap ──tshark -T fields──► 包级字段 ──canonical 五元组聚合──► 流表
                                                (端点按 (int(ip), port) 数值序, 小端点在前)
时间线 jsonl ──load_timeline──► {canonical_key: [(t_open, t_close, pid, proc)] 区间表}

每条流 [first_ts, last_ts] × 同键区间, 容差 tol = max(1s, 2×轮询间隔):
    交叠最长者胜出 (同五元组跨时间复用消歧)
    ├─ 命中 → label = target / background (按 pid)
    ├─ 未命中且有 legacy 索引 → 本地端点回退 (via=local-fallback, 降级模式)
    └─ 未命中 → unattributed
```

---

## 3. 开发过程中遇到的问题与解决（实测记录）

按发现代价排序，每条都是真实踩坑→定位→修复，非推测：

| # | 遇到的问题 | 定位过程 | 解决 |
|---|-----------|----------|------|
| 1 | **首测 join 后 96% 流量 unattributed** | 对比 pcap 流键与时间线键：pcap 最早包在 T+5.6s，python 请求 T+3.5s 发完——**请求根本没进 pcap**。tshark 进程起了≠在抓 | 就绪判定改为 pcap 文件 size>0（Npcap 开接口 1-3s）；二次分类发现"真实漏网"全部是多播噪音后确认 join 本身无误 |
| 2 | **e2e 首次交叉对账 0%** | 两层原因：①测试脚本先停 recorder 后停 tshark，pcap 尾部 165KB 落在时间线覆盖窗外→假性 unattributed；②浏览器已关才 resolve_pids("chrome.exe")，拿到的是**用户自己开着的 18 个 chrome**，真正的 driver 浏览器（PID 15368, 1.6MB）被标成 background | ①固化停止顺序：先 tshark 后 recorder；②目标 PID 用启动前后**差集**获取，不用事后名字解析。修正后 100% 对账 |
| 3 | **chrome_driver 新加的 manifest op 返回 "unknown op"** | 新起的 driver 进程没接管 9322 端口——上次优酷实操的**残留旧服务在偷答** | 起服务前探测端口空闲 + 发 manifest op 探活确认是新代码；清理 4 个残留 python 进程 |
| 4 | **单包流（裸 ACK）永不匹配** | 4 条"漏网"全是 first_ts==last_ts 的瞬时流，`ov = min(last,t1)-max(first,t0)` 恒为 0，而接纳条件是 `ov > 0`——即使瞬时点完全落在区间内也选不中 | 接纳条件改 `ov >= 0`，best_ov 从 -1 起步（join_flows.py:201） |
| 5 | **归因结果进程名显示 `?(20816)` 而非 python.exe** | close 事件不带 proc 字段，区间重建时把 open 时的进程名丢了 | load_timeline 改为 open 时缓存 (t_open, proc) 二元组，close 时带回（join_flows.py:134） |
| 6 | **tshark fields 报 "Some fields aren't valid"** | 命令拼装 `" -e ".join(FIELDS)` 把所有字段拼成了一个参数 | 改为逐字段 `-e` 循环拼接 |
| 7 | **`python -m tools.etljoin` 报 "cannot be directly executed"** | 缺 `__main__.py`（`python -m` 找它而非 `__init__.py`） | 补 3 行 `__main__.py` |
| 8 | **GBK 控制台输出中文/emoji 崩溃、PowerShell 子进程输出乱码** | Windows 控制台默认 GBK（本会话两次触发：'▶' 字符、'↔' 字符） | 照抄 platform_compat 惯例：所有入口 `stdout.reconfigure(utf-8)` + subprocess 一律 `encoding="utf-8"` |

---

## 4. 设计层面如何规避风险

每条设计决策都对应一个明确的失效模式，不是防御性堆砌：

| 风险 | 规避设计 | 落点 |
|------|----------|------|
| **误配（把 A 的流标成 B 的 PID）——最严重风险** | ① 三值标签：匹配不上就 unattributed，绝不从候选里"猜最近的"；② 区间模型：每条归因都要求五元组**和时间窗同时**命中，只信区间内事件 | join_flows.py:216 |
| 同五元组端口复用（TIME_WAIT 回收后 B 复用 A 的端口） | 交叠**最长**区间胜出——A 的流窗口与 A 的区间交叠必然长于与 B 的，时间维度天然消歧 | join_flows.py:201 |
| PID 复用（目标退出后 PID 被系统分配给新进程） | 区间绑定 (key, pid) 二元组，open/close 事件成对出现；PID 换主 = 新区间，前后不串 | conn_recorder 区间模型 |
| pcap 端点方向与 psutil laddr/raddr 方向不一致（本机做客户端 or 服务器） | canonical 键把两端点按 (int(ip), port) 数值序排序，小端点在前——与"谁是本地"无关 | join_flows.py:46-67 |
| IP 字符串排序错误（"9.x" > "10.x" 字典序陷阱） | 排序键用 `int(ipaddress.ip_address(ip))` 数值序 | join_flows.py:46 |
| 时钟微小偏差（采集进程与系统时钟读取时点差） | 容差 tol = max(1s, 2×interval) 同时扩展区间两端 | join_flows.py:233 |
| 轮询超时累积漂移（单轮查询 >interval 时越跑越慢） | deadline 对齐策略：超时则重新对齐节拍，不追帧 | conn_recorder.py:186 |
| 单轮查询失败（权限/驱动异常）杀掉整个录制 | err 事件落盘后继续下一轮，失败可量化 | conn_recorder.py:158 |
| 异常停止留半成品文件 | 未闭合的 open 区间以 t1=t0 兜底收尾——区间退化为瞬时点仍可被容差覆盖，数据不丢 | join_flows.py:161 |
| **盲区被掩盖（看起来都归因了，其实丢了一片）** | 一切原理性不可见都量化上报：无远端 UDP 计入心跳 n_anon、IPv6/异常包计入 skipped_v6/skipped_other、时间窗外不计入断言——宁可暴露"我不行"，不给虚假的 100% | conn_recorder/join_flows 全程 |
| 原理性盲区最终伤害数据质量 | 写死 ETW 二期触发线：unattributed 字节 >2% **且影响数据质量** → 启动 ETW 路线（预案已在计划文件内自包含） | summary.etw_phase2_trigger |
| 旧数据浪费（升级前抓的只有 netstat 快照） | 降级数据源：兼容读 capture_controller 的 `_processes.json`，本地端点回退匹配（via=local-fallback 标记，可信度可区分） | join_flows.py:165 |
| 进程名时效陷阱（事后解析拿到别人的实例） | CLI `--name` 帮助文本明示"抓包后进程已退场时不准，优先 --pid"；正确用法（PID 差集）写入 knowledge | join_flows.py:295 |

**已知且明示的边界**（docstring 写死，不算缺陷）：
- 轮询间隙（<2×interval=1s）内生灭的连接不可见；
- 未 connect 的 UDP sendto（含部分 QUIC）无 raddr 无法五元组关联；
- 多播/SSDP/mDNS 是系统级流量，本来就不在连接表里；
- IPv6 当前跳过（计数上报）。

---

## 5. 验收与测试：怎么保证不漏、怎么保证纯净

### 5.1 两层验证体系

**金标准自测（selftest.py，可重复回归）**——用"已知答案"验证机制：

```
起 tshark(等就绪) → 起时间线 → 当前 python 进程发 2 条已知 HTTP →
先停 tshark 后停时间线 → join → 6 项断言
```

| 断言 | 验证什么 |
|------|----------|
| HTTP 请求全部成功 | 金标准前提成立（请求真发了） |
| python 流被标 target | 归因正确命中已知答案 |
| via=5tuple | 走的是精确五元组匹配，不是降级回退 |
| proc=python.exe | 进程名完整传递 |
| **时长≥2×间隔的公网 TCP 零漏网** | 完备性（见 5.2） |
| 轮询间隙短命流单独计数（≤8 条） | 盲区被量化而非掩盖 |

**浏览器 e2e 双源交叉验证**——用两条**独立证据链**互证：

```
证据链 1 (语义层): chrome_driver CDP 监听 ctx.on("request") → manifest
                   —— 浏览器自己声明的"我访问了哪些 host"
证据链 2 (网络层): tshark pcap + psutil 时间线 → join 归因到 driver PID 的流
                   —— 网络上观测到的"这个进程实际连了哪些 IP"
对照: DNS 解析记录做 IP→host 桥, 两个 host 集合求重合
```

结果：manifest 3/3 host 全对上（www.iana.org 1.37MB / example.com 14KB / cse.google.com 660B）= **100%**（目标 ≥90%）。两条完全独立的测量路径收敛到同一答案——这是比单点测试强得多的证据。

### 5.2 "不漏"的保证逻辑（有数学依据，不是许愿）

核心断言"时长 ≥2×轮询间隔的流零漏网"成立的原因：

一条流存活时长 ≥ 2×interval = 1s，则它必然**横跨至少一个完整的轮询时点**——
无论连接在哪一刻建立，下一个 poll tick（≤0.5s 后）必然看到它存在于连接表，
open 事件必然落盘。所以这类流漏掉只有一种可能：**join/recorder 有 bug**，
因此它当硬断言（fail 即回归失败）。

反过来，存活 <1s 的连接可能恰好落在两个 tick 之间，原理上看不见——
这部分**不假装覆盖**，软上报计数。这就是"不漏"的诚实定义：
> 能看见的，一个不漏（硬保证）；看不见的，量化上报（软暴露），累计超 2% 触发 ETW 二期。

实测：自测中时长≥1s 的公网 TCP 流零漏网；间隙短命流 0 条；e2e 中 unattributed 2.16%，其中主要是多播/SSDP 噪音（本来就不该归因），公网流量归因完整。

### 5.3 "纯净"的保证逻辑

纯净度的定义不是"过滤掉杂包"，而是**每个字节带 provenance（来源标签）**：

- `label=target` 的流 = 纯净数据集（直接进训练集）；
- `label=background` = 明确归因到别的进程的杂包（claude.com/discord 等），**可剔除且剔得有依据**——不是靠 AI 猜域名，是靠内核连接表的 PID；
- `label=unattributed` = 存疑区，人工/规则二次分诊。

与旧"AI 域名过滤"路线的本质区别：域名清单永远列不全（优酷就有 ott.cibntv.net 这种非 youku.com 的专属 CDN），而 PID 归因**与站点无关**——目标进程新建的任何连接、任何 CDN、任何 QUIC 流都会被正确打标。这也是四个执行形态（web/桌面/native/游戏）共用同一套归因的原因。

e2e 中反向也验证了：join 准确把 claude.exe / wetype / cloudmusic 的背景流标成 background 并列出 TopN——杂包不仅没混入，还被点名了。

### 5.4 回归方式

```bash
python -m tools.etljoin selftest     # 每次改动后跑, 6 断言全绿
```

---

## 6. 代码架构与文件

### 6.1 文件清单（tools/etljoin/，共 6 文件 ~700 行）

| 文件 | 职责 | 关键符号（行号） |
|------|------|------------------|
| `conn_recorder.py` | psutil 轮询线程 + 事件落盘 | `ConnRecorder`(:70) start/stop/snapshot；`resolve_pids`(:49)；`_loop`(:141) |
| `join_flows.py` | join 引擎 + CLI | `canonical_flow`(:55)/`canonical_key`(:64)；`extract_flows`(:79)；`load_timeline`(:134)；`load_legacy`(:165)；`_best_interval`(:201)；`join`(:216)；`main`(:282) |
| `selftest.py` | 金标准自测 | `main`(:44)，6 断言 |
| `conn_recorder_cli.py` | record 子命令 | `main`(:13) |
| `__init__.py` / `__main__.py` | `python -m` 分发 | record / join / selftest |

外部协作：`platform_compat.py`（find_tshark / 网卡检测，只读复用）；`chrome_driver.py` 新增 `{"op":"manifest"}`(:78) + `ctx.on("request")`(:178-180)。

### 6.2 数据 schema（合成示例）

**conns_timeline.jsonl**：
```json
{"ev":"start","ts":1787627900.1,"interval":0.5,"psutil":"7.2.2"}
{"ev":"open","ts":1787627900.6,"proto":"TCP","lip":"10.0.0.5","lport":52341,"rip":"93.184.216.34","rport":80,"pid":4242,"status":"ESTABLISHED","proc":"python.exe"}
{"ev":"close","ts":1787627910.3,"proto":"TCP","lip":"10.0.0.5","lport":52341,"rip":"93.184.216.34","rport":80,"pid":4242,"status":"CLOSE_WAIT"}
{"ev":"poll","ts":1787627900.6,"n":37,"n_anon":12}
{"ev":"err","ts":1787627901.1,"msg":"AccessDenied: ..."}
{"ev":"stop","ts":1787627960.0,"duration":59.9,"events":1204}
```

**flows_labeled.json**：
```json
{"meta": {"pcap":"x.pcapng","timeline":"x.jsonl","target_pids":[4242],
          "poll_interval_s":0.5,"tolerance_s":1.0,"pcap_stats":{"packets":900,"skipped_v6":40}},
 "flows": [{"proto":"TCP","a_ip":"10.0.0.5","a_port":52341,"b_ip":"93.184.216.34","b_port":80,
            "pkts":14,"bytes":8728,"first_ts":1787627900.7,"last_ts":1787627903.2,
            "pid":4242,"proc":"python.exe","label":"target","via":"5tuple"}],
 "summary": {"total_bytes":184983,"bytes_by_label":{"target":10399,"background":549,"unattributed":23630},
             "unattributed_ratio":0.014,"top_processes":[["chrome.exe(15368)",1646622]],
             "etw_phase2_trigger":false}}
```

---

## 7. 一页速查

```bash
# 回归
python -m tools.etljoin selftest

# 采集 → 归因（时序: recorder 后启先停）
tshark -i <iface> -w app.pcapng -a duration:60 &
python -m tools.etljoin record --out app.conns.jsonl --duration 60
python -m tools.etljoin join app.pcapng --timeline app.conns.jsonl --pid <目标PID>

# 浏览器 e2e 双源验证
chrome_driver → {"op":"manifest"} ↔ join target 流 host 集合, 重合率 ≥90%
```
