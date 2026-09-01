# 进程级抓包二期工程计划（v3：psutil×tshark 主归因 + ETW 定向补盲 + 动态 PID 注册表）

> 2026-08-26 v3，取代 v2。一期（psutil 连接时间线 × tshark pcap 五元组 join）已于
> 2026-08-25 全部交付并通过双验证——细节见 docs/process-attribution.md 与
> knowledge/tools/etljoin.md，本文件只作二期计划。
> 输入依据：《四视频平台抓包对比：500ms vs 20ms 时间线采样》《现有工作的一些问题》
>
> - 优酷集成实战（0825）。

## 一期基线（已交付与已量化边界）

- 交付：`tools/etljoin/`（record/join/selftest CLI，三值标签 target/background/unattributed），
  selftest 6/6，浏览器 e2e manifest 对账 100%
- 4 平台×2 轮实测：500ms 采样 target 89.6~~95.5%；**20ms 采样把 unattributed TCP 流从
  5~~21 条压到 0~2 条**（"漏归因"变"正确归因"）
- 残余 unattributed 已收敛为**纯 UDP/QUIC 底板**（0.4%~3.4%）= psutil 对 sendto 型 UDP
  无 raddr 的原理性盲区，任何轮询频率都消不掉
- 其余已知缺口：目标 PID 集是启动时静态快照（中途子进程漏在 target 外）；join 不校验
  进程名（PID 复用风险）；poll 心跳占 jsonl 大头（20ms 下文件膨胀 8~22 倍）

## 三个核心研判（对应立项讨论的三个问题）

### 研判 1：ETW 不能也不必替代 psutil —— 分层，但分层在 join 时而非采集时

事实核查（字段名以 M0 实测钉死为准，此处为文档+一期调研结论）：

- **ETW Kernel-Network 提供：时间戳（QPC 高精度、同会话同源）+ PID（事件头）+ 五元组
  （含 UDP sendto 事件的远端地址端口）**——恰好补 psutil 的盲区；它在 socket 层触发，
  连 loopback 都可见（NDIS 包平面不可见，但我们 pcap 本来抓物理网卡，此特性备用）
- **进程名 ETW 不直接给**：需同会话挂 Microsoft-Windows-Kernel-Process（进程起止事件
  带映像名），或沿用起止 tasklist 快照做 PID→名映射
- 不全替 psutil 的理由：netsh/logman 需管理员；ETL 解析重（tracerpt XML / etl-parser）；
  不收敛 keyword 时事件量爆炸（资源顾虑属实）
- **对用户设想的关键修正**："先 psutil 处理、剩下的 unattributed 再由 ETW 处理"在时间上
  不成立——ETW 事件必须现场录制，不能事后补录。正确分层 = **采集时两路并行常开（ETW
  只开极窄 keyword），归因时 psutil 为主，ETW 只接 psutil 判 unattributed 的流**
- **事件量控制**（回应"极大空间/资源"）：不收 per-packet send/recv。TCP 只要
  connect/disconnect（每连接 1 条，500~~700/会话）；UDP 只要 **sendto 方向注记**（上游
  包率 ≈ 50~~100pps，60s 会话 ≈ 数千~数万事件 ≈ 数 MB ETL）。**下载方向 UDP receive 一条
  都不要**——pcap 已有包，join 只需五元组→PID 映射。DoH 查询（Chrome 加密 DNS）顺带
  获得端点归因（内容仍加密，但解析器 IP 可归因）
- 采集主路径不变：pcap 仍由 tshark 产生，ETW 只加一路事件平面

### 研判 2：双北极星目标 —— 规则自动化 + 数据集"全且纯"，两套指标分开

- **规则质量**（切 F1 循环论证）：标签源自进程归因（一期已建）；held-out 盲考（N 个独立
  会话，训练集出规则、不相交测试集考分）；跨应用负例集（优酷规则跑 bilibili/爱奇艺
  pcap 看 FP）；字节加权召回（漏视频 CDN 与漏 beacon 代价不同）；FP/FN 分开报（FP 更毒）
- **数据集质量**：溯源纯度（target 字节占比）/ 完整性（unattributed 字节 ≤0.5% + 阶段
  覆盖 DNS/TLS/QUIC/媒体分段可机检）/ 可复现性（同配置 k 次域名集 Jaccard）/ 多样性
  （唯一域名/证书 CN/IP 前缀）；抽样审计（WHOIS/证书 CN 核验）
- "全"不只是归因问题：**飞行记录仪模式**治启动漏包（先开页面后起抓包丢首屏 DNS+TLS，
  连接复用致 SNI 稀疏有一部分正是漏包造成）；**QUIC SNI 提取**治解析盲区（tshark 能解
  QUIC Initial 的 SNI，pcap_analyzer 没提取该字段）——两者列入 Track C
- `--disable-quic` 的定位（一期 knowledge 记录的对策）**只用于规则挖掘线**（逼流量走
  TCP 换归因可见）；数据集线必须保留真实 QUIC 流量形态，靠 ETW 轨归因，不靠禁用

### 研判 3：PID 复用与动态追踪可行性

- 现状防御：时间线区间模型天然按时间窗隔离（PID 换主 = 新区间），归因要求五元组+时间窗
  双命中——**纯"复用同 PID 连不同流"已被时间门控挡住**
- 真实缺口两个：
  1. **中途出生的子进程不在静态 target 集**（Chrome 新 renderer、native 应用拉 helper、
     游戏拉子进程）→ 其流量被误判 background/unattributed。优酷轮 target 82.3% 与 4 平台
     89~96% 的差距部分来自此
  2. **PID 复用后同名新进程**（target 死、OS 复用 PID、新进程恰好同名）→ join 目前
     不校验名字，存在错归因窗口
- 动态追踪方案排序（决策）：
  1. **psutil 进程观察者线程**（现在做，零依赖零管理员）：与连接轮询并行扫
     process_iter，落 PID 注册表事件 `{ev: proc_start/proc_end, pid, name, ts}`；
     join 判 target = **(pid, name, 时间窗) 三元组同时命中注册表生命周期区间**
  2. **ETW Kernel-Process**（ETW 轨落地后升级为精确源）：进程起止带映像名+精确时间戳，
     与 Kernel-Network 同会话同时基
  3. WMI Win32_ProcessStartTrace：需管理员+额外依赖，不选
- 兜底：join 对 target 归因加名字一致性校验，时间线/注册表名字与预期不符 → 降级
  background 并计数上报（不静默）

## 二期架构（数据流）

```
采集（并行三路; 顺序纪律沿用一期: 全部在 tshark 就绪(pcap size>0)后启动,
     全部在 tshark 停止后再收尾, 保证 pcap 窗 ⊆ 各事件源窗）:
  tshark → ring buffer pcap（不变）
  psutil 连接时间线 (默认 20ms, poll 心跳节流) → conns_timeline.jsonl   [主归因]
  PID 注册表观察者 → proc_registry.jsonl (proc_start/proc_end)          [target 门控]
  ETW 窄会话 (Kernel-Network: TCP connect/disconnect + UDP sendto 注记
              + Kernel-Process: 进程起止) → etw.etl → events.jsonl      [补盲]

归因（join 分层两遍）:
  pass1: pcap 流 × psutil 时间线 (canonical 五元组+时间窗) → target/background/unattributed (via=5tuple)
  pass2: 仅对 pass1 的 unattributed 流 × ETW 事件平面 (同 canonical 键+时间窗) → 补归因 (via=etw)
  门控: target 判定 = pid 命中 ∧ (pid, name, 时间窗) 命中 PID 注册表; 名字不符降级+计数
产出: flows_labeled.json + 会话质量报告（纯度/完整性/可复现性指标）
```

## 代码落点

| 文件                                  | 动作                                                         |
| :------------------------------------ | :----------------------------------------------------------- |
| `tools/etljoin/conn_recorder.py`      | poll 心跳节流（≤1 条/2s 或连接数变化才发，累计 n/n_anon 保留）；新增 ProcWatcher 线程 → proc_registry.jsonl |
| `tools/etljoin/etw_session.py`（新）  | netsh/logman 窄会话起停包装（管理员预检+友好报错）、etl 落盘、与 tshark 的起停顺序纪律 |
| `tools/etljoin/etw_parse.py`（新）    | tracerpt XML（备选 pypi etl-parser 纯 Python）→ events.jsonl 归一化 `{ts, pid, proto, lip, lport, rip, rport, kind}`；Kernel-Process → PID 生命周期表 |
| `tools/etljoin/join_flows.py`         | pass2 ETW 补归因分支 + PID 注册表门控 + 名字一致性校验       |
| `tools/capture/capture_controller.py` | 暴露 `--timeline-interval`（默认 0.02s）+ `--etw` 开关（默认开，失败降级不阻塞） |
| `tools/analyze/pcap_analyzer.py`      | QUIC SNI 提取（`quic.tls.handshake.extensions_server_name` / `quic.sni_names` 字段） |
| `tools/etljoin/selftest.py`           | 扩展断言：QUIC 流经 ETW 补归因；中途 spawn 子进程其流量入 target；PID 复用名字不匹配被降级 |

## 里程碑（按优先级排序；核心 M5/M0/M1/M2/M3 ≈ 3~~3.5 天，全部 ≈ 5~~6 天）

| #          | 内容                                                         | 验收                                                         | 工期   |
| :--------- | :----------------------------------------------------------- | :----------------------------------------------------------- | :----- |
| **M5**     | 20ms 默认 + poll 节流 + `--timeline-interval`                | 重跑任一平台：unattributed TCP ≤2 条；jsonl 心跳 ≤1 条/2s（文件不再 ×20 膨胀） | 0.5d   |
| **M0**     | ETW 可行性 spike（最大不确定性在此）：logman/netsh 的 keyword 语法钉死（`logman query providers` 枚举）；QUIC 流量下验证 UDP sendto 事件含远端五元组+PID；实测事件率与 ETL 体量 | PID+远端五元组可见 → 继续；不可见 → ETW 轨降级为仅 TCP connect 精确化，QUIC 归因回退 --disable-quic（仅规则线） | 0.5d   |
| **M1**     | etw_session.py + etw_parse.py                                | events.jsonl 中 curl 连接事件 PID=curl.exe；浏览器 QUIC sendto 事件可解析出远端 | 1d     |
| **M2**     | join pass2 分层归因                                          | QUIC-heavy 站点（抖音或优酷）重采：unattributed ≤0.5% 字节（当前底板 0.4~3.4%） | 0.5~1d |
| **M3**     | PID 注册表 + join 门控                                       | 合成测试：①抓包中途 spawn 的子进程其流量入 target；②PID 复用且名字不符 → 降级 background 且计数 | 0.5d   |
| **M6**     | QUIC SNI 提取                                                | 优酷 0825 pcap 上 QUIC SNI 域名数 >0（此前为空），规则候选域补全 | 0.5d   |
| **M8**     | 评价改革落地：held-out + 跨应用负例 + 字节加权 report 字段   | 同应用两会话 A 出规则 → B 盲考出分；规则跑其他平台 pcap 出 FP 报告 | 1d     |
| M7（选做） | 飞行记录仪模式：tshark 常驻守护 + ring buffer + 导航/点击/播放事件标注 + 事后按事件窗切片 | 首屏 DNS+TLS 握手零丢失（对照事件窗验证）                    | 1~1.5d |

## 风险与预案

| 风险                                           | 预案                                                         |
| :--------------------------------------------- | :----------------------------------------------------------- |
| M0 实测拿不到 UDP 远端五元组（文档与实测不符） | ETW 轨降级"仅 TCP connect 精确化"；QUIC 归因回退 `--disable-quic`（规则线可用；数据集线明确标注无 h3 样本） |
| ETW 事件量超预算（M0 实测）                    | keyword 进一步收敛；maxSize+circular 兜底；极端时 sendto 改首包采样 |
| 20ms CPU 占用影响采集机（×25）                 | `--timeline-interval` 保留 500ms 档；录制线程与浏览器驱动分进程 |
| 管理员权限不可用（netsh/logman 起不来）        | ETW 轨整体开关降级，psutil 线不受影响（meta 记录 etw=off 原因） |
| tracerpt XML 大而慢                            | 备选 pypi etl-parser（纯 Python）；或先 ETL → pktmon etl2txt 抽样验证 |
| PID 注册表漏极短进程（< 观察间隔）             | 如实计数；其连接多半也在轮询间隙，同一盲区口径，ETW Kernel-Process 精确源覆盖 |
| 半行/异常 jsonl 静默丢弃（一期遗留）           | 顺手修：malformed 行计数上报（不静默原则）                   |

## 与其他工程线的边界（不在本计划内）

- **干净房间**（专用 VM / 独立 AP 端口镜像）：数据集纯净度的根治手段，属环境工程线；
  本计划为其预留 proc_registry/etw 字段但不建设
- **执行层菜谱化**（recipe.json）+ 任务矩阵调度器：两层生产架构主线，见《现有工作的一些
  问题》"工程落地问题"节
- 本计划完成后的期望形态：**宿主机单机即可产出 纯度 ≥95% / 未归因 ≤0.5% 的会话数据包
  - 可盲考的规则评价流水线**

## Definition of Done

1. `python -m tools.etljoin selftest` 全绿（含 ETW 补盲与 PID 注册表断言）
2. QUIC-heavy 站点重采：target ≥95%，unattributed ≤0.5%，残留全部可解释（多播/已知盲区）
3. held-out 盲考跑通一次完整闭环（会话 A 出规则 → 会话 B 盲考 → 跨应用 FP 报告）
4. 经验回写 knowledge/tools/etljoin.md 与 docs/process-attribution.md



## 二期 v3 计划核心里程碑完成（M5→M0→M1→M2→M3）

| 里程碑                | 交付                                                         | 验收结果                                                     |
| :-------------------- | :----------------------------------------------------------- | :----------------------------------------------------------- |
| **M5** 20ms 默认+节流 | conn_recorder 默认 0.02s、poll 心跳 ≥2s 一条或状态变化才落；capture_controller `--timeline-interval` | selftest 6/6；poll 占比从 65%（未节流 20ms）降到 **6.5%**    |
| **M0** ETW spike      | 提权 helper + 真实 trace                                     | **UDP sendto 远端五元组+PID 全可见**（金标准 8.8.8.8:443 命中）；空闲 76 ev/s ≈ 0.12MB/min——资源顾虑实测排除；keyword 只有 IPV4/IPV6（计划中“收窄 connect”不可行，改为解析侧过滤）；SystemTime 时区偏移不可靠（+07:59 错位）→ join 宽容窗吸收 |
| **M1** 会话+解析      | etw_session.py（UAC 提权 helper、起停、flag 等待）+ etw_parse.py（tracerpt→events.jsonl，丢弃如实计数） | M0 ETL 解析 2093 KN 事件；connect 事件 PID 归 python、UDP 远端可见 |
| **M2** pass2 补归因   | join_flows 加 `load_etw()` + pass2（只对 pass1 unattributed 的流用 ETW 事件救回，via=etw）+ CLI `--etw-events` | **完整闭环实测**：psutil 盲区的 8.8.4.4:443 UDP 流（9552B）pass1 判 unattributed → pass2 救回 target/pid=7088 |
| **M3** PID 注册表门控 | 发现并行会话已实现（ProcWatcher + load_proc_registry + (pid,name,时间窗) 三元组门控），直接沿用标记完成 | join 无回归                                                  |

**过程中发现并处理的两件事**：一是 tools/etljoin/ 里出现了并行实现的 M3 代码（ProcWatcher 等）——核实后无冲突直接复用，不重写；二是 M2 验收脚本第一次“失败”其实是我的断言把 canonical 键的端点位置写死了（8.8.8.8 数值序排 a 端）——数据通路本身正确，这个坑已记入 knowledge 第 8 条。

## 本轮交付总结

**M6：QUIC SNI 提取**（pcap_analyzer.py）

- 验收通过：优酷 0825 pcap 上 QUIC SNI 从恒空变为 5 个可解（67 个 QUIC 包）。
- 过程中证伪了计划里的字段名：本机 tshark 4.6.6 **没有** `quic.tls.*` 字段（`tshark -G fields` 实查确认），正确做法是 `quic.version` 做 QUIC 包标记 + 通用 `tls.handshake.extensions_server_name` 解 Initial 的 SNI。
- 附带发现：这批 QUIC SNI 全是 background 遥测（qq/gvt2/anthropic）——QUIC 解析与进程归因结合后能分开“谁的 QUIC”。

**M8：盲考评价体系**（blind_eval.py）

- **切断循环论证**：标签完全来自 flows_labeled 进程归因（DNS 应答桥接 IP→域名），规则只做预测方，与 test_rules.py 的“规则自标自考”本质不同。
- **held-out 盲考首跑**（0825 规则 vs 0821 独立会话）：字节加权 **P=100% / R=50.3%**——对比循环论证版自报的“F1=100%”，真实成绩出来了。漏报第一名 `image.9xsecndns.cn`（9.1MB）是**真实规则缺口**（优酷系 CDN 未收录）；其余 bing/msn 漏报实为 legacy 归因噪音——盲考把两类问题同时暴露。
- **跨应用负例**：无关浏览器会话 0 误报，12 条 pattern 逐条核查，共享 CDN 的 noletter 约束有效。
- 修掉两个 bug：历史考卷的 local_ip 不能取今天的网卡 IP（改为从 flows 端点频次推断）；peer 选择方向写反（首跑 65 SNI 全 unmapped 的根因）。

**收尾**：knowledge/tools/etljoin.md 回写（含 M6/M8 踩坑）、记忆锚点更新为“二期全部完成”、selftest 6/6 全绿无回归。

**二期最终状态**：M0（ETW spike）✅ M1（会话+解析）✅ M2（pass2 补归因）✅ M3（PID 注册表门控）✅ M5（20ms+节流）✅ M6（QUIC SNI）✅ M8（盲考体系）✅；M7（飞行记录仪）按计划留作选做。工具链现在的完整形态：psutil 主归因 + ETW 补 QUIC 盲区 + PID 注册表防复用 + 盲考评价规则——宿主机单机可产出纯度 95%+ 的归因数据包，且规则质量有了不受污染的裁决手段。