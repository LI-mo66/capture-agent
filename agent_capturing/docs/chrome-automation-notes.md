# Chrome 自动化抓包 — 过程记录与固化 (2026-08-28)

> 目的：记录真实 Chrome 自动化抓包过程中遇到的问题、优化点、可固化的操作，
> 供后续所有 Chrome 场景（4700 应用的 web/桌面形态）复用，降低编排成本。
> 关联：`tools/capture/chrome_auto_capture.py`（固化脚本）、`CHANGELOG.md`（代码变更记录）。

## 1. 为什么需要这份记录

- 之前的手工流程：起 Chrome → 手工起 capture_controller → 等就绪 → 手工开标签 →
  手工复制 join 命令 → 手工核对标签。一次 ~5 分钟纯手工，且容易踩坑（见 §3）。
- 目标：`python tools/capture/chrome_auto_capture.py --app xx --urls ...` 一条命令
  完成「拉起 → 抓包 → 中途开新标签 → join → 验证摘要」。

## 2. 自动化编排（固化脚本做的事）

| 步骤 | 动作 | 验证点 |
|---|---|---|
| 1 | playwright 拉真实 Chrome（channel=chrome, 可见窗口）+ tab1 | 首屏流量 |
| 2 | 子进程跑 capture_controller `--target-name chrome.exe`（可加 `--target-root <脚本pid>`） | 归属时间线产物 |
| 3 | 等 tshark 就绪 → 逐个开新标签（中途新进程） | 树成员收编 |
| 4 | 可选第二实例（独立 user-data-dir） | 同名非目标树 → background |
| 5 | 等抓包自然结束（duration/stall） | 停止时序 |
| 6 | 按提示命令同参自动 join + 验证摘要 + report JSON | 标签正确性 |

## 3. 过程中遇到的问题（实测记录）

### 3.1 tshark 接口参数的两个坑

1. `tshark -D` 输出的行首有 `1. ` 序号，直接整行传给 `-i` 会报
   `Error opening adapter: 文件名、目录名或卷标语法不正确。(123)`。
   → `-i` 必须用裸设备名 `\Device\NPF_{GUID}` 或纯索引号。
2. `Get-NetAdapter .InterfaceGuid` 返回的 GUID **自带花括号**，外层再包 `{}` 会变
   双括号 `{{...}}` → `找不到网络接口。(2150891563)`。
   → 先 `.Trim('{}')` 再包一层（`capture_controller.get_default_interface` 已正确处理）。

### 3.2 Npcap 非管理员抓包

- 本机未提权（admin=False），但 tshark 能正常抓包 —— Npcap 装了"允许非管理员
  捕获"选项。抓不到流量时先 `Get-NetRoute` 确认默认网卡，再确认 Npcap 选项。

### 3.3 网络代理/沙箱环境导致 pcap 抓空

- 首次尝试时 HTTP 请求成功但 pcap 只有 440B：流量走了 tshark 看不见的路径
  （代理/回环）。换默认路由网卡（以太网）后 73 个 IP 包可见。
- → 归因验证必须确认「流量真的经过被抓网卡」，否则 target=0B 是环境问题不是代码问题。

### 3.4 Chrome 网络服务在 browser 进程内（架构性发现）

- 实测/架构：Chrome 的 network service 跑在 browser 根进程里，新标签的渲染进程
  **几乎不产生网络流量**。所以"中途新标签=新进程有流量"在 Chrome 上不成立，
  Edge13 式漏报的真正根因是**浏览器根进程没进启动快照**（启动时序竞态）：
  agent 拉浏览器在 resolve_pids 之后，或浏览器中途重启。
- → 对策：`--target-root <agent/脚本自身pid>`——浏览器是 agent 的子进程，
  ppid 祖先链自动把整棵树（含中途重启）收编为 target。已固化进
  `capture_controller --target-root` 和 `chrome_auto_capture.py`（默认开启 self-root）。

### 3.5 同名进程：默认"名字即归属"，实例精度是可选项

- **默认语义（用户确认）**：只要是 chrome.exe，不论早出现晚出现、不论哪个实例，
  流量都算 target —— "只要 pid 还属于 chrome.exe，数据包就是它的"。
  时间线区间 proc 就是"流发生时该 pid 的名字"，直接做主判据。
- 实例 B（独立 user-data-dir 的第二个 chrome）在默认语义下**也算 target**。
- **实例精度（可选 `--instance-precise`）**：需要"只收 agent 驱动的实例"的采集
  场景才用 —— 此时非目标树的同名进程（用户自己开的 chrome）排除为 background。
  上一轮实验的"实例 B 排除 27 条"就是实例精度模式的结果。

### 3.6 就绪判定要排除 dns_queries.pcap

- capture_controller 会并行起一个只抓 `udp port 53` 的 tshark，它比主抓包更早
  产出数据。就绪轮询若看所有 `*.pcap` 会提前触发 → 必须按 `app_*` 前缀过滤。

### 3.7 playwright launch() 不一定自带默认 context

- `browser.launch()` 后 `browser.contexts` 可能为空（IndexError: list index out of
  range）。chrome_driver.py 早有兜底 `contexts[0] if contexts else new_context()`，
  固化脚本第一次抄漏了 → 首跑即崩。已修。
- → 复用仓库既有驱动代码时，把它的边界处理一起抄，别只抄主路径。

### 3.8 目标站点不可达会让自动化整条崩掉（选 URL 先测连通性）

- 实测 `https://www.wikipedia.org/` 在本机 15s 超时不可达（环境网络限制），
  `example.com / iana.org / example.org` 正常。首次实验因 tab2 goto 超时 30s
  直接抛异常，整次抓包连带中断。
- → ① 自动化脚本对每次 goto 做 try/except，超时记录后继续，不崩整次；
  ② 跑抓包前先对目标 URL 做连通性探测（脚本可加 `--probe` 步骤）。

### 3.9 脚本崩溃会留下孤儿 tshark 继续抓包（重要）

- 实测：脚本异常退出时 finally 只 terminate 了 capture_controller 的 python
  进程，它的 tshark 子进程**成了孤儿继续抓**——2 个 tshark 又抓了 2.5 分钟，
  pcap 从 1.3MB 涨到 8.6MB 桌面噪音。
- → 收尾必须 `taskkill /PID <父pid> /T /F` 杀整棵进程树（已修）。

### 3.10 Chrome 网络服务架构（实测确认）

- 真实抓包确认：**所有 chrome 网络流都挂在 browser 根进程 pid 上**（本次 15 条
  chrome 流全部是根 pid），新标签的渲染进程虽然存在（中途 spawn 的 pid 被归属
  时间线正确标记 member=True）但几乎不产生网络流量。
- → 意义：① 中途新进程收编在 Chrome 上的流量贡献很小，真正的漏报风险是
  "浏览器根进程没进启动快照"（时序竞态），用 `--target-root <agent pid>` 覆盖；
  ② 归属时间线的进程级成员判定仍是对的（本次第 9 个 chrome pid 非 roots 但
  member=True，被正确收编），只是它的网络流量为零。

### 3.11 归属扫描节拍被慢快照拖垮（实测 7-14s → 修复后 3.4-3.7s）

- 实测：归属扫描与连接快照（Windows 上 netstat+tasklist 子进程，本机 ~4-7s）
  串行同一线程，归属节拍被推到 7-14s。后果：新进程首次扫描前存在"宽限窗口"，
  窗口内只能靠名字兜底判 target —— 实测 pid 34324 的 570KB 流量落在窗口里，
  靠名字兜底标对（结果对，机制不可靠；若窗口内是非目标同名进程就会误标）。
- → 修复：归属扫描拆到独立线程，deadline 严格 3s 对齐（同 ConnRecorder 策略），
  不再被慢快照拖累。修复后实测：非目标实例 B 的 27 条 chrome 流 **100% 标为
  background，宽限窗口泄漏清零**。
- 补充（基准实测）：psutil.process_iter 单轮 ~2.6-2.9s（预热后，create_time
  几乎不增加开销），首轮含一次性初始化 ~3-9s——3s 节拍是 psutil 方案在本机的
  现实下限，宽限窗口的终极解法是 ETW Kernel-Process 事件（精确进程生命周期，
  见 §6）。

## 4. 可固化的操作 → 脚本化清单

| 原手工操作 | 固化到 | 收益 |
|---|---|---|
| 拉 Chrome + 开标签 | `chrome_auto_capture.py`（playwright） | 免手工、可复现 |
| 抓包编排（就绪/新标签/停止） | `chrome_auto_capture.py` | 时序不再靠人 |
| join 命令手抄 | 脚本自动按 metadata 同参执行 | 与提示命令一致、不会抄错 |
| 归属核对（target/background/新进程收编） | 脚本验证摘要 + report JSON | 一眼可审 |
| 目标树根（浏览器重启竞态） | `--target-root`（脚本默认 self-root） | 防漏报 |

## 5. 实测结果（2026-08-28 真实 Chrome 抓包验证）

### 5.1 验证命令（固化脚本一键完成）

```
# 默认语义 (名字即归属): 任何 chrome.exe 都算 target
python tools/capture/chrome_auto_capture.py --app chrome_sem \
    --urls "https://example.com/,https://www.iana.org/" \
    --second-instance-url "https://example.org/" --no-self-root \
    --duration 90 --stall-timeout 45
```

### 5.2 归属结果（名字语义，29871 包 → 409 流）

| 指标 | 数值 | 说明 |
|---|---|---|
| target | 1,867,847 B (8.2%) | **chrome 74/74 条流全部 target**：实例 A（根 30956，1.69MB）+ 实例 B（25576，176KB，非目标树同名也收编） |
| background | 20,598,828 B (90.7%) | msedge 12.4MB / node 7MB / claude / Code 等全部非 chrome 噪音 |
| unattributed | 232,432 B (1.0%) | pid-0 + QUIC 底板，质量良好（<2% 不触发 ETW） |
| 中途新进程收编 | 44 条流 | pid ∉ 启动快照但=target（含实例 B 全部进程） |
| 同名 chrome 收编 | 74/74 条流 | **实例 B（独立 profile 非目标树）也全部 target —— 名字语义验证通过** |

### 5.3 与实例精度模式（上一轮）的对照

| | 默认（名字即归属） | `--instance-precise` |
|---|---|---|
| 实例 A（agent 驱动） | target | target |
| 实例 B（用户自己开的同名 chrome） | **target**（名字语义） | background（树成员双向权威） |
| 上一轮实验的"B 排除 27 条" | 在该模式下会全变 target | 是实例精度模式的结果 |

### 5.4 结论

- 用户确认的语义（名字即归属）端到端成立：chrome.exe 不论早出现/晚出现/哪个
  实例都收编为 target，非 chrome 进程全部 background，unattributed 1.0%；
- 实例精度保留为可选（`--instance-precise`），用于"只收 agent 驱动实例"的场景；
- 后续所有 Chrome 场景直接用固化脚本，替换 URL 参数即可。

## 6. 后续优化方向

- ETW Kernel-Process 提供精确进程生命周期（替代 3s 采样归属时间线），
  宽限窗口归零；
- 批量场景（视频站串测等）的 URL/操作序列参数模板；
- `--target-root self` 生产模式实测（浏览器晚启动/重启竞态的端到端验证）。
