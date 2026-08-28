# 变更记录 (CHANGELOG)

> **用途**：逐条记录"针对什么问题 → 修改了什么 → 涉及文件 → 如何验证"。
> **规则**：每一次代码修改（无论修复、优化还是新增功能）都必须在本文件追加一条记录，按时间倒序排列；禁止只改代码不更新本文件。

---

## 2026-08-28 (补 #3) — 新增番茄小说交互驱动工具 fanqie_drive.py + 修收尾 KeyError

### 问题

番茄小说 (fanqienovel.com) 抓包任务需要一个可交互浏览的驱动: 首页/书库/排行榜取书 →
详情页"第1章"链接直进阅读器 → 滚到底点"下一章" → 自动换书/关广告弹窗。首次实跑收尾
打印引用已删除的 `stats['searches']` 抛 KeyError (数据已完整, 仅结束信息缺失)。

### 修改

1. **`tools/capture/fanqie_drive.py`（新建）** — 一体化链路: playwright 拉可见 Chrome
   (no_viewport=True 自适应窗口) → capture_controller 子进程 (`--total-size 60` 整网卡
   60MiB 阈值自停, `--target-name chrome.exe --target-root <驱动pid>`) → 交互浏览 →
   抓包停后关浏览器; 动作日志 + CDP request 清单落盘。
2. 实跑中发现的站点要点: "开始阅读"是 `<button>` 无 href 点击不导航 → 改走章节列表
   `/reader/<book>/` 首章链接直进; "下一章"是 `<button class="byte-btn">`, el.click()
   触发 SPA 导航, 偶发不导航时自动换书兜底 (用户指示: 从书库随便点, 不按分类)。
3. `fanqie_drive.py` 收尾打印 `stats['searches']` → `stats['sources']` 修 KeyError。

### 验证

- 真实 Chrome 端到端: 整网卡累计 60.9MiB (184s) 自动停止, exit_status=completed,
  550 流, target 73.36% / background 25.74% / unattributed 0.90% (均 <2% 无 ETW 触发)。
- 交付 4 份报告 + 12 父域规则 XML (字节加权 F1=96.3%, P=93.4%, R=99.3%)。

---

## 2026-08-28 (补 #2) — 修复可见 Chrome 页面白屏: new_context 固定 1280 视口 → no_viewport

### 问题

`chromium.launch(channel="chrome", headless=False, args=["--start-maximized"])` 之后
`browser.contexts` 为空，脚本实际走 `browser.new_context()`（默认 viewport=1280×720）。
实测该模式下页面 `innerWidth=1280`，而最大化窗口在 dpr=1.5 屏幕上为 1707 逻辑 px →
页面只铺满窗口左侧 1280px，其余为白屏（"显示不全 / 部分白屏 / 不自适应窗口"）。
旧 `artifacts/run/driver.py` 用的 `launch_persistent_context(viewport=None)` 无此问题，
根因是 `launch()` 派的三个脚本丢了 `viewport=None`。

### 修改

三个驱动脚本统一改为显式 `browser.new_context(no_viewport=True)`（页面宽度跟随真实
窗口，配合 `--start-maximized` 铺满最大化窗口），删除不会再命中的 `contexts[0]` 分支：
1. `tools/capture/chrome_driver.py` — `ctx = browser.new_context(no_viewport=True)`
2. `tools/capture/chrome_auto_capture.py` — `ctx_a = browser_a.new_context(no_viewport=True)`
3. `tools/capture/fanqie_drive.py` — `ctx = browser.new_context(no_viewport=True)`

### 验证

实测对比（真实 Chrome 可见窗口 + `--start-maximized`）：
- 修复前 `new_context()`：`innerW=1280, outerW=1050` → 宽窗口右侧白屏
- 修复后 `no_viewport=True`：`innerW=1707, outerW=1707, screenW=1707` → 页面铺满整个窗口
- 三文件 `python -m py_compile` SYNTAX OK

---

## 2026-08-28 (第 4 轮) — 标签语义对齐："名字即归属"（默认）+ 实例精度可选

### 问题

用户确认核心语义：**按进程名抓包 — 只要是 chrome.exe，不论早出现晚出现、
不论哪个实例，流量都算 target；子进程同属；与打开什么网页无关；"只要 pid 还
属于 chrome.exe，数据包就是它的"（时间感知）**。

上一轮实现的"树成员双向权威"（非目标树同名进程 → background，即实例精度）
比该语义更窄：用户自己开的 chrome 也是 chrome.exe，按定义应算 target，不应被
排除。需把标签判定优先级从"树成员优先"调整为"名字即归属"。

### 修改

1. **`tools/etljoin/join_flows.py`** — `_pid_is_target` 重写，默认"名字即归属"：
   1) 时间线区间 proc ∈ target_names → target（主判据，时间感知）；
   2) 树成员 member=True → target（兜底收编：proc 缺失/改名子进程）；
   3) 归属时间线 member=False 且 pid ∈ 目标集 → background（PID 复用降级）；
   4) pid ∈ target_pids → target（无归属数据兜底）。
   树成员从"双向权威"降级为"只收编不排除"。新增可选 `instance_precise` 参数
   （join()/CLI `--instance-precise`）：恢复树成员双向权威，非目标树同名进程
   即使名字匹配也排除为 background。meta 记录 `instance_precise`。
2. **`tools/etljoin/selftest.py`** — 新增 [e] 默认语义（非目标树同名 member=False
   → target）、[f] 实例精度（同一场景 → background）两断言；原有断言复核通过
   （复用降级/树成员收编/名字兜底/树未激活语义不变）。
3. **`tools/capture/chrome_auto_capture.py`** — 新增 `--instance-precise` 透传
   join；验证摘要按模式输出（默认"同名 chrome 全部收编为 target"，
   实例精度"同名 chrome 但=background"）。

### 验证

- 合成单测 17/17 PASS（含两个新语义断言）。
- 真实 Chrome 抓包（默认名字语义，`chrome_sem` 场景）：29871 包 → 409 流，
  **chrome 74/74 条流全部 target**（实例 A 根 30956 的 1.69MB + 实例 B 的
  25576 的 176KB —— 非目标树同名实例在默认语义下正确收编，由上一轮的
  background 转为 target）；msedge/node/claude/Code 等非 chrome 全部 background；
  unattributed 1.0%；中途新进程收编 44 条流。端到端验证名字语义成立。

---

## 2026-08-28 (第 3 轮) — 真实 Chrome 抓包验证 + 固化脚本 + 目标树根

### 问题

1. Edge13 漏报的根因之一被确认为**启动时序竞态**：agent 拉起的浏览器在
   `resolve_pids` 之后才启动/重启时，根进程不在启动快照里 → 整棵树流量漏标。
   名字兜底只覆盖"同名进程"，覆盖不了"树"这一层。
2. 归属扫描节拍被慢连接快照拖垮：快照线程（Windows netstat+tasklist 子进程，
   本机 ~4-7s）与归属扫描串行，归属节拍实测漂移到 7-14s（标称 3s）→ 新进程
   首次扫描前的"宽限窗口"变大，窗口内只能靠名字兜底，非目标同名进程会被误标
   target（实测 570KB 流量落在窗口内）。
3. 脚本化自动化过程中的可靠性问题（见过程记录文档 §3）：脚本崩溃留下孤儿
   tshark 继续抓包（2 个孤儿再抓 2.5 分钟、8.6MB 噪音）；目标站点不可达导致
   整次抓包中断；playwright launch() 无默认 context；PROJECT_ROOT 层级错误等。

### 修改

1. **`tools/capture/capture_controller.py`**：
   - 新增 `--target-root`（`run_capture` 参数 `target_roots`）：额外目标树根 PID
     （如"拉起目标浏览器的 agent/脚本自身 pid"），浏览器晚启动/重启时整棵树经
     ppid 祖先链自动收编为 target；不并入 `target_pids`。metadata 新增
     `target_roots`；录制/提示命令门槛放宽到 `target_roots`。
   - `start_process_monitor` 改为**双线程**：连接快照线程（统计/降级数据源）与
     归属扫描线程（psutil process_iter，deadline 严格 interval 对齐，同
     ConnRecorder 策略）互不拖累；返回元组扩为 4 项，`run_capture` 收尾 join
     归属线程。
2. **`tools/capture/chrome_auto_capture.py`（新建，固化脚本）**：一键完成
   playwright 拉真实 Chrome → 子进程跑 capture_controller（`--target-name
   chrome.exe`，默认带 `--target-root <脚本pid>`）→ 等 tshark 就绪 → 中途逐个
   开新标签 → 可选第二独立实例（验证同名非目标排除）→ 自动按提示命令同参 join
   → 验证摘要 + `_auto_report.json`。含可靠性处理：goto 超时容错继续、收尾
   `taskkill /T` 杀整棵进程树（防孤儿 tshark）、临时 profile 清理、报告用抓包
   真实前缀。
3. **`docs/chrome-automation-notes.md`（新建，过程记录）**：固化自动化全流程的
   问题/优化/可脚本化清单 + 实测结果（见下）。

### 验证（真实 Chrome 端到端）

- 命令：`chrome_auto_capture.py --urls "https://example.com/,https://www.iana.org/"
  --second-instance-url "https://example.org/" --no-self-root --duration 90`
- 6326 包 → 183 流：**target 62.1%**（实例 A 全量，根 pid 10796）、
  **background 30.9%**（实例 B 27/27 条 chrome 流全排除 + 本机噪音）、
  unattributed 7.0%（pid-0 + QUIC 底板）。
- 修复前对照：iana 新标签进程 570KB 流量落在 7-14s 宽限窗口靠名字兜底标对；
  修复后非成员 chrome 流 100% background，宽限窗口泄漏清零。
- 归属时间线 seen 间隔实测 3.4-3.7s（节拍修复生效）。
- 过程记录：`docs/chrome-automation-notes.md` §3 记录 11 条实测问题与对策。

---

## 2026-08-28 (补 #1) — 修复归属容差接线 bug + 新增 join() 全链路回归

### 问题

合成数据 join() 全链路测试抓出的真实接线 bug：`join()` 里把归属容差按扫描间隔推导成 `max(1.0, 2×3) = 6s`，与设计（容差=0，见主条目"设计说明"）相悖。后果：PID 复用边界上两个相邻归属区间被容差同时展开后**交叠平局**，`_best_interval` 的最长交叠规则取到旧区间（member=True），复用后的流被误标为 target —— 正是设计中预测过的"展开容差会在复用边界产生歧义"。

### 修改

1. **`tools/etljoin/join_flows.py`**：`join()` 中归属容差固定为 0.0，删除按 `own_interval` 推导的逻辑（归属事件与连接事件同机同钟，无需容差；归属区间连续覆盖 pid 生命周期，展开容差只会制造边界歧义）。`_pid_is_target` 的 `own_tol` 参数保留默认 0。
2. **`tools/etljoin/selftest.py`**：新增 `_synthetic_join_e2e_check()` —— join() 全链路合成单测（合成时间线 + 合成归属时间线 + monkeypatch extract_flows 绕过 tshark），5 项断言覆盖：树成员收编 / PID 复用降级（即本 bug 的回归场景）/ 复用前 target / 名字兜底 / 无时间线 unattributed；接入 selftest 第 7 步。

### 验证

- 修复前：e2e 测试中 `8888→notepad` 的流被误标 `target`（复现 bug）。
- 修复后：`smoke_e2e.py` 6/6 PASS，复用后流正确标 `background`，复用前流 `target`；`smoke_ownership.py`（单元级）全部 PASS。

---

## 2026-08-28 — 时感知归因：动态收编新进程 + 消除 PID 复用误标（P0/P1/P2）

### 问题背景

1. **问题 A — 中途新进程漏报（Edge13 target=0B）**：`target_pids` 只在抓包启动那一刻由 `resolve_pids()` 解析一次（`capture_controller.py`），之后不再更新。浏览器是多进程架构，抓包期间新开的标签页/窗口会不断拉起新的 `msedge.exe` 子进程，这些新 PID 不在启动快照里，join 时 `pid in target_pids`（`join_flows.py:251` 原判定）失败，真正浏览进程的流量被标成 background，归因结果 target=0B。
2. **问题 B — PID 复用误标**：时间线区间已绑定 (pid, proc)，但标签判定仍是全局静态集合、时间盲。某 PID 原属 msedge、进程退出后被系统复用给其他应用时，其流量仍会被 `pid in target_pids` 误判为 target。（文档 `process-attribution.md:103` 声称已解决 PID 复用，实际只解决了归因侧，标签侧仍是洞。）
3. **问题 C — 名字误收**：若简单按"进程名动态收编"，会把用户自己开着的同名浏览器（如个人 Edge）混入 target —— 项目已实测踩坑（e2e 首测 0%，`process-attribution.md:84-85`），需要保住实例精度。
4. **问题 D — `_proc_name` 缓存永不失效**：`conn_recorder.py` 对 pid→进程名做了永久缓存，PID 被复用后时间线里记录的 proc 是陈旧名字，任何依赖 proc 的判定都会跟着错。

### 修改内容

1. **`tools/etljoin/join_flows.py` — 时感知标签（P0/P1）**
   - 新增 `load_ownership()`：读取进程归属时间线 `proc_ownership.jsonl`（change-driven 事件流），重建 `{pid: [(t0, t1, name, member)]}` 区间表 + 扫描间隔 + 目标根集。
   - 新增 `_pid_is_target()`：标签判定从"pid ∈ 静态集合"升级为"流窗口内该 pid 的归属是否命中 target"。优先级：**归属时间线树成员（双向权威，覆盖新进程收编与 PID 复用降级）→ 时间线区间 proc 名字命中 `target_names` → pid ∈ `target_pids`**。
   - `join()` 新增 `target_names` / `ownership_path` 参数；meta 增加 `ownership`、`target_names` 字段。
   - CLI 新增 `--ownership`；`--name` 语义升级：除了照旧解析当前存活 PID 并入 `--pid`，还**直传 join** 按时间线区间 proc 做时感知匹配（进程已退场时名字匹配仍生效），warning 文案同步更新。
2. **`tools/etljoin/conn_recorder.py` — `_proc_name` 缓存失效检测（P0）**
   - 缓存从 `pid → name` 改为 `pid → (name, create_time)`；再次见到同一 pid 时比对 `create_time`，变了 = PID 已被系统复用给新进程 → 强制重新解析。修掉问题 D。
3. **`tools/capture/capture_controller.py` — 归属时间线 + 进程树成员（P1/P2）**
   - `start_process_monitor()` 增加 `ownership_path` / `target_roots` 参数：每 3s 用 `psutil.process_iter(["pid","ppid","name","create_time"])` 扫全进程表（不再依赖"有连接的进程"），计算每个 pid 是否为**目标树成员**（ppid 祖先链含任一目标根），change-driven 落盘归属时间线（新 pid / 属性或成员关系变化 / 消失才写事件，文件小）。
   - 新增 `_build_proc_table()` / `_mark_tree()` / `_ownership_round()`。树成员 = 实例精确的动态追踪：中途新拉的浏览器子进程自动收编；用户自己开的同名浏览器（不同树）不收编。
   - `run_capture()`：连接时间线录制门槛从 `resolved_pids` 放宽到 `resolved_pids or target_names`（启动时没解析到 PID 也能靠名字时感知收编）；metadata 新增 `proc_ownership`；提示的 join 命令改为 `--name + --pid + --ownership` 组合（不再只给 `--pid`，无需回写）。
4. **`tools/etljoin/selftest.py` — 合成数据 join 级单测（P2）**
   - 新增 `_synthetic_join_check()`（无需抓包，用临时文件构造归属时间线直接测 `load_ownership` 与 `_pid_is_target`），四类场景：PID 复用降级 / 中途新进程树成员收编 / 名字兜底 / 树未激活时退回 PID 集合。接入 selftest 主流程第 6 步。
5. **`CHANGELOG.md`（本文件）**：新建，确立"每次修改必须同步记录"的约定。

### 涉及文件

| 文件 | 改动 |
|---|---|
| `agent_capturing/tools/etljoin/join_flows.py` | 时感知标签核心（load_ownership / _pid_is_target / join / CLI） |
| `agent_capturing/tools/etljoin/conn_recorder.py` | `_proc_name` create_time 失效检测 |
| `agent_capturing/tools/capture/capture_controller.py` | 归属时间线 + 进程树成员 + metadata/提示命令 |
| `agent_capturing/tools/etljoin/selftest.py` | 合成数据 join 级单测 |
| `CHANGELOG.md` | 本文件 |

### 验证

- `python -m py_compile` 四个改动文件：SYNTAX OK。
- `python -m tools.etljoin selftest`：原有 6 项金标准断言 + 新增合成单测（见下）。
- 手工链路：`capture_controller.py --target-name msedge.exe` 抓包后，提示命令应含 `--name msedge.exe --pid ... --ownership <prefix>_proc_ownership.jsonl`；join 后 meta 应含 `target_names` 与 `ownership`。

### 设计说明与取舍

- **归属区间容差取 0**（`_pid_is_target` 的 `own_tol=0`）：归属事件与连接事件同机同钟，无时钟偏差；归属区间连续覆盖 pid 生命周期，展开容差反而会在复用边界产生歧义（见 `_best_interval` 最长交叠的平局问题）。
- **树激活判定**：`proc_ownership.jsonl` 的 start 事件带 `roots`，非空才启用树成员判定（`tree_active`）；否则成员标志不生效，退回名字/PID 兜底 —— 保证不给 roots 的旧用法行为不变。
- **平台差异**：Windows PID 由 2³² 计数器分配，单次抓包内复用近乎不可能；本机制（create_time 失效 + 树成员降级）的主要收益在 macOS/Linux（PID 空间小，复用常态）与长时间抓包场景。
- **已知边界**：归属扫描 3s 粒度，生命周期短于扫描间隙的进程可能在归属时间线缺失 —— 由"名字兜底"（连接时间线 0.5s 粒度的区间 proc）覆盖，两者互补。
