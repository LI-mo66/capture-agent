# etljoin 进程归因工具 (2026-08-25 上线; 2026-08-31 二期 M0-M5 落地)

pcap 无 PID 的宿主机抓包 → psutil 连接时间线主归因 + ETW Kernel-Network 定向补盲。

## 用法

```
# 采集 (capture_controller, 时间线后启先停; --etw 开 ETW 补盲 — 需管理员, 弹一次 UAC)
python tools/capture/capture_controller.py --app X --channel C --total-size 60 \
    --target-name chrome.exe [--timeline-interval 0.02] [--etw]

# 归因 (三值标签 + pass2 补归因 + PID 注册表门控)
python -m tools.etljoin join <pcap> --timeline <...>_conns_timeline.jsonl \
    --pid <P>... [--proc-registry <...>_proc_registry.jsonl] \
    [--etw-events <...>.events.jsonl] -o out.json

# ETW 单独录制/解析
python tools/etljoin/etw_session.py record --out x.etl --duration 30
python tools/etljoin/etw_parse.py x.etl x.events.jsonl

# 自测 (金标准)
python -m tools.etljoin selftest
```

## 二期新增 (2026-08-31)

- **20ms 默认 + poll 节流**: unattributed TCP 流 5~21 条 → 0~2 条 (4 平台实测);
  poll 心跳 ≥2s 一条或 n/n_anon 变化才落 — 文件不再 ×20 膨胀 (实测占比 6.5%)
- **ETW 轨 (M0-M2)**: Kernel-Network 事件平面 (PID+daddr/saddr/dport/sport 全有,
  **UDP sendto 远端可见 — psutil 盲区补齐**); pass2 只对 pass1 unattributed 的流
  补归因 (via=etw); 实测盲区 UDP 流被救回为 target
- **PID 注册表门控 (M3)**: ProcWatcher 落 proc_registry.jsonl (pstart/pend);
  join 判 target 加 (pid, name, 时间窗) 三元组校验, 名字不符降级+计数
- **QUIC SNI 提取 (M6)**: pcap_analyzer 加 quic.version 标记; Initial 的 SNI 由
  通用 tls.handshake.extensions_server_name 解出。**踩坑: 本机 tshark 4.6.6 无
  quic.tls.* 字段** (计划里的字段名不存在); 优酷 pcap 实测解出 5 个 QUIC SNI
  (且全为 background 遥测 — 与进程归因结合可分开"谁的 QUIC")
- **盲考评价 (M8)**: tools/generate/blind_eval.py — 标签来自 flows_labeled 进程
  归因 (DNS 桥接 IP→域名), 切断 classify_sni 循环论证; 字节加权 P/R + 计数
  P/R + unmapped/ambiguous 单列; held-out 与 --cross-app 两模式
- **keyword 不可收窄** (M0 实测): Kernel-Network 只有 IPV4/IPV6 两档 —
  全量录靠 maxSize 兜底, 解析侧过滤; 空闲系统 76 ev/s ≈ 0.12MB/min, 体量无忧
- **SystemTime 偏移不可靠** (M0 实测 +07:59 错位): 解析按本地时截断, join 用
  宽容窗 (max(5s, tol)) 吸收常数偏移
- **netsh trace 起停均需管理员**: etw_session 非管理员自动弹 UAC helper (一次)

## M8 盲考首跑结果 (优酷 0825 规则 vs 0821 held-out 会话)

- **字节加权 P=100% R=50.3%** (循环论证版自报 F1=100% — 对比鲜明)
- 漏报第一名 image.9xsecndns.cn 9.1MB = 真实规则缺口 (优酷系 CDN, 规则未收录);
  其余 bing/msn/microsoft 漏报实为 legacy 归因把浏览器遥测标 target 的噪音 —
  两类问题盲考都暴露了, 这正是它存在的意义
- 跨应用负例 (无关浏览器会话): 0 误报; 12 条 pattern 逐条核查, 共享 CDN 的
  noletter 约束有效 (mmstat.com 命中 3 个但均为优酷埋点)

## M8 踩坑

- **held-out 考卷是历史会话**: local_ip 不能取今天的网卡 IP — 从 flows 端点
  频次推断本机 IP (历史会话当时的 IP 不在 meta 里)
- **peer 选择方向写反** (a_ip==local 取 b_ip 的分支逻辑): 首跑 65 SNI 全
  unmapped 的根因

## 实测结论

- selftest 6/6 PASS; e2e manifest 对账 100%; M2 闭环: 盲区 UDP 流 pass2 救回
- 事件量: 空闲 76 ev/s; tracerpt XML ≈ ETL 等大; 解析丢弃如实计数 (non_kn/v6)

## 关键踩坑 (按代价排序)

1. tshark 就绪判定 = pcap size>0 (Npcap 开接口 1-3s)
2. 停止顺序: 先 tshark 后 recorder (pcap 窗 ⊆ 时间线窗)
3. chrome_driver 残留服务偷答 9322 (探活 manifest op)
4. 单包流 ov>=0 (join_flows._best_interval)
5. resolve_pids 时效性 (启动前后 PID 差集)
6. ring buffer 尾包 terminate 截断 → editcap 修复
7. GBK 控制台: 所有入口 reconfigure + subprocess encoding="utf-8"
8. **canonical 键方向**: 验证断言别写死端点位置 (小端点在前, 8.8.8.8 排 a 端)

## 下游接口

- flows_labeled.json: flows[{5元组,pid,proc,label,via(5tuple/local-fallback/etw),…}],
  summary 加 etw_rescued / pid_reuse_downgraded
- chrome_driver {"op":"manifest"}: 语义真值源

