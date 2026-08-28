# etljoin 进程归因工具 (2026-08-25 上线)

pcap 无 PID 的宿主机抓包 → 用 psutil 连接时间线事后归因。

## 用法

```
# 采集 (时间线后启先停, 覆盖整个抓包窗)
tshark -i <iface> -w x.pcapng -a duration:N   # 或 capture_controller
python -m tools.etljoin record --out x.conns.jsonl --duration N

# 归因
python -m tools.etljoin join x.pcapng --timeline x.conns.jsonl --pid <P> [-o out.json]
# --name 按进程名判定 target: 名字即归属 (任何 chrome.exe 都算 target, 早/晚出现都收编)
# --ownership <proc_ownership.jsonl>: 树成员兜底收编 + PID 复用降级 (capture_controller 产物)
# --instance-precise: 实例精度模式 — 仅目标树成员 target, 非目标树同名进程排除
# --pid 按 PID 解析 — 进程已退场时不准 (e2e 实测踩坑), 优先 --name

# 自测 (金标准, 6 断言)
python -m tools.etljoin selftest
```

## 实测结论 (Windows + tshark 4.6.6 + psutil 7.2.2)

- selftest 6/6 PASS; 浏览器 e2e manifest 对账 3/3 host = **100%** (目标 ≥90%)
- 长连接归因完整; 覆盖窗内公网 TCP 零漏网 (时长 ≥2×轮询间隔的流)
- unattributed ~2%: 多播/SSDP/mDNS 噪音 + 轮询间隙 (<2×interval) 生灭的短连接, 原理性限制
- ETW 二期触发线: unattributed 字节 >2% **且影响数据质量** (当前噪音为主, 不触发)

## 关键踩坑 (按代价排序)

1. **tshark 就绪延迟**: Npcap 打开接口 1-3s, 起了不等于在抓。
   判定 = pcap 文件 size > 0, 不是进程启动。
2. **停止顺序**: 先停 tshark 再停 recorder — 保证 pcap 窗 ⊆ 时间线窗,
   否则 pcap 尾部流量全部 unattributed (e2e 首次 94% 假漏网)。
3. **chrome_driver 残留服务偷答**: 9322 被旧进程占住, 新代码起不来但客户端
   能连 (旧服务应答, 新 op 返回 unknown op)。起服务前必须探测端口空闲 +
   发 manifest op 探活确认是新代码。
4. **单包流 join bug**: 瞬时流 (first==last) 交叠恒 0, 接纳条件需 `ov >= 0`
   而非 `ov > 0` (join_flows._best_interval, 已修)。
5. **resolve_pids 时效性**: 进程名→PID 只对"当前存活"成立。浏览器关闭后再
   resolve 会拿到用户自己开的实例 (e2e 首次 0% 的根因)。
   正确做法: 启动前后 PID 差集。
6. **close 后 chrome_driver 不退出**: server 主循环卡 accept, close op 只回
   响应。收尾用 drv.kill(), 不 wait。
7. **Windows GBK 控制台**: 所有新工具照抄 platform_compat 的 stdout
   reconfigure 惯例; 子进程 subprocess 必须 encoding="utf-8"。

## 已知边界 (docstring 已写死)

- 轮询间隙生灭的短连接 (DNS beacon 类) 不可见 → ETW 二期 (Kernel-Network
  事件) 覆盖, 触发条件见计划文件
- 无远端地址的 UDP (未 connect 的 sendto 型 QUIC) 无法五元组关联, 计入心跳
  n_anon 量化
- 多播/SSDP 永远无 PID, 属系统级噪音, 不算漏网
- IPv6 流计数后跳过 (当前 v4-only, 如实上报不静默)

## 下游接口

- flows_labeled.json: {meta, flows[{5元组, pid, proc, label(target/background/
  unattributed), via(5tuple/local-fallback), bytes, pkts, first/last_ts}], summary}
- chrome_driver `{"op":"manifest"}`: request 级语义真值 (host/count/bytes/method),
  交叉验证或未来做语义-连线对齐的基础
