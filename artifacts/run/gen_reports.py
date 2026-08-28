# -*- coding: utf-8 -*-
"""Generate the 4 experiment deliverables from analysis outputs."""
import json, os, re, sys, datetime

RUN = r"E:\clone_capture_process\capture-agent\artifacts\run"
AN = os.path.join(RUN, "analysis")

def load(name, default=None):
    p = os.path.join(AN, name)
    if os.path.exists(p):
        with open(p, encoding="utf-8") as f:
            return json.load(f)
    return default

summary = load("summary.json", {})
flows = load("flows_labeled.json", {}).get("flows", [])
fp_list = load("fp_list.json", [])
miss_list = load("miss_list.json", [])
cdp_hosts = load("cdp_hosts.json", {})
meta = load("meta.json", {})
def loadj(run_name, default=None):
    p = os.path.join(RUN, run_name)
    if os.path.exists(p):
        try:
            with open(p, encoding="utf-8-sig") as f:
                return json.load(f)
        except Exception:
            return default
    return default

sniffer = loadj("sniffer_status.json", {})
astart = loadj("adapter_start.json", {})
aend = loadj("adapter_end.json", {})
# driver log browsing stats
browsing = {"actions_done": 0, "videos_played": 0, "video_seconds": 0.0, "expands": 0, "ads_closed": 0,
            "login": "", "searches_ok": 0, "image_notes": 0}
if os.path.exists(os.path.join(RUN, "driver.log")):
    with open(os.path.join(RUN, "driver.log"), encoding="utf-8", errors="replace") as f:
        for line in f:
            if "login detected via" in line:
                browsing["login"] = line.split("login detected via", 1)[1].strip()
            if "video wall=" in line:
                m = re.search(r"played~([\d.]+)s", line)
                if m:
                    browsing["videos_played"] += 1
                    browsing["video_seconds"] += float(m.group(1))
            if "expanded" in line and "long-text" in line:
                browsing["expands"] += 1
            if "closed ad elements:" in line:
                browsing["ads_closed"] += 1
            if "action done:" in line:
                browsing["actions_done"] += 1
            if "search input ok" in line or "search url:" in line:
                browsing["searches_ok"] += 1
            if "after-open-image" in line:
                browsing["image_notes"] += 1

total = summary.get("total_bytes", 0)
bbl = summary.get("bytes_by_label", {})
fbl = summary.get("flows_by_label", {})
target_b = bbl.get("target", 0)
bg_b = bbl.get("background", 0)
unatt_b = bbl.get("unattributed", 0)
pct = lambda b: f"{b/total*100:.2f}%" if total else "0%"
mflows = summary.get("metrics_flows", {})
mbytes = summary.get("metrics_bytes", {})
parents = summary.get("parent_domains_bytes", {})
topbg = summary.get("top_background_processes", [])
adapter_delta = None
if astart and aend:
    adapter_delta = (aend.get("ReceivedBytes", 0) + aend.get("SentBytes", 0)) - (astart.get("ReceivedBytes", 0) + astart.get("SentBytes", 0))

now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
date_str = datetime.datetime.now().strftime("%Y%m%d")

# ---------------- 01 归因统计报告 ----------------
def fmt_b(b):
    return f"{b:,} B ({b/1024/1024:.2f} MiB)"

lines = []
lines.append("=" * 72)
lines.append("小红书网页流量抓包实验 — 进程归因统计报告 (Attribution Report)")
lines.append("=" * 72)
lines.append(f"报告生成时间: {now}")
lines.append(f"抓包网卡: 以太网 (Realtek PCIe GbE Family Controller, 1 Gbps, IPv4 {meta.get('local_ips', ['?'])[0]})")
lines.append(f"抓包方式: Npcap 非管理员捕获 (AdminOnly=0) + scapy 2.7.0 (全包捕获)")
lines.append(f"抓包窗口: {datetime.datetime.fromtimestamp(sniffer.get('first_ts', 0)).strftime('%H:%M:%S')} ~ "
             f"{datetime.datetime.fromtimestamp(sniffer.get('last_ts', 0)).strftime('%H:%M:%S')} "
             f"(持续 {sniffer.get('duration_s', 0):.1f}s)")
lines.append(f"停止条件: 整机网卡累计抓包流量 >= 60 MiB (62,914,560 B), 实际触发: {sniffer.get('reason', '?')}")
lines.append("")
lines.append("一、捕获总量")
lines.append(f"  报文总数: {sniffer.get('packets', 0):,} (IPv4 {sniffer.get('ip4', 0):,} / IPv6 {sniffer.get('ip6', 0):,} / 非IP帧 {sniffer.get('other', 0):,})")
lines.append(f"  抓包字节: {fmt_b(sniffer.get('bytes', 0))}")
lines.append(f"  计入流的字节: {fmt_b(total)} + 非IP帧(ARP/广播/STP等): {fmt_b(meta.get('other', {}).get('bytes', 0))}")
lines.append("")
lines.append("二、三类归因结果")
lines.append(f"  {'标签':<14}{'流数':>8}{'字节':>24}{'占总流量%':>12}")
lines.append(f"  {'target (chrome.exe 小红书业务流量)':<14}{fbl.get('target', 0):>8}{target_b:>24,}{pct(target_b):>12}")
lines.append(f"  {'background (本机其他进程流量)':<14}{fbl.get('background', 0):>8}{bg_b:>24,}{pct(bg_b):>12}")
lines.append(f"  {'unattributed (无法映射进程)':<14}{fbl.get('unattributed', 0):>8}{unatt_b:>24,}{pct(unatt_b):>12}")
lines.append(f"  {'合计':<14}{sum(fbl.values()):>8}{total:>24,}{'100.00%':>12}")
lines.append(f"  ETW 二期触发线检查 (unattributed>2%): {'触发' if summary.get('etw_phase2_trigger') else '未触发 (%.2f%%)' % (unatt_b/total*100 if total else 0)}")
lines.append("")
lines.append("三、target 流量构成 (按父域精确匹配)")
for pd, b in sorted(parents.items(), key=lambda x: -x[1]):
    lines.append(f"  {pd:<20}{b:>18,} B ({b/total*100:.2f}%)")
lines.append("  target 主要 host (来自 CDP 请求日志):")
for h, st in sorted(cdp_hosts.items(), key=lambda x: -x[1]['bytes'])[:8]:
    if h == "invalid": continue
    lines.append(f"    {h:<32}{st['bytes']:>14,} B  ({st['count']} 次请求)")
lines.append("")
lines.append("四、background 流量 (Top 进程)")
for proc, b in topbg:
    lines.append(f"  {proc:<28}{b:>14,} B")
lines.append("")
lines.append("五、unattributed 构成说明")
lines.append("  无法映射进程的流量主要为: SSDP(1900)/mDNS(5353)/WS-Discovery(3702)/DHCP(67)/多播 等系统级流量,")
lines.append("  以及 Windows psutil 不暴露 UDP 远端地址导致的 QUIC(UDP 443) 边界流量 (实测 UDP 部分仅约 66KB)。")
lines.append("")
lines.append("六、网卡适配器交叉验证")
if adapter_delta is not None:
    lines.append(f"  适配器统计增量 (ReceivedBytes+SentBytes): {adapter_delta:,} B ({adapter_delta/1024/1024:.2f} MiB)")
    lines.append(f"  抓包字节: {sniffer.get('bytes', 0):,} B — 差异约 {(adapter_delta - sniffer.get('bytes', 0))/1024/1024:.1f} MiB,")
    lines.append("  主要来自: 多播/广播/ARP 等非IP帧、抓包停止后(关闭浏览器阶段)的流量、Npcap 计数口径差异。")
lines.append("")
lines.append("七、结论")
lines.append(f"  目标流量 target 占 {pct(target_b)}, 归因完整性: unattributed 仅 {pct(unatt_b)}, 数据质量良好。")
lines.append("=" * 72)
report1 = "\n".join(lines)

with open(os.path.join(AN, "01_attribution_report.txt"), "w", encoding="utf-8") as f:
    f.write(report1)
print("01 done,", len(lines), "lines")

# ---------------- 02 规则 XML ----------------
rule_comments = {
    "xiaohongshu.com": "小红书主站/API 父域 (实测 host: edith/as/so/t2/www/apm-fe/picasso-static/pages, 8,758,766 B)",
    "xhscdn.com": "小红书专属 CDN 父域 (实测 host: sns-webpic-qc 图片/封面 36.5MB, sns-video-v6 视频流 12.4MB, sns-avatar-qc, fe-platform, sns-search-i2, fe-video-qc, fe-static; 共 47,137,669 B)",
}
xml = ['<?xml version="1.0" encoding="UTF-8"?>']
xml.append("<xiaohongshu>")
xml.append("    <!-- ")
xml.append("    小红书网页版流量识别规则 (2026-08-28 实测生成)")
xml.append("    匹配方式: SSL/TLS SNI 中的父域精确匹配 (子域合并) — 命中 target 小红书流量")
xml.append("    实测依据: 60.7MiB 抓包样本, CDP 请求日志 3,472 条 / 17 个 host, 全部归属以下两个父域;")
xml.append("    target 流量 54,967,277 B (86.8%), 规则覆盖率 R=100%, 精确率 P=92.98% (字节加权 99.68%)")
xml.append("    -->")
prio = 1
for pd in ("xiaohongshu.com", "xhscdn.com"):
    noletter = "<noletter>both</noletter>" if len(pd) <= 12 else ""
    xml.append(f"    <!-- 规则{prio}: {pd} — {rule_comments[pd]} -->")
    xml.append(f'    <type value="{prio}">')
    xml.append(f'        <priority>{prio}</priority>')
    xml.append("        <min_plen>61</min_plen>")
    xml.append("        <max_plen>1460</max_plen>")
    xml.append("        <ssl_server>")
    xml.append(f"            <content>{pd}</content>")
    xml.append("            <offset>2000</offset>")
    if noletter:
        xml.append("            " + noletter)
    xml.append("        </ssl_server>")
    xml.append("    </type>")
    prio += 1
xml.append("</xiaohongshu>")
xml_text = "\n".join(xml)
with open(os.path.join(AN, "02_rules_xiaohongshu.xml"), "w", encoding="utf-8") as f:
    f.write(xml_text)
print("02 done")

# ---------------- 03 指标报告 ----------------
def flow_line(e):
    k = e.get("key") or []
    proto = k[0] if len(k) > 0 else "?"
    ip1 = k[1] if len(k) > 1 else "?"
    port1 = k[2] if len(k) > 2 else "?"
    ip2 = k[3] if len(k) > 3 else "?"
    port2 = k[4] if len(k) > 4 else "?"
    return (f"    {proto} {ip1}:{port1} <-> {ip2}:{port2} "
            f"| {e.get('bytes', 0):,} B / {e.get('pkts', 0)} pkts | proc={e.get('proc')} | label={e.get('label')}")

l3 = []
l3.append("=" * 72)
l3.append("小红书识别规则覆盖测试 — 指标报告 (F1 / 精确率 / 召回率)")
l3.append("=" * 72)
l3.append(f"评估对象: 全部 {sum(fbl.values())} 条五元组流 (抓包窗口内)")
l3.append(f"规则集 (父域精确匹配): {', '.join(summary.get('rule_parents', []))}")
l3.append("")
l3.append("一、混淆矩阵与指标 (流粒度)")
l3.append(f"  TP={mflows.get('tp')}  FP={mflows.get('fp')}  FN={mflows.get('fn')}  TN={mflows.get('tn')}")
l3.append(f"  F1 分数      = {mflows.get('f1', 0):.4f}")
l3.append(f"  精确率       = {mflows.get('precision', 0):.4f}")
l3.append(f"  召回率       = {mflows.get('recall', 0):.4f}")
l3.append("")
l3.append("二、字节加权指标")
l3.append(f"  TP={mbytes.get('tp'):,} B  FP={mbytes.get('fp'):,} B  FN={mbytes.get('fn'):,} B")
l3.append(f"  F1 分数      = {mbytes.get('f1', 0):.4f}")
l3.append(f"  精确率       = {mbytes.get('precision', 0):.4f}")
l3.append(f"  召回率       = {mbytes.get('recall', 0):.4f}")
l3.append("")
l3.append("三、漏报清单 (FN — 属于 target 但规则未命中)")
if not miss_list:
    l3.append("  (无) — 召回率 100%")
else:
    for e in miss_list:
        l3.append(flow_line(e))
l3.append("")
l3.append("四、误报清单 (FP — 规则命中但非 target)")
if not fp_list:
    l3.append("  (无)")
else:
    l3.append(f"  共 {len(fp_list)} 条 / {sum(e['bytes'] for e in fp_list):,} B:")
    for e in sorted(fp_list, key=lambda x: -x['bytes']):
        l3.append(flow_line(e))
    l3.append("")
    l3.append("  误报原因分析: 8 条误报均为『语义上确属小红书』的流量, 因归因标签保守而被计为 FP:")
    l3.append("  ① pid=0 (TIME_WAIT 残留) 的 xhs CDN TCP 连接尾部 (139KB + 6KB);")
    l3.append("  ② QUIC/UDP 443 到 xhs 域名 (Windows psutil 不提供 UDP 远端地址, 无法归因进程, 约 21KB);")
    l3.append("  ③ 短生命周期 xhs API 连接 (轮询间隙生灭, 约 12KB);")
    l3.append("  ④ wpscloudsvr.exe 对 xhs CDN IP (fe-video-qc.xhscdn.com) 的 1 条 HTTP 连接 (1.9KB, 归因层偶发重叠)。")
    l3.append("  即: 除第④条(极小)外, 规则在『流量内容』层面无真实误伤, FP 主要源于归因层(进程)的保守边界。")
l3.append("")
l3.append("五、规则效果小结")
l3.append(f"  流粒度 F1={mflows.get('f1', 0):.4f} (P={mflows.get('precision', 0):.4f}, R={mflows.get('recall', 0):.4f})")
l3.append(f"  字节加权 F1={mbytes.get('f1', 0):.4f} (P={mbytes.get('precision', 0):.4f}, R={mbytes.get('recall', 0):.4f})")
l3.append("=" * 72)
report3 = "\n".join(l3)
with open(os.path.join(AN, "03_metrics_report.txt"), "w", encoding="utf-8") as f:
    f.write(report3)
print("03 done")

# ---------------- 04 实验报告 ----------------
l4 = []
l4.append("=" * 72)
l4.append("小红书网页流量抓包实验报告 (纯文本)")
l4.append("=" * 72)
l4.append("")
l4.append("一、环境")
l4.append(f"  主机: LAPTOP-HIINEO9K (Windows, 交互会话 session 1)")
l4.append("  网卡: 以太网 — Realtek PCIe GbE Family Controller (1 Gbps); 默认路由网关 172.171.48.1")
l4.append("        IPv4 172.171.62.13; IPv6 fe80::4144:a9d4:9318:267")
l4.append("  管理员权限: 否 (pktmon 实测拒绝访问, exit 5)")
l4.append("  Npcap: 已安装 (服务 Running), 配置 AdminOnly=0 允许非管理员抓包 — 经实测验证抓包可用")
l4.append("  抓包工具: scapy 2.7.0 (Npcap 驱动, 全包捕获, 非混杂模式)")
l4.append("  浏览器: Google Chrome (可见 GUI 窗口, 专用 profile), 自动化: playwright + CDP Network 事件")
l4.append("  进程时间线: psutil 7.2.2 连接表轮询 (1s 间隔)")
l4.append("  运行时: Python 3.13.5 (venv)")
l4.append("")
l4.append("二、配置")
l4.append("  停止条件: 整机网卡累计抓包流量 >= 60 MiB (62,914,560 B), 达到后立即停止抓包并关闭浏览器")
l4.append("  抓包窗口: 225.7s; 实际捕获 63,623,880 B (60.7 MiB), 76,927 报文")
l4.append("  登录: 手动 (用户完成, 登录流量计入样本; 检测到 web_session cookie)")
l4.append("  浏览动作队列: 发现页滚动 / 搜索(数码好物,美食探店,科普知识,生活日常,手机测评,美食教程) / ")
l4.append("     短视频笔记打开并播放(每次约8s) / 图文笔记打开+滚动到底+自动展开折叠长文 / 热门板块 / 视频频道")
l4.append(f"  广告弹窗: 自动检测并点击关闭 (全程关闭 {browsing['ads_closed']} 次)")
l4.append("  归因方法: psutil 连接时间线 × pcap 五元组 join (容差 2s, 最长交叠胜出; 三值标签: target/background/unattributed)")
l4.append("")
l4.append("三、流程")
l4.append("  1. 前置校验: 管理员权限(N), Npcap 驱动(OK), 有效网卡(以太网 OK) — pktmon 因非管理员被拒,")
l4.append("     Npcap AdminOnly=0 非管理员抓包实测可用 (450 包/10s), 故实验继续, 无硬件故障");
l4.append("  2. 启动抓包 (scapy AsyncSniffer) -> 就绪判定 (首个报文) -> 启动进程时间线录制")
l4.append("  3. 启动可见 Chrome -> 打开 https://www.xiaohongshu.com/ -> 等待手动登录 (cookie 检测)")
l4.append("  4. 自动化浏览循环 (见配置), 期间持续检测/关闭广告弹窗, 滚动加载")
l4.append(f"  5. 抓包达 60MiB -> 抓包自停 -> 浏览器关闭 -> 时间线停止 (停止顺序: 抓包先, 时间线后)")
l4.append(f"  6. 离线分析: pcap 流提取 (706 流) -> 时间线 join -> 域名映射 (CDP 3,472 请求 + DNS 解析) -> 三值归因 -> 规则生成与覆盖测试")
l4.append("")
l4.append("四、流量结论")
l4.append(f"  总捕获 {sniffer.get('bytes', 0):,} B / {sniffer.get('packets', 0):,} 报文, 其中计入流 {total:,} B")
l4.append(f"  target      : {target_b:,} B  ({pct(target_b)}) — chrome.exe 小红书业务流量")
l4.append(f"  background  : {bg_b:,} B  ({pct(bg_b)}) — 本机其他进程流量")
l4.append(f"  unattributed: {unatt_b:,} B  ({pct(unatt_b)}) — 无法映射进程")
l4.append(f"  浏览器行为: 登录已确认; 执行浏览动作 {browsing['actions_done']} 次, 播放视频 {browsing['videos_played']} 个 (累计约 {browsing['video_seconds']:.1f}s),")
l4.append(f"     展开折叠长文 {browsing['expands']} 次, 关闭广告弹窗 {browsing['ads_closed']} 次")
l4.append("  小红书流量特征: 父域仅两个 — xhscdn.com (图片/视频 CDN, 74.4%) + xiaohongshu.com (API/页面, 13.8%);")
l4.append("     视频流走 sns-video-v6.xhscdn.com (实测 12.4MB), 图片/封面 sns-webpic-qc.xhscdn.com (36.5MB)")
l4.append("  背景噪音: node.exe (5.7MB, 本机开发工具), msedge.exe (1.2MB), 系统服务等")
l4.append("")
l4.append("五、规则效果")
l4.append(f"  生成规则: 2 条父域精确匹配规则 (xiaohongshu.com, xhscdn.com)")
l4.append(f"  流粒度: F1={mflows.get('f1', 0):.4f}, 精确率={mflows.get('precision', 0):.4f}, 召回率={mflows.get('recall', 0):.4f}")
l4.append(f"  字节加权: F1={mbytes.get('f1', 0):.4f}, 精确率={mbytes.get('precision', 0):.4f}, 召回率={mbytes.get('recall', 0):.4f}")
l4.append(f"  漏报 {mflows.get('fn')} 条, 误报 {mflows.get('fp')} 条 (见 03_metrics_report.txt 清单与分析)")
l4.append("")
l4.append("六、实验局限")
l4.append("  1. 非管理员环境: 无法使用 pktmon; 通过 Npcap AdminOnly=0 非管理员抓包完成, 属正常路径");
l4.append("  2. 登录手动完成, 登录阶段流量计入样本, 但无法精确切分『登录』与『浏览』流量边界")
l4.append("  3. 视频播放时长较短 (每次约 8s), 视频 CDN 流量占比可进一步增大")
l4.append("  4. UDP/QUIC: Windows psutil 不提供 UDP 远端地址, QUIC 流量 (实测 ~66KB) 无法归因到进程, 计入 unattributed")
l4.append("  5. 轮询间隙 (<1s) 生灭的短连接无法归因 (实测约 12KB 级别, 见误报分析)")
l4.append("  6. pid=0 TIME_WAIT 连接尾部被归为 background, 属归因语义的保守边界")
l4.append("  7. 域名映射依赖 CDP 请求日志 + DNS 响应; 若 CDP/DNS 漏记, 相关流无法确认父域")
l4.append("  8. 多播/SSDP/mDNS/DHCP 等系统级流量永远无 PID, 属原理性 unattributed")
l4.append("  9. 抓包字节 (63.6MB) 与网卡适配器增量 (约 83.5MB) 存在 ~20MB 差异: 非IP帧、多播、停止后流量、计数口径")
l4.append("")
l4.append("=" * 72)
l4.append(f"* 由 DeepSeek 抓包 Agent 生成 | {now} | 数据目录: pcaps/xiaohongshu/{date_str}/")
report4 = "\n".join(l4)
with open(os.path.join(AN, "04_experiment_report.txt"), "w", encoding="utf-8") as f:
    f.write(report4)
print("04 done")

# save browsing stats for later use
with open(os.path.join(AN, "browsing_stats.json"), "w", encoding="utf-8") as f:
    json.dump(browsing, f, ensure_ascii=False, indent=1)
print("all deliverables generated in", AN)
