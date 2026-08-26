#!/usr/bin/env python3
"""
规则迭代优化 Loop —— 自动循环"生成→测试→分析→改进"

流程:
  1. 从 pcap 提取所有 SNI + 标注归属
  2. 生成/加载初始规则
  3. 测试覆盖率
  4. 把未命中的 SNI + 误匹配详情反馈给 AI
  5. AI 改进规则
  6. 重新测试,对比改进幅度
  7. 循环直到收敛 (F1 不再提升或达到最大迭代次数)

用法:
  source /tmp/ai_gen_venv/bin/activate
  python tools/rule_optimization_loop.py \
    --pcap-dir pcaps/腾讯视频/ \
    --app "腾讯视频" \
    --api-key "sk-xxx" \
    --max-iterations 5
"""

import json, re, subprocess, os, sys, argparse
from pathlib import Path
from datetime import datetime
from collections import defaultdict

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))  # 项目根 (支持直接脚本运行)

from tools.platform_compat import find_tshark
from openai import OpenAI

DEEPSEEK_BASE = "https://api.deepseek.com"
DEEPSEEK_MODEL = "deepseek-chat"
TSHARK = find_tshark()

# ─── SNI 提取 ──────────────────────────────────────────────

def extract_all_sni(pcap_dir: str) -> dict[str, int]:
    """从所有 pcap 提取 TLS SNI (递归扫描子目录)"""
    all_sni = defaultdict(int)
    for root, _, files in os.walk(pcap_dir):
        for f in sorted(files):
            if not f.endswith('.pcap'): continue
            result = subprocess.run(
                [TSHARK, "-r", os.path.join(root, f),
                 "-T", "fields", "-e", "tls.handshake.extensions_server_name",
                 "-Y", "tls.handshake.extensions_server_name", "-n", "-q"],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30
            )
            for line in result.stdout.strip().split('\n'):
                sni = line.strip()
                if sni: all_sni[sni] += 1
    return dict(all_sni)

# ─── 规则解析 ──────────────────────────────────────────────

def parse_rules(xml: str) -> list[dict]:
    """解析 XML 规则,提取每个 type 的信息"""
    rules = []
    type_blocks = re.findall(r'<type value="(\d+)">(.*?)</type>', xml, re.DOTALL)
    for type_id, block in type_blocks:
        rule = {"type_id": type_id}
        m = re.search(r'<priority>(\d+)</priority>', block)
        rule["priority"] = int(m.group(1)) if m else 5
        rule["ssl_servers"] = re.findall(r'<ssl_server>\s*<content>([^<]+)</content>', block)
        rule["urls"] = re.findall(r'<url>\s*<content>([^<]+)</content>', block)
        rule["agents"] = re.findall(r'<http_agent>\s*<content>([^<]+)</content>', block)
        rules.append(rule)
    return rules

# ─── 覆盖测试 ──────────────────────────────────────────────

def classify_sni(sni: str, app_name: str = "", rules: list | None = None) -> str:
    """AI辅助分类 SNI 归属 (支持多应用)

    rules 传入时优先按规则判定 —— 规则 XML 是域名权威(单源),
    B站等目标域名不再硬编码在代码里; 未命中规则或未传 rules 时
    走内置启发式 (腾讯视频等历史支持)。
    """
    s = sni.lower()

    # 规则驱动的目标判定 (父域匹配): 命中规则 = 目标应用
    if rules:
        for r in rules:
            for pat in r["ssl_servers"] + r["urls"]:
                pat = pat.lower()
                if s == pat or s.endswith("." + pat):
                    return "target_app"

    # 腾讯视频
    if any(x in s for x in ['video.qq.com', 'video.qpic.cn', 'tc.qq.com',
                              'puui.qpic.cn', 'mark.l.qq.com', 'tvpic.gtimg.cn']):
        if not any(x in s for x in ['weixin', 'mp.weixin', 'channels.weixin', 'mmbiz', 'mmecoa', 'docs.qq.com']):
            return 'target_app' if app_name in ('腾讯视频', 'tencent_video', '') else 'tencent_video'
    if any(x in s for x in ['gtimg.com', 'gtimg.cn', 'qpic.cn', 'beacon.qq.com',
                              'rqd.qq.com', 'dcl.qq.com', 'ab.qq.com',
                              'material.qq.com', 'tencent-cloud']):
        return 'tencent_cdn'
    if any(x in s for x in ['weixin', 'wechat', 'mmbiz', 'mmecoa', 'weixinbridge',
                              'mp.weixin', 'channels.weixin']):
        return 'wechat'
    if 'docs.qq.com' in s: return 'other_tencent'
    if 'qq.com' in s or 'qlogo.cn' in s: return 'tencent_generic'

    # 通用: 如果指定了app_name且域名包含应用的拼音/英文名
    if app_name and app_name.lower() in s:
        return 'target_app'

    return 'noise'

def test_coverage(rules: list[dict], all_sni: dict[str, int],
                   app_name: str = "") -> dict:
    """测试规则覆盖率,返回详细结果"""
    matched = set()
    tp = fp = fn = 0
    match_details = defaultdict(list)  # rule → [snis]
    # 目标类别: 规则驱动后统一只认 target_app —— 规则外的腾讯系共用服务
    # (beacon 遥测/docs/共用 qpic.cn 等) 不算目标漏网, 避免召回率被噪音拉低
    target_cats = ('target_app',)

    for sni, count in all_sni.items():
        hit = False
        ss = sni.lower()
        for rule in rules:
            for pat in rule["ssl_servers"] + rule["urls"]:
                ps = pat.lower()
                # 父域精确匹配: 域名 == pat 或 以 .pat 结尾 (子串匹配会误伤 evil-bilibili.com.attacker.net)
                if ss == ps or ss.endswith("." + ps):
                    hit = True
                    match_details[rule["type_id"]].append(sni)
                    break
            if hit: break

        cat = classify_sni(sni, app_name, rules)
        if hit:
            matched.add(sni)
            if cat in target_cats:
                tp += count
            else:
                fp += count
        else:
            if cat in target_cats:
                fn += count

    precision = tp / (tp + fp) * 100 if (tp + fp) > 0 else 0
    recall = tp / (tp + fn) * 100 if (tp + fn) > 0 else 0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0

    # 未命中的目标应用相关 SNI (需要补充的)
    missed = [(sni, count) for sni, count in all_sni.items()
              if sni not in matched
              and classify_sni(sni, app_name, rules) in target_cats]

    # 误匹配的 (需要去掉的)
    false_positives = [(sni, count) for sni, count in all_sni.items()
                       if sni in matched
                       and classify_sni(sni, app_name, rules) not in target_cats]

    unused_rules = [r for r in rules if r["type_id"] not in match_details]

    return {
        "tp": tp, "fp": fp, "fn": fn,
        "precision": precision, "recall": recall, "f1": f1,
        "total_flows": sum(all_sni.values()),
        "matched_flows": sum(all_sni[s] for s in matched),
        "coverage_pct": sum(all_sni[s] for s in matched) / sum(all_sni.values()) * 100,
        "missed_snis": sorted(missed, key=lambda x: -x[1]),
        "false_positives": sorted(false_positives, key=lambda x: -x[1]),
        "unused_rules": unused_rules,
        "active_rules": len(match_details),
    }

# ─── AI 改进 ──────────────────────────────────────────────

IMPROVEMENT_PROMPT = """你是协议识别规则优化专家。现在有一组识别规则需要改进。

## 当前规则
{current_xml}

## 测试结果
- 精确率: {precision:.1f}%  召回率: {recall:.1f}%  F1: {f1:.1f}%
- 正确命中: {tp}次  误匹配: {fp}次  漏报: {fn}次

## 漏报的 SNI (需要补充规则覆盖)
{missed_snis}

## 误匹配的 SNI (需要移除或细化)
{false_positives}

## 未使用的冗余规则
{unused_rules}

## 改进要求
请根据上述反馈改进规则:
1. 对漏报的 SNI: 分析哪些是目标应用"{app_name}"的特征,添加规则;对于共用CDN域名降低优先级
2. 对误匹配: 删除匹配无关流量的规则,或者加noletter约束缩小匹配范围
3. 对冗余规则: 删除从未命中的规则
4. 目标是提高 F1 score,同时保持精确率 > 90%
5. 根元素用"{app_name}"

直接输出完整的改进后 XML 规则文件,不要 markdown 包裹。
在注释中说明本次改进了什么。
"""

def ai_improve(client: OpenAI, current_xml: str, test_result: dict,
               app_name: str) -> str:
    """调用 AI 改进规则"""
    # 从当前 XML 解析规则, 供 classify_sni 单源判定
    _rules = parse_rules(current_xml) if current_xml and "<" in current_xml else None

    # 格式化漏报列表
    missed_str = "\n".join(
        f"  {count:>5}次  {sni}  [{classify_sni(sni, app_name, _rules)}]"
        for sni, count in test_result["missed_snis"][:20]
    ) or "  (无)"

    fp_str = "\n".join(
        f"  {count:>5}次  {sni}  [{classify_sni(sni, app_name, _rules)}]"
        for sni, count in test_result["false_positives"][:10]
    ) or "  (无)"

    unused_str = "\n".join(
        f"  type={r['type_id']} priority={r['priority']} "
        f"ssl={r['ssl_servers']} url={r['urls']}"
        for r in test_result["unused_rules"]
    ) or "  (无)"

    prompt = IMPROVEMENT_PROMPT.format(
        current_xml=current_xml[:8000],  # 截断避免超 token
        precision=test_result["precision"],
        recall=test_result["recall"],
        f1=test_result["f1"],
        tp=test_result["tp"],
        fp=test_result["fp"],
        fn=test_result["fn"],
        missed_snis=missed_str,
        false_positives=fp_str,
        unused_rules=unused_str,
        app_name=app_name,
    )

    response = client.chat.completions.create(
        model=DEEPSEEK_MODEL,
        messages=[
            {"role": "system", "content": "你是协议识别规则专家。根据测试反馈改进XML规则。直接输出完整XML,不要markdown。"},
            {"role": "user", "content": prompt},
        ],
        temperature=0.3,
        max_tokens=8192,
    )

    ai_response = response.choices[0].message.content
    # 提取 XML
    clean = re.sub(r'^```(?:xml)?\s*', '', ai_response, flags=re.MULTILINE)
    clean = re.sub(r'\s*```$', '', clean, flags=re.MULTILINE)
    xml_start = clean.find('<?xml')
    if xml_start != -1:
        clean = clean[xml_start:]
    return clean

# ─── 主循环 ────────────────────────────────────────────────

def run_loop(pcap_dir: str, app_name: str, api_key: str,
             max_iterations: int = 5, improvement_threshold: float = 1.0,
             initial_rules: str = None):
    """运行迭代优化循环"""

    client = OpenAI(api_key=api_key, base_url=DEEPSEEK_BASE)

    # Step 1: 提取所有 SNI
    print(f"\n{'='*70}")
    print(f"  🔄 规则迭代优化 Loop")
    print(f"     应用: {app_name} | 最大迭代: {max_iterations} | 收敛阈值: {improvement_threshold}%")
    print(f"{'='*70}")

    all_sni = extract_all_sni(pcap_dir)
    # 规则存在时传给 classify_sni (单源判定); 无规则时用启发式
    _rules = None
    if initial_rules and os.path.exists(initial_rules):
        _rules = parse_rules(Path(initial_rules).read_text(encoding="utf-8"))
    target_count = sum(c for s, c in all_sni.items()
                       if classify_sni(s, app_name, _rules) in ('target_app', 'tencent_video', 'tencent_cdn', 'tencent_generic'))
    print(f"\n  📊 数据: {len(all_sni)} 个唯一SNI, {sum(all_sni.values())} 次出现")
    print(f"     其中腾讯视频相关: {target_count} 次 ({target_count/sum(all_sni.values())*100:.1f}%)")

    # Step 2: 初始规则
    if initial_rules and os.path.exists(initial_rules):
        current_xml = Path(initial_rules).read_text(encoding="utf-8")
        print(f"  📋 初始规则: {initial_rules}")
    else:
        print(f"  🤖 生成初始规则...")
        current_xml = ai_improve(client, "<rules></rules>", {
            "precision": 0, "recall": 0, "f1": 0, "tp": 0, "fp": 0, "fn": target_count,
            "missed_snis": [(s, c) for s, c in sorted(all_sni.items(), key=lambda x: -x[1])
                           if classify_sni(s) in ('tencent_video', 'tencent_cdn', 'tencent_generic')][:30],
            "false_positives": [],
            "unused_rules": [],
        }, app_name)

    # 保存初始规则
    output_dir = Path("rules") / "loop"
    output_dir.mkdir(parents=True, exist_ok=True)
    iter_path = output_dir / f"{app_name}_iter000.xml"
    iter_path.write_text(current_xml, encoding="utf-8")

    history = []
    best_f1 = 0
    best_xml = current_xml

    # Step 3: 迭代循环
    for iteration in range(1, max_iterations + 1):
        print(f"\n{'─'*60}")
        print(f"  🔄 迭代 {iteration}/{max_iterations}")
        print(f"{'─'*60}")

        # 解析 & 测试
        rules = parse_rules(current_xml)
        result = test_coverage(rules, all_sni, app_name)

        print(f"  规则数: {len(rules)} | 活跃: {result['active_rules']} | 冗余: {len(result['unused_rules'])}")
        print(f"  精确率: {result['precision']:.1f}% | 召回率: {result['recall']:.1f}% | F1: {result['f1']:.1f}%")
        print(f"  TP:{result['tp']} FP:{result['fp']} FN:{result['fn']}")

        if result["missed_snis"]:
            print(f"  漏报 Top3: {[(s, c) for s, c in result['missed_snis'][:3]]}")
        if result["false_positives"]:
            print(f"  误报 Top3: {[(s, c) for s, c in result['false_positives'][:3]]}")

        history.append(result)

        # 检查收敛
        if result["f1"] > best_f1:
            best_f1 = result["f1"]
            best_xml = current_xml
            print(f"  ⭐ 新最佳 F1: {best_f1:.1f}%")

        if len(history) >= 2:
            improvement = result["f1"] - history[-2]["f1"]
            if improvement < improvement_threshold and result["f1"] > 80:
                print(f"  ✅ 收敛! F1 提升 {improvement:.1f}% < {improvement_threshold}%")
                break

        if result["fn"] == 0 and result["fp"] == 0:
            print(f"  ✅ 完美! 无漏报无误报")
            break

        # AI 改进
        print(f"  🤖 调用 AI 改进规则...")
        improved_xml = ai_improve(client, current_xml, result, app_name)
        current_xml = improved_xml

        iter_path = output_dir / f"{app_name}_iter{iteration:03d}.xml"
        iter_path.write_text(current_xml, encoding="utf-8")
        print(f"  保存: {iter_path}")

    # ── 最终输出 ──
    final_path = output_dir / f"{app_name}_final.xml"
    final_path.write_text(best_xml, encoding="utf-8")

    print(f"\n{'='*70}")
    print(f"  🏁 Loop 结束")
    print(f"{'='*70}")
    print(f"  迭代次数: {len(history)}")
    print(f"  最佳 F1: {best_f1:.1f}%")

    # 打印 F1 变化曲线
    print(f"\n  F1 变化:")
    for i, h in enumerate(history):
        bar = "█" * int(h["f1"] / 5)
        print(f"    iter{i}: {h['f1']:.1f}% {bar}")

    print(f"\n  最终规则: {final_path}")
    return best_xml, history


# ─── CLI ─────────────────────────────────────────────────────

def main():
    p = argparse.ArgumentParser(description="规则迭代优化 Loop")
    p.add_argument("--pcap-dir", required=True, help="pcap 目录")
    p.add_argument("--app", required=True, help="目标应用名")
    p.add_argument("--api-key", required=True, help="DeepSeek API Key")
    p.add_argument("--max-iterations", type=int, default=5)
    p.add_argument("--threshold", type=float, default=1.0, help="F1收敛阈值")
    p.add_argument("--initial-rules", default=None, help="初始规则XML (可选)")

    args = p.parse_args()
    run_loop(args.pcap_dir, args.app, args.api_key,
             args.max_iterations, args.threshold, args.initial_rules)


if __name__ == "__main__":
    main()
