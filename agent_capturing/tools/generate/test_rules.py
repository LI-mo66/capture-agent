#!/usr/bin/env python3
"""
规则回归测试 —— 规则 XML vs 抓包分析结果 → F1 报告

规则迭代/回归的固定入口 (替代每次手写临时验证脚本, 供 cron 周回归使用):
  .venv/bin/python tools/generate/test_rules.py \
      --rules rules/bilibili_20260806_AI.xml --json /tmp/bili_20260808.json

  # 无分析 JSON 时传 --pcap 重新解析
  .venv/bin/python tools/generate/test_rules.py \
      --rules rules/bilibili_20260806_AI.xml --pcap pcaps/bilibili/20260808

输出: 精确率/召回率/F1 + 漏报/误报 top10 + 未命中规则
退出码: F1 < --min-f1(默认 90.0) 时 exit 1, 供 cron/CI 告警
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tools.generate.rule_optimization_loop import parse_rules, test_coverage


def load_sni(args) -> dict:
    """从 JSON 或 pcap 目录加载 SNI 计数"""
    if args.json and Path(args.json).exists():
        analysis = json.loads(Path(args.json).read_text(encoding="utf-8"))
        return {x["value"]: x["count"] for x in analysis.get("tls", {}).get("sni_names", [])}
    from tools.generate.rule_optimization_loop import extract_all_sni
    print(f"📦 从 pcap 重新提取 SNI: {args.pcap}")
    return extract_all_sni(args.pcap)


def main():
    p = argparse.ArgumentParser(description="规则回归测试 (F1 报告)")
    p.add_argument("--rules", required=True, help="规则 XML 路径")
    p.add_argument("--json", default=None, help="分析 JSON (推荐, 秒级)")
    p.add_argument("--pcap", default=None, help="pcap 目录 (无 --json 时重新解析)")
    p.add_argument("--app", default="bilibili", help="应用名 (默认 bilibili)")
    p.add_argument("--min-f1", type=float, default=90.0, help="F1 告警阈值 (默认 90)")
    p.add_argument("--top", type=int, default=10, help="漏报/误报显示条数 (默认 10)")
    args = p.parse_args()

    if not Path(args.rules).exists():
        print(f"❌ 规则文件不存在: {args.rules}", file=sys.stderr)
        sys.exit(2)
    if not args.json and not args.pcap:
        print("❌ 需要 --json 或 --pcap", file=sys.stderr)
        sys.exit(2)

    rules = parse_rules(Path(args.rules).read_text(encoding="utf-8"))
    all_sni = load_sni(args)
    t = test_coverage(rules, all_sni, app_name=args.app)

    print(f"\n📋 规则: {Path(args.rules).name} ({len(rules)} 条)")
    print(f"📊 SNI: {sum(all_sni.values())} 次 / {len(all_sni)} 唯一")
    print(f"🎯 精确率:{t['precision']:.1f}% 召回率:{t['recall']:.1f}% F1:{t['f1']:.1f}%"
          f"  (TP={t['tp']} FP={t['fp']} FN={t['fn']})")

    if t.get("missed_snis"):
        print(f"\n❌ 漏报 top{args.top}:")
        for sni, count in t["missed_snis"][: args.top]:
            print(f"   {count:>5}次  {sni}")
    if t.get("false_positives"):
        print(f"\n⚠️ 误报 top{args.top}:")
        for sni, count in t["false_positives"][: args.top]:
            print(f"   {count:>5}次  {sni}")
    if t.get("unused_rules"):
        print(f"\nℹ️ 未命中规则:")
        for r in t["unused_rules"]:
            print(f"   type={r['type_id']} ssl={r['ssl_servers']}")

    ok = t["f1"] >= args.min_f1
    print(f"\n{'✅ PASS' if ok else '❌ FAIL'} (F1 阈值 {args.min_f1}%)")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
