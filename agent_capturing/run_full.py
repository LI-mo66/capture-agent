#!/usr/bin/env python3
"""
便捷脚本 —— 串联 pcap 分析的三个步骤

Claude Code 是真正的编排器，这个脚本只是把工具链串起来方便手动测试。
正常使用时，Claude 会根据 skills/ 中的工作流逐步调用 tools/。

用法:
  python run_full.py --app "腾讯视频" --pcap pcaps/腾讯视频/
"""

import json, sys, os, re, time
from pathlib import Path
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from tools.analyze import analyze_batch
from tools.generate import test_coverage, parse_rules, extract_all_sni, classify_sni


def main():
    import argparse
    p = argparse.ArgumentParser(description="便捷工具 —— pcap 分析 + 覆盖测试")
    p.add_argument("--app", required=True)
    p.add_argument("--pcap", required=True)
    p.add_argument("--rules", default=None, help="已有规则 XML (可选)")
    p.add_argument("--json", default=None,
                   help="复用已有分析 JSON (跳过重新解析 pcap, 规则迭代时用)")
    args = p.parse_args()

    if args.json and Path(args.json).exists():
        # 复用分析结果: 单源一致, 秒级完成 (规则迭代推荐)
        analysis = json.loads(Path(args.json).read_text(encoding="utf-8"))
        all_sni = {x["value"]: x["count"] for x in analysis.get("tls", {}).get("sni_names", [])}
        print(f"📦 复用分析 {args.json}")
    else:
        print(f"📦 分析 {args.pcap}")
        analysis = analyze_batch(args.pcap)
        all_sni = extract_all_sni(args.pcap)

    print(f"   报文: {analysis.get('total_packets', 0):,}, "
          f"SNI 总计: {sum(all_sni.values())}, 唯一: {len(all_sni)}")

    if args.rules and Path(args.rules).exists():
        xml = Path(args.rules).read_text(encoding="utf-8")
        rules = parse_rules(xml)
        test = test_coverage(rules, all_sni, app_name=args.app)
        print(f"   精确率:{test['precision']:.1f}% 召回率:{test['recall']:.1f}% F1:{test['f1']:.1f}%")

    print(f"✅ 完成")


if __name__ == "__main__":
    main()
