#!/usr/bin/env python3
"""
知识库管理器 —— 沉淀协议识别经验,供 AI Agent 查询

功能:
  1. 加载/保存知识库
  2. 按应用类型查询最佳实践
  3. 记录每次运行的发现
  4. 为 AI prompt 生成上下文

用法:
  python3 kb_manager.py --query "视频类"     # 查询视频类知识
  python3 kb_manager.py --record run_result.json  # 记录新运行
"""

import json, sys, os, argparse
from pathlib import Path
from datetime import datetime

KB_DIR = Path(__file__).resolve().parent
KB_FILE = KB_DIR / "protocol_patterns.json"


class KnowledgeBase:
    def __init__(self, kb_path: str = None):
        self.path = Path(kb_path or KB_FILE)
        self.data = self._load()

    def _load(self) -> dict:
        if self.path.exists():
            return json.loads(self.path.read_text(encoding="utf-8"))
        return {"version": "1.0", "patterns": [], "run_history": []}

    def save(self):
        self.data["last_updated"] = datetime.now().isoformat()
        self.path.write_text(json.dumps(self.data, ensure_ascii=False, indent=2))

    # ── 查询 ──

    def query_by_app_type(self, app_type: str) -> dict | None:
        """查询某类应用的知识"""
        for p in self.data.get("patterns", []):
            if p["app_type"] == app_type:
                return p
        return None

    def query_by_app_name(self, app_name: str) -> list[dict]:
        """查询特定应用的历史记录"""
        return [
            r for r in self.data.get("run_history", [])
            if app_name in r.get("app", "")
        ]

    def search_domain(self, domain: str) -> dict | None:
        """搜索域名的已知归属"""
        for p in self.data.get("patterns", []):
            for d in p.get("common_features", {}).get("ssl_server_domains", []):
                if domain in d:
                    return {"app_type": p["app_type"], "context": d}
            for d in p.get("pitfalls", []):
                if domain in d:
                    return {"app_type": "PITFALL", "context": d}
        return None

    def get_feature_effectiveness(self, feature_type: str) -> dict:
        """查询某类特征的已知效果"""
        return self.data.get("feature_effectiveness", {}).get(feature_type, {})

    # ── 记录 ──

    def record_run(self, run_data: dict):
        """记录一次运行"""
        run_data["date"] = datetime.now().strftime("%Y-%m-%d")
        self.data.setdefault("run_history", []).append(run_data)

        # 自动提取 lessons 到 patterns
        app = run_data.get("app", "")
        if app:
            existing = None
            for p in self.data.get("patterns", []):
                if app in str(p.get("protocols", [])):
                    existing = p
                    break
            if existing and run_data.get("lessons"):
                existing.setdefault("best_practices", [])
                for lesson in run_data["lessons"]:
                    if lesson not in existing["best_practices"]:
                        existing["best_practices"].append(lesson)

        self.save()

    # ── AI Context ──

    def get_ai_context(self, app_name: str, app_type: str = None) -> str:
        """生成给 AI 的知识库上下文"""
        parts = []

        # 同类应用的经验
        if app_type:
            pattern = self.query_by_app_type(app_type)
            if pattern:
                parts.append(f"## 同类应用({app_type})已知特征模式")
                if pattern.get("common_features", {}).get("ssl_server_domains"):
                    parts.append("常见 SNI 域名:")
                    for d in pattern["common_features"]["ssl_server_domains"][:5]:
                        parts.append(f"  - {d}")
                if pattern.get("pitfalls"):
                    parts.append("已知陷阱:")
                    for p in pattern["pitfalls"][:5]:
                        parts.append(f"  - {p}")

        # 该应用的历史记录
        history = self.query_by_app_name(app_name)
        if history:
            parts.append(f"\n## {app_name} 历史记录")
            best = max(history, key=lambda h: h.get("best_f1", 0))
            parts.append(f"最佳 F1: {best.get('best_f1', '?')}%")
            parts.append(f"有效特征: {best.get('key_features_used', [])}")
            if best.get("lessons"):
                parts.append("经验教训:")
                for l in best["lessons"][:5]:
                    parts.append(f"  - {l}")

        # 特征效果参考
        parts.append(f"\n## 特征类型效果参考")
        for ft, info in self.data.get("feature_effectiveness", {}).items():
            parts.append(f"  {ft}: 特异性={info.get('specificity','?')}, "
                         f"稳定性={info.get('stability','?')}, "
                         f"误报风险={info.get('false_positive_risk','?')}")

        return "\n".join(parts)


# ─── CLI ─────────────────────────────────────────────────────

def main():
    p = argparse.ArgumentParser(description="知识库管理器")
    p.add_argument("--query", "-q", default=None, help="查询应用类型")
    p.add_argument("--app", default=None, help="查询特定应用历史")
    p.add_argument("--domain", default=None, help="搜索域名归属")
    p.add_argument("--record", default=None, help="记录运行结果 (JSON文件)")
    p.add_argument("--context", default=None, help="生成 AI 上下文 (指定app名)")
    p.add_argument("--context-type", default=None, help="AI 上下文的应用类型")

    args = p.parse_args()
    kb = KnowledgeBase()

    if args.query:
        result = kb.query_by_app_type(args.query)
        print(json.dumps(result, ensure_ascii=False, indent=2) if result else "未找到")

    elif args.app:
        history = kb.query_by_app_name(args.app)
        print(f"共 {len(history)} 条记录")
        for h in history:
            print(f"  {h['date']}: F1={h.get('best_f1','?')}%, "
                  f"rules={h.get('best_rules','?')}")

    elif args.domain:
        result = kb.search_domain(args.domain)
        print(json.dumps(result, ensure_ascii=False, indent=2) if result else "未找到")

    elif args.record:
        with open(args.record) as f:
            run_data = json.load(f)
        kb.record_run(run_data)
        print(f"✅ 已记录运行: {run_data.get('app', '?')}")

    elif args.context:
        ctx = kb.get_ai_context(args.context, args.context_type)
        print(ctx)

    else:
        # 默认: 显示知识库概要
        print(f"知识库版本: {kb.data.get('version', '?')}")
        print(f"模式分类: {len(kb.data.get('patterns', []))} 类")
        print(f"历史记录: {len(kb.data.get('run_history', []))} 条")
        for p in kb.data.get("patterns", []):
            print(f"  {p['app_type']}: {p.get('protocols', [])}")


if __name__ == "__main__":
    main()
