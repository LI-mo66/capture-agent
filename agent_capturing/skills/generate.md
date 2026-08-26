# 生成阶段

## 流程

1. 基于分析结果直接写 XML（参考 `docs/rule-spec.md`）
2. `Write` 保存到 `rules/<app>_AI.xml`
3. 调覆盖测试：`tools/generate/rule_optimization_loop.py`
4. F1 < 90% → 改进（FP 多 → 去宽泛规则, FN 多 → 加父域匹配）
5. 不确定的决策 → 呈现给用户审核

## XML 模板

```xml
<?xml version="1.0" encoding="UTF-8"?>
<应用名>
<version>日期</version>
<id>ID</id>
<tcp>
  <type value="1">
    <priority>1</priority>
    <min_plen>61</min_plen>
    <max_plen>1460</max_plen>
    <ssl_server>
      <content>example.com</content>
      <offset>2000</offset>
    </ssl_server>
  </type>
</tcp>
</应用名>
```

## 规则类型速查

| 类型 | 优先级 | 约束 |
|------|--------|------|
| ssl_server 专属域名 | 1 | 长度 > 8 字节 |
| ssl_server CDN | 2-3 | + noletter |
| url/http_agent | 1-2 | 确认非通用 |
| http_hdr/http | 3+ | 易误识别 |

## 覆盖测试

```bash
python -c "
from tools.generate import parse_rules, test_coverage, extract_all_sni
r = parse_rules(open('rules/xx.xml').read())
s = extract_all_sni('pcaps/xx/')
t = test_coverage(r, s, app_name='xx')
print(f'F1={t[\"f1\"]:.1f}%')
"
```

## 验收

- F1 ≥ 90% → 可用，记录到 knowledge/
- F1 70-90% → 需人工审核
- F1 < 70% → 数据不足或规则太差
