# 分析阶段

## 流程

1. 调 `tools/analyze/pcap_analyzer.py <pcap_dir> --batch --output /tmp/a.json`
2. `Read` JSON → 自己推理
3. 输出特征列表 + 确认/排除理由

## 推理框架

对每个 SNI/域名进行分类：

```
✅ 目标特征 → 专属域名, priority 1-2
   例: api.xxx.com, persist-conn.xxx.com → 应用专属子域

⚠️ 辅助特征 → CDN 共用, priority 3 + noletter
   例: cdn.xxx.com, static.xxx.com → 共用 CDN

❌ 排除 → 其他应用或系统/公共DNS/已知噪音
   例: m.media-amazon.com, doh-pure.onedns.net
```

## 判断原则

- 高频 ≠ 好特征（某域名出现 50 次但来自其他应用）
- 低频 ≠ 坏特征（只出现 1 次但是目标应用专属子域）
- 域名 ≤ 8 字节 → 加 noletter
- 子域合并：a.xxx.com + b.xxx.com + c.xxx.com → xxx.com
- 进程上下文辅助：浏览器端口 → Web, 其他App端口 → 噪音

## 不确定时联网验证

遇到以下情况立即 `WebSearch`：
- 域名归属不明确（子域前缀无意义、不熟悉的企业名）
- CDN 域名不清楚被哪些应用共用
- 怀疑某域名是其他常见应用的（如支付 SDK、广告联盟、统计服务）
- 域名模式在 knowledge/ 里完全没有记录

搜索示例：
```
"xxx.qq.com 归属 哪个应用"
"xxx.cdn.com which app uses this domain"
"xxx.com CDN shared by"
```

## 输出格式

直接列出来，每条附理由：

```
🎯 目标特征 (priority 1):
  xxx.com — 父域匹配, 覆盖 N 个子域

⚠️ CDN 辅助 (priority 3 + noletter):
  yyy.cn — CDN, 域名短需约束

❌ 排除:
  zzz.com → 属于其他应用
  aaa.net → 公共 DNS
```
