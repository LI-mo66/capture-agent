# 应用探索

新应用 → 先探索界面结构 → 记录到 `knowledge/exploration/<type>.json`。

## 三阶段

### 1. 搜索预研
`WebSearch` 搜"<应用名> 界面 导航 功能"，获取已知页面列表。

### 2. 系统遍历
打开应用 → 逐个点击导航标签 → 记录 URL + 页面描述 + 预期流量类型。

**探索深度信号**：导航栏有未点标签 / 底部有未展开链接 / 搜索发现未见过的页面类型。

### 3. 完整性自检
对比 `knowledge/exploration/<type>.json` 同类应用 sections 数量。新应用 sections < 同类均值 70% → 可能遗漏，继续或问用户。

## 记录格式

保存到 `knowledge/exploration/<type>.json`：
```json
{
  "app": "应用名", "type": "视频类", "platform": "web",
  "url": "https://www.example.com", "explored_at": "2026-08-07",
  "sections": [{"name": "首页", "url": "...", "traffic_expected": "..."}],
  "notes": "所有 URL 必须验证过(HTTP 200 + 页面有内容)"
}
```

## 维护规则

- Claude 自己维护这些 JSON
- URL 必须经过实际导航验证
- 不删除历史记录，更新 explored_at
- 分类不匹配时放在最相关文件，notes 注明
