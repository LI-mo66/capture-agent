# 规则编写经验

## 优先级速查
| 特征类型 | 建议优先级 | 条件 |
|---------|-----------|------|
| 专属域名 (>8字节) | 1 | 确认无其他应用共用 |
| 差异化的CDN子域 | 2 | 域名足够长,有应用特征前缀 |
| 共用CDN/短特征 | 3 | 必须加 noletter |
| 组合特征 | 5 | 多个弱特征 AND |
| 浏览器相关 | ≥6 | |

## 常见错误
1. value="N" → 必须用连续数字: value="1", value="2"
2. 子域逐个写 → 应合并为父域: `*.video.qq.com` → `video.qq.com`
3. 高频≠好特征 → mmecoa.qpic.cn 50次但是微信
4. AI 过度修正 → Loop iter2 后 F1 可能不升反降

## 子域合并规则
- `persist-conn.video.qq.com` + `h5vv6.video.qq.com` + ... → `video.qq.com`
- `video-caps.puui.qpic.cn` + `media-img.puui.qpic.cn` + ... → `puui.qpic.cn`
