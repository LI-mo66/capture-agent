# 芒果TV (mgtv.com) 操作知识

> **site_type: SSR-C**（频道页卡片是 `<a>` 链接，AX 树可见，直接点击）——2026-08-12 实测判定
> 通用流程见 `knowledge/site-types/SSR-C.md`——本文件只记芒果TV差异。

## 类型判定记录（2026-08-12 实测）

| 特征 | 结果 | 依据 |
|---|---|---|
| 卡片是否 `<a>` | ✅ 是 | 频道页卡片 href 为 `/b/<剧集ID>/<视频ID>.html`（一页 90+ 个） |
| AX 能否拿到 URL | ✅ 能 | snapshot 可见 link 标题（"独播 炽夏🔥 全29集…"）+ URL |
| 是否自动播放 | 否 | 需点卡片进入播放页 |
| 频道 URL 直开 | ✅ OK | /tv/ /show/ /movie/ /child/ /cartoon/ /doc/ 均直开 |
| 登录墙 | 无 | 有隐私协议弹窗（点"我同意"），无登录墙 |

**注意**：首页卡片是 swiper 轮播（`a.swiper-carousel__slide`，href 不含 play）→ **抓包直接走频道页**，不要从首页点。

## 视频 URL 模式（safari_links.py --pattern 用）

```
--pattern "/b/\\d+/\\d+\\.html"     # 播放页: /b/<seriesId>/<videoId>.html
```

## 频道 URL（2026-08-12 验证）

| 频道 | URL |
|------|-----|
| 综艺 | https://www.mgtv.com/show/ |
| 电视剧 | https://www.mgtv.com/tv/ |
| 电影 | https://www.mgtv.com/movie/ |
| 少儿 | https://www.mgtv.com/child/ |
| 动漫 | https://www.mgtv.com/cartoon/ |
| 纪录片 | https://www.mgtv.com/doc/ |
| 新闻 | https://www.mgtv.com/news/ |
| 直播 | https://www.mgtv.com/live/（LIVE-A 行为，独立判断） |

## 差异点

1. **隐私弹窗**：首访需点"我同意"（用户协议弹窗）
2. **前贴片广告**：播放页有"广告倒计时 8s"（约 8 秒），广告流量会混入抓包——属于噪音，分析阶段注意
3. **VIP 限制**：VIP 内容非会员限试看（与腾讯视频类似），优先点"限免/免费"标签内容
4. **短剧多**：精品短剧区全集短（单集 5-10 分钟），抓长内容优先"热播剧集/新剧速递"里的剧集

## 域名特征（待抓包验证后补充）

- 专属：mgtv.com / hunantv.com（待验证）
- 待补：播放 CDN 域名、噪音清单
