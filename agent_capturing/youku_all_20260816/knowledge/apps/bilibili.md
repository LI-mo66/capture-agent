# B站 (bilibili.com) 操作知识

> **site_type: SSR-C**（卡片是 `<a>`，AX 可见，直接点击）
> 通用流程见 `knowledge/site-types/SSR-C.md`——本文件只记 B站差异。

## 视频卡片选择

- ❌ **不要点大卡片**（轮播图/活动 Banner, 置信度通常 0.85+ 的大矩形）→ 进入活动页，不播放视频
- ✅ **点小卡片**（网格中的视频缩略图, 约 300×200px, y 坐标在页面中部偏下）→ 进入视频播放页
- ✅ 用 safari_links.py 过滤 URL 更稳: `--pattern "/video/|/bangumi/|/ss|/ep"`

## 频道 URL（已验证 2026-08-08, SPA 直开不可用的已标注）

| 频道 | URL | 备注 |
|------|-----|------|
| 首页 | https://www.bilibili.com | AdGuard 可能屏蔽推荐流, 空格键滚动露出 |
| 热门 | https://www.bilibili.com/v/popular/all | 大+小卡片混合, 正常 |
| 动画 | https://www.bilibili.com/c/douga/ | **!! /v/anime 直开是 undefined 区** |
| 电影 | https://www.bilibili.com/movie/ | **!! /v/movie 直开是 undefined 区** |
| 国创 | https://www.bilibili.com/guochuang/ | **!! /v/guochuang 直开是 undefined 区** |
| 番剧 | https://www.bilibili.com/anime/ | 服务端渲染, 正常 |
| 直播 | https://live.bilibili.com | 独立域名, 进直播间自动播放 (LIVE-A 行为) |

## 播放器判定

B站视频页特征（AX/visual 验证）:
- 画面中央出现大矩形，宽高比接近 16:9
- 右侧出现推荐视频列表（多个竖排小卡片）
- 播放器控件 AXButton 出现: 播放/暂停、清晰度、倍速
- **首选验证 = 流量增长**: 点完 sleep 8 → `du -sm pcaps/<app>/<date>/<ch>/` 在涨 = 在播
- video_timer JS 对 B站自定义播放器无效 → 用流量增长判断

## 点击技巧

- 首页先 scroll 2-3次（空格键: `osascript -e 'tell application "System Events" to key code 49'`），露出更多小卡片再点
- 热门页同理，避开顶部大 Banner
- 首选 `tools/capture/safari_links.py --click N`（AXPress 真实点击, 秒级, 用户可见）

## 特征要点（2026-08-08 抓包验证, 862MB/5频道）

- 专属域名: bilibili.com / hdslb.com / bilivideo.com / bilivideo.cn / chat.bilibili.com / biliimg.com / biligame.com
- 直播 STUN: stun*.chat.bilibili.com 只出现在 DNS, SNI 中为 broadcast/live-comet/tracker
- 典型噪音: doh-pure.onedns.net(DoH)、api.deepseek.com(用户AI工具)、eu.i.posthog.com、*.smtcdns.net(网宿)、Apple/iCloud、feishu.cn、腾讯遥测(beacon.qq.com)
