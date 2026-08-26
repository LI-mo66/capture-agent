# 域名归属速查

> 人工维护，每次发现新归属关系后更新

## 腾讯视频

### 专属域名 (priority 1-2)
- `*.video.qq.com` — persist-conn, h5vv6, finder, pl, vip, mall, node, dm, webrtcpunch, txycdn1-7, webrtczb, iwan, infozb6
- `v.qq.com` — 主站, active, appcfg
- `*.puui.qpic.cn` — 视频图片CDN (video-caps, media-img, vcover-vt-pic)
- `*.video.qpic.cn` — 视频专属图片 (image, vip.image, live.image, community.image)
- `ltsyd.qq.com` — 视频流CDN (证书 CN=flvtxycdn.video.qq.com, 2026-08-08 实测)
- `cache.wuji.qq.com` — 播放器配置缓存 (2026-08-08 实测)

### 共用CDN (priority 3, 需 noletter)
- `*.gtimg.cn` — 腾讯系共用 (vfiles, iv6, showv6, tvpic)
- `*.gtimg.com` — 腾讯系共用 (ltshwy, ltscsysw)
- `*.tc.qq.com` — 腾讯云CDN (defaultts, apd-vlive.apdcdn)

### 非腾讯视频 (排除)
- `mmecoa.qpic.cn` → **微信电商CDN**
- `mmbiz.qpic.cn` → **微信公众号**
- `docs.qq.com` → **腾讯文档**
- `szextshort.weixin.qq.com` → **微信**
- `mp.weixin.qq.com` → **微信公众号**
- `MicroMessenger Client` → **微信 UA**
- `otheve.beacon.qq.com` / `tpstelemetry.tencent.com` → 腾讯通用遥测
- `data.ab.qq.com` → 腾讯A/B实验通用
- `staticfile.qq.com` → 腾讯静态资源通用
- `vmedia.qpic.cn` / `vmmp.qpic.cn` / `gif.media.qpic.cn` → 共用图片CDN, 归属不明(视频号?待观察)

## 噪音 (直接排除)
- `m.media-amazon.com` → Amazon
- `doh-pure.onedns.net` → 公共 DNS
- `*.icloud.com*` → Apple iCloud
- `*.microsoft.com` → Microsoft
- `dns.alidns.com` → 阿里 DNS

## 哔哩哔哩 (已验证 F1=100%, 2026-07-18)

### 专属域名 (priority 1-2)
- `*.bilibili.com` — www/data/api/passport/message/api.vc/live/api.live/live-trace/broadcast/chat/cm/interface/le3-api.game
- `*.hdslb.com` — i0/i1/i2/static/s1/activity (CDN, 域名短需 noletter)
- `*.bilivideo.com` — 视频CDN (upos-sz-*/bvc/data/cn-sdjn/d1--cn-gotcha)
- `*.bilivideo.cn` — 视频CDN备用 (mcdn IP直连域名)
- `*.chat.bilibili.com` — 直播弹幕/STUN (broadcast/zj-cn-live-comet/cn-*-live-tracker/stun*)
- `*.biliimg.com` — 图片CDN (archive.biliimg.com, 8字节需 noletter)
- `*.biligame.com` — 游戏平台 (impression.biligame.com, 8字节需 noletter)

### 关键发现
- 视频流走加密CDN，单频道少量抓包时 SNI 稀疏；但多频道长时抓包(862MB/5频道)SNI 丰富(32个B站SNI/76个总SNI)，无需 DNS+IP 补充
- 直播频道有独立 WebRTC/STUN 域名 (stun*.chat.bilibili.com)，仅出现在 DNS 查询中，SNI 中为 broadcast/live-comet/tracker
- 典型噪音: doh-pure.onedns.net(DoH,最高频)、api.deepseek.com(用户AI工具)、eu.i.posthog.com、*.smtcdns.net(网宿)、Apple/iCloud、飞书 feishu.cn、腾讯遥测(beacon.qq.com/tpstelemetry)

### 操作经验
- 桌面端是 Electron → macos-mcp 盲打，用 Web 端 (bilibili.com) 替代
- 5 频道各 1 分钟抓包，合并后 F1=100%，6 条规则

## 优酷视频 (F1=100%, 2026-08-16, 5 条规则)

### 专属域名 (priority 1, youku.com 8字节需 noletter)
- `*.youku.com` — acs(播放鉴权,36次)/un-acs/pss-common/static/cad/cnpassport/v/acg/www/pis-pcdn(P2P CDN)/yk-ssp.ad/adx-open-service/kukuseg

### 优酷专属 CDN (priority 2)
- `*.ykimg.com` — 图片 (m.ykimg.com)
- `ykimg.alicdn.com` — 图片(阿里CDN托管, ykimg前缀专属)
- `image.9xsecndns.cn` — 图片CDN, 证书 CN=*.youku.com (2026-08-16 实测)

### 共用平台 CDN (priority 3)
- `*.cibntv.net` — CIBN OTT 视频流 (valipl.cp31.ott/vali-g1.cp31.ott), **与乐视共用**,
  不能单独作为优酷特征, 需配合 youku.com 上下文

### 关键发现
- 优酷与乐视共用 ott.cibntv.net 播放流 CDN — 两个站点规则都要保留 cibntv.net,
  靠 priority 3 + 应用内其他规则区分
- 短剧频道 SNI 最密(204条/连播刷新TLS), 普通频道 40-80 条
- 代理风控: 开代理时优酷拒播(0502-10101), 必须 direct 抓包
- 典型噪音: DoH(onedns/openbld/alidns)、deepseek(AI工具)、Apple/Google/MS遥测、
  腾讯遥测(beacon/tpstelemetry)、秒针监测(miaozhen)、广告(adsrvr/reachmax/baidu/gdtimg)

## 乐视视频 (F1=100%, 2026-08-14, 6 条规则)

### 专属域名 (priority 1, 均需 noletter: le.com 5字节/letv.com 8字节)
- `*.le.com` — 主站全系 (www/rec/fe-go/d-api-m/hd-my/sso/yuanxian/stat/ark/dc/api-my/player-pc/sdk-m/vstat-api/list/banana/ues-i/apple-www)
- `*.letv.com` — 品牌域 (static-api/ark/vstat-api/rec/sso/static2.scloud + webp2p系: telecom/mobile/other-webrtc-webp2p/selector/tracker/s-webp2p)

### 乐视自有 CDN (priority 2)
- `*.letvcdn.com` — 静态资源 (wstatic/js/static/css/jstatic)
- `*.letvimg.com` — 图片 (i0/i1/i2/i3)
- `*.lecloud.com` — 播放云 (dpname-qsb/https-play-g3proxy, 核心播放域)

### 共用平台 CDN (priority 3)
- `*.cibntv.net` — CIBN OTT 视频流 (play5.cp21.ott), CIBN 牌照方平台可能多家共用

### 关键发现
- stun.webp2p.letv.com (597次DNS) 只在 DNS, SNI 无 — P2P STUN (同 bilibili 模式)
- webp2p 系列 SNI 出现但无实际 UDP P2P 流量 (纯 CDN 拉流)
- 短剧列表默认全付费"点播", 免费筛选 URL 参数 ph1
