# 视频站点协议识别 — 抓包总报告

- 生成日期: 2026-08-16
- 数据目录: pcaps/ (4 站点, 4.92 GB pcap, 189 文件)
- 规则目录: rules/ (4 站点 XML 规则)
- 报告目录: reports/ (SNI 快照)

---

## 1. 总览

| 站点 | 抓包日期 | 频道数 | pcap 大小 | SNI 快照 | 规则文件 | F1 |
|------|---------|--------|----------|---------|---------|-----|
| bilibili | 2026-08-07~08 | 6 | 3.06 GB | sni_bilibili_20260808.json | bilibili_AI.xml | 100% |
| 腾讯视频 | 2026-08-08 | 5 | 800 MB | sni_腾讯视频_20260808.json | 腾讯视频_20260808_AI.xml | 97.3% |
| 乐视 | 2026-08-14 | 5 | 527 MB | sni_乐视_20260814.json | 乐视_20260814_AI.xml | 100% |
| 优酷 | 2026-08-16 | 5 | 532 MB | sni_优酷_20260816.json | 优酷_20260816_AI.xml | 100% |

方法: Chrome + Playwright 驱动真实浏览器, 每频道独立抓包至 100-150MB,
tshark ring buffer 采集, 流量增长验证播放, 串行频道避免互相污染。

---

## 2. 各站点抓包明细

### 2.1 bilibili (2026-08-07 ~ 08-08, 6 频道, 3.06 GB)

| 频道 | session 数 | 大小 | 备注 |
|------|-----------|------|------|
| 首页 | 5 | 1.16 GB | 其中 1 个长 session 339MB(8 ring 文件) |
| 热门 | 3 | 475 MB | |
| 动画 | 2 | 312 MB | |
| 番剧 | 1 | 150 MB | |
| 国创 | 1 | 168 MB | interrupted(手动停) |
| 直播 | 1 | 200 MB | 直播流 + WebRTC/STUN |

特征: `*.bilibili.com`(www/api/passport/api.vc/live 等) + `*.hdslb.com`(图片CDN)
+ `*.bilivideo.com`(视频流 upos-sz-*) + `*.chat.bilibili.com`(弹幕/直播 STUN)。

### 2.2 腾讯视频 (2026-08-08, 5 频道, 800 MB)

| 频道 | 大小 |
|------|------|
| 电视剧 | 159 MB |
| 电影 | 159 MB |
| 少儿 | 165 MB |
| 综艺 | 159 MB |
| 体育 | 158 MB |

特征: `*.video.qq.com`(persist-conn/h5vv6/txycdn1-7/pl/iwan/webrtczb 等)
+ `ltsyd.qq.com`(视频流CDN, 证书 CN=flvtxycdn.video.qq.com)
+ `*.puui.qpic.cn`/`*.video.qpic.cn`(图片) + `v.smtcdns.com`(网宿加密CDN)。

### 2.3 乐视 (2026-08-14, 5 频道, 527 MB)

| 频道 | 大小 |
|------|------|
| 电视剧 | 105 MB |
| 电影 | 105 MB |
| 动漫 | 105 MB |
| 综艺 | 105 MB |
| 短剧 | 106 MB |

特征: `*.le.com`(20+ 子域) + `*.letv.com`(webp2p P2P 系)
+ `*.letvcdn.com`/`*.letvimg.com`/`*.lecloud.com`(自有CDN)
+ `*.cibntv.net`(CIBN OTT 播放流, 共用)。

### 2.4 优酷 (2026-08-16, 5 频道, 532 MB)

| 频道 | 大小 | SNI 数 |
|------|------|--------|
| 电视剧 | 110 MB | 79 |
| 电影 | 105 MB | 47 |
| 综艺 | 106 MB | 82 |
| 动漫 | 105 MB | 39 |
| 短剧 | 105 MB | 204 |

特征: `*.youku.com`(acs 播放鉴权 36次/un-acs/static/pis-pcdn P2P 等 13 子域)
+ `ykimg.com`/`ykimg.alicdn.com`/`image.9xsecndns.cn`(图片CDN, 证书 CN=*.youku.com)
+ `*.cibntv.net`(CIBN OTT, 与乐视共用)。

---

## 3. 规则清单

| 规则文件 | 规则数 | F1 | 核心特征 |
|---------|-------|-----|---------|
| rules/bilibili_AI.xml | 6 | 100% | bilibili.com/hdslb.com/bilivideo.com 父域 |
| rules/腾讯视频_20260808_AI.xml | 8 | 97.3% | video.qq.com 父域 + qpic.cn + gtimg.cn |
| rules/乐视_20260814_AI.xml | 6 | 100% | le.com/letv.com 父域 + letvcdn/letvimg/lecloud |
| rules/优酷_20260816_AI.xml | 5 | 100% | youku.com 父域 + ykimg + 9xsecndns + cibntv(priority3) |

通用原则: 父域匹配(==/后缀, 避免 le.com 误伤 apple.com 之类)、
短域名(≤8 字节)加 noletter、共用 CDN 降 priority 3、排除项注释保留。

---

## 4. 跨站点发现

1. **CIBN OTT 共用**: 乐视与优酷共用 `*.cibntv.net` 播放流 CDN
   (play5.cp31.ott / valipl.cp31.ott / vali-g1.cp31.ott) — 规则需保留但降级 priority 3。
2. **P2P STUN 只在 DNS**: 乐视 webp2p、bilibili chat STUN 域名在 DNS 高频但 SNI 无
   (UDP 直连) — 不建 ssl_server 规则。
3. **播放鉴权是稳定锚点**: 优酷 acs.youku.com、乐视 d-api-m.le.com 全频道出现,
   是最可靠的识别特征。
4. **SNI 密度差异**: 短剧频道连播刷新 TLS(优酷短剧 204 SNI vs 普通频道 40-80);
   bilibili 视频流走加密 CDN 时 SNI 稀疏, 多频道长抓包才能集齐。
5. **代理风控**: 优酷/乐视开代理会拒播(优酷 0502-10101), 抓包必须 direct 模式。

---

## 5. 噪音清单(跨站点排除)

| 类别 | 域名 | 说明 |
|------|------|------|
| 公共 DNS/DoH | doh-pure.onedns.net, ada.openbld.net, dns.alidns.com | 加密 DNS |
| 本机 AI 工具 | api.deepseek.com, www.anthropic.com, claude.ai | 用户本机工具 |
| Apple 系统 | captive.apple.com, ocsp2.apple.com, bag.itunes.apple.com, *.icloud.com* | 系统后台 |
| Google | calendar.google.com, www.google.com | 用户浏览器 |
| Microsoft | mobile.events.data.microsoft.com | Windows 遥测 |
| 腾讯系 | otheve.beacon.qq.com, tpstelemetry.tencent.com, docs.qq.com | 遥测/文档 |
| 广告监测 | miaozhen.com(秒针), adsrvr.cn, reachmax.cn, cm.pos.baidu.com | 第三方广告 |
| 微信 | mmecoa.qpic.cn, mmbiz.qpic.cn, MicroMessenger | 微信专属 |

---

## 6. 文件清单

```
pcaps/<站点>/<日期>/<频道>/
  ├── *.pcap              主抓包 (tshark ring buffer, 每文件 ~100MB)
  ├── dns_queries.pcap    DNS 查询
  ├── *_dns.json          DNS 解析记录
  ├── *_processes.json    进程快照 (抓包期间)
  └── *_metadata.json     元信息 (命令/文件/时间/状态)

rules/<站点>_AI.xml              识别规则
reports/sni_<站点>_<日期>.json   SNI 快照 (域名→次数)
knowledge/                        站点探索/域名归属/规则历史
```
