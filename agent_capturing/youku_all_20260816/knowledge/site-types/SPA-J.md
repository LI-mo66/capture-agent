# 站点类型模板：SPA-J（JS 点击型）

> 适用于：**卡片是 div、AX 树拿不到视频 URL、必须用 JS 点击**的 SPA 视频网站（Vue/React）。
> 来源：从腾讯视频（2026-08-08，5 频道 762MB）实战提炼，2026-08-12 模板化。
> 使用方式：判定站点为此类型 → 按本模板操作 → 站点差异记入 `knowledge/apps/<app>.md`。

---

## 一、类型判定（5 特征检查，1 分钟）

| 特征 | 本类型的期望 | 判定动作 |
|---|---|---|
| 渲染方式 | SPA（Vue/React） | snapshot 看卡片是不是 `<a>` |
| 卡片可点击性 | **AX 树/JS 选择器都拿不到 URL**（卡片是 div） | `safari_links.py --pattern "video"` 列不出链接 → **本类型** |
| 播放触发 | 需点卡片（非自动播） | 进频道页观察 |
| 频道可达性 | 频道 URL 直开（SPA 路由部分可能 404/失效） | 逐个直开验证 |
| 登录墙 | 视站而定（可能含会员限制） | 打开首页观察 |

> 若 AX 树能列出视频 URL → 改判 **SSR-C** 类型。

## 二、前置：Safari JS 权限（必需）

```bash
# 权限键 (已验证可直接写, 立即生效):
defaults write com.apple.Safari AllowJavaScriptFromAppleEvents -bool true
# 开发菜单(若未显示):
defaults write com.apple.Safari IncludeDevelopMenu -bool true
```

**必须用 JXA**（`osascript -l JavaScript`）：AppleScript 的 `do JavaScript` 在嵌套引号时会失败。

## 三、通用操作流程

```
FOR each 频道 (串行, 每频道独立抓包):
  1. 启动抓包 (后台):
     .venv/bin/python tools/capture/capture_controller.py --app <app> --channel <ch> \
       --total-size 150 --stall-timeout 60
  2. 导航频道页 (用户可见):
     .venv/bin/python tools/capture/safari_links.py --url <channel_url>
  3. JS 点击卡片 → SPA 导航到播放页:
     var img = [...document.querySelectorAll("img")].find(
                i => (i.alt||"").includes("<标题关键词>"));
     var el = img;
     for (var i=0;i<5;i++){ el = el.parentElement;
       if (el.className && String(el.className).includes("<卡片容器class>")) { el.click(); break; } }
  4. 触发播放 (静音绕过 autoplay 限制, 等 duration 就绪):
     const v = document.querySelector("video");
     if (v.duration && !isNaN(v.duration)) { v.muted = true; v.play(); }
  5. 验证播放 = 流量在涨: sleep 8; du -sm pcaps/<app>/<date>/<ch>/
     # 注意: 播放器 keepalive 心跳流量持续 → stall 检测需显著增长阈值(512KB, 已内置)
  6. 等抓满: 轮询 du ≥ 目标 → 自动停; 播完自动停 → 60s 内点下一个卡片
```

### 会员限制处理（若适用）

- 正片（电影/剧/综艺）：非会员只试看 ~5 分钟，试看结束流量停
- 免费内容（动画/少儿/短视频）：完整播放
- 策略：**优先点"免费"标签内容**；试看内容每次只贡献 ~50-100MB

## 四、类型参数（每站必记 → apps/<app>.md）

| 参数 | 示例（腾讯视频） |
|---|---|
| 卡片容器 class | `div.focus-list__item`（内层 `div.item__main` 包 img，alt=视频标题） |
| JS 注入方式 | browser_console / JXA（osascript -l JavaScript） |
| 播放器控制 | `v.muted=true; v.play()`；检查 `v.paused/v.currentTime/v.duration/v.ended` |
| 会员限制 | 电影/剧正片试看 5 分钟；少儿/动画免费完整 |
| 频道 URL 表 | /channel/tv movie child sports_new variety cartoon doco…（**失效的标注**） |
| 专属域名 | *.video.qq.com / v.qq.com / *.puui.qpic.cn |
| 共用 CDN | *.gtimg.cn / *.gtimg.com / *.tc.qq.com |

## 五、已知陷阱

1. **AX 树不是 AXLink**：safari_links.py 无效，必须 JS 点击
2. **AppleScript 嵌套引号失败** → 用 JXA（osascript -l JavaScript）
3. **搜索页 SPA 无结果链接暴露** → 不要用站内搜索找视频，走频道页
4. **页面刷新后焦点视频变化，video.duration 可能 NaN（未就绪）** → 等就绪再 play
5. **播放器 keepalive 心跳流量持续** → stall 检测阈值要显著（512KB），否则误判"在播"
6. **试看耗尽后流量停** → cover 页刷新 + play 循环（每轮 ~4-20MB，到 150MB 约 10-25 轮）
