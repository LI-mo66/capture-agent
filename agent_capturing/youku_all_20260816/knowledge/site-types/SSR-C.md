# 站点类型模板：SSR-C（可点型）

> 适用于：**卡片是 `<a>` 链接、AX 树可见、可直接点击**的视频网站。
> 来源：从 B站（2026-08-08，862MB/5频道）实战提炼，2026-08-12 模板化。
> 使用方式：判定站点为此类型 → 按本模板操作 → 站点差异记入 `knowledge/apps/<app>.md`。

---

## 一、类型判定（5 特征检查，1 分钟）

| 特征 | 本类型的期望 | 判定动作 |
|---|---|---|
| 渲染方式 | SSR 或混合（卡片出现在 HTML） | `safari_links.py --pattern "video" --limit 5` 能列出链接 |
| 卡片可点击性 | AX 树可见、`<a>` 链接 | safari_links.py 能列出视频 URL → **本类型** |
| 播放触发 | 需点卡片（非自动播） | 进频道页观察是否自动播放 |
| 频道可达性 | 频道 URL 直开（部分 SPA 分区可能失效） | 逐个直开验证 |
| 登录墙 | 视站而定 | 打开首页观察 |

> 若 AX 树拿不到卡片 URL（卡片是 div）→ 改判 **SPA-J** 类型。

## 二、通用操作流程

```
FOR each 频道 (串行, 每频道独立抓包):
  1. 启动抓包 (后台):
     .venv/bin/python tools/capture/capture_controller.py --app <app> --channel <ch> \
       --total-size 150 --stall-timeout 60
  2. 导航频道页 (用户可见):
     .venv/bin/python tools/capture/safari_links.py --url <channel_url>
  3. 列出视频卡片 (过滤 URL 更稳):
     .venv/bin/python tools/capture/safari_links.py --pattern "<视频URL模式>" --limit 10
  4. 随机点一个 (AXPress 真实点击):
     .venv/bin/python tools/capture/safari_links.py --click <N>
     # AXPress 失败 → 用输出的坐标 computer_use(action='click', coordinate=[x,y]) 兜底
  5. 验证播放 = 流量在涨 (不用找播放器按钮!):
     sleep 8; du -sm pcaps/<app>/<date>/<ch>/   # 比启动时大 → 在播
  6. 等抓满: 轮询 du ≥ 目标 → 自动停; 若 --stall-timeout 触发(status=stalled) → 回频道页换长视频
```

### 卡片选择规则

- **避开大卡片**（轮播图/活动 Banner，置信度高的矩形）→ 点网格小卡片
- 首页先 scroll 2-3 次露出卡片：`osascript -e 'tell application "System Events" to key code 49'`（空格键）
- AdGuard 等插件屏蔽推荐流 → 空格键滚动露出，或加白名单
- 优先点长内容（解说/电影 >10 分钟），避免 2-5 分钟短片

## 三、类型参数（每站必记 → apps/<app>.md）

| 参数 | 示例（B站） |
|---|---|
| 频道 URL 表 | 首页/热门/动画/电影/番剧/直播…（**失效的标注**） |
| 视频 URL 模式 | `/video/|/bangumi/|/ss|/ep` |
| 大卡片特征 | 轮播图/活动 Banner（约 0.85+ 置信度的大矩形） |
| 播放器类型 | 自定义播放器（video_timer JS 无效）→ 必须用流量增长验证 |
| 专属域名 | bilibili.com / hdslb.com / bilivideo.com / chat.bilibili.com… |
| 典型噪音 | DoH(onedns)、PostHog、网宿 smtcdns、本机 AI 工具(deepseek)、腾讯遥测 |

## 四、已知陷阱

1. **SPA 混合分区**：站内部分分区可能直开失效（B站 `/v/anime` `/v/movie` 是 undefined 区）→ 用已验证 URL 表
2. **AdGuard 屏蔽首页推荐流** → 空格键滚动或白名单
3. **短片流量不足**：2-5 分钟短片播完流量停 → `--stall-timeout 60` 自动停，或换长视频
4. **直播流量慢**：聊天类直播约 0.3MB/s，150MB 需 ~8 分钟；直播间通常自动播放
5. **点击 target=_blank 链接清空原页面** → 用 safari_links.py --click（AXPress）或直接导航，不要 JS pick().click()
6. **safari_links.py 依赖 pyobjc**：`.venv/bin/pip install pyobjc-framework-ApplicationServices`；Safari 无窗口时 find_web_area 返回 None
