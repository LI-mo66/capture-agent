# 下一步工作：视频网站自动化分类与模板化

> 版本：v0.1（2026-08-12）
> 状态：方案确认后实施
> 进度：
> - ✅ 步骤 1-2（模板提炼至 knowledge/site-types/：SSR-C.md、SPA-J.md）
> - ✅ 步骤 3（protocol-explore 已加类型判定步骤，v1.1.0）
> - ✅ 步骤 4（protocol-capture 已去硬编码，改类型路由，v3.0.0）
> - ✅ 步骤 5（apps/bilibili.md、腾讯视频.md 已瘦身为"类型引用+差异"）
> - 🔶 步骤 6（新站验证：芒果TV 已实测判定为 SSR-C 并记录，完整抓包验证待做）

---

## 一、目标

**待主流视频网站全部探索完成后，依据底层技术特征将其归纳为若干类型；同一类型的网站复用同一套自动化抓包方式，新网站只需判定所属类型即可套用既有模板。**

### 背景与动机

现状的痛：

- `protocol-capture` skill 按网站硬编码——已有"已验证频道 URL (B站)"与"腾讯视频专用流程"两段，每探索一个新站就长一节，skill 随网站数量膨胀
- `knowledge/apps/<app>.md` 每站一个文件、各自为政，同类网站的通用操作知识被重复记录
- 新站探索成本高：即使与已知站技术相同，仍要完整走一遍"探索频道 → 试点击 → 试播放判定"

目标形态：

```
新网站
  → 类型判定（1 分钟：查 5 个技术特征）
  → 加载对应类型模板（通用操作流程）
  → 叠加 apps/<app>.md 差异（频道表/例外）
  → 直接开始抓包
```

## 二、分类标准（5 个技术特征）

分类的轴是**"自动化动作的差异点"**，不是页面长相。判定每个特征 1 分钟内可完成：

| # | 技术特征 | 判定方法 | 决定什么 |
|---|---|---|---|
| 1 | 渲染方式 | `browser_snapshot` 看卡片是否 `<a>` 链接 | 点击手段：AX 直接点 vs JS 注入 |
| 2 | 卡片可点击性 | AX 树能否拿到视频 URL | browser_click vs browser_console JS |
| 3 | 播放触发 | 进频道页是否自动播放 | 流程形态：点卡片 vs 打开即计时 |
| 4 | 频道可达性 | 频道 URL 直开是否有效（SPA 路由可能 undefined） | 频道遍历方式 |
| 5 | 登录墙 | 打开首页是否需登录 | 前置步骤：人工登录一次 |

> 注：CDN 类型（专属域名 / 共用 CDN / 加密 CDN）也是分类维度，但它决定**分析识别方式**而非**自动化操作方式**，与上述操作分类正交，见 §三.4。

## 三、类型定义

### 3.1 操作类（决定"怎么抓"）

| 类型 | 技术特征 | 自动化方式 | 代表站 | 模板文件 |
|---|---|---|---|---|
| **SSR-C（可点型）** | 卡片是 `<a>` 链接，AX 树可见 | computer_use / browser 直接点击 + snapshot 验证 | B站大部分频道 | `knowledge/site-types/SSR-C.md` |
| **SPA-J（JS 型）** | div 卡片，AX 拿不到 URL | browser_console 执行 JS 点击（需 Safari JS 权限） | 腾讯视频 | `knowledge/site-types/SPA-J.md` |
| **LIVE-A（自动播型）** | 进页面自动播放 | 打开即计时，跳过卡片选择 | live.bilibili.com 等直播站 | `knowledge/site-types/LIVE-A.md` |

### 3.2 分析类（正交，决定"怎么识别"）

| 类型 | 特征 | 规则策略 |
|---|---|---|
| 专属域名型 | 独立 CDN 域名（video.qq.com / hdslb.com） | 现有规则流程（priority 1-2） |
| 共用 CDN 型 | 多应用共用（qpic.cn） | priority 3 + noletter |
| 加密 CDN 型 | SNI 稀疏 | 补 DNS+IP 分析 |

### 3.3 类型判定清单（探索时填写）

```json
{
  "site_type": "SSR-C | SPA-J | LIVE-A",
  "checks": {
    "card_is_a": true,
    "ax_has_url": true,
    "autoplay": false,
    "channel_direct_open": "部分失效",
    "login_wall": false
  },
  "cdn_type": "专属 | 共用 | 加密"
}
```

## 四、实施步骤

| # | 步骤 | 内容 | 产出 |
|---|---|---|---|
| 1 | 提炼模板 | 从 `knowledge/apps/bilibili.md`、`腾讯视频.md` 提炼 SSR-C、SPA-J 通用流程 | 两份模板初稿 |
| 2 | 建模板目录 | 新建 `knowledge/site-types/`，写入模板（频道遍历/卡片选择/播放判定/验证方式） | site-types/SSR-C.md、SPA-J.md |
| 3 | explore 加判定 | `protocol-explore` skill 增加"类型判定"步骤：探索时检查 5 个特征 → 写入 exploration JSON 与 apps/<app>.md | skill 更新 |
| 4 | capture 去硬编码 | `protocol-capture` 把 B站/腾讯视频专用段替换为"读 site_type → 加载模板 → 查 apps/<app>.md 差异" | skill 重构 |
| 5 | apps 瘦身 | apps/<app>.md 改为"类型引用 + 差异覆盖"（site_type 字段 + 频道表 + 例外） | 两个文件重构 |
| 6 | 新站验证 | 用下一个未探索的视频站验证模板流程，跑通后补 LIVE-A 等新类 | 验证报告 |

**验收标准**：新视频站从"类型判定"到"出规则"，探索阶段耗时相比现在显著下降；同类站无需重复探索通用操作。

## 五、注意事项

1. **一个站可以跨类**：B站是混合型——番剧页 SSR 可点，/v/anime 直开是 undefined 区。分类粒度到"频道/页面"：站级给默认类型，频道级记录覆盖
2. **先验证再推广**：先用已有的 B站、腾讯视频提炼 2 个模板，下一个新站跑通后再扩展 LIVE-A，不要一次性建 5 个空模板
3. **分类轴以"动作"为准**：两个站就算 UI 相似，只要一个 AX 可点、一个必须 JS，就是不同类型
4. 分析类（CDN 类型）与操作类独立演进，互不阻塞
