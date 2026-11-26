# 取证解码手册与验真指南（Forensic Playbook）

## 一、 产品形态动态路由表

| 产品形态 | 核心关注重心 | 次要/可略过项 |
| :--- | :--- | :--- |
| **移动端原生/跨端 App**（iOS / Android） | ASO 标题副标题埋词、`/lp/` 广告页或 Web2App 问卷漏斗、Onboarding 长度、Hard Paywall（免费试用转年订）、Apple IAP 15% 小企业计划、商店年龄分级与审核红线 | 传统 Web 外链建设、长文博客 SEO |
| **Web 工具站 / Micro-SaaS** | 核心高意图长尾词 SEO、程序化生成落地页（Programmatic SEO）、AI 导航目录站外链、免费免登录微工具钩子、Stripe / LemonSqueezy / Paddle 收款与退单率 | 应用商店榜单与内购抽成 |
| **浏览器插件 / 生态应用**（Chrome / Shopify / Figma） | 商店站内搜索词排名、活跃安装量（Weekly Users）与评论比、权限最小化合规、宿主平台官方功能覆盖风险 | 独立买量落地页（除非高客单价 SaaS 配套插件） |

---

## 二、 页面与条款暗线解码表（Clue -> Deduction）

| 公开可见线索 | 背后的商业/技术真相 |
| :--- | :--- |
| URL 含 `/lp/`、`/try/`、无顶部导航栏、单按钮跳转 + `?lang=xx` | 专门用于效果广告买量测试（Meta / Google / TikTok Ads）的承接页，正在测试跨语种买量 CPA |
| 进入产品先做 8~20 道个性化选择题，最后弹出“3/7 天免费试用，随后年费” | 经典高转化 **Onboarding Quiz + Hard Paywall** 漏斗（利用沉没成本提升试用开启率） |
| 隐私条款要求上传“参考音频 + 口头知情同意录音（consent statement）”至 Google Cloud | 底层调用 **Google Cloud TTS Instant Custom Voice (Chirp 3)** 接口 |
| 非色情博彩类工具 App 在 App Store 被标为 `18+` | 触发了生成式 AI 开放内容或人脸/人声生物特征合规限制，丧失青少年备考市场且部分广告位受限 |
| 美区/主力区 App Store 显示“尚未收到足够评分以显示摘要” | 单区评分 `< 5 个`，累计下载通常 `< 300`，处于极早期冷启动期，MRR 大概率 `< $500` |
| Web 结账域名跳转到 `lemonsqueezy.com`、`paddle.com` 或 `polar.sh` | 典型一人公司/小团队（利用 Merchant of Record 规避注册海外主体与申报全球数字税烦恼） |

---

## 三、 营收粗算经验公式（无公开财报时使用）

1. **iOS / Android 订阅制工具 App**：
   - `估算累计下载量 ≈ 全区总评分数 × (40 ~ 70)`（工具类留评率通常 1.5%~2.5%）
   - `估算活跃付费用户数 ≈ 下载量 × 试用开启率(5%~12%) × 试用转正率(30%~45%) × 留存系数`
   - 若近 30 天新增评分极少（<5 条/月），月新增流水通常低于 `$1,000`。
2. **Chrome 浏览器插件**：
   - `付费用户数 ≈ Chrome 商店显示的 Weekly Active Users × 付费转化率(1% ~ 3%)`
3. **Web 工具站 / SaaS**：
   - `MRR ≈ 月独立访客(UV) × 注册转化率(3%~8%) × 付费转化率(2%~5%) × ARPU`（需区分低价值泛流量词与高商业意图词）。

---

## 四、 15 分钟人工验真工具矩阵（写进报告第 4 节）

1. **Meta Ad Library（Meta 广告资料库，免费）**：
   - 选 `All Countries` + `All Ads`，搜**主域名**（如 `example.app`）或**产品名**。
   - **金标准**：查看广告的 `Started running on` 日期——**连续投放超过 30~60 天未关停的素材**，几乎 100% 证明该渠道、该语种、该痛点脚本 ROI 为正！
2. **Google Ads Transparency Center（Google 广告透明中心，免费）**：
   - 搜**主域名**或法律条款里查到的**开发者/公司实名**，验证是否在买 Google 搜索词或 YouTube 视频流广告，顺便能看到同一主体下投放的其他赚钱产品。
3. **SensorTower / Appfigures / 点点数据（免费基础视图）**：
   - 输入 App Store 数字 ID（如 `6737152010`），核实首次上线时间、发版频率、各国分类榜波动及 Apple Search Ads (ASA) 竞价词。
4. **Ahrefs Free Website Authority / Backlink Checker & SimilarWeb 免费插件**：
   - 针对 Web 工具站，查自然搜索词 Top 5（看是品牌词还是业务长尾词）以及外链是否主要来自 Product Hunt / Toolify / There's An AI For That 等导航站。
