# 取证解码手册与增长验真指南（Forensic Growth & Unit-Economics Playbook）

## 一、 产品形态动态路由表

| 产品形态 | 核心关注重心 | 次要/可略过项 |
| :--- | :--- | :--- |
| **移动端原生/跨端 App**（iOS / Android） | ASO/ASA 埋词、**Web2App（CAPI 确定性归因 + 绕税 + 快回款）**、周订（`$4.99~$9.99/wk`）vs 年付硬付费墙、**退款率（`8%~18%`）与苹果 `33~45d` 账期错配**、`daysSinceRelease` 寿命折算、断更抄底信号 | 传统 Web 外链、长文博客 SEO |
| **Web 工具站 / Micro-SaaS** | `sitemap.xml`（多子索引）与 **`site:` 收录 + Google AIO 零点击吞噬**、`/llms.txt` 与 `/vs/` 拦截页、**自然频次×收费形态匹配（积分包 vs 订阅）**、Affiliate/UGC 获客成本、**Web2App/Stripe VAMP 合规线（`<0.4%`）** | 应用商店榜单与内购抽成 |
| **浏览器插件 / 生态市场应用**（Chrome / Shopify / WordPress / VS Code / Figma） | 宿主商店搜索词、公开规模（Chrome `WAU` / **WordPress `Active installations` & `Last updated`** / Shopify 评分数）、近期斜率、端侧抓取避风控、**高需求断更老树（Abandonware）**与平台原生吞噬风险 | 独立买量落地页（高客单 SaaS 配套除外） |
| **桌面端软件 / 开发者工具**（macOS / Electron / Tauri / Raycast / CLI / MCP） | 官网 DMG 直销 + License Key（LemonSqueezy / Polar）、Setapp 分成、买断+BYOK 纯利模型、**npm/GitHub 增速**、席位/用量扩张（NDR）潜力、AI 搜索推荐飞轮 | 移动端买量漏斗、传统内容农场 |

---

## 二、 增长回路、留存物理与风控暗线解码表（20 条正交高确定性信号）

### A. 流量归因、回路复利与 2026 渠道暗线
| 公开可见线索 | 背后的增长真相与必做核验 |
| :--- | :--- |
| HTML 埋有 `fbq`（Meta Pixel）、`ttq`（TikTok Pixel）、`AW-`（Google Ads）或 `appsflyer`/`branch` | **确定性付费买量 / Web2App 归因实锤**——比单纯查广告库更稳；存在 Web 像素 + App 跳转链路即说明团队正在用服务端 CAPI 绕过 ATT/SKAN |
| URL 含 `/lp/`、`/try/`、无顶栏、单按钮跳转 + `?lang=xx` | 效果广告专属承接页，正在测试跨语种买量 CPA 与落地页转化率 |
| 广告库单素材在投 `>30 天`，**或**当前活跃素材 `≥15 条` 且近 14 天高频微调同模板钩子 | 均为**买量跑正铁证**——前者是常青素材，后者是高消耗 **Creative Velocity（高频防疲劳迭代）**，切勿因无 `>30d` 单素材误杀大买量盘 |
| `sitemap.xml`（或多子索引）含数百至数万结构化页（`/convert/*`、`/tools/*`） | **疑似 pSEO**——须验 **`site:<domain>/<前缀>` 收录率 + 抽检 2 词前 10 排名 + 是否被 Google AIO（AI 摘要）零点击抢答** |
| 页脚含 `/affiliates` 或加载 `rewardful`/`tolt`/`firstpromoter`（`?via=`/`?ref=`） | 依赖 **KOL/联盟循环分佣（`20%~40%`）**；测算单客净贡献时必须按分佣率及渠道占比扣除 |
| 广告库在投 `0`，但 `"<产品名>" site:tiktok.com` 见多素人小号套同钩子日更（或 YouTube 中插口播） | **TikTok 素人矩阵号（Creator UGC Army）**或博主商单；**注意素人底薪（`$300~$800/号`）+ `$1~$2 CPM` 奖金与管理耗时属真实 CAC，非零成本自然流** |
| 部署 `/llms.txt` + `/vs/*`、`/alternatives/*` 对比页 + Reddit/Listicle 占位 | **GEO（AI 搜索优化）+ 高意图竞品拦截**，抢占 ChatGPT/Perplexity 推荐与竞品流失客 |
| 仅见 Product Hunt / HN / 单条 X 爆帖首发峰值，此后 60 天无 SEO/ASO/广告/外发传播承接 | **一次性脉冲流量（Linear Spike）而非复利回路（Growth Loop）**——首发流量回落后增长归零，极易误判为长期引擎 |
| 免费导出图/协作链接强制带品牌水印，或接收方须点开网页查看协作 | 具备**硬性外发病毒回路（Structural K-Factor）**（须与无人点击的自嗨分享按钮严格区分） |
| 商店评分 `≥100`（或 Chrome `≥5k WAU` / WordPress `≥5k Active`），但**断更 `>180 天`**且差评骂失效 | **S 级抄底信号：高需求弃坑老树（Abandonware）**——痛点与付费已验证且原防守方离场，单兵重构抢盘胜率极高 |
| 美区评分 `<5` 或插件周活 `<200`，且脚本/人工已排除日/德/西/葡等非美区多语种隐形冠军 | 极早期冷启动或未验证自嗨期，当期 MRR 大概率 `<$500` |

### B. 留存物理、变现架构与拒付合规暗线
| 公开可见线索 | 背后的留存/变现/风控真相 |
| :--- | :--- |
| 一次性/低频偶发任务（证件照、单次简历、季度报税）却强推低价月付订阅 | **频次—收费致命错配**：天然 D30 留存 `<20%`，硬套月付要么零续费要么靠隐蔽扣费引爆拒付；应改用**按量积分包（Credits）/ 周付高 ARPU / 7 天通行证 / 买断** |
| 使用过程沉淀历史数据、自定义工作流或双向同步（Notion/Slack/CRM），且集成 `Customer.io`/`Klaviyo`/`Loops`/`Clarity` | **有状态切换成本（Stateful Lock-in）+ 成熟留存/催付基建**；反之无状态单次工具（Stateless Utility）切换成本趋近 `$0`，极易被低价仿品打穿 |
| Web 结账走 `lemonsqueezy`/`paddle`/`polar.sh`/`creem.io`，或静态 `buy.stripe.com` 链接 | MoR 代表**一人公司/小团队**代缴全球税；静态 `buy.stripe.com` 属极早期 **MVP 轻测款阶段** |
| 集成 `Superwall`/`Adapty`/`RevenueCat` 或 **Web2App 长问卷（`web2wave`/`funnelish` + Stripe/Paddle）** | **Web2App 并非禁区，但合规分水岭极严**：IAP 有平台兜底退款；Web2App 必须采用 **首期低价付费（Intro Offer `$1/$6.99`）+ 透明扣款时间轴 + 一键退订 + Ethoca/Verifi RDR 争议拦截** 将 **Visa VAMP 综合争议率压在 `<0.4%`**；若照抄隐蔽无提醒扣年费，破 `0.75%~0.9%` 直接冻资封号！ |
| 挂有核验 `TrustMRR`/`Acquire.com`/`Flippa`/`Open Startup` 收入看板或挂牌页 | **公开实证营收锚点**（核验域名与主体一致），强制双查：① **30d 实收现金 vs 核验 MRR 比值**：若达 `1.8x~2.5x`，戳穿年付硬付费墙前置预收 12 个月现金幻觉；② **挂牌出售（Listed for Sale）算术**：查上线至挂牌天数、要价与出价数，拆穿赶在 Year-2 零续费悬崖、素材衰退及 Apple `$1M` 抽成翻倍前的 **Build-to-Flip 峰值套现** |
| 定价采用 `Lifetime Deal (LTD)` 或 **买断授权 + 自带密钥（BYOK）**，或 **周订阅（`$4.99~$9.99/wk`）** | **BYOK 近 100% 纯利健康**；包云端算力无上限 LTD 必陷庞氏亏损；**周订阅 + 年付锚点**是高意向消费 App 冲高首月 ARPU 覆盖买量 CPA 的主流利器 |

### C. 技术栈、边际成本与合规暗线
| 公开可见线索 | 背后的技术/成本真相 |
| :--- | :--- |
| 前端加载 `WebGPU`/`WASM`（`ffmpeg.wasm`/`onnxruntime-web`）或端侧推理 | 浏览器/本地零 GPU 边际成本架构，天然免疫白嫖刷爆账单 |
| `/privacy` 披露 `ElevenLabs`/`HeyGen`/`Replicate`/`Deepgram` + 异步限次 / 免费层禁重算力 | 高单价生成式 API 依赖——重点核查免费层硬卡点与**是否每月重置免费额度**（月重置会致老免费客持续滚雪球吃光毛利） |
| 常规工具商店标 `17+`/`18+`，或暴露 `supabase` + `clerk` + `posthog` + `Vercel/Cloudflare` | `17+/18+` 触发开放生成/生物特征合规限流；后者为现代 AI 全栈一人公司标准底座（`1~2 周`复刻核心闭环） |

---

## 三、 寿命校准规模推演、全链路真账本与资金账期模型

### 1. 分形态规模与寿命校准推演（解决存量与流量混用）
- **移动端 App**：Google Play **直接用官方安装阶梯**；iOS 区分**强弹窗索评**（`累计下载 ≈ 全区总评 × 12~25`）与**自然留评**（`× 40~70`）。**必须结合 `daysSinceRelease` 校准年订在付留存折算系数**：上线 `<6 个月` 取 `0.65~0.90`（尚未触及次年续费悬崖）、`6~18 个月` 取 `0.30~0.50`、`>24 个月` 老 App 仅取 `0.10~0.25`（月/周订则按近 30 天新增评分增速折算当期新客，严禁把 3 年前僵尸下载算成今日 MRR）。
- **生态市场与开发工具**：Chrome 插件用 `WAU × 付费率(B2B/效率 2%~4%，泛工具 0.5%~1.5%)`；WordPress 直接看公开 `Active installations`；Shopify 看评价增速；开发工具参考 `npm` 月下载/GitHub 活跃度，并排查 2023 存量僵尸。
- **Web 工具站（三级降级 + 创始人机会成本反推）**：① `TrustMRR`/Open Startup 实证收入；② 生态代理指标；③ 无公开流量时强制标注 `[无公开流量数据，改用盈亏平衡与机会成本反推法]`，测算覆盖全栈创始人 **`$5k / $10k` 月税后净利**所需的活跃付费人数（严禁拿保住 `$45` 服务器费当成功）。

### 2. 全链路单客到手净贡献、退款损耗、账期与退出校验（Module 2 & 3 必算）
- **单付费客扣退税后净实收** = `订阅价 × (1 - 退款率[激进IAP 8%~18% / 透明Web 3%~8%]) × (1 - 平台/MoR费率) - 定额通道费`（Apple/Google 中小计划 `15%`/常规 `30%`；Stripe `2.9%+$0.30` 跨境加 `1.5%` 且**退款通常不退手续费**；LemonSqueezy/Paddle 约 `5%~6.5%+$0.50`，`<$5` 微额单费率侵蚀达 `8%~15%`；注意订阅流失中约 `15%~30%` 属信用卡失败非自愿流失，需配 Smart Dunning）。
- **严格区分两类免费层算力损耗（防量纲算错）**：
  - **一次性试用额度（Free Trial / 终身限次）** → 属于**一次性获客转化成本（归入 Effective CAC 或首月回本，按 LTV 月数平摊，严禁每个月重复全额扣）**；
  - **每月重置免费层（Recurring Freemium）** → 属于**持续月度 COGS**（`月活跃免费/付费比[30x~150x] × 单月免费客 API 成本`），随免费存量堆积持续吞噬毛利。
- **单付费客月均到手净贡献** = `扣退税后净实收 - 渠道获客分摊（Affiliate 20%~40% 循环分佣 或 Creator UGC 矩阵底薪+CPM 均摊） - 付费客月均 API 成本 - 持续月度免费层 COGS（如有）`。
- **买量回本与现金账期生死线（Day-1/Month-1 Payback & Float）**：校验首期实收净额（年付 `$49~$79` 或**周付 `$6.99~$9.99/wk` 首月实收**）扣完退款与一次性试用算力后，能否覆盖付费 CPA（欧美常达 `$20~$50`）；同时核算 **Apple IAP `33~45 天` 回款滞后 vs Meta/TikTok `T+1~7 天` 扣款** 的资金账期错配（小资金一人买量盘若无 Web2App `2~7 天` 回款或信用额度，正 ROAS 也会被资金周转锁死）。
- **年付前置现金幻觉 & Build-to-Flip 退出校验**：
  - **`Cash-to-MRR 剪刀差`**：`30d Gross Cash / Verified True MRR` 若达 `1.8x~2.5x`，戳穿年付硬付费墙把 12 个月现金塞进单月截图的幻觉；对照 `Asking Price / (Verified MRR × 12)` 与 `Asking Price / 30d Cash` 拆穿退出倍数包装。
  - **Apple `$1M` 硬悬崖 vs Google 边际阶梯**：Apple SBP 年净流水一旦超 `$1M`，**当年度剩余时间即刻恢复 `30%` 抽成且次年整年失去 `15%` 资格**（叠加 Year-2 零续费悬崖与素材衰退，常触发卖家峰值 Build-to-Flip 套现）；Google Play 则为**每年首 `$1M` 永久享 `15%`**（边际阶梯，无次年清零悬崖）。

---

## 四、 15 分钟人工验真工具矩阵与人话转译

1. **Meta Ad Library / Google 广告透明 / TikTok Creative Center / ASA**：搜域名与法定主体实名；**单素材 `>30 天` 或活跃素材 `≥15 条` 高频微调** = 买量跑正；工具 App 同步核查 Apple Search Ads 竞价词与 YouTube 口播商单。
2. **Google 收录、排名与 AIO 核验**：查 `site:<domain>/<前缀>` 收录数，抽检 2 个核心长尾词确认**排名前 10 且未被 Google AI Overviews 零点击截流**；用 `web.archive.org` 对比半年前商店评分/插件 WAU 排僵尸与首发脉冲。
3. **iTunes API / WordPress.org / Shopify / 点点数据**：跨国查榜单防漏非美区隐形冠军，核查断更天数（`>180d`）与 `daysSinceRelease`。
4. **黑话转人话（按需供口播直调）**：`MoR` → “代收全球税费的收款管家”；`pSEO` → “用模具批量印网页撒网捞搜索词”；`账期错配` → “广告平台七天催账、苹果四十五天才打款，赚着钱都能把本金卡死”；`频次错配` → “一年只用一次的救急工具硬按月收会员费，要么次月退光要么挨银行拒付”；`2:1 Cash-to-MRR 剪刀差` → “把一整年年费塞进这个月账单截图，一停广告下月腰斩”；`Build-to-Flip` → “趁差评用户明年集体退订、苹果抽成涨回三成前打包高点离场”。
