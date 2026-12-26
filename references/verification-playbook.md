# 取证解码手册与增长验真指南（Forensic Growth & Unit-Economics Playbook）

## 一、 产品形态动态路由表

| 产品形态 | 核心关注重心 | 次要/可略过项 |
| :--- | :--- | :--- |
| **移动端原生/跨端 App**（iOS / Android） | ASO/ASA 埋词、**App Store HTML 官方内购价格表（IAP Tiers）**、**Web2App（`crt.sh` 子域 + `/.well-known/*` + CAPI + 快回款）**、周订 vs 年付硬墙、**退款率（`8%~18%`）与苹果 `33~45d` 账期**、`daysSinceRelease` 寿命折算、多区隐形主力与断更抄底 | 传统 Web 外链、长文博客 SEO |
| **Web 工具站 / Micro-SaaS** | 多子 `sitemap.xml` 与 **`site:` 收录 + Google AIO 零点击吞噬**、`CSP` 头/DNS `TXT`/`crt.sh` 子域、`/terms` 续费拒退条款、`/llms.txt` 与 `/vs/` 拦截页、**自然频次×收费匹配**、Wayback 定价/定位 Pivot、**VAMP 合规线（`<0.4%`）** | 应用商店榜单与内购抽成 |
| **浏览器插件 / 生态市场应用**（Chrome / Shopify / WordPress / VS Code / Figma） | 宿主商店搜索词、确定性接口规模（Chrome `WAU` & 欧盟交易者实名 / **WordPress API `active_installs` & `last_updated`** / Shopify 评分数）、近期斜率、**高需求断更老树（`>180d` Abandonware）**与平台原生吞噬 | 独立买量落地页（高客单 SaaS 配套除外） |
| **桌面端软件 / 开发者工具**（macOS / Electron / Tauri / Raycast / CLI / MCP） | 官网 DMG 直销 + License Key（LemonSqueezy / Polar）、Setapp 分成、买断+BYOK 纯利模型、**npm 月下载 / GitHub API Push 活跃度 / HN & Issues 口碑**、席位/用量扩张（NDR）、AI 搜索推荐飞轮 | 移动端买量漏斗、传统内容农场 |

---

## 二、 增长回路、组织底牌、留存物理与风控暗线解码表

### A. 流量归因、隐藏漏斗、组织真相与 2026 渠道暗线
| 公开可见线索 | 背后的增长/组织真相与必做核验 |
| :--- | :--- |
| HTML / `CSP` 头埋有 `fbq`、`ttq`、`AW-`、`appsflyer`/`branch`，或 `crt.sh` 暴露 `quiz.`/`funnel.`/`try.`/`pay.` 子域 + `/.well-known/apple-app-site-association` | **确定性付费买量 & 隐藏 Web2App 漏斗实锤**——主站看似克制，实则在独立子域跑长问卷 + Stripe/MoR 收款 + 服务端 CAPI 归因并深链跳回 App |
| 广告库单素材在投 `>30 天`，**或**当前活跃素材 `≥15 条` 且近 14 天高频微调同模板钩子 | 均为**买量跑正铁证**（前者常青素材，后者 **Creative Velocity**）；**必须同步提取爆款素材本体（Ad 链接 + 前 3 秒画面/文案钩子 + 承接页结构）** |
| `/careers` 或 LinkedIn/Wellfound 在招 `Paid UA` / `UGC Strategist` / 多名工程师，或 PH Maker 名下十余款同模板矩阵 | **戳穿“伪一人公司”神话**——背后实为职业买量工作室或融资团队，单兵切勿盲目对标其重投放/重人力打法；反之创始人播客/IH 访谈常透露真实冷启动首客路径 |
| RDAP 域名年龄 `>2 年` 或 Wayback 显示半年前 `/pricing` 从低价月付改为周付/积分包/涨价 2 倍，或首页定位大改 | **历史 Pivot 与定价权铁证**——爆款往往靠转型或提价跑正单客模型；若老域名近半年无快照/无 Changelog 且流量停滞，则属 2023 存量僵尸 |
| `sitemap.xml`（或多子索引）含数百至数万结构化页（`/convert/*`、`/tools/*`） | **疑似 pSEO**——须验 **`site:<domain>/<前缀>` 收录率 + 抽检 2 词前 10 排名 + 是否被 Google AIO 零点击抢答** |
| `/affiliates` 披露 `20%~40%` 循环分佣或加载 `rewardful`/`tolt`/`firstpromoter` | 依赖 **KOL/联盟带货**；测算单客净贡献时必须按真实分佣率及渠道占比扣除 |
| 广告库在投 `0`，但 `"<产品名>" site:tiktok.com` 见多素人小号套同钩子日更（或 YouTube 中插口播） | **TikTok 素人矩阵号（Creator UGC Army）**或博主商单；**素人底薪（`$300~$800/号`）+ `$1~$2 CPM` 奖金属真实 CAC，绝非零成本自然流** |
| 部署 `/llms.txt` + `hreflang` 多语种 + `/vs/*`、`/alternatives/*` + HN/Reddit/G2 占位 | **GEO（AI 搜索优化）+ 区域套利 + 高意图竞品拦截**，抢占 ChatGPT/Perplexity 推荐与竞品流失客 |
| 仅见 Product Hunt / HN / 单条 X 爆帖首发峰值，此后 60 天无 SEO/ASO/广告/外发水印病毒回路承接 | **一次性脉冲流量（Linear Spike）而非复利回路（Growth Loop）**——须与导出强制带水印/协作必点链接的**真病毒回路（Structural K-Factor）**严格区分 |
| 商店评分 `≥100`（或 Chrome `≥5k WAU` / WordPress `≥5k Active` / GitHub `≥500★`），但**断更 `>180 天`**且差评骂失效 | **S 级抄底信号：高需求弃坑老树（Abandonware）**——痛点与付费已验证且原防守方离场，单兵重构抢盘胜率极高 |
| 美区评分 `<5` 或插件周活 `<200`，且全语种多区抽检已排除日/德/西/葡等非美区隐形主力 | 极早期冷启动或未验证自嗨期，当期 MRR 大概率 `<$500`（注意：美区 20 评但日/德 2,000 评属非美主力盘，严禁误判） |

### B. 留存物理、双向原声、变现架构与拒付合规暗线
| 公开可见线索 | 背后的留存/变现/风控真相 |
| :--- | :--- |
| 一次性/低频偶发任务（证件照、单次简历、季度报税）却强推低价月付订阅 | **频次—收费致命错配**：天然 D30 留存 `<20%`，硬套月付要么零续费要么靠隐蔽扣费引爆拒付；应改用**按量积分包（Credits）/ 周付高 ARPU / 通行证 / 买断** |
| 沉淀历史数据/双向同步（Notion/Slack/CRM/Xero）+ DNS `TXT`/前端暴露 `Customer.io`/`Klaviyo`/`Loops`/`Clarity` + 4~5 星好评高频出现 `switched from` / `saves me hours` | **有状态切换成本（Stateful Lock-in）+ 成熟留存催付基建 + 已验证付费迁移动机**；反之无状态单次工具切换成本 `$0` |
| `/terms` 或 `/refund-policy` 写明 `non-refundable` + `automatically renew` 且退订入口深藏，叠加 1 星差评集中骂无提醒扣年费 | **高危拒付炸弹**：IAP 尚有苹果挡刀；Web2App / Web Stripe 必须靠 **首期低价 Intro Offer（`$1/$6.99`）+ 透明时间轴 + 一键取消 + RDR 拦截** 将 **Visa VAMP 压在 `<0.4%`**（破 `0.75%~0.9%` 冻资封号） |
| 挂有核验 `TrustMRR`/`Acquire.com`/`Flippa`/`/open` 收入看板或挂牌页 | **公开实证营收锚点**，强制双查：① **`30d 实收现金 / 核验 MRR` 达 `1.8x~2.5x`** = 年付硬墙前置 12 个月现金幻觉；② **挂牌出售算术** = 拆穿赶在 Year-2 零续费悬崖、素材衰退及 Apple `$1M` 抽成翻倍前的 **Build-to-Flip 峰值套现** |
| 定价采用 `Lifetime Deal (LTD)` vs **买断授权 + BYOK**，或 **周订阅（`$4.99~$9.99/wk`）**，或存在 `/app-ads.txt` | **BYOK 近 100% 纯利**；包云端算力无上限 LTD 必陷庞氏亏损；周订阅冲高首月 ARPU 覆盖买量 CPA；`/app-ads.txt` 实锤免费层靠广告联盟变现回血 |

### C. 技术栈、边际成本与合规暗线
| 公开可见线索 | 背后的技术/成本真相 |
| :--- | :--- |
| 前端加载 `WebGPU`/`WASM`（`ffmpeg.wasm`/`onnxruntime-web`）或插件端本地抓字幕/DOM | 浏览器端侧零 GPU 边际成本 + 避开云服务器 IP `429` 反爬封禁，天然免疫白嫖刷爆账单 |
| `/privacy` 或 `/subprocessors` 披露 `ElevenLabs`/`HeyGen`/`Replicate`/`Deepgram` | 高单价生成式 API 依赖——重点核查免费层是否**终身限次禁重算力（入一次性 CAC）**还是**每月重置额度（入持续月度 COGS 滚雪球吞噬毛利）** |
| 商店标 `17+`/`18+`，或暴露 `supabase` + `clerk` + `posthog` + `Vercel/Cloudflare` | `17+/18+` 触发开放生成/生物特征限流；后者为现代 AI 全栈一人公司标准底座（`1~2 周`复刻核心闭环） |

---

## 三、 寿命校准规模推演、全链路真账本与资金账期模型

1. **分形态规模与寿命校准**：Android 用 Google Play 官方安装阶梯；iOS 区分**强弹窗索评（`全区总评 × 12~25`）**与**自然留评（`× 40~70`）**，并按 `daysSinceRelease` 折算年订在付留存（`<6m` 取 `0.65~0.90`、`6~18m` 取 `0.30~0.50`、`>24m` 仅 `0.10~0.25`）。插件/生态用 Chrome `WAU × 付费率(0.5%~4%)` 或 WordPress `active_installs`；Web 缺公开流量时强制标注 `[无公开流量数据，改用盈亏平衡与机会成本反推法]`，测算达成 **`$5k / $10k` 月税后净利**所需活跃付费客数（严禁拿 `$45` 服务器费当盈亏平衡）。
2. **全链路单客净贡献、两类免费损耗与账期/退出校验（Module 2 & 3 必算）**：
   - **扣退税后净实收** = `订阅价 × (1 - 退款率[激进IAP 8%~18% / 透明Web 3%~8%]) × (1 - 平台/MoR费率) - 定额通道费`（注明 Stripe 退款不退手续费；`< $5` 微额单费率侵蚀 `8%~15%`；约 `15%~30%` 流失属卡失效需 Smart Dunning）。
   - **两类免费损耗严禁混算**：**一次性试用（Free Trial/终身限次）**归入**首月 CAC**（按 LTV 月数平摊）；**月重置 Freemium** 归入**持续月度 COGS**（`月活免费/付费比[30x~150x] × 单免费客月 API 成本`）。
   - **单付费客月净贡献** = `扣退税后净实收 - 渠道分摊（Affiliate 20%~40% 或 UGC 矩阵底薪+CPM） - 付费客月 API 成本 - 持续月度免费层 COGS`。
   - **回本、账期与退出悬崖**：核查首期净实收能否包住 CPA，以及 **Apple `33~45d` 压款 vs Meta/TikTok `T+1~7d` 扣款** 账期错配；核查 `30d Cash / Verified MRR` 剪刀差，以及 **Apple SBP 破 `$1M` 当年剩余时间即刻恢复 `30%` 且次年失格**（对比 Google 每年首 `$1M` 永久 `15%` 边际阶梯）。

---

## 四、 15 分钟人工验真矩阵与人话转译

1. **广告创意与隐藏子域**：Meta/Google/TikTok 广告库搜域名+法定主体（`>30d` 常青或 `≥15` 条高频迭代 = 跑正，**保存代表性素材链接与前 3 秒钩子**）；查 `crt.sh` 挖隐藏 `quiz./funnel.` 子域；查 App Store 网页端 `In-App Purchases` 真实价格阶梯。
2. **收录、时光机与组织底牌**：查 `site:<domain>/<前缀>` 收录与前 10 排名 + Google AIO 截流；用 `web.archive.org` 对比半年前 `/pricing`、首页定位与商店规模斜率；搜创始人播客/IH 访谈与招聘 JD 验团队真伪，并做一次反向证伪检索。
3. **黑话转人话**：`MoR` → “代收全球税费的收款管家”；`pSEO` → “用模具批量印网页撒网捞搜索词”；`账期错配` → “广告平台七天催账、苹果四十五天才打款，赚着钱都能把本金卡死”；`频次错配` → “一年只用一次的救急工具硬按月收会员费，要么次月退光要么挨银行拒付”；`2:1 现金剪刀差` → “把一整年年费塞进单月账单截图，一停广告下月腰斩”；`Build-to-Flip` → “趁明年集体退订、苹果抽成涨回三成前打包高点套现”。
