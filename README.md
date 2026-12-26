# Indie Product Teardown (`indie-product-teardown`)

面向**出海独立开发者 / 一人公司（Solo Founder CEO）**、**产品增长团队**与**商业拆解创作者**的证据链优先（Forensics-First）竞品深度拆解与一手素材挖掘 Agent Skill。拒绝空泛 MBA 套话与私有流量幻觉，通过零依赖全栈探测脚本与两阶段 OSINT 证据链，全自动穿透目标产品的**幕后组织真相（真单兵 vs 伪装买量工作室）**、**历史存活 Pivot**、**留存物理（自然频次×切换成本）**、**增长回路（复利 Loop vs 脉冲 Spike）**、**扣退/分佣/账期全链路真账本**、**Web2App 与 Visa VAMP 拒付合规**，并交付**双向原话语料、反差数据对撞、时间线与官方视觉素材清单**。

## 报告成片预览（Showcase Examples · Modes A / B / C）

- **[黄金拆解标杆范本（Mode A · 完整 0~7 模块）](./examples/golden-teardown-sample.md)**：展示创始人访谈与 Wayback 定价存活 Pivot 溯源、`CSP`/DNS `TXT`/`crt.sh` 基础设施验真、pSEO 收录与 Google AIO 核验、区分一次性试用损耗（CAC）与持续月度免费层（COGS）的扣退净贡献算式、双向去噪原话挖矿（差评痛点 + 5 星迁移 WTP 实锤 + 反证核查）、高承诺+可退定金 7 天剧本，以及自包含反差对撞/时间线/视觉素材索引的 `Module 7`。
- **[早期未验证 MVP 短路简报范本（Mode B · Fast-Kill 防踩坑）](./examples/fast-kill-sample.md)**：展示核查 App Store 网页端官方内购价格表、非美区多语种抽检、`crt.sh` 子域与常青/高频迭代广告门禁后，果断阻断跟风、算清扣退倒挂与苹果 45 天账期，并重定向至同赛道真赢家。
- **[多竞品横向选品矩阵范本（Mode C · Multi-Product Triage）](./examples/triage-matrix-sample.md)**：横向对撞 **TrustMRR `2.24x` Cash-to-MRR 剪刀差 + Apple `$1M` 即刻抽成悬崖 Build-to-Flip 陷阱**、**`crt.sh` 隐藏 `quiz.` 子域合规 Web2App 高频买量盘** 与 **WordPress 官方 API `265 天` 断更生态老树 S 级抄底盘**。

## 目录结构

```text
indie-product-teardown/
├── SKILL.md                           # 防幻觉/财务/留存/反证红线、两阶段深扫+素材挖掘工作流与冷归档规范
├── LICENSE                            # MIT 开源许可证
├── scripts/
│   └── osint_probe.py                 # 零依赖全栈探测与冷归档切片脚本（域名/条款/隐藏子域/时光机/iOS+GP+五大生态市场/官方视觉素材/去噪评论切片）
├── references/
│   ├── verification-playbook.md       # 4 类产品路由、增长/组织/留存/合规暗线解码表、寿命校准规模与全链路真账本
│   └── report-template.md             # 自适应输出契约（Modules 0~6 投委会研报 + 自包含反差/时间线/视觉/原证的 Module 7）
├── examples/                          # 仅供人类预览与离线评测对标（运行时不加载，0 额外 Token 开销）
│   ├── golden-teardown-sample.md      # Mode A 标杆
│   ├── fast-kill-sample.md            # Mode B 防踩坑短路标杆
│   └── triage-matrix-sample.md        # Mode C 多品选型矩阵标杆
└── evals/                             # 回归评测基准集与零依赖结构/脚本/财务/反私有黑话校验器
    ├── benchmark-cases.json
    └── validate_skill.py
```

## 核心特性

1. **全栈确定性情报与隐藏漏斗穿透（`osint_probe.py` 零外部依赖）**：
   - **域名与条款深扫**：自动抓取首页、`/pricing`（多币种 + 首页兜底）、`/privacy`、`/subprocessors`、`/terms` 与 `/refund-policy`（提取跨国法律实体、管辖地、自动续费与拒退条款原文）、`/affiliates`（真实分佣比例与 Cookie 周期）、`/changelog` / RSS（`>180d` Web 断更预警）、`/.well-known/*`（反查关联 iOS/Android 包名）与 `/app-ads.txt`；解析 HTTP `CSP` 头、`hreflang` 与 SPA 空壳预警。
   - **基础设施与时光机溯源**：自动查询 `RDAP` 域名真实注册年龄、Google DoH DNS `TXT` 营销/邮件栈、`crt.sh` 证书透明度子域（一键挖出隐藏的 `quiz.` / `funnel.` / `pay.` Web2App 漏斗）与 `Wayback Machine` 历史定价/定位对比链接。
   - **双端移动商店 + 五大生态市场全覆盖**：除 Apple iTunes（含**网页端官方 `In-App Purchases` 内购价格阶梯**、`mostRecent` + `mostHelpful` 双流评论、多语种非美区广泛抽检、兄弟矩阵）与 Google Play（1.5MB 防截断、官方安装阶梯与断更天数）外，原生支持 **WordPress.org API、npm API、GitHub Repo API、Chrome Web Store（周活与欧盟交易者实名）、Shopify App Store** 自动跟进探测。
2. **一手人物/招聘起底、双向原声挖矿与反确认偏误**：
   - 穿透创始人 X/LinkedIn/PH Maker 历史与 Indie Hackers / Starter Story / 播客一手访谈，结合 `/careers` 与招聘 JD 戳穿“伪装一人公司的买量团队”，并覆盖 HN / G2 / GitHub Issues 等 B2B/开发者口碑阵地。
   - `--inspect-archive` 零网络切片器自动预剔除纯“为什么收费”白嫖噪音，将 **1~3 星计费摩擦 vs 核心功能缺陷** 与 **4~5 星付费迁移原话（`switched from` / `worth paying`）** 分桶提纯，并强制执行双向反证核查。
3. **CEO 级全链路真账本与留存物理诊断**：
   - 强制校验**自然频次×收费匹配**与**有状态切换成本 vs 无状态工具**；扣除**退款率**、通道费、**Affiliate/UGC 矩阵真实 CAC**；严禁混淆**一次性试用损耗（入 CAC）**与**月重置 Freemium（入月度 COGS）**；核查 **Apple `33~45d` 账期错配、`Cash-to-MRR` 剪刀差、Apple 破 `$1M` 即刻+次年 `15%→30%` 抽成悬崖** 及 **`$5k/$10k` 创始人月机会成本**。
4. **冷归档防 404（`./sources/`）+ 自包含下游素材交付（`Module 7`）**：
   - `./sources/` 自动归档多目标防覆盖 `osint_raw.json`、`SOURCES.md`、`snapshots/` 易逝文本快照与 `MEDIA_MANIFEST.md` 官方视觉素材索引（高清 Icon、商店截图、`og:image`、Demo 视频、爆款广告样本）。
   - `Module 7` 默认自包含输出 **5 秒金句 + 反差数据对撞 & 演进时间线 + 公开实锤与视觉素材链接 + 双向英文原证**（零视频制作噪音；下游文章/封面/叙事无需读取 `./sources/` 即可直调，有视频需求时再按需展开录屏清单与因果分镜）。

## 安装与使用（跨 Agent 生态兼容）

### 方式一：通过 `skills` CLI 一键安装（推荐）

```bash
npx skills add wuyexiong/indie-product-teardown
```

### 方式二：按客户端手动克隆安装

```bash
# Antigravity（全局生效）
git clone https://github.com/wuyexiong/indie-product-teardown.git ~/.gemini/config/skills/indie-product-teardown

# Antigravity（单项目工作区共享）
git clone https://github.com/wuyexiong/indie-product-teardown.git .agents/skills/indie-product-teardown

# Claude Code
git clone https://github.com/wuyexiong/indie-product-teardown.git ~/.claude/skills/indie-product-teardown

# Codex
git clone https://github.com/wuyexiong/indie-product-teardown.git ~/.codex/skills/indie-product-teardown
```

### 独立运行探测脚本、冷归档切片与仓库自检

```bash
# 全自动探测目标官网（自动跟进页面发现的 iOS/Android/WordPress/Chrome/Shopify/npm/GitHub 链接）并落盘冷归档
python3 scripts/osint_probe.py --url https://example.com

# 也可显式指定任一移动商店或生态市场靶标
python3 scripts/osint_probe.py --url https://example.com --app 123456789 --wp my-plugin --github owner/repo

# 零网络消耗：从冷归档 JSON 中一键切片读取去噪双向评论、计费拒退原文、官方视觉素材与隐藏子域
python3 scripts/osint_probe.py --inspect-archive ./sources/osint_raw.json --section all

# 运行 Skill 规范、全栈脚本单测、基准集与 Mode A/B/C 标杆范本完整性自检
python3 evals/validate_skill.py
```

## License

Released under the [MIT License](./LICENSE).
