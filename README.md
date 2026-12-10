# Indie Product Teardown (`indie-product-teardown`)

面向**出海独立开发者 / 一人公司（Solo Founder CEO）**、**产品增长团队**与**商业拆解创作者**的证据链优先（Forensics-First）竞品深度拆解 Agent Skill。拒绝空泛 MBA 套话与私有流量幻觉，通过零依赖深度探测脚本与公开 OSINT 证据链（Ad Pixels / Web2App / CRO 栈指纹、首页与 `/pricing` 兜底扫描、`/privacy` & `/privacy-policy` Subprocessors 与跨国法律实体、多子 Sitemap 穿透与 `site:` / Google AIO 零点击核验、`/llms.txt` GEO、Apple iTunes 寿命校准/矩阵/非美区自动抽检/`>180天` 断更抄底），还原目标产品的**留存物理（自然频次×切换成本）**、**增长回路（复利 Loop vs 脉冲 Spike）**、**扣退/分佣/账期全链路真账本**、**Web2App 与 Visa VAMP 拒付合规**及**渠道一致的抗假阳性 7 天验证剧本**。

## 报告成片预览（Showcase Examples · Modes A / B / C）

- **[黄金拆解标杆范本（Mode A · 完整 0~7 模块）](./examples/golden-teardown-sample.md)**：展示留存物理诊断、多子 Sitemap 与 Google AIO 核验、区分一次性试用损耗（CAC）与持续月度免费层（COGS）的扣退净贡献算式、去噪差评挖矿、高承诺+可退定金 7 天剧本，以及默认/视频解耦的 `Module 7` 与一手英文原证摘录。
- **[早期未验证 MVP 短路简报范本（Mode B · Fast-Kill 防踩坑）](./examples/fast-kill-sample.md)**：展示排除非美区隐形冠军、常青广告与高频迭代素材（Creative Velocity）后，如何果断阻断跟风、算清扣退倒挂与苹果 45 天账期，并重定向至同赛道真赢家。
- **[多竞品横向选品矩阵范本（Mode C · Multi-Product Triage）](./examples/triage-matrix-sample.md)**：横向对撞 **TrustMRR `2.24x` Cash-to-MRR 剪刀差 + Apple `$1M` 即刻抽成悬崖 Build-to-Flip 陷阱**、**合规 Web2App + 高频素材迭代盘** 与 **WordPress `265 天` 断更生态老树 S 级抄底盘**。

## 目录结构

```text
indie-product-teardown/
├── SKILL.md                           # 防幻觉/财务/留存/合规红线、两阶段深扫工作流与动态输出路由
├── LICENSE                            # MIT 开源许可证
├── scripts/
│   └── osint_probe.py                 # 零依赖深度探测脚本（广告像素/Web2App/CRO指纹、首页+Pricing+Privacy深扫、多子Sitemap下钻、iTunes多区自动抽检与断更猎手）
├── references/
│   ├── verification-playbook.md       # 4 类产品路由、20 条增长/留存/合规暗线、寿命校准规模与扣退/账期/退出真账本
│   └── report-template.md             # 自适应输出契约（Modules 0~6 投委会研报 + 默认/视频解耦的 Module 7）
├── examples/                          # 仅供人类预览与离线评测对标（运行时不加载，0 额外 Token 开销）
│   ├── golden-teardown-sample.md      # Mode A 标杆
│   ├── fast-kill-sample.md            # Mode B 防踩坑短路标杆
│   └── triage-matrix-sample.md        # Mode C 多品选型矩阵标杆
└── evals/                             # 10 个回归评测基准集与零依赖结构/财务/反私有黑话校验器
    ├── benchmark-cases.json
    └── validate_skill.py
```

## 核心特性

1. **全生命周期增长系统诊断（告别“只看流量和付费墙”的偏科拆解）**：强制校验 **自然使用频次 × 收费形态匹配**（低频偶发任务忌硬套月付）、**有状态沉没资产（Stateful Lock-in）vs 无状态工具**，以及 **复利增长回路（Growth Loop）vs 首发脉冲（PH/HN Launch Spike）**。
2. **CEO 级全链路真账本（扣退、分佣、两类免费损耗与账期全算清）**：扣除 **退款率（激进 IAP `8%~18%` / 透明 Web `3%~8%`）**、平台/MoR 费率、**Affiliate 循环分佣（`20%~40%`）或 Creator UGC 矩阵底薪/CPM 成本**；严格拆清 **一次性试用额度（入 CAC）** 与 **月重置 Freemium（入月度持续 COGS）**；校验 **周付/年付回本、Apple `33~45d` 压款账期、Cash-to-MRR 剪刀差、Apple 破 `$1M` 当年即刻+次年 `15%→30%` 悬崖（对比 Google 首 `$1M` 边际阶梯）**，并以 **`$5k/$10k` 月创始人机会成本**锚定盈亏线。
3. **2026 精准取证与 Web2App/VAMP 合规防线**：`scripts/osint_probe.py` 自动探测 **Meta/TikTok/Google Ads 像素与 Mobile MMP**、首页定价兜底、国际法律实体（`LLC`/`OÜ`/`Pty Ltd`/`Sp. z o.o.`）、多子 `<sitemapindex>` 穿透与非美区 App Store 自动抽检；明确区分 **合规 Web2App（Intro Offer + 透明时间轴 + RDR 拦截，VAMP `<0.4%`）** 与 **隐蔽扣年费封号陷阱**，并兼顾 **`>30d` 常青广告与 `≥15` 条高频迭代素材（Creative Velocity）**。
4. **去噪差评挖矿、抗假阳性 7 天验证 & 默认/视频解耦**：差评挖矿剔除纯“为什么收费”白嫖噪音；7 天验证杜绝新号发外链封号及 `$60` 冷流量伪点击噪音（改用高承诺行为摩擦 / 可退早鸟定金 / Concierge 10 单代跑 + 渠道一致检验）；`Module 7` 默认仅输出投委会精悍定性、4 项溯源链接与一手英文原证，仅在有视频需求时按需展开完整 `25~30s` 录屏清单、`0–2s` 钩子与 `[但是/因此]` 分镜表。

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

### 独立运行探测脚本与仓库自检

```bash
# 单独探测目标官网（含广告像素/Web2App/CRO指纹、首页+Pricing+Privacy、多子Sitemap）与 Apple 商店矩阵/多区抽检/断更信号
python3 scripts/osint_probe.py --url https://example.com --app 123456789

# 运行 Skill 规范、脚本单测、基准集与 Mode A/B/C 标杆范本完整性自检
python3 evals/validate_skill.py
```

## License

Released under the [MIT License](./LICENSE).
