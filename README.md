# Indie Product Teardown (`indie-product-teardown`)

面向**出海独立开发者 / 一人公司（Solo Founder CEO）**与**商业拆解创作者**的证据链优先（Forensics-First）竞品深度拆解 Agent Skill。拒绝空泛 MBA 套话与私有流量幻觉，通过零依赖深度探测脚本与公开 OSINT 证据链（Apple iTunes 元数据、兄弟矩阵与 `>180天` 断更抄底信号、`/pricing` + `/privacy` Subprocessors 深扫、`sitemap.xml` 子索引穿透与 Google 真实收录核验、`/llms.txt` GEO 信号、常青广告与真实差评原话），还原目标产品的**全链路到手净贡献（扣平台税、Affiliate 分佣、免费白嫖损耗与买量回本周期）**、**Web 拒付封号红线**与 **反封号 7 天量化止损剧本**。

## 报告成片预览（Showcase Examples）

- **[黄金拆解标杆范本（Mode A · 完整 0~7 模块）](./examples/golden-teardown-sample.md)**：展示如何结合子 Sitemap 穿透、`site:` 真实收录率验真、Affiliate 30% 分佣与白嫖损耗双扣除、创始人时间机会成本反推、Web `<0.75%` 拒付封号预警以及 Concierge 反封号 7 天剧本拆解一款海外独立产品。
- **[早期未验证 MVP 短路简报范本（Mode B · Fast-Kill 防踩坑）](./examples/fast-kill-sample.md)**：展示在排除非美区区域套利后，面对“全区评分 `<5`、零常青广告、买量 CPA 倒挂”的自嗨试验品时，如何果断阻断盲目跟风并重定向至同赛道真赢家。

## 目录结构

```text
indie-product-teardown/
├── SKILL.md                           # 防幻觉/财务/风控红线、两阶段深扫取证工作流与动态输出路由
├── LICENSE                            # MIT 开源许可证
├── scripts/
│   └── osint_probe.py                 # 零依赖深度探测脚本（首页+Pricing+Privacy深扫 / 子Sitemap下钻 / llms.txt / iTunes矩阵与断更猎手）
├── references/
│   ├── verification-playbook.md       # 4 类产品路由、18 条 2026 增长与风控暗线、全链路净贡献/回本周期模型
│   └── report-template.md             # 自适应输出契约（Modules 0~6 投委会级立项研报 + Module 7 核心金句与按需视听分镜包）
├── examples/                          # 仅供人类预览与离线评测对标（运行时不加载，0 额外 Token 开销）
│   ├── golden-teardown-sample.md
│   └── fast-kill-sample.md
└── evals/                             # 回归评测基准集与零依赖结构/财务/反私有黑话校验器
    ├── benchmark-cases.json
    └── validate_skill.py
```

## 核心特性

1. **CEO 级全链路真账本（告别只算 API 毛利的伪暴利幻觉）**：不仅扣除 Apple IAP（15%/30%）、Stripe `$0.30` 定额费或 MoR 费率及**免费层白嫖算力分摊**，还强制扣除 **Affiliate 循环分佣（20%~40%）**、校验买量盘**首日现金流回本（Day-1 Payback / LTV vs CPA）**，并以**全栈创始人月均 `$5k/$10k` 时间机会成本**（而非 `$45` 服务器月租）测算真实盈亏线。
2. **渠道猝死风控与高胜率抄底雷达**：明确区分 **Apple IAP 硬付费墙**与 **Web Stripe/MoR `<0.75%` 拒付封号生死线**；自动识别**高评分但断更 `>180 天` 的弃坑老树（Abandonware）**与非美区语种套利机会。
3. **2026 增长归因验真与子页面穿透取证**：`scripts/osint_probe.py` 自动下钻 `<sitemapindex>` 子文件、深扫 `/pricing` 与 `/privacy` 提取 AI Subprocessors、探测 `/llms.txt` GEO 信号，并强制搭配 `site:` 真实收录抽检、TikTok 素人矩阵号（Creator UGC Army）排查与 **Founder-Channel Fit（创始人—渠道匹配度）**评估。
4. **反封号分型 7 天验证 & 零黑话视听直通包**：按产品形态匹配“假门买量测意向 / Concierge 人工代跑 10 单 / 免登录微工具”验证剧本（杜绝新号去 Reddit 硬发收款链接被秒封）；末尾自带社交货币金句与实锤截图清单，并支持按需展开零私有术语的 `[但是/因此]` 因果口播分镜表。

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
# 单独探测目标官网（含 /pricing、/privacy、/llms.txt、子 Sitemap）与 Apple 商店矩阵/断更信号
python3 scripts/osint_probe.py --url https://example.com --app 123456789

# 运行 Skill 规范、脚本单测与报告反幻觉/反私有黑话完整性自检
python3 evals/validate_skill.py
```

## License

Released under the [MIT License](./LICENSE).
