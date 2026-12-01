# Indie Product Teardown (`indie-product-teardown`)

面向**出海独立开发者 / 一人公司（Solo Founder）**的证据链优先（Forensics-First）竞品深度拆解 Agent Skill。拒绝空泛 MBA 套话与私有流量数据幻觉，通过确定性探测脚本与公开 OSINT 证据链（Apple iTunes 官方元数据与矩阵穿透、`sitemap.xml` 程序化 SEO 规模、前端支付/归因 SDK 指纹、隐私条款 Subprocessors、常青广告与真实差评），还原目标产品的真实技术栈、含免费层白嫖损耗的税后净毛利与 7 天量化止损切口。

## 报告成片预览（Showcase Examples）

- **[黄金拆解标杆范本（Mode A · 完整 0~6 模块）](./examples/golden-teardown-sample.md)**：展示如何结合确定性探测、留评乘数校准、免费层白嫖损耗分摊与盈亏平衡反推，拆解一款海外独立产品。
- **[早期未验证 MVP 短路简报范本（Mode B · Fast-Kill 防踩坑）](./examples/fast-kill-sample.md)**：展示当目标属于“评分 `<5`、零常青广告、零自然声量”的自嗨试验品时，如何拒绝灌水并重定向至赛道真赢家。

## 目录结构

```text
indie-product-teardown/
├── SKILL.md                           # 防幻觉红线、Wave 1/Wave 2 两阶段取证漏斗与动态输出路由
├── LICENSE                            # MIT 开源许可证
├── scripts/
│   └── osint_probe.py                 # 零依赖确定性探测脚本（iTunes API 矩阵穿透 / Sitemap 统计 / 指纹提取 / 沙箱降级）
├── references/
│   ├── verification-playbook.md       # 4 类产品形态路由、16 条正交暗线字典、校准版净毛利模型与传播心理学人话转译表
│   └── report-template.md             # 自适应深度输出契约（Modules 0~6 立项研报 + Module 7 视频分镜与实锤镜头直通弹药包）
├── examples/                          # 仅供人类预览与离线评测对标（运行时不加载，0 额外 Token 开销）
│   ├── golden-teardown-sample.md
│   └── fast-kill-sample.md
└── evals/                             # 回归评测基准集与零依赖结构/报告校验器
    ├── benchmark-cases.json
    └── validate_skill.py
```

## 核心特性

1. **反幻觉熔断与盈亏平衡反推**：严禁编造 SimilarWeb 流量占比或后台转化率；缺失公开流量信号时自动启用**盈亏平衡最低付费人数反推法（Break-Even Reverse Math）**，并在 iOS 端区分“强索评弹窗（`12~25x`）”与“自然留评（`40~70x`）”乘数偏差。
2. **两阶段确定性 + 搜索混合取证**：内置零第三方依赖的 `scripts/osint_probe.py`，秒级提取 Apple 商店精确元数据、同主体名下兄弟 App 矩阵与 `sitemap.xml` pSEO 页面规模（无外网沙箱环境下自动静默降级至原生 `search_web`）。
3. **含“白嫖损耗”与“买断负债”的净毛利对撞**：强制将税后净收入（扣除 Apple IAP 15%/30%、Stripe `$0.30` 小额定额费或 MoR 手续费）与**付费客 API 成本 + 免费试用层白嫖分摊成本**对撞，并对包算力终身买断（LTD）触发长期负债预警。
4. **四大产品形态与三种自适应深度**：全覆盖 **移动端 App**、**Web 工具站 / SaaS**、**浏览器插件 / 生态应用**、**桌面端软件 / 开发者工具（macOS / Raycast / CLI / MCP）**；支持默认中文输出及外语提问自动跟随。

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
# 单独探测目标官网指纹、Sitemap 规模与 Apple 商店开发者矩阵（仅依赖 Python 3 标准库）
python3 scripts/osint_probe.py --url https://example.com --app 123456789

# 运行 Skill 规范、脚本单测与评测集完整性自检（或校验生成的拆解报告）
python3 evals/validate_skill.py
```

## License

Released under the [MIT License](./LICENSE).
