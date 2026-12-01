# Indie Product Teardown (`indie-product-teardown`)

面向**出海独立开发者 / 一人公司（Solo Founder）**的证据链优先（Forensics-First）竞品深度拆解 Skill。拒绝套话模板与流量数据幻觉，通过公开确定性探测与 OSINT 线索（Apple iTunes 官方元数据与矩阵穿透、`sitemap.xml` 程序化 SEO 规模、前端支付/归因 SDK 指纹、隐私条款 Subprocessors、常青广告与真实差评），还原目标产品的真实技术栈、含免费层白嫖损耗的税后净毛利与 7 天极速验证切口。

## 目录结构

```text
indie-product-teardown/
├── SKILL.md                           # 防幻觉红线、Wave 1/Wave 2 两阶段取证漏斗与动态深度路由
├── scripts/
│   └── osint_probe.py                 # 零第三方依赖确定性探测脚本（iTunes API 矩阵穿透 / Sitemap 统计 / 指纹提取 / 沙箱静默降级）
└── references/
    ├── verification-playbook.md       # 4 类产品形态路由、16 条正交暗线字典、校准版营收/盈亏反推与白嫖损耗净毛利模型
    └── report-template.md             # 自适应深度输出契约（标准 0~6 模块 / 死胎 MVP 短路简报 / 多品横向选品矩阵）
```

## 核心特性

1. **反幻觉熔断与盈亏平衡反推（Anti-Hallucination & Break-Even Math）**：严禁编造私有后台流量占比或 UV；缺失公开流量信号时自动切换至**盈亏平衡最低付费人数反推法**，并在 iOS 端严格区分“强索评弹窗（`12~25x`）”与“自然留评（`40~70x`）”乘数偏差。
2. **两阶段确定性 + 搜索混合取证（Two-Wave Hybrid OSINT）**：内置零依赖 `scripts/osint_probe.py` 秒级提取 Apple 商店精确元数据、同主体兄弟产品矩阵与 `sitemap.xml` pSEO 规模（无外网沙箱环境下自动静默降级至原生搜索），配合 Wave 1 / Wave 2 两阶段穿透检索。
3. **含“白嫖损耗”与“买断负债”的净毛利门禁**：强制将税后净收入（扣除 Apple IAP 15%/30%、Stripe `$0.30` 小额定额费或 MoR 手续费）与**付费客 API 成本 + 免费试用层白嫖分摊成本**对撞，并对包算力终身买断（LTD）触发庞氏负债预警。
4. **全赛道形态与自适应输出深度**：
   - 覆盖 **移动端 App**、**Web 工具站 / Micro-SaaS**、**浏览器插件 / 生态应用**、**桌面端软件 / 开发者工具（macOS / Raycast / CLI / MCP）** 四大形态；
   - 支持 **标准深度拆解（`Modules 0 ~ 6`）**、**未验证死胎 MVP 短路简报（Fast-Kill Mode）** 与 **多竞品横向选品矩阵** 三种输出契约。

## 安装与使用

将本仓库克隆至本地 Skill 目录即可直接调用（支持中文默认输出及多语种提问自动跟随）：

```bash
git clone https://github.com/wuyexiong/indie-product-teardown.git ~/.gemini/config/skills/indie-product-teardown
```
