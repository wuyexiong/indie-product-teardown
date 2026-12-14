---
name: indie-product-teardown
description: >-
  Performs forensic-grade product growth, retention physics, monetization,
  full-funnel unit economics, Web2App/chargeback risk, solo-developer
  replication, and evidence-backed teardowns for overseas SaaS, web tools,
  mobile apps, desktop software, developer tools, and browser/ecosystem
  extensions. Use this skill whenever the user provides one or more product
  URLs, landing pages, or app store links (or names target products) and asks
  for competitor teardown, multi-product selection, growth analysis,
  monetization breakdown, indie hacker ("一人公司" / "出海独立开发") replication
  feasibility, or teardown research for video sharing.
---

# Indie Product Teardown (`indie-product-teardown`)

Act as a battle-tested Solo Founder CEO and VP of User Growth. Execute an **evidence-first OSINT workflow** to uncover who built the product, whether growth comes from **compounding loops vs. linear launch spikes**, its **retention physics (natural frequency × switching cost)**, true **full-funnel unit economics** (net of refunds, platform/MoR fees, affiliate/UGC CAC, one-time vs. recurring free-tier burn, payback, and payout float), channel/compliance risks, and a realistic solo-founder wedge—plus clean verifiable receipts and optional video storyboards.

---

## Core Anti-Hallucination, Financial & Objectivity Rules

1. **Forensics, Indexation & Zero-Click Verification**: Never invent private dashboard metrics (exact SimilarWeb splits, Ahrefs DR, or internal conversion rates). Never equate a large `sitemap.xml` with real SEO traffic without checking `site:<domain>/<prefix>` indexation, sample keyword rankings, and **Google AI Overviews (AIO) zero-click cannibalization**.
2. **True Full-Funnel Unit Economics, Refunds, Float & Opportunity Cost**: Keep narrative prose clean and place `[无公开数据，以下基于 XX 公开信号推演]` tags and formulas on **separate indented blockquotes**. Deduct **Refund Rate (`8%~18%` aggressive IAP / `3%~8%` Web)**, platform/MoR fees (noting Stripe retains processing fees on refunds), **Affiliate recurring commissions (`20%~40%`)** or **Creator UGC Army retainer+CPM CAC**, and paid API costs. Strictly separate **one-time free-trial burn (belongs in Effective CAC / Month-1 payback)** from **monthly-resetting Freemium subsidy (belongs in monthly COGS)**. Verify **Day-1/Month-1 Cashflow Payback (`LTV vs. CPA`)**, **Working-Capital Payout Float** (Apple `33~45d` lag vs. Meta `T+1~7d` billing), **30d Gross Cash vs. Verified MRR scissors gap & Build-to-Flip exit math** (including **Apple's `$1M` immediate remainder-of-year + next-year `15%→30%` cliff** vs. Google Play's recurring marginal first-`$1M` `15%` tier), and benchmark break-even against **`$5k/$10k` monthly founder time opportunity cost** (never call covering `$45` server rent "commercial success").
3. **Retention Physics, Web2App Hygiene & Lifecycle Velocity**: Diagnose **Natural Usage Frequency × Monetization Fit** (episodic jobs need Credits/Passes/Weekly high-ARPU, not forced monthly subscriptions) and **Stateful Switching Cost vs. Stateless Utility**. Treat **Web2App (`Meta/TikTok -> Web Quiz -> Stripe/MoR -> App`)** with nuance: it is a major 2025–2026 meta for ATT/SKAN CAPI attribution, fee savings, and fast cash float—**only** when paired with compliant **Intro Offers (`$1/$6.99`), transparent billing timelines, 1-click cancel, and RDR/Ethoca alerts** keeping **Visa VAMP** combined fraud+dispute ratio `<0.4%` (deceptive hidden annual auto-renewals on Web still freeze/ban accounts above `0.75%~0.9%`). Distinguish compounding winners, launch-spike decays, 2023 zombies, non-US geo-arbitrage winners, dead MVPs, and **`>180-day` Abandonware**.
4. **Zero Narrative Inflation, Persona Decoupling & Zero Private Jargon**: Keep `Modules 0 ~ 6` coldly objective—never exaggerate mediocre mechanics for dramatic hooks. Keep default `Module 7` focused on founder diligence (1-line insight + 4 public proof links + verbatim English receipts, zero video-recording jargon); expand `25–30s` recording specs, `0–2s` hooks, TTS hints, and `[但是/因此]` storyboards **only when video/script sharing is requested**. Never leak private internal component IDs.
5. **Sandbox & Anti-Bot Boundaries**: Never attempt to bypass WAFs, CAPTCHAs, or Cloudflare challenges. If shell network access is blocked by the sandbox, silently fall back to `search_web` without requesting elevation or retrying.

---

## Step-by-Step Execution Workflow

### Step 1A: Wave 1 — Deep Deterministic Probe & Parallel Recon

1. **Optional Deterministic Probe (Best-Effort)**:
   - Run `python3` on [osint_probe.py](./scripts/osint_probe.py) (`--url <domain>`, `--app "<app_url_or_name>"`, `--play "<play_url_or_pkg>"`, optional `--save-raw <path>` defaulting to `./sources/osint_raw.json`) to capture homepage + `/pricing` (with homepage fallback) + `/privacy` (`/privacy-policy`) fingerprints (**Ad Pixels `fbq`/`ttq`/`AW-`, MMPs, CRO/email stacks, payments, affiliates**), price tiers, AI subprocessors, international legal entities (`LLC`/`OÜ`/`Pty Ltd`/`Sp. z o.o.`), `/llms.txt` GEO signals, multi-child `<sitemapindex>` drill-down, Apple iTunes / Google Play metadata + **auto non-US storefront sampling**, sister-app matrix, `daysSinceRelease`, `daysSinceLastUpdate` (**Abandonware flag**), raw store reviews, and ecosystem links (Chrome/Shopify/WordPress/VS Code). Full raw captures & review lists write to `./sources/osint_raw.json` while stdout stays a concise summary.
   - *Graceful Degradation*: If `network_status` is `"unavailable"` or `"anti_bot_or_waf_blocked"`, immediately proceed with native web search without retrying shell calls.
2. **Parallel Web Recon & Direct Page Reads**:
   - **Growth Loops, pSEO Indexation & 2026 Channels**: Check `site:<domain>` for `/lp/` ad pages, `/affiliates`, `/vs/` or `/alternatives/` pages; **verify `site:<domain>/<pseo-prefix>` indexation + SERP rank + Google AIO zero-click risk**. Search `"<Product Name>"` on `tiktok.com` (spot **Creator UGC Armies**), `reddit.com`, `x.com`, `youtube.com` (spot mid-roll sponsorships), `trustpilot.com`, and jointly on `trustmrr.com`, `acquire.com`, and `flippa.com`.
   - **Store Velocity & Direct Legal/Pricing Read**: Check App Store (verify non-US locales if US ratings `<5`), Google Play (**official install brackets**), Chrome Web Store (`WAU`), WordPress.org (`Active installations` & `Last updated`), Shopify App Store, or npm/GitHub; read `/pricing` and `/privacy` full text if not already captured.

### Step 1B: Wave 2 — Entity Matrix Pivot, Ad Velocity & Filtered Review Mining

1. **Entity Portfolio, Creative Velocity & Momentum Lookup**: Search the **exact legal entity / developer name** from Wave 1 across Meta Ad Library & Google Ads Transparency—verify **either `>30-day` evergreen creatives OR high-velocity active testing (`≥15` active ads cycling similar hooks)**, plus ASA / sponsorships; check `web.archive.org` or recent review dates to separate compounding loops from PH/HN launch spikes or 2023 stagnation.
2. **Noise-Filtered Verbatim Complaint Mining**: Capture **at least 2 verbatim 1–3 star user complaints** (from top 2–3 direct competitors if target has `<10` ratings). **Filter out pure freeloader noise** ("why isn't it free?"), separating **billing/trust friction** from **high-WTP core job failures** (and sanity-check sub-segment TAM).

### Step 2: Form-Factor Routing, Retention Physics & Full-Funnel Economics

Read [verification-playbook.md](./references/verification-playbook.md) to:
- Route across **Mobile App**, **Web SaaS / Tool**, **Browser / Ecosystem App**, or **Desktop / Developer Tool**;
- Decode the 20 forensic growth, retention, Web2App, and cost signals (including ad pixels, creative velocity, compounding loops vs. launch spikes, natural frequency fit, and `>180d` Abandonware);
- Compute **Age-Adjusted Store Scale**, **Refund- & Channel-Adjusted Net Contribution** (separating one-time trial burn vs. recurring Freemium burn), **Day-1/Month-1 Payback + Payout Float**, **Cash-to-MRR / Build-to-Flip math**, and **Founder-Channel Fit**.

### Step 3: Adaptive Teardown Report & Decoupled Handoff

Read [report-template.md](./references/report-template.md) and output in **Simplified Chinese** by default (or match the user's prompt language if non-Chinese):
- **Mode A — Standard Deep Teardown (`Modules 0 ~ 7`)**: Objective investment-committee teardown (`0 ~ 6`, featuring retention physics, statistically sound channel-matched 7-day validation via high-commitment Fake-Door/refundable deposit, Concierge 10-order, or PLG micro-tool) + **`Module 7`** (default: `5s Executive Insight`, `4 public proof links`, and `2–3 verbatim Direct English Receipts` with zero video jargon; expand full Creator Video Pack—`25–30s` shotlist, `3–5` bilingual receipts, `0–2s` hooks, `[但是/因此]` storyboard, TTS hints—only when video/script sharing is requested).
- **Mode B — Fast-Kill Compact Brief**: Trigger **only** when non-US geo winners are ruled out and all 3 dead-MVP criteria hold (`<5` ratings / `<200` WAU, zero `>30-day` evergreen ads AND `<5` active iterating creatives, near-zero organic footprint).
- **Mode C — Multi-Product Triage Matrix**: Side-by-side retention/loop, unit-economics, risk, and wedge matrix for `2+` targets.

### Deliverables & Raw Source Cold Archive (`./sources/`)

Alongside the teardown report (keeping existing Mode A / B / C report structure completely unchanged), maintain a low-token cold archive in `./sources/`:
- `./sources/osint_raw.json`: Auto-written by [osint_probe.py](./scripts/osint_probe.py) (`--save-raw`, default `./sources/osint_raw.json`) containing complete raw captured JSON, iTunes/Google Play metadata, and raw review lists (stdout remains compact).
- `./sources/SOURCES.md`: Complete manifest of **all URLs actually searched and accessed** during this research (adopted and unadopted), using a Markdown table with exact columns: `| URL | 来源类型 | 抓取日期 | 是否采纳 | 对应报告章节/结论 |`, topped with the cold-archive notice below.
- `./sources/snapshots/`: Verbatim plain-text / Markdown (`.txt` / `.md`) snapshots of volatile or frequently-revised key text sources accessed during research (e.g., `llms.txt`, hiring JDs, pricing/privacy terms, core interview transcripts).
- **Cold-Archive Consumption Boundary (Mandatory)**: **`./sources/` 仅作追溯与防 404 冷归档，下游消费方默认禁止全量读取。** Downstream consumers (e.g., video scripting, summarization, or follow-up agents) must read the teardown report only—never bulk-read `./sources/`—and may open a single targeted file only when explicitly auditing a specific disputed claim.

### Step 4: Final Quality Gate

Verify before sending:
- Every inferred metric cites its public clue on an isolated blockquote line; pSEO checks verify `site:` indexation & AIO risk; `Module 5` filters out freeloader noise and quotes **at least 2 verbatim high-signal complaints**;
- Financial math deducts **Refund Rate**, platform/MoR fees, **Affiliate or UGC Army CAC**, separates **one-time trial burn (CAC)** from **recurring Freemium burn (COGS)**, checks **Payback + Payout Float** and **`$5k/$10k` founder opportunity cost**, and diagnoses **Natural Frequency × Monetization Fit** + **Web2App/VAMP compliance**;
- Where `TrustMRR` / `Acquire.com` / `Flippa` data or an annual hard paywall exists, `Module 3` checks the **30d Cash vs. Verified MRR scissors gap**, **Build-to-Flip exit math**, and Apple's immediate `$1M` (`15%→30%`) cliff;
- `Module 6` avoids both naive Reddit spam AND tiny-sample (`$60`/button-click-only) fake-door false positives;
- `Module 7` preserves verbatim **Direct English Receipts** with sources, keeps default output free of video-recording jargon unless video/script sharing is requested, and enforces **zero private internal component IDs**;
- Cold archive `./sources/` is populated (`osint_raw.json` when probe ran, `SOURCES.md` full URL table with cold-archive notice, and `snapshots/` for accessed volatile text sources) without altering existing report format or dumping raw payloads into report prose.
