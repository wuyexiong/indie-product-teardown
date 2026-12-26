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

Act as a battle-tested Solo Founder CEO and VP of User Growth. Execute an **evidence-first OSINT & asset-mining workflow** to uncover who built the product (true solo founder vs. disguised paid-UA team), historical pivots, **compounding loops vs. linear launch spikes**, **retention physics (natural frequency × switching cost)**, true **full-funnel unit economics** (net of refunds, platform/MoR fees, affiliate/UGC CAC, one-time vs. recurring free-tier burn, payback, and payout float), channel/compliance risks, and a realistic solo-founder wedge—plus rich verifiable receipts, contrast pairs, timelines, and visual assets.

---

## Core Anti-Hallucination, Financial & Objectivity Rules

1. **Forensics, Indexation & Zero-Click Verification**: Never invent private dashboard metrics (exact SimilarWeb splits, Ahrefs DR, or internal conversion rates). Never equate a large `sitemap.xml` with real SEO traffic without checking `site:<domain>/<prefix>` indexation, sample keyword rankings, and **Google AI Overviews (AIO) zero-click cannibalization**.
2. **True Full-Funnel Unit Economics, Refunds, Float & Opportunity Cost**: Keep narrative prose clean and place `[无公开数据，以下基于 XX 公开信号推演]` tags and formulas on **separate indented blockquotes**. Deduct **Refund Rate (`8%~18%` aggressive IAP / `3%~8%` Web)**, platform/MoR fees (noting Stripe retains processing fees on refunds), **Affiliate recurring commissions (`20%~40%`)** or **Creator UGC Army retainer+CPM CAC**, and paid API costs. Strictly separate **one-time free-trial burn (belongs in Effective CAC / Month-1 payback)** from **monthly-resetting Freemium subsidy (belongs in monthly COGS)**. Verify **Day-1/Month-1 Cashflow Payback (`LTV vs. CPA`)**, **Working-Capital Payout Float** (Apple `33~45d` lag vs. Meta `T+1~7d` billing), **30d Gross Cash vs. Verified MRR scissors gap & Build-to-Flip exit math** (including **Apple's `$1M` immediate remainder-of-year + next-year `15%→30%` cliff** vs. Google Play's recurring marginal first-`$1M` `15%` tier), and benchmark break-even against **`$5k/$10k` monthly founder time opportunity cost** (never call covering `$45` server rent "commercial success").
3. **Retention Physics, Web2App Hygiene & Lifecycle Velocity**: Diagnose **Natural Usage Frequency × Monetization Fit** (episodic jobs need Credits/Passes/Weekly high-ARPU, not forced monthly subscriptions) and **Stateful Switching Cost vs. Stateless Utility**. Treat **Web2App (`Meta/TikTok -> Web Quiz -> Stripe/MoR -> App`)** with nuance: it is a major 2025–2026 meta for ATT/SKAN CAPI attribution, fee savings, and fast cash float—**only** when paired with compliant **Intro Offers (`$1/$6.99`), transparent billing timelines, 1-click cancel, and RDR/Ethoca alerts** keeping **Visa VAMP** combined fraud+dispute ratio `<0.4%` (deceptive hidden annual auto-renewals on Web still freeze/ban accounts above `0.75%~0.9%`). Distinguish compounding winners, launch-spike decays, 2023 zombies, non-US geo-arbitrage winners, dead MVPs, and **`>180-day` Abandonware**.
4. **Zero Narrative Inflation, Anti-Confirmation-Bias & Zero Private Jargon**: Keep `Modules 0 ~ 6` coldly objective and actively query **disconfirming evidence**. Keep default `Module 7` free of video-recording jargon (delivering 1-line insight, contrast pairs & milestone timeline, proof + official visual asset links, and bilateral verbatim English receipts); expand `25–30s` recording specs, `0–2s` hooks, TTS hints, and `[但是/因此]` storyboards **only when video/script sharing is requested**. Never leak private internal component IDs.
5. **Sandbox & Anti-Bot Boundaries**: Never attempt to bypass WAFs, CAPTCHAs, or Cloudflare challenges. If shell network access is blocked by the sandbox, silently fall back to `search_web` without requesting elevation or retrying.

---

## Step-by-Step Execution Workflow

### Step 1A: Wave 1 — Deep Deterministic Probe & Parallel Recon

1. **Optional Deterministic Probe & Zero-Network Archive Slice (Best-Effort)**:
   - Run `python3` on [osint_probe.py](./scripts/osint_probe.py) (`--url <domain>`, `--app`, `--play`, `--wp`, `--npm`, `--github`, `--chrome`, `--shopify`, optional `--save-raw <path>` defaulting to `./sources/osint_raw.json` with multi-target anti-overwrite backup) to capture homepage + `/pricing` (multi-currency + fallback) + `/privacy` + `/terms` + `/refund-policy` + `/affiliates` + `/changelog`, `/.well-known/*` & `/app-ads.txt`, CSP/`hreflang`/SPA-shell flags, RDAP domain age, DNS TXT stack, `crt.sh` hidden funnel subdomains (`quiz.`/`funnel.`/`pay.`), Wayback CDX history, `/llms.txt`, multi-child `<sitemapindex>`, Apple iTunes + **HTML IAP price tiers** + multi-sort reviews + broad non-US sampling, Google Play/WordPress/npm/GitHub/Chrome/Shopify metrics, and official visual asset URLs (icons/screenshots/`og:image`/demos).
   - Run `python3` on [osint_probe.py](./scripts/osint_probe.py) `--inspect-archive ./sources/osint_raw.json --section all` to pull pre-denoised bilateral reviews, verbatim billing/refund clauses, and official media URLs without bulk-reading raw JSON. If `network_status` is `"unavailable"` or `"anti_bot_or_waf_blocked"`, immediately proceed with `search_web`.
2. **Parallel Web Recon, Founder/Hiring Forensics & Funnel Walkthrough**:
   - **Channels, pSEO/AIO & B2B/Dev Communities**: Check `site:<domain>` (`/lp/`, `/affiliates`, `/vs/`, `/alternatives/`) and `site:<domain>/<pseo-prefix>` indexation + SERP rank + Google AIO risk. Search `"<Product Name>"` across `tiktok.com` (UGC Armies + sample video URLs), `reddit.com`, `x.com`, `youtube.com` (sponsorships & walkthroughs), `trustpilot.com`, **Hacker News (`hn.algolia.com`), G2/Capterra, Product Hunt comments, GitHub Issues**, and `trustmrr.com` / `acquire.com` / `flippa.com`.
   - **Founder Interviews, Hiring JDs & Product Funnel**: Search **founder/maker names** across X, LinkedIn, PH Maker history, and **Indie Hackers / Starter Story / podcast / YouTube interviews** (mine cold-start & pivot confessions); check `/careers`, LinkedIn/Wellfound **hiring JDs**, and Crunchbase/YC/OpenCorporates (expose disguised paid-UA studios); inspect actual **Onboarding/Quiz steps, Paywall framing, and Cancel Flow** (directly or via public walkthroughs / Mobbin).

### Step 1B: Wave 2 — Entity Pivot, Ad Creative Specimens, Bilateral VoC & Disconfirming Check

1. **Entity Matrix, Ad Creative Specimens & Historical Pivots**: Search exact legal entity / developer across Meta Ad Library & Google Ads Transparency (`>30d` evergreen OR `≥15` active iterating creatives) **and extract concrete winning ad creative specimens (Ad Library/TikTok URL + 0–3s visual/copy hook + landing bridge)**; compare **Wayback historical `/pricing` & homepage positioning pivots**.
2. **Bilateral Denoised VoC & Disconfirming Evidence**: Capture **at least 2 denoised verbatim 1–3 star complaints** (discarding freeloader noise, separating billing friction vs. high-WTP core job failures + sub-segment TAM check) **AND at least 1 verbatim 4–5 star switching/WTP quote** (*why users pay or switched from a rival*) or founder confession. Run an explicit **disconfirming search** (`scam/refund/broken` when bullish; `worth it/switched from` when bearish) and check native platform roadmap threats.

### Step 2: Form-Factor Routing, Retention Physics & Full-Funnel Economics

Read [verification-playbook.md](./references/verification-playbook.md) to route across the 4 product forms, decode the forensic growth/infra/hiring/pivot/compliance signals, and compute **Age-Adjusted Store Scale**, **Refund- & Channel-Adjusted Net Contribution** (one-time trial CAC vs. monthly Freemium COGS), **Payback + Payout Float**, **Cash-to-MRR / Build-to-Flip math**, and **Founder-Channel Fit**.

### Step 3: Adaptive Teardown Report & Decoupled Handoff

Read [report-template.md](./references/report-template.md) and output in **Simplified Chinese** by default (or match non-Chinese prompt language):
- **Mode A — Standard Deep Teardown (`Modules 0 ~ 7`)**: Objective teardown (`0 ~ 6`, incl. founder/hiring/pivot forensics, ad creative specimens, bilateral VoC, channel-matched 7-day validation) + **`Module 7`** (default: `5s Executive Insight`, `Contrast Pairs & Milestone Timeline`, `4–6 public proof & official visual links`, and `3–4 bilateral Direct English Receipts` with zero video jargon; expand full Creator Video Pack only when video/script sharing is requested).
- **Mode B — Fast-Kill Compact Brief**: Trigger **only** when non-US geo winners are ruled out and all 3 dead-MVP criteria hold (`<5` ratings / `<200` WAU, zero `>30-day` evergreen ads AND `<5` active iterating creatives, near-zero organic footprint).
- **Mode C — Multi-Product Triage Matrix**: Side-by-side retention/loop, unit-economics, risk, and wedge matrix for `2+` targets.

### Deliverables & Raw Source Cold Archive (`./sources/`)

Alongside the teardown report (keeping Mode A / B / C report structure unchanged), maintain a low-token cold archive in `./sources/`:
- `./sources/osint_raw.json`: Auto-written by [osint_probe.py](./scripts/osint_probe.py) (`--save-raw`, plus `osint_raw_<slug>.json` backups on multi-target runs) holding full raw HTTP/store metadata, media URLs, and raw reviews.
- `./sources/SOURCES.md`: Complete manifest of **all URLs searched and accessed** (adopted and unadopted) using exact columns `| URL | 来源类型 | 抓取日期 | 是否采纳 | 对应报告章节/结论 |`, topped with the cold-archive notice.
- `./sources/snapshots/`: Verbatim `.txt`/`.md` snapshots of volatile text sources (`llms.txt`, `/terms` & `/refund` clauses, hiring JDs, founder interview transcripts, Wayback pricing diffs).
- `./sources/MEDIA_MANIFEST.md` (plus optional `./sources/media/` when visual capture tools run): Index of official icon/store screenshot/`og:image`/demo video URLs, winning ad creative links, and volatile visual proofs (Paywall, TrustMRR/Acquire cards, Ad Library cards), topped with the cold-archive notice.
- **Cold-Archive Consumption Boundary (Mandatory)**: **`./sources/` 仅作追溯与防 404 冷归档，下游消费方默认禁止全量读取。** Downstream consumers must read the teardown report only—never bulk-read `./sources/`—opening a single targeted file only when auditing a specific disputed claim.

### Step 4: Final Quality Gate

Verify before sending:
- Every inferred metric cites its public clue on an isolated blockquote line; pSEO verifies `site:` indexation & AIO risk; founder/hiring/Wayback-pivot & disconfirming checks ran; `Module 5` discards freeloader noise and quotes **≥2 verbatim complaints + ≥1 WTP/switching or founder receipt**;
- Financial math deducts **Refund Rate**, platform/MoR fees, **Affiliate or UGC Army CAC**, separates **one-time trial burn (CAC)** from **recurring Freemium burn (COGS)**, checks **Payback + Payout Float**, **`$5k/$10k` founder opportunity cost**, **Natural Frequency × Monetization Fit**, **Web2App/VAMP compliance**, and (where applicable) **Cash-to-MRR scissors gap + Build-to-Flip + Apple `$1M` (`15%→30%`) cliff**;
- `Module 6` uses channel-matched high-commitment validation; `Module 7` delivers **Contrast Pairs, Timeline, Proof/Visual Links, and Direct English Receipts** (zero video jargon by default; zero private component IDs); `./sources/` (`osint_raw.json`, `SOURCES.md`, `snapshots/`, `MEDIA_MANIFEST.md`) is populated cleanly.
