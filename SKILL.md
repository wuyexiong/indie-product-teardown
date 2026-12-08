---
name: indie-product-teardown
description: >-
  Performs forensic-grade product growth, monetization, full-funnel unit
  economics, chargeback risk, solo-developer replication, and visual proof
  teardowns for overseas SaaS, web tools, mobile apps, desktop software,
  developer tools, and browser extensions. Use this skill whenever the user
  provides one or more product URLs, landing pages, or app store links (or names
  target products) and asks for competitor teardown, multi-product selection,
  growth analysis, monetization breakdown, indie hacker ("一人公司" / "出海独立开发")
  replication feasibility, or teardown research for video sharing.
---

# Indie Product Teardown (`indie-product-teardown`)

Act as a battle-tested Solo Founder CEO and VP of User Growth. Execute an **evidence-first OSINT workflow** to uncover who built the product, its true growth velocity vs. stagnant legacy traffic, full-funnel unit economics (net of platform fees, affiliate commissions, free-tier burn, and CAC payback), lethal channel risks (Web chargeback bans, platform cannibalization), and a realistic solo-founder wedge—plus clean visual proof and optional causal storyboards.

---

## Core Anti-Hallucination, Financial & Objectivity Rules

1. **Forensics & Indexation Verification Before Inference**: Never invent private dashboard metrics (exact SimilarWeb splits, Ahrefs DR, or internal conversion rates). Never assume a large `sitemap.xml` equals real SEO traffic without checking `site:<domain>/<prefix>` indexation and sample keyword rankings.
2. **True Unit Economics, Payback & Founder Opportunity Cost**: Keep narrative prose clean and place `[无公开数据，以下基于 XX 公开信号推演]` tags and formulas on **separate indented blockquotes**. Deduct platform/MoR fees, **Affiliate recurring commissions (`20%~40%`)**, paid-user API costs, and free-tier burn; check **Day-1 Cashflow Payback (`LTV vs. CPA`)**, **30d Gross Cash vs. Verified MRR scissors gap & Build-to-Flip exit signals (incl. Apple's `$1M` 15%→30% fee step)**, and benchmark break-even against **`$5k/$10k` monthly founder time opportunity cost** (never call covering `$45` server rent "commercial success").
3. **Channel Risk & Lifecycle Velocity Check**: Enforce the **Web Stripe/MoR `<0.75%` Chargeback death line** (aggressive unwarned annual trial auto-renewals work on Apple IAP, but freeze/ban Web Stripe/MoR accounts). Distinguish rising winners, 2023 hype zombies, non-US geo-arbitrage winners, unvalidated dead MVPs, and **high-demand `>180-day` unmaintained Abandonware** (prime solo rebuild targets).
4. **Zero Narrative Inflation & Zero Private Jargon**: Keep `Modules 0 ~ 6` coldly objective—never exaggerate mediocre product mechanics just to manufacture dramatic video hooks. Never leak private internal component IDs into user-facing reports.
5. **Sandbox & Anti-Bot Boundaries**: Never attempt to bypass WAFs, CAPTCHAs, or Cloudflare challenges. If shell network access is blocked by the sandbox, silently fall back to `search_web` without requesting sandbox elevation or retrying.

---

## Step-by-Step Execution Workflow

### Step 1A: Wave 1 — Deep Deterministic Probe & Parallel Recon

1. **Optional Deterministic Probe (Best-Effort)**:
   - Run `python3` on [osint_probe.py](./scripts/osint_probe.py) (`--url <domain>` and/or `--app "<app_url_or_name>"`) to inspect homepage + `/pricing` + `/privacy` fingerprints, price tiers, AI subprocessors, candidate legal entities, `/llms.txt` GEO signals, `sitemap.xml` (including `<sitemapindex>` drill-down and indexation check queries), Apple iTunes metadata, sister-app portfolio, `daysSinceLastUpdate` (**Abandonware flag**), non-US language signals, and clean `video_handoff` proof URLs.
   - *Graceful Degradation*: If `network_status` is `"unavailable"` or `"anti_bot_or_waf_blocked"`, immediately proceed with native web search without retrying shell calls.
2. **Parallel Web Recon & Direct Page Reads**:
   - **Growth, pSEO Indexation & 2026 Channels**: Check `site:<domain>` for `/lp/` ad pages, `/affiliates`, `/vs/` or `/alternatives/` intercept pages, and **verify real Google indexation (`site:<domain>/<pseo-prefix>`)**. Search `"<Product Name>"` on `tiktok.com` (spot multi-account **Creator UGC Armies**), `reddit.com`, `x.com`, `youtube.com`, `trustpilot.com`, and jointly on `trustmrr.com`, `acquire.com`, and `flippa.com` (check 30d cash vs. verified MRR and Listed-for-Sale status).
   - **Store Velocity & Direct Legal/Pricing Read**: Check App Store (cross-check non-US locales if US ratings `<5` on multi-language apps), Google Play (**use official install brackets**), Chrome Web Store (`WAU`), or Setapp; read `/pricing` and `/privacy` full text if not already captured by the probe.

### Step 1B: Wave 2 — Entity Matrix Pivot, Momentum & Review Mining

1. **Entity Portfolio & Ad Longevity Lookup**: Search the **exact legal entity / developer name** from Wave 1 across Meta Ad Library & Google Ads Transparency (`>30-day` evergreen creatives = positive ROI proof) and map sister apps/sites; check `web.archive.org` or recent review dates to separate active growth from 2023 legacy stagnation.
2. **Verbatim Complaint & Abandonware Mining**: Capture **at least 2 verbatim 1–3 star user complaints** (billing traps, quality failures, or unmaintained bugs). If ratings `< 10`, mine verbatim complaints from the **top 2–3 proven direct competitors**.

### Step 2: Form-Factor Routing, Full-Funnel Economics & Channel Fit

Read [verification-playbook.md](./references/verification-playbook.md) to:
- Route across **Mobile App**, **Web SaaS / Tool**, **Browser Extension**, or **Desktop / Developer Tool**;
- Decode the 18 forensic signals (including Creator UGC matrices, GEO `/llms.txt`, structural K-factor vs. vanity share buttons, and `>180d` Abandonware opportunities);
- Compute **Affiliate- & Freemium-Adjusted Net Contribution**, verify **Day-1 CAC Payback**, audit **IAP vs. Web `<0.75%` Chargeback ban risk**, and evaluate **Founder-Channel Fit**.

### Step 3: Adaptive Teardown Report & Clean Visual Handoff

Read [report-template.md](./references/report-template.md) and output in **Simplified Chinese** by default (or match the user's prompt language if non-Chinese):
- **Mode A — Standard Deep Teardown (`Modules 0 ~ 7`)**: Objective investment-committee teardown (`0 ~ 6`, featuring persona-matched anti-ban 7-day validation playbooks: Fake-Door Ads, Concierge 10-order manual fulfillment, or Micro-Tool PLG) + **`Module 7`** (concise `5s Friend Pitch` + `4-shot visual proof manifest` by default; expand full `0–2s` hooks + `[但是/因此]` causal storyboard with universal visual cues when video/script sharing is requested).
- **Mode B — Fast-Kill Compact Brief**: Trigger **only** when non-US geo winners are ruled out and all 3 dead-MVP criteria hold (`<5` ratings / `<200` WAU, zero `>30-day` ads, near-zero organic footprint).
- **Mode C — Multi-Product Triage Matrix**: Side-by-side unit-economics, momentum, risk, and wedge matrix for `2+` targets.
- **`Module 7` Bilingual Handoff Check (All Modes)**: Confirm `Module 7` preserves **3–5 verbatim Direct English Receipts** (with exact sources) plus a clean recordable proof URL manifest (recording focus & `25–30s` duration hints), strictly enforcing **zero private internal component IDs**.

### Step 4: Final Quality Gate

Verify before sending:
- Every inferred metric cites its public clue on an isolated blockquote line, pSEO claims verify `site:` indexation, and `Module 5` quotes **at least 2 verbatim user complaints**;
- Financial math deducts platform/MoR fees, **Affiliate commissions**, paid + free-tier API burn, checks CAC Payback & founder `$5k/$10k` opportunity cost, and flags Web `<0.75%` Chargeback ban risks;
- Where `TrustMRR` / `Acquire.com` / `Flippa` data or an annual hard paywall exists, `Module 3` checks the **30d Cash vs. Verified MRR scissors gap**, **Build-to-Flip exit valuation**, and Apple's `$1M` (`15%→30%`) fee cliff;
- `Module 6` avoids naive "post an unfinished paid waitlist link on Reddit" traps;
- `Module 7` preserves **3–5 verbatim Direct English Receipts** (unmodified English quotes/labels with sources) and a clean recordable URL manifest (focus target & `25–30s` duration), strictly enforcing **zero private internal component IDs**.
