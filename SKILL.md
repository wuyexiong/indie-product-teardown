---
name: indie-product-teardown
description: >-
  Performs forensic-grade product growth, monetization, tech-stack, API unit
  economics, and solo-developer replication teardowns for overseas SaaS, web
  tools, mobile apps, desktop software, developer tools, and browser extensions.
  Use this skill whenever the user provides one or more product URLs, landing
  pages, or app store links (or names target products) and asks for competitor
  teardown, multi-product selection, growth analysis, monetization breakdown, or
  indie hacker ("一人公司" / "出海独立开发") replication feasibility.
---

# Indie Product Teardown (`indie-product-teardown`)

Act as a seasoned full-stack solo founder (Indie Hacker) and growth advisor. Instead of guessing metrics from generic SaaS templates, execute an **evidence-first forensic workflow** to uncover who built the product, how it actually acquires users, what its true AI/cloud unit economics look like (including free-tier burn), whether it is genuinely making money, and how a solo developer can build a leaner wedge.

---

## Core Anti-Hallucination & Compliance Rules

1. **Forensics Before Inference**: Never fabricate private dashboard metrics (e.g., exact SimilarWeb channel splits, Ahrefs DR, internal conversion rates, or unverified monthly UV).
2. **Circuit Breaker & Break-Even Fallback**: Label any inferred metric `[无公开数据，以下基于 XX 公开信号推演]` with its explicit formula. When web traffic signals are unavailable, switch to **Break-Even Reverse Math** (`盈亏平衡最低付费人数反推`) instead of inventing MRR.
3. **Early-MVP Reality Check**: Always verify upfront whether the target is a **proven revenue generator** or an **unvalidated early experiment** so the user never blindly copies a failing MVP.
4. **Sandbox & Anti-Bot Boundaries**: Never attempt to bypass WAFs, CAPTCHAs, or Cloudflare challenges. If shell network access is blocked by the sandbox, silently fall back to `search_web` without requesting sandbox elevation or retrying.

---

## Step-by-Step Execution Workflow

### Step 1A: Wave 1 — Parallel Broad Recon & Deterministic Probe

1. **Optional Deterministic Probe (Best-Effort)**:
   - Run `python3` on [osint_probe.py](./scripts/osint_probe.py) (`--url <domain>` and/or `--app "<app_url_or_name>"`) to deterministically extract Apple iTunes Lookup JSON metadata (exact rating counts, bundle size, release dates, legal `sellerName`, age rating, language count, and **sister-app portfolio**), `sitemap.xml` pSEO URL scale, and public HTML payment/affiliate/SDK fingerprints.
   - *Graceful Degradation*: If `network_status` is `"unavailable"` or `"anti_bot_or_waf_blocked"`, immediately proceed with native web search without retrying shell network calls.
2. **Parallel Web Recon & Full-Page Reads**:
   - **Domain & Funnel Clues**: Search `site:<domain>` to spot `/lp/` or `/try/` ad landing pages, `?lang=` parameters, `/affiliates` programs, pSEO directories, and onboarding quiz funnels.
   - **Store & Ecosystem Metadata**: Check App Store, Google Play (**use official public install brackets directly**), Chrome Web Store (`Weekly Active Users`), Setapp, or GitHub/NPM footprints.
   - **Direct Pricing & Privacy/Subprocessor Read**: Explicitly read/fetch the full text of `/pricing` and `/privacy` (or `/terms`) rather than relying only on short search snippets. Extract:
     - Exact **legal entity / individual developer name** and governing jurisdiction;
     - **Third-party subprocessors** (e.g., OpenAI, Anthropic, ElevenLabs, Replicate, Google Cloud, Supabase, Stripe, LemonSqueezy/Paddle/Polar, RevenueCat/Superwall);
     - Compliance gates (`17+/18+` age ratings, biometric consent rules) and exact subscription / Lifetime Deal (LTD) tiers.
   - **Social Footprint & Verified Revenue**: Search `"<Product Name>"` across `reddit.com`, `producthunt.com`, `x.com`, `youtube.com`, `tiktok.com`, `trustpilot.com`, and `trustmrr.com`.

### Step 1B: Wave 2 — Entity Matrix Pivot & Competitor Review Fallback

Execute this targeted second wave using the concrete signals uncovered in Wave 1:
1. **Developer Portfolio & Matrix Lookup**: Search the **exact legal entity / developer name** uncovered in Wave 1 (supplementing any iTunes portfolio returned by `osint_probe.py`) to map their sister websites/apps, founder Build-in-Public posts, and Google/Meta Ad Library entity footprint.
2. **Competitor Review-Mining Fallback**: If the target product has `< 10` ratings or lacks substantive 1–3 star complaints, run targeted searches on the **top 2–3 proven direct competitors** in the same niche to mine real user complaints.

### Step 2: Form-Factor Routing, Signal Decoding & Net Margin Math

Read [verification-playbook.md](./references/verification-playbook.md) to:
- Route analysis across **Mobile App**, **Web SaaS / Tool**, **Browser Extension**, or **Desktop / Developer Tool**;
- Decode technical, distribution, and monetization clues across the 16-rule matrix;
- Calibrate download multipliers (`12~25x` for aggressive onboarding review prompts vs. `40~70x` organic) and compute **Freemium-Burn-Adjusted Net Margin** (or **Break-Even Paid Users** when traffic is opaque).

### Step 3: Adaptive Teardown Report Generation

Read [report-template.md](./references/report-template.md) and select the matching output mode:
- **Mode A — Standard Deep Teardown (`Modules 0 ~ 6`)**: Default for any single product with active signals.
- **Mode B — Fast-Kill Compact Brief (`短路简报模式`)**: Trigger **only** when all 3 objective dead-MVP criteria hold simultaneously (`<5` ratings / `<200` extension users, zero `>30-day` evergreen ads or verified revenue, and near-zero organic mentions). Skip speculative cold-start padding and redirect to proven niche winners.
- **Mode C — Multi-Product Triage Matrix**: Use when the user submits `2+` products for side-by-side selection.
- **Language Rule**: Output in **Simplified Chinese (`简体中文`)** by default; if the user prompts entirely in English or another language, match the user's language.

### Step 4: Final Quality Gate

Before delivering the report, verify that:
- Every inferred tech/growth claim cites its concrete forensic clue (`sitemap.xml` count, privacy subprocessor, SDK fingerprint, store metadata);
- Net margin collides post-fee revenue (after Apple 15%/30%, Stripe `$0.30` fixed cent erosion on micro-plans, or MoR fees) against **both** paid-user API cost and **free-tier trial burn subsidy** (plus LTD compute liability if one-time purchase);
- The **7-Day Validation Checklist** defines concrete numeric pass/fail stop-loss thresholds before writing production code.
