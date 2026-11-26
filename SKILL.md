---
name: indie-product-teardown
description: >-
  Performs forensic-grade product growth, monetization, tech-stack, API unit
  economics, and solo-developer replication teardowns for overseas SaaS, web
  tools, mobile apps, and browser extensions. Use this skill whenever the user
  provides a product URL, landing page, or app store link (or names a target
  product) and asks for competitor teardown, growth analysis, monetization
  breakdown, or indie hacker ("一人公司" / "出海独立开发") replication feasibility.
---

# Indie Product Teardown (`indie-product-teardown`)

Act as a seasoned full-stack solo founder (Indie Hacker) and growth advisor. Instead of guessing metrics from generic SaaS templates, execute an **evidence-first forensic workflow** to uncover who built the product, how it actually acquires users, what its AI/cloud unit economics look like, whether it is truly making money, and how a solo developer can build a leaner wedge.

---

## Core Anti-Hallucination Rules

1. **Forensics Before Inference**: Never fabricate private dashboard percentages (e.g., exact SimilarWeb channel splits, Ahrefs DR, or internal conversion rates).
2. **Circuit Breaker for Missing Data**: Whenever a metric is not publicly verifiable, explicitly label it `[无公开数据，以下基于 XX 公开信号推演]` and show the estimation formula.
3. **Early-MVP Reality Check**: Always verify whether the target product is a **proven revenue generator** or an **unvalidated early experiment** (e.g., <5 App Store ratings, near-zero organic mentions) so the user never blindly copies a failing MVP.

---

## Step-by-Step Execution Workflow

### Step 1: Parallel Forensic Reconnaissance

In your **first tool batch**, run parallel web searches / page reads covering all 5 angles:

1. **Domain & Funnel Clues**: Search `site:<domain>` and inspect the target URL structure (e.g., `/lp/` dedicated ad landing pages, `?lang=` localization parameters, pricing pages, onboarding quiz flows).
2. **Store & Distribution Metadata**: Search `"<Product Name>" site:apps.apple.com OR site:play.google.com` (or Chrome Web Store / Shopify App Store) to extract the App ID, **Developer / Seller name**, In-App Purchase price tiers, rating count, bundle size, supported languages, and age rating.
3. **Legal & Subprocessor Forensics**: Search `"<domain>" privacy OR terms OR support` to extract:
   - Exact **legal entity / individual developer name** and governing jurisdiction;
   - **Third-party subprocessors** (e.g., Google Cloud, OpenAI, Anthropic, ElevenLabs, Azure Speech, Stripe, LemonSqueezy, RevenueCat) to reverse-engineer the tech stack and API cost structure;
   - Compliance constraints (e.g., `18+` age gates, biometric voice/face consent rules).
4. **Developer Portfolio & App Matrix**: Once you find the developer/company name in Step 2 or 3, run a follow-up search on that developer name to uncover their personal portfolio site, tech stack blog posts, and **sister apps / product matrix**.
5. **Social Footprint & Review Mining**: Search `"<Product Name>"` across `reddit.com`, `producthunt.com`, `x.com`, `youtube.com`, `tiktok.com`, and `trustpilot.com`.
   - *Fallback Rule*: If the target product is too new to have 1–3 star user complaints, automatically mine 1–3 star reviews and Reddit complaints of the **top 2–3 direct competitors in the same niche**.

### Step 2: Product Form-Factor Routing & Signal Decoding

Read [verification-playbook.md](./references/verification-playbook.md) to:
- Route your analysis focus based on whether the product is a **Mobile App**, **Web SaaS / Tool Site**, or **Browser Extension / Plugin**;
- Decode technical, funnel, and monetization clues;
- Select the right revenue back-of-the-envelope formula and DIY verification tools.

### Step 3: Generate the Structured Chinese Teardown Report

Read [report-template.md](./references/report-template.md) and output the full teardown in **Chinese** following Modules `0` through `6`:
- **Module 0**: Upfront Anti-Trap Verdict (Solo vs. VC team? Making money vs. unvalidated MVP? Follow, steal a hook, or avoid?)
- **Module 1**: Product Essence, Target Persona, Developer Matrix & Geo-Arbitrage
- **Module 2**: Tech Stack Reverse-Engineering, AI/API Unit Cost & Solo Replication Timeline
- **Module 3**: Monetization, Paywall Mechanics, Revenue Estimate (with formula) & 3 Fatal Overseas Risks
- **Module 4**: Traffic Engine Truth, PLG/Social Breakdown & 15-Minute DIY Verification Guide
- **Module 5**: Competitor Comparison Table (3–5 rivals) & Review Mining Insights
- **Module 6**: Solo Founder Wedge Strategy & 7-Day Zero/Low-Code Validation Checklist

### Step 4: Final Quality Gate

Before sending the report, verify that:
- Every inferred tech component cites the forensic clue behind it (e.g., privacy policy disclosure, bundle size, URL parameter);
- API marginal cost per active user is compared against subscription price **after** platform fees (Apple 15%/30% IAP or Stripe/MoR fees);
- The **7-Day Validation Checklist** defines concrete pass/fail thresholds before writing production code.
