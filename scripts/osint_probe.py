#!/usr/bin/env python3
"""Deterministic OSINT & asset reconnaissance helper for indie-product-teardown.

Zero third-party dependencies (Python 3.8+ standard library only).
Collects publicly verifiable metadata & visual/quote assets without scraping behind auth or anti-bot gates:
  1. Deep Domain & Funnel Scan:
     - Homepage + /pricing (multi-currency + homepage fallback) + /privacy + /subprocessors
     - /terms & /refund-policy (governing law, legal entities, verbatim auto-renewal/no-refund clauses)
     - /affiliates (commission % & cookie window) + /changelog & RSS/Atom (>180d Web Abandonware check)
     - /.well-known/apple-app-site-association, /.well-known/assetlinks.json, /app-ads.txt
     - HTTP Content-Security-Policy (CSP) backend/SDK domains, hreflang locales, SPA/CSR empty-shell flag
     - Official web media assets (og:image, icons, embedded YouTube/Loom/Vimeo/MP4 demo videos)
     - /llms.txt GEO detection + robots.txt & multi-child <sitemapindex> pSEO drill-down
  2. Public Domain Infrastructure & Historical Pivot Signals (best-effort, skippable):
     - RDAP domain registration date & age, Google DoH DNS TXT stack verification,
       crt.sh Certificate Transparency funnel subdomains (quiz./funnel./pay./app.),
       Wayback Machine CDX snapshot timeline & historical /pricing pivot comparison URL.
  3. Mobile & Ecosystem Storefront Probes (auto-followed from homepage or via CLI flags):
     - Apple iTunes Lookup/Search API + sister-app matrix + broadened non-US storefront geo-sampling +
       Apple App Store HTML In-App Purchases (IAP price tiers) + multi-sort RSS reviews (mostRecent + mostHelpful) +
       official high-res icons & store screenshots.
     - Google Play Store (1.5MB cap, official install brackets, parsed daysSinceLastUpdate & Abandonware flag,
       embedded reviews, icons & screenshots).
     - WordPress.org Plugin API, npm Registry/Downloads API, GitHub Repo API,
       Chrome Web Store (WAU, ratings, trader disclosure), and Shopify App Store.
  4. Cold Archive (--save-raw, default ./sources/osint_raw.json with multi-target anti-overwrite backup)
     & Zero-Network Denoised Archive Slicer (--inspect-archive <path> --section <all|reviews|terms|media|subdomains>):
     - Keeps default terminal stdout compact (zero review body/description dumps) while giving the
       teardown agent instant denoised access to bilateral reviews (billing friction vs core job failures
       vs discarded freeloader noise + 4-5 star WTP/switching triggers), verbatim clauses, and media URLs.

Sandbox & Anti-Bot Contract:
  - If outbound network is disabled in the current agent sandbox, exits cleanly (code 0)
    with `network_status: "unavailable"` so the agent falls back to `search_web` immediately.
  - Strictly respects 401/403/429/503 and anti-bot challenges (never retries or bypasses).
"""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import gzip
import html as html_lib
import json
from pathlib import Path
import re
import shutil
import sys
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from typing import Any

USER_AGENT = "Mozilla/5.0 (compatible; IndieProductTeardownOSINT/2.0)"
MAX_BYTES = 524_288  # 512 KB cap for standard pages
LARGE_PAGE_MAX_BYTES = 1_572_864  # 1.5 MB cap for Google Play / App Store HTML / CT logs
DEFAULT_RAW_SAVE_PATH = "./sources/osint_raw.json"
COLD_ARCHIVE_NOTICE = (
    "./sources/ 仅作追溯与防 404 冷归档，下游消费方默认禁止全量读取。"
    " (Cold archive for traceability & anti-404 preservation only; "
    "downstream consumers must NOT read this file in full by default.)"
)

FINGERPRINT_PATTERNS: dict[str, dict[str, str]] = {
    "payments_and_mor": {
        "lemonsqueezy": r"lemonsqueezy\.com",
        "paddle": r"paddle\.com|paddle\.js",
        "polar_sh": r"polar\.sh",
        "creem": r"creem\.io",
        "fastspring": r"fastspring\.com|onfastspring\.com",
        "dodo_payments": r"dodopayments\.com",
        "whop": r"whop\.com",
        "gumroad": r"gumroad\.com",
        "chargebee": r"chargebee\.com|js\.chargebee\.com",
        "recurly": r"recurly\.com|js\.recurly\.com",
        "stripe_payment_link": r"buy\.stripe\.com",
        "stripe_pricing_table": r"stripe-pricing-table|js\.stripe\.com/v3/pricing-table",
        "stripe_js": r"js\.stripe\.com|checkout\.stripe\.com|api\.stripe\.com",
    },
    "paywall_and_web2app": {
        "superwall": r"superwall\.com|superwall",
        "revenuecat": r"revenuecat\.com|purchases-js",
        "adapty": r"adapty\.io",
        "web2wave": r"web2wave\.com",
        "funnelish": r"funnelish\.com",
        "primer_io": r"primer\.io|sdk\.primer\.io",
    },
    "ad_pixels_and_attribution": {
        "meta_pixel": r"\bfbq\s*\(|connect\.facebook\.net/[^\"']*fbevents\.js",
        "tiktok_pixel": r"\bttq\.|analytics\.tiktok\.com",
        "google_ads_tag": r"\bAW-\d{6,}|googleadservices\.com/pagead/conversion",
        "reddit_pixel": r"\brdt\s*\(|redditstatic\.com/ads/pixel\.js",
        "snap_pixel": r"\bsnaptr\s*\(|sc-static\.net/scevent\.min\.js",
        "mobile_mmp": r"appsflyer\.com|onelink\.me|adjust\.com|branch\.io|app\.link|singular\.net",
    },
    "affiliate_and_growth": {
        "rewardful": r"rewardful\.com|getrewardful|wdfl\.co|data-rewardful",
        "tolt": r"tolt\.io|data-tolt",
        "firstpromoter": r"firstpromoter\.com",
        "tapfiliate": r"tapfiliate\.com",
        "promotekit": r"promotekit\.com",
        "partnerstack": r"partnerstack\.com|grsm\.io",
        "trustmrr_or_openstartup": r"trustmrr\.com|acquire\.com|flippa\.com|indiepage\.co|/open(?:\"|'|/|\s)",
    },
    "retention_cro_and_lifecycle": {
        "microsoft_clarity": r"clarity\.ms/tag",
        "hotjar": r"static\.hotjar\.com",
        "customer_io": r"customer\.io|track\.customer\.io",
        "klaviyo": r"static\.klaviyo\.com|klaviyo\.com",
        "loops_so": r"loops\.so",
        "resend": r"resend\.com",
        "statsig": r"statsig\.com|statsigapi\.net",
        "launchdarkly": r"launchdarkly\.com",
    },
    "stack_and_local_ai": {
        "nextjs": r"__NEXT_DATA__|/_next/static/",
        "nuxt": r"__NUXT__|/_nuxt/",
        "astro": r"astro-island|/_astro/",
        "supabase": r"\.supabase\.co",
        "firebase": r"firebaseapp\.com|firebaseio\.com|firebase",
        "clerk_auth": r"clerk\.com|clerk\.accounts",
        "local_wasm_or_webgpu": (
            r"ffmpeg\.wasm|@xenova/transformers|@huggingface/transformers|"
            r"onnxruntime-web|@imgly/background-removal|navigator\.gpu"
        ),
    },
    "analytics_and_support": {
        "posthog": r"posthog\.com|us\.i\.posthog\.com|eu\.i\.posthog\.com",
        "plausible": r"plausible\.io",
        "umami": r"umami\.is|umami\.js",
        "mixpanel": r"mixpanel\.com",
        "amplitude": r"amplitude\.com",
        "crisp": r"crisp\.chat",
        "intercom": r"intercom\.io|intercomcdn\.com",
    },
}

SUBPROCESSOR_PATTERNS: dict[str, str] = {
    "openai": r"\bopenai\b",
    "anthropic": r"\banthropic\b",
    "google_gemini_or_vertex": r"vertex\s*ai|gemini\s*api|google\s*cloud\s*platform",
    "elevenlabs": r"\belevenlabs\b",
    "deepgram": r"\bdeepgram\b",
    "assemblyai": r"\bassemblyai\b",
    "replicate": r"\breplicate\.com\b|\breplicate,\s*inc",
    "fal_ai": r"\bfal\.ai\b",
    "together_or_groq": r"\btogether\.ai\b|\bgroq\b|\bfireworks\.ai\b",
    "heygen": r"\bheygen\b",
    "pinecone_or_vector_db": r"\bpinecone\b|\bqdrant\b|\bweaviate\b",
}

CHALLENGE_MARKERS = (
    "cf-mitigated",
    "just a moment...",
    "cf-turnstile",
    "challenges.cloudflare.com",
    "verify you are human",
    "g-recaptcha",
    "hcaptcha.com",
)

KNOWN_TTS_RESPELLINGS: dict[str, str] = {
    "ahrefs": "H refs",
    "beehiiv": "Beehive",
    "supabase": "Soopa base",
    "lemonsqueezy": "Lemon Squeezy",
    "polar_sh": "Polar dot S H",
    "posthog": "Post Hog",
    "superwall": "Super wall",
    "revenuecat": "Revenue Cat",
    "rewardful": "Reward ful",
    "web2wave": "Web to Wave",
    "klaviyo": "Klay vee oh",
    "chargebee": "Charge bee",
    "nextjs": "Next J S",
    "nuxt": "Nuxt",
    "tauri": "Tow ree",
    "deepgram": "Deep gram",
    "elevenlabs": "Eleven Labs",
}

LANG_TO_NON_US_COUNTRY: dict[str, str] = {
    "JA": "jp",
    "DE": "de",
    "ES": "es",
    "PT": "br",
    "FR": "fr",
    "KO": "kr",
    "ZH": "tw",
    "IT": "it",
}

STORE_HOST_MARKERS = (
    "apps.apple.com/",
    "itunes.apple.com/",
    "play.google.com/store/apps",
    "chromewebstore.google.com/detail",
    "chrome.google.com/webstore/detail",
    "apps.shopify.com/",
    "wordpress.org/plugins/",
    "marketplace.visualstudio.com/items",
    "figma.com/community/",
    "npmjs.com/package/",
)

GITHUB_NON_REPO_PREFIXES = (
    "orgs",
    "topics",
    "features",
    "pricing",
    "login",
    "signup",
    "sponsors",
    "about",
    "security",
    "enterprise",
    "marketplace",
    "settings",
    "notifications",
    "explore",
)

HIGH_SIGNAL_SITEMAP_HINTS = (
    "tool",
    "convert",
    "template",
    "vs",
    "alternative",
    "compare",
    "programmatic",
    "pseo",
    "feature",
    "solution",
    "use-case",
)

LOW_SIGNAL_SITEMAP_HINTS = (
    "author",
    "category",
    "tag",
    "image",
    "video",
    "news",
    "misc",
    "static",
)

HIGH_SIGNAL_SUBDOMAIN_PREFIXES = (
    "quiz",
    "funnel",
    "try",
    "lp",
    "start",
    "onboarding",
    "pay",
    "checkout",
    "billing",
    "app",
    "dashboard",
    "affiliates",
    "affiliate",
    "partners",
    "docs",
    "status",
    "api",
    "changelog",
)

TWO_PART_CCTLDS = {
    "co.uk",
    "org.uk",
    "ac.uk",
    "com.au",
    "net.au",
    "co.jp",
    "ne.jp",
    "com.br",
    "co.kr",
    "com.sg",
    "com.hk",
    "co.nz",
    "co.in",
    "com.mx",
    "com.tr",
    "co.za",
}

FREELOADER_NOISE_RE = re.compile(
    r"\b(?:why\s+isn'?t\s+(?:it|this)\s+free|should\s+be\s+100%?\s*free|should\s+be\s+free|"
    r"used\s+to\s+be\s+free|make\s+it\s+free|not\s+free\s+at\s+all|everything\s+is\s+behind\s+a\s+paywall|"
    r"greedy\s+dev|pure\s+greed|have\s+to\s+pay\s+for\s+everything)\b",
    flags=re.IGNORECASE,
)
BILLING_FRICTION_RE = re.compile(
    r"\b(?:charged|overcharged|refund|cancel(?:led|lation|ling)?|scam|auto[-\s]?renew(?:al|ed)?|"
    r"renewal\s+reminder|without\s+(?:warning|notice|reminder)|unauthorized|billing|unsubscribe|"
    r"money\s+back|hidden\s+fee|tricked\s+into|dispute|chargeback)\b",
    flags=re.IGNORECASE,
)
CORE_BUG_RE = re.compile(
    r"\b(?:crash(?:es|ed|ing)?|broken|bug(?:gy|s)?|error|fail(?:s|ed|ing)?|inaccurate|wrong|"
    r"lost\s+my|deleted|freez(?:es|ing)|stuck|doesn'?t\s+work|not\s+working|stopped\s+working|"
    r"unresponsive|support\s+never|vanished|off\s+by\s+\d+|drops\s+the)\b",
    flags=re.IGNORECASE,
)
FEATURE_GAP_RE = re.compile(
    r"\b(?:wish\s+it|missing|cannot|can'?t|useless\s+when|comparing|batch|export|import|"
    r"sync|integrat(?:e|ion)|spreadsheet|csv|notion|airtable|api|team|multi[-\s]?|limit(?:ed)?|credits?)\b",
    flags=re.IGNORECASE,
)
POSITIVE_WTP_RE = re.compile(
    r"\b(?:switched\s+from|replaced|cancelled\s+my|worth\s+every\s+penny|worth\s+the\s+(?:price|money|subscription)|"
    r"worth\s+paying|gladly\s+pay|happy\s+to\s+pay|paid\s+for|saves?\s+me\s+\d+|hours?\s+every\s+week|"
    r"way\s+better\s+than|game\s*changer|indispensable|daily\s+workflow)\b",
    flags=re.IGNORECASE,
)


class NetworkUnavailableError(Exception):
    """Raised when sandbox or local environment blocks outbound network access."""


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def slugify_target(url: str | None, app: str | None, play: str | None, extra: str | None = None) -> str:
    raw = url or app or play or extra or "target"
    cleaned = re.sub(r"^https?://", "", str(raw).strip().lower())
    cleaned = re.sub(r"^www\.", "", cleaned)
    cleaned = cleaned.split("?", 1)[0].strip("/")
    slug = re.sub(r"[^a-z0-9]+", "_", cleaned).strip("_")
    return slug[:48] or "target"


def extract_apex_domain(host: str) -> str:
    clean_host = host.split(":", 1)[0].lower().strip(".")
    if clean_host.startswith("www."):
        clean_host = clean_host[4:]
    parts = [p for p in clean_host.split(".") if p]
    if len(parts) <= 2:
        return clean_host
    tail2 = f"{parts[-2]}.{parts[-1]}"
    if tail2 in TWO_PART_CCTLDS and len(parts) >= 3:
        return f"{parts[-3]}.{tail2}"
    return tail2


def create_raw_collector(
    url: str | None = None,
    app: str | None = None,
    play: str | None = None,
    country: str = "us",
    wp: str | None = None,
    npm: str | None = None,
    github: str | None = None,
    chrome: str | None = None,
    shopify: str | None = None,
) -> dict[str, Any]:
    """Create container for complete raw OSINT capture persisted to --save-raw."""
    inputs: dict[str, Any] = {
        "url": url,
        "app": app,
        "play": play,
        "country": country,
    }
    for key, val in (("wp", wp), ("npm", npm), ("github", github), ("chrome", chrome), ("shopify", shopify)):
        if val:
            inputs[key] = val

    return {
        "schema_version": "2.0",
        "captured_at": utc_now_iso(),
        "target_slug": slugify_target(url, app, play, wp or npm or github or chrome or shopify),
        "archive_notice": COLD_ARCHIVE_NOTICE,
        "inputs": inputs,
        "network_status": "ok",
        "summary_report": {},
        "fetched_urls": [],
        "media_assets": {
            "web": {},
            "apple_app_store": {},
            "google_play": {},
            "ecosystems": {},
        },
        "raw_captures": {
            "domain": {
                "pages": {},
                "sitemaps": {},
                "well_known_and_ads": {},
                "external_intel": {},
            },
            "apple_itunes": {
                "lookup_or_search_raw": None,
                "sister_apps_matrix_raw": None,
                "non_us_storefronts_raw": {},
                "reviews_rss_raw": [],
                "web_iap_tiers": [],
            },
            "google_play": {
                "json_ld_raw": [],
                "metadata_full": None,
            },
            "ecosystems": {
                "wordpress": [],
                "npm": [],
                "github": [],
                "chrome_web_store": [],
                "shopify_app_store": [],
            },
        },
        "raw_reviews": {
            "all_reviews": [],
            "negative_reviews": [],
            "positive_wtp_reviews": [],
        },
    }


def record_fetched_url(
    raw_collector: dict[str, Any] | None,
    *,
    url: str,
    source_type: str,
    resp: dict[str, Any],
) -> None:
    if raw_collector is None:
        return
    raw_collector["fetched_urls"].append(
        {
            "url": url,
            "final_url": resp.get("final_url") or url,
            "source_type": source_type,
            "ok": bool(resp.get("ok")),
            "status": resp.get("status"),
            "anti_bot_or_waf_blocked": bool(resp.get("anti_bot_or_waf_blocked", False)),
            "fetched_at": utc_now_iso(),
            "content_length": len(resp.get("text") or "") if resp.get("ok") else 0,
            "reason": resp.get("reason"),
        }
    )


def html_to_plain_text(html: str) -> str:
    """Convert raw HTML into clean human-readable text for cold-archive storage."""
    cleaned = re.sub(
        r"<(script|style|noscript|svg)\b[^>]*>.*?</\1>",
        " ",
        html,
        flags=re.IGNORECASE | re.DOTALL,
    )
    cleaned = re.sub(r"<!--.*?-->", " ", cleaned, flags=re.DOTALL)
    cleaned = re.sub(
        r"</?(?:p|div|li|tr|br|hr|section|article|header|footer|h[1-6])\b[^>]*>",
        "\n",
        cleaned,
        flags=re.IGNORECASE,
    )
    cleaned = re.sub(r"<[^>]+>", " ", cleaned)
    cleaned = html_lib.unescape(cleaned)
    lines = [re.sub(r"[ \t\r\f\v]+", " ", ln).strip() for ln in cleaned.splitlines()]
    return "\n".join(ln for ln in lines if ln)


def classify_review_signal(rev: dict[str, Any]) -> str:
    """Classify a review into forensic signal buckets for noise filtering & VoC mining."""
    rating = rev.get("rating")
    text = f"{rev.get('title') or ''} {rev.get('content') or ''}".strip()
    if isinstance(rating, int) and rating <= 3:
        has_billing = bool(BILLING_FRICTION_RE.search(text))
        has_bug = bool(CORE_BUG_RE.search(text))
        has_gap = bool(FEATURE_GAP_RE.search(text))
        has_free_complaint = bool(FREELOADER_NOISE_RE.search(text))
        if has_free_complaint and not (has_billing or has_bug or has_gap):
            return "freeloader_paywall_noise"
        if has_billing:
            return "billing_and_refund_friction"
        if has_bug:
            return "core_job_failure_or_bug"
        if has_gap:
            return "missing_feature_or_workflow_gap"
        return "other_negative"
    if isinstance(rating, int) and rating >= 4:
        if len(text) >= 35 and POSITIVE_WTP_RE.search(text):
            return "positive_switching_or_wtp"
        return "generic_praise"
    return "unclassified"


def summarize_reviews(reviews: list[dict[str, Any]], countries: list[str]) -> dict[str, Any]:
    """Build compact review counts & signal-bucket distribution for stdout without dumping text."""
    dist: dict[str, int] = {str(star): 0 for star in range(1, 6)}
    buckets: Counter[str] = Counter()
    neg_count = 0
    for rev in reviews:
        rating = rev.get("rating")
        if isinstance(rating, int) and 1 <= rating <= 5:
            dist[str(rating)] += 1
            if rating <= 3:
                neg_count += 1
        bucket = rev.get("signal_bucket") or classify_review_signal(rev)
        buckets[str(bucket)] += 1
    return {
        "fetched_count": len(reviews),
        "negative_1_to_3_star_count": neg_count,
        "rating_distribution": dist,
        "signal_buckets": dict(buckets),
        "countries_sampled": countries,
    }


def append_raw_reviews(
    raw_collector: dict[str, Any] | None, reviews: list[dict[str, Any]]
) -> None:
    if raw_collector is None or not reviews:
        return
    bucket = raw_collector["raw_reviews"]
    existing_keys = {
        f"{r.get('source')}:{r.get('country')}:{r.get('id') or r.get('content')}"
        for r in bucket["all_reviews"]
    }
    for rev in reviews:
        if "signal_bucket" not in rev:
            rev["signal_bucket"] = classify_review_signal(rev)
        dedup_key = f"{rev.get('source')}:{rev.get('country')}:{rev.get('id') or rev.get('content')}"
        if dedup_key in existing_keys:
            continue
        existing_keys.add(dedup_key)
        bucket["all_reviews"].append(rev)
        rating = rev.get("rating")
        if isinstance(rating, int) and rating <= 3:
            bucket["negative_reviews"].append(rev)
        elif rev.get("signal_bucket") == "positive_switching_or_wtp":
            bucket.setdefault("positive_wtp_reviews", []).append(rev)


def fetch_url(url: str, timeout: float = 6.0) -> dict[str, Any]:
    """Fetch a public URL politely with adaptive size cap and anti-bot respect."""
    low_url = url.lower()
    read_cap = (
        LARGE_PAGE_MAX_BYTES
        if ("play.google.com/" in low_url or "apps.apple.com/" in low_url or "crt.sh/" in low_url)
        else MAX_BYTES
    )
    accept_hdr = (
        "application/vnd.github+json,application/json;q=0.9,*/*;q=0.8"
        if "api.github.com/" in low_url
        else "text/html,application/xhtml+xml,application/xml,application/json;q=0.9,*/*;q=0.8"
    )
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": accept_hdr,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            headers = {k.lower(): v for k, v in resp.headers.items()}
            raw = resp.read(read_cap)
            if headers.get("content-encoding", "").lower() == "gzip" or low_url.endswith(".gz"):
                try:
                    raw = gzip.decompress(raw)
                except OSError:
                    pass
            text = raw.decode("utf-8", errors="replace")
            lower_sample = text[:8192].lower()
            if headers.get("cf-mitigated") or any(m in lower_sample for m in CHALLENGE_MARKERS[1:]):
                return {
                    "ok": False,
                    "status": status,
                    "anti_bot_or_waf_blocked": True,
                    "reason": "Anti-bot or WAF challenge detected; stopped probing immediately per compliance policy.",
                }
            return {
                "ok": True,
                "status": status,
                "final_url": resp.geturl(),
                "headers": headers,
                "text": text,
            }
    except urllib.error.HTTPError as exc:
        hdrs = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        is_waf = exc.code in (401, 403, 429, 503) or "cf-mitigated" in hdrs
        return {
            "ok": False,
            "status": exc.code,
            "anti_bot_or_waf_blocked": is_waf,
            "reason": f"HTTP {exc.code}: {exc.reason}",
        }
    except urllib.error.URLError as exc:
        reason_str = str(exc.reason)
        offline_clues = (
            "Operation not permitted",
            "Errno 1",
            "Network is unreachable",
            "nodename nor servname",
            "Temporary failure in name resolution",
            "Name or service not known",
        )
        if any(clue.lower() in reason_str.lower() for clue in offline_clues):
            raise NetworkUnavailableError(reason_str) from exc
        return {"ok": False, "status": None, "anti_bot_or_waf_blocked": False, "reason": reason_str}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "status": None, "anti_bot_or_waf_blocked": False, "reason": str(exc)}


def normalize_url(raw_url: str) -> str:
    cleaned = raw_url.strip()
    if not cleaned.startswith(("http://", "https://")):
        cleaned = "https://" + cleaned
    return cleaned


def extract_hosting_clues(headers: dict[str, str]) -> list[str]:
    clues: list[str] = []
    if "x-vercel-id" in headers or "vercel" in headers.get("server", "").lower():
        clues.append("vercel")
    if "cf-ray" in headers or "cloudflare" in headers.get("server", "").lower():
        clues.append("cloudflare")
    if "x-nf-request-id" in headers or "netlify" in headers.get("server", "").lower():
        clues.append("netlify")
    if "fly-request-id" in headers:
        clues.append("fly_io")
    if "x-github-request-id" in headers:
        clues.append("github_pages")
    return clues


def extract_csp_forensics(headers: dict[str, str]) -> dict[str, Any]:
    """Extract backend/SDK hosts and fingerprint hits from Content-Security-Policy headers."""
    csp_raw = " ".join(
        val
        for key, val in headers.items()
        if key.lower() in ("content-security-policy", "content-security-policy-report-only") and val
    )
    if not csp_raw:
        return {"present": False, "external_domains": [], "fingerprints": {}}

    domains: list[str] = []
    noise_domains = {"w3.org", "localhost", "127.0.0.1", "schemas.xmlsoap.org"}
    for match in re.finditer(r"(?:https?://|\*\.)([a-z0-9.-]+\.[a-z]{2,})", csp_raw, flags=re.IGNORECASE):
        dom = match.group(1).lower().lstrip(".")
        if dom not in noise_domains and dom not in domains:
            domains.append(dom)
        if len(domains) >= 30:
            break

    detected: dict[str, list[str]] = {}
    for category, rules in FINGERPRINT_PATTERNS.items():
        hits = [name for name, pat in rules.items() if re.search(pat, csp_raw, flags=re.IGNORECASE)]
        if hits:
            detected[category] = hits

    return {
        "present": True,
        "external_domains": domains,
        "fingerprints": detected,
    }


def extract_web_media_assets(html: str, base_url: str) -> dict[str, Any]:
    """Extract official public visual & demo video assets from webpage HTML."""
    def find_meta_image(prop_pattern: str) -> str | None:
        m = re.search(
            rf'<meta[^>]+(?:property|name)=["\']{prop_pattern}["\'][^>]+content=["\']([^"\']+)["\']',
            html,
            flags=re.IGNORECASE,
        )
        if not m:
            m = re.search(
                rf'<meta[^>]+content=["\']([^"\']+)["\'][^>]+(?:property|name)=["\']{prop_pattern}["\']',
                html,
                flags=re.IGNORECASE,
            )
        return urllib.parse.urljoin(base_url, m.group(1).strip()) if m and m.group(1).strip() else None

    og_image = find_meta_image(r"og:image(?::secure_url)?")
    twitter_image = find_meta_image(r"twitter:image(?::src)?")

    icon_url: str | None = None
    icon_match = re.search(
        r'<link[^>]+rel=["\'](?:apple-touch-icon|shortcut icon|icon)["\'][^>]+href=["\']([^"\']+)["\']',
        html,
        flags=re.IGNORECASE,
    )
    if icon_match and icon_match.group(1).strip():
        icon_url = urllib.parse.urljoin(base_url, icon_match.group(1).strip())

    demo_videos: list[str] = []
    video_patterns = (
        r'https?://(?:www\.)?(?:youtube\.com/embed/[A-Za-z0-9_-]{6,}|youtu\.be/[A-Za-z0-9_-]{6,})',
        r'https?://(?:www\.)?loom\.com/(?:share|embed)/[a-f0-9]{16,}',
        r'https?://(?:player\.)?vimeo\.com/(?:video/)?\d{6,}',
        r'<(?:video|source)[^>]+src=["\']([^"\']+\.(?:mp4|webm)(?:\?[^"\']*)?)["\']',
    )
    for pat in video_patterns:
        for vm in re.finditer(pat, html, flags=re.IGNORECASE):
            raw_vid = vm.group(1) if vm.lastindex else vm.group(0)
            full_vid = urllib.parse.urljoin(base_url, raw_vid.strip())
            if full_vid not in demo_videos:
                demo_videos.append(full_vid)
            if len(demo_videos) >= 6:
                break

    assets: dict[str, Any] = {}
    if og_image:
        assets["og_image"] = og_image
    if twitter_image and twitter_image != og_image:
        assets["twitter_image"] = twitter_image
    if icon_url:
        assets["icon_url"] = icon_url
    if demo_videos:
        assets["demo_video_urls"] = demo_videos
    return assets


def is_valid_github_repo_url(url: str) -> bool:
    parsed = urllib.parse.urlparse(url)
    if parsed.netloc.lower() not in ("github.com", "www.github.com"):
        return False
    parts = [p for p in parsed.path.strip("/").split("/") if p]
    if len(parts) < 2:
        return False
    if parts[0].lower() in GITHUB_NON_REPO_PREFIXES:
        return False
    return True


def scan_html_signals(html: str, base_url: str) -> dict[str, Any]:
    title_match = re.search(r"<title[^>]*>(.*?)</title>", html, flags=re.IGNORECASE | re.DOTALL)
    title = re.sub(r"\s+", " ", title_match.group(1)).strip()[:160] if title_match else None

    desc_match = re.search(
        r'<meta[^>]+name=["\']description["\'][^>]+content=["\'](.*?)["\']',
        html,
        flags=re.IGNORECASE | re.DOTALL,
    )
    if not desc_match:
        desc_match = re.search(
            r'<meta[^>]+content=["\'](.*?)["\'][^>]+name=["\']description["\']',
            html,
            flags=re.IGNORECASE | re.DOTALL,
        )
    meta_desc = re.sub(r"\s+", " ", desc_match.group(1)).strip()[:240] if desc_match else None

    detected: dict[str, list[str]] = {}
    for category, rules in FINGERPRINT_PATTERNS.items():
        hits = [name for name, pat in rules.items() if re.search(pat, html, flags=re.IGNORECASE)]
        if hits:
            detected[category] = hits

    # Extract hreflang localization tags
    hreflangs: list[str] = []
    for hm in re.finditer(r'<link[^>]+hreflang=["\']([a-zA-Z\-]{2,10})["\']', html, flags=re.IGNORECASE):
        code = hm.group(1).lower()
        if code not in hreflangs:
            hreflangs.append(code)

    # Detect CSR / SPA empty shell so agent knows static HTML lacked rendered DOM copy
    plain_text = html_to_plain_text(html)
    has_spa_mount = bool(
        re.search(r'id=["\'](?:root|app|__next|__nuxt)["\']', html, flags=re.IGNORECASE)
        and "<script" in html.lower()
    )
    csr_shell_suspected = bool(has_spa_mount and len(plain_text) < 140)

    # Extract high-signal internal & ecosystem storefront links
    hrefs = re.findall(r'href=["\']([^"\'#]+)["\']', html, flags=re.IGNORECASE)
    key_routes: dict[str, str] = {}
    store_links: list[str] = []
    route_aliases: tuple[tuple[str, tuple[str, ...]], ...] = (
        ("pricing", ("/pricing", "pricing", "/plans", "/upgrade")),
        ("privacy", ("/privacy-policy", "/legal/privacy", "/privacy", "privacy")),
        ("subprocessors", ("/subprocessors", "subprocessors", "/dpa")),
        ("terms", ("/terms-of-service", "/legal/terms", "/terms", "/tos")),
        ("refund", ("/refund-policy", "/refunds", "/refund", "/cancellation")),
        ("affiliates", ("/affiliates", "/affiliate", "/partners", "affiliate")),
        ("changelog", ("/changelog", "/releases", "/release-notes", "/whats-new", "/updates")),
        ("open_startup", ("/open-startup", "/open")),
        ("careers", ("/careers", "/jobs")),
        ("/lp/", ("/lp/",)),
        ("/try/", ("/try/",)),
        ("/vs/", ("/vs/",)),
        ("/alternatives", ("/alternatives",)),
    )

    rss_match = re.search(
        r'<link[^>]+type=["\']application/(?:rss|atom)\+xml["\'][^>]+href=["\']([^"\']+)["\']',
        html,
        flags=re.IGNORECASE,
    )
    if rss_match and rss_match.group(1).strip():
        key_routes["rss_feed"] = urllib.parse.urljoin(base_url, rss_match.group(1).strip())

    for href in hrefs:
        full = urllib.parse.urljoin(base_url, href.strip())
        low = full.lower()
        if any(host in low for host in STORE_HOST_MARKERS) or is_valid_github_repo_url(full):
            if full not in store_links:
                store_links.append(full)
        for canonical, patterns in route_aliases:
            if canonical not in key_routes and any(pat in low for pat in patterns):
                key_routes[canonical] = full

    return {
        "title": title,
        "meta_description": meta_desc,
        "csr_or_spa_shell_suspected": csr_shell_suspected,
        "hreflang_locales": hreflangs[:20],
        "media_assets": extract_web_media_assets(html, base_url),
        "fingerprints": detected,
        "discovered_key_urls": key_routes,
        "discovered_store_links": store_links[:12],
    }


def merge_fingerprints(
    base: dict[str, list[str]], extra: dict[str, list[str]]
) -> dict[str, list[str]]:
    merged = {k: list(v) for k, v in base.items()}
    for cat, items in extra.items():
        cur = merged.setdefault(cat, [])
        for item in items:
            if item not in cur:
                cur.append(item)
    return merged


def extract_pricing_clues(html: str) -> dict[str, Any]:
    plain = html_lib.unescape(re.sub(r"<[^>]+>", " ", html))
    plain = re.sub(r"\s+", " ", plain)
    price_tokens: list[str] = []
    currencies_seen: list[str] = []
    price_re = re.compile(
        r"(?:US\$|CA\$|A\$|[\$€£¥])\s?\d{1,5}(?:\.\d{1,2})?"
        r"(?:\s*/\s*(?:mo|month|yr|year|wk|week|lifetime|credit|seat|user))?",
        flags=re.IGNORECASE,
    )
    for match in price_re.finditer(plain):
        tok = re.sub(r"\s+", " ", match.group(0)).strip()
        if tok not in price_tokens:
            price_tokens.append(tok)
        for sym, code in (("$", "USD"), ("€", "EUR"), ("£", "GBP"), ("¥", "JPY_OR_CNY")):
            if sym in tok and code not in currencies_seen:
                currencies_seen.append(code)
        if len(price_tokens) >= 12:
            break
    return {
        "price_mentions": price_tokens,
        "currencies_detected": currencies_seen,
        "weekly_plan_mentioned": bool(
            re.search(r"/\s*(?:wk|week)\b|\bper\s+week\b|\bweekly\s+(?:plan|pass|subscription)\b", plain, re.I)
        ),
        "credits_or_usage_mentioned": bool(
            re.search(r"\b\d+\s+credits?\b|\bcredit\s+pack\b|\bpay\s+as\s+you\s+go\b|\btop[-\s]?up\b", plain, re.I)
        ),
        "intro_offer_mentioned": bool(
            re.search(
                r"\bfirst\s+(?:week|month)\b|\bintro(?:ductory)?\s+offer\b|"
                r"[\$€£]\d+(?:\.\d{2})?\s+for\s+(?:the\s+)?first\b",
                plain,
                re.I,
            )
        ),
        "lifetime_deal_mentioned": bool(
            re.search(r"\blifetime\s+(?:deal|access|plan|license)\b|\bone[-\s]time\s+payment\b", plain, re.I)
        ),
        "byok_mentioned": bool(
            re.search(r"\bbring\s+your\s+own\s+(?:api\s+)?key\b|\bbyok\b|\bown\s+openai\s+key\b", plain, re.I)
        ),
        "free_trial_mentioned": bool(
            re.search(r"\b\d+[-\s]day\s+free\s+trial\b|\bfree\s+trial\b", plain, re.I)
        ),
    }


def has_pricing_signals(clues: dict[str, Any]) -> bool:
    return bool(
        clues.get("price_mentions")
        or clues.get("weekly_plan_mentioned")
        or clues.get("credits_or_usage_mentioned")
        or clues.get("intro_offer_mentioned")
        or clues.get("lifetime_deal_mentioned")
        or clues.get("byok_mentioned")
        or clues.get("free_trial_mentioned")
    )


def merge_pricing_clues(primary: dict[str, Any], secondary: dict[str, Any]) -> dict[str, Any]:
    prices = list(primary.get("price_mentions") or [])
    for tok in secondary.get("price_mentions") or []:
        if tok not in prices and len(prices) < 12:
            prices.append(tok)
    currencies = list(primary.get("currencies_detected") or [])
    for cur in secondary.get("currencies_detected") or []:
        if cur not in currencies:
            currencies.append(cur)
    return {
        "price_mentions": prices,
        "currencies_detected": currencies,
        "weekly_plan_mentioned": bool(
            primary.get("weekly_plan_mentioned") or secondary.get("weekly_plan_mentioned")
        ),
        "credits_or_usage_mentioned": bool(
            primary.get("credits_or_usage_mentioned") or secondary.get("credits_or_usage_mentioned")
        ),
        "intro_offer_mentioned": bool(
            primary.get("intro_offer_mentioned") or secondary.get("intro_offer_mentioned")
        ),
        "lifetime_deal_mentioned": bool(
            primary.get("lifetime_deal_mentioned") or secondary.get("lifetime_deal_mentioned")
        ),
        "byok_mentioned": bool(primary.get("byok_mentioned") or secondary.get("byok_mentioned")),
        "free_trial_mentioned": bool(
            primary.get("free_trial_mentioned") or secondary.get("free_trial_mentioned")
        ),
    }


def extract_privacy_forensics(html: str) -> dict[str, Any]:
    plain = html_lib.unescape(re.sub(r"<[^>]+>", " ", html))
    plain = re.sub(r"\s+", " ", plain)
    subprocessors = [
        name for name, pat in SUBPROCESSOR_PATTERNS.items() if re.search(pat, plain, flags=re.IGNORECASE)
    ]
    entities: list[str] = []
    entity_pat = re.compile(
        r"\b((?:[A-Z0-9][A-Za-z0-9&'\-]*,?\s+){1,6}"
        r"(?:LLC|L\.L\.C\.|Pty\.?\s*Ltd|Pte\.?\s*Ltd|Inc|Ltd|Limited|GmbH|Corp|"
        r"SAS|B\.V\.|OÜ|S\.L\.|S\.A\.|S\.r\.l\.|Sp\.\s*z\s*o\.o\.|AB|ApS|Oy|K\.K\.))"
        r"(?=[.,;\s)|]|$)"
    )
    vendor_noise_re = re.compile(
        r"^(?:Google|Alphabet|OpenAI|Anthropic|Apple|Stripe|Cloudflare|Amazon|Meta|Microsoft|"
        r"Vercel|Supabase|PostHog|Paddle|Lemon\s*Squeezy|Functional\s+Software|GitHub|"
        r"Deepgram|ElevenLabs|Sentry)\b",
        flags=re.IGNORECASE,
    )
    for m in entity_pat.finditer(plain):
        cand = re.sub(r"\s+", " ", m.group(1)).strip()
        cand = re.sub(r"^(?:Contact|Copyright|Operated|Provided|By)\s+", "", cand)
        if not vendor_noise_re.search(cand) and cand not in entities:
            entities.append(cand)
        if len(entities) >= 5:
            break
    return {
        "ai_and_infra_subprocessors": subprocessors,
        "candidate_legal_entities": entities,
    }


def extract_terms_and_refund_forensics(html: str) -> dict[str, Any]:
    """Extract billing/auto-renewal/refund risk flags, governing law, entities, and verbatim receipts."""
    plain = html_to_plain_text(html)
    flat = re.sub(r"\s+", " ", plain)
    base_entities = extract_privacy_forensics(html)

    no_refund = bool(
        re.search(
            r"\b(?:all\s+sales\s+are\s+final|non[-\s]?refundable|no\s+refunds?\s+will\s+be|"
            r"do\s+not\s+offer\s+refunds?)\b",
            flat,
            flags=re.IGNORECASE,
        )
    )
    auto_renew = bool(
        re.search(
            r"\b(?:automatically\s+renew|auto[-\s]?renew(?:s|al)?|recurring\s+basis\s+until\s+cancel)\b",
            flat,
            flags=re.IGNORECASE,
        )
    )
    cancel_window_match = re.search(
        r"\b(?:cancel\s+at\s+least\s+\d+\s+(?:hours?|days?)\s+(?:before|prior)|"
        r"\d+[-\s]day\s+money[-\s]back\s+guarantee)\b",
        flat,
        flags=re.IGNORECASE,
    )
    gov_match = re.search(
        r"governed\s+by\s+(?:and\s+construed\s+in\s+accordance\s+with\s+)?the\s+laws\s+of\s+"
        r"((?:the\s+)?[A-Z][A-Za-z\s,]{2,45}?)(?:[.;]|,\s*without\b)",
        flat,
    )

    verbatim_clauses: list[str] = []
    clause_trigger = re.compile(
        r"\b(?:non[-\s]?refundable|no\s+refunds?|all\s+sales\s+are\s+final|automatically\s+renew|"
        r"auto[-\s]?renew|money[-\s]back\s+guarantee|cancel\s+at\s+least)\b",
        flags=re.IGNORECASE,
    )
    for sent in re.split(r"(?<=[.!?])\s+|\n+", plain):
        cleaned = re.sub(r"\s+", " ", sent).strip()
        if 25 <= len(cleaned) <= 280 and clause_trigger.search(cleaned):
            if cleaned not in verbatim_clauses:
                verbatim_clauses.append(cleaned)
            if len(verbatim_clauses) >= 3:
                break

    return {
        "no_refund_clause_detected": no_refund,
        "auto_renewal_clause_detected": auto_renew,
        "cancellation_or_guarantee_term": cancel_window_match.group(0) if cancel_window_match else None,
        "governing_law": gov_match.group(1).strip(" ,.") if gov_match else None,
        "candidate_legal_entities": base_entities["candidate_legal_entities"],
        "verbatim_clauses": verbatim_clauses,
    }


def extract_affiliate_forensics(html: str) -> dict[str, Any]:
    """Extract affiliate commission % and cookie duration from /affiliates page."""
    flat = re.sub(r"\s+", " ", html_to_plain_text(html))
    commissions: list[str] = []
    for m in re.finditer(
        r"\b(\d{1,2}%\s*(?:recurring\s*)?(?:commission|revenue\s+share|lifetime\s+commission|"
        r"on\s+every\s+(?:sale|referral)))",
        flat,
        flags=re.IGNORECASE,
    ):
        tok = m.group(1).strip()
        if tok not in commissions:
            commissions.append(tok)
    if not commissions:
        for m in re.finditer(r"\bearn\s+(\d{1,2}%)\b", flat, flags=re.IGNORECASE):
            tok = m.group(1).strip()
            if tok not in commissions:
                commissions.append(tok)
    cookie_match = re.search(r"\b(\d{1,3}[-\s]?day)\s+cookie\b", flat, flags=re.IGNORECASE)
    return {
        "commission_mentions": commissions[:4],
        "cookie_window": cookie_match.group(1) if cookie_match else None,
    }


def parse_flexible_date(raw: str | None) -> datetime | None:
    """Parse common ISO, RFC-2822, or human English dates into UTC datetime."""
    if not raw:
        return None
    cleaned = raw.strip()
    iso_m = re.search(r"\b(\d{4}-\d{2}-\d{2})(?:[T\s]\d{2}:\d{2}(?::\d{2})?(?:Z|[+-]\d{2}:?\d{2})?)?", cleaned)
    if iso_m:
        token = iso_m.group(0).replace("Z", "+00:00")
        try:
            dt = datetime.fromisoformat(token)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            try:
                dt = datetime.strptime(iso_m.group(1), "%Y-%m-%d")
                return dt.replace(tzinfo=timezone.utc)
            except ValueError:
                pass

    human_m = re.search(
        r"\b(Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|"
        r"Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)"
        r"\.?\s+(\d{1,2}),?\s+(\d{4})\b",
        cleaned,
        flags=re.IGNORECASE,
    )
    if human_m:
        mon_map = {
            "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
            "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
        }
        mon = mon_map.get(human_m.group(1)[:3].lower())
        if mon:
            try:
                return datetime(int(human_m.group(3)), mon, int(human_m.group(2)), tzinfo=timezone.utc)
            except ValueError:
                return None
    return None


def compute_days_from_flexible_date(raw: str | None, now: datetime | None = None) -> int | None:
    dt = parse_flexible_date(raw)
    if not dt:
        return None
    ref = now or datetime.now(timezone.utc)
    return max(0, (ref - dt).days)


def extract_changelog_forensics(text: str, now: datetime | None = None) -> dict[str, Any]:
    """Find latest release date in /changelog or RSS/Atom feed to gauge Web product velocity."""
    candidates: list[datetime] = []
    for pat in (
        r"\b\d{4}-\d{2}-\d{2}\b",
        r"\b(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|"
        r"Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\.?\s+\d{1,2},?\s+\d{4}\b",
    ):
        for m in re.finditer(pat, text[:40_000], flags=re.IGNORECASE):
            dt = parse_flexible_date(m.group(0))
            if dt and 2015 <= dt.year <= 2035:
                candidates.append(dt)
    if not candidates:
        return {"latest_date_detected": None, "days_since_latest_entry": None}
    ref = now or datetime.now(timezone.utc)
    valid = [d for d in candidates if d <= ref] or candidates
    latest = max(valid)
    days = max(0, (ref - latest).days)
    return {
        "latest_date_detected": latest.strftime("%Y-%m-%d"),
        "days_since_latest_entry": days,
        "web_abandonware_suspected": days >= 180,
    }


def parse_aasa_json(text: str) -> list[str]:
    """Extract iOS appIDs/bundle IDs from /.well-known/apple-app-site-association."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    if not isinstance(data, dict):
        return []
    app_ids: list[str] = []
    applinks = data.get("applinks")
    if isinstance(applinks, dict):
        details = applinks.get("details")
        if isinstance(details, list):
            for item in details:
                if isinstance(item, dict):
                    for key in ("appID", "appIDs"):
                        val = item.get(key)
                        if isinstance(val, str) and val not in app_ids:
                            app_ids.append(val)
                        elif isinstance(val, list):
                            for v in val:
                                if isinstance(v, str) and v not in app_ids:
                                    app_ids.append(v)
    webcreds = data.get("webcredentials")
    if isinstance(webcreds, dict) and isinstance(webcreds.get("apps"), list):
        for v in webcreds["apps"]:
            if isinstance(v, str) and v not in app_ids:
                app_ids.append(v)
    return app_ids[:8]


def parse_assetlinks_json(text: str) -> list[str]:
    """Extract Android package_name list from /.well-known/assetlinks.json."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    if not isinstance(data, list):
        return []
    pkgs: list[str] = []
    for entry in data:
        if isinstance(entry, dict) and isinstance(entry.get("target"), dict):
            pkg = entry["target"].get("package_name")
            if isinstance(pkg, str) and pkg and pkg not in pkgs:
                pkgs.append(pkg)
    return pkgs[:8]


def parse_app_ads_txt(text: str) -> dict[str, Any]:
    """Summarize ad monetization networks in /app-ads.txt."""
    if "<html" in text[:300].lower():
        return {"present": False}
    networks: Counter[str] = Counter()
    valid_lines = 0
    for line in text.splitlines():
        clean = line.split("#", 1)[0].strip()
        if not clean or "," not in clean:
            continue
        parts = [p.strip() for p in clean.split(",")]
        if len(parts) >= 3 and "." in parts[0] and " " not in parts[0]:
            valid_lines += 1
            networks[parts[0].lower()] += 1
    if valid_lines == 0:
        return {"present": False}
    return {
        "present": True,
        "authorized_lines_count": valid_lines,
        "top_ad_networks": dict(networks.most_common(8)),
    }


def probe_external_domain_intel(
    host_domain: str,
    timeout: float = 4.0,
    raw_collector: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Best-effort public infra & historical probes: RDAP age, DNS TXT, crt.sh subdomains, Wayback."""
    apex = extract_apex_domain(host_domain)
    intel_timeout = min(timeout, 4.0)
    raw_bucket = (
        raw_collector["raw_captures"]["domain"]["external_intel"]
        if raw_collector is not None
        else None
    )
    out: dict[str, Any] = {"apex_domain": apex}

    # 1. RDAP domain registration age
    rdap_url = f"https://rdap.org/domain/{urllib.parse.quote(apex)}"
    rdap_resp = fetch_url(rdap_url, timeout=intel_timeout)
    record_fetched_url(raw_collector, url=rdap_url, source_type="rdap_domain", resp=rdap_resp)
    if rdap_resp.get("ok"):
        try:
            rdap_json = json.loads(rdap_resp["text"])
            if raw_bucket is not None:
                raw_bucket["rdap"] = rdap_json
            reg_date: str | None = None
            for ev in rdap_json.get("events") or []:
                if isinstance(ev, dict) and ev.get("eventAction") == "registration":
                    reg_date = ev.get("eventDate")
                    break
            if reg_date:
                out["domain_registered_at"] = reg_date
                out["domain_age_days"] = compute_days_since(reg_date)
        except json.JSONDecodeError:
            pass

    # 2. Public Google DoH DNS TXT records (reveals email senders & domain verifications)
    doh_url = f"https://dns.google/resolve?name={urllib.parse.quote(apex)}&type=TXT"
    doh_resp = fetch_url(doh_url, timeout=intel_timeout)
    record_fetched_url(raw_collector, url=doh_url, source_type="dns_txt_doh", resp=doh_resp)
    if doh_resp.get("ok"):
        try:
            doh_json = json.loads(doh_resp["text"])
            if raw_bucket is not None:
                raw_bucket["dns_txt"] = doh_json
            txt_records = [
                str(ans.get("data") or "").strip('"')
                for ans in (doh_json.get("Answer") or [])
                if isinstance(ans, dict) and ans.get("data")
            ]
            joined_txt = " ".join(txt_records)
            txt_clues: list[str] = []
            txt_patterns = {
                "facebook_domain_verified": r"facebook-domain-verification=",
                "google_site_verified": r"google-site-verification=",
                "apple_domain_verified": r"apple-domain-verification=",
                "stripe_verified": r"stripe-verification=",
                "resend_email": r"resend\.com",
                "loops_email": r"loops\.so",
                "klaviyo_email": r"klaviyo",
                "customer_io_email": r"customer\.io",
                "postmark_email": r"postmarkapp\.com",
                "sendgrid_email": r"sendgrid\.net",
                "amazonses_email": r"amazonses\.com",
            }
            for label, pat in txt_patterns.items():
                if re.search(pat, joined_txt, flags=re.IGNORECASE):
                    txt_clues.append(label)
            if txt_clues:
                out["dns_txt_signals"] = txt_clues
        except json.JSONDecodeError:
            pass

    # 3. Certificate Transparency (crt.sh) subdomain discovery for hidden Web2App funnels
    crt_url = f"https://crt.sh/?q=%25.{urllib.parse.quote(apex)}&output=json"
    crt_resp = fetch_url(crt_url, timeout=intel_timeout)
    record_fetched_url(raw_collector, url=crt_url, source_type="crt_sh_subdomains", resp=crt_resp)
    if crt_resp.get("ok") and crt_resp["text"].lstrip().startswith("["):
        try:
            crt_list = json.loads(crt_resp["text"])
            subdomains: set[str] = set()
            for row in crt_list[:400]:
                if not isinstance(row, dict):
                    continue
                for raw_name in str(row.get("name_value") or "").splitlines():
                    sub = raw_name.strip().lower().lstrip("*.")
                    if sub.endswith(f".{apex}") and sub != f"www.{apex}":
                        subdomains.add(sub)
            sorted_subs = sorted(subdomains)
            if raw_bucket is not None:
                raw_bucket["crt_subdomains_all"] = sorted_subs[:150]
            high_signal_subs = [
                s
                for s in sorted_subs
                if s.split(".", 1)[0] in HIGH_SIGNAL_SUBDOMAIN_PREFIXES
                or any(s.startswith(f"{p}-") for p in HIGH_SIGNAL_SUBDOMAIN_PREFIXES)
            ]
            if sorted_subs:
                out["discovered_subdomains_count"] = len(sorted_subs)
                out["high_signal_funnel_subdomains"] = high_signal_subs[:15]
        except json.JSONDecodeError:
            pass

    # 4. Wayback Machine CDX snapshot history & historical /pricing comparison URL
    wb_url = (
        f"https://web.archive.org/cdx/search/cdx?url={urllib.parse.quote(host_domain)}"
        "&output=json&fl=timestamp,statuscode&filter=statuscode:200&collapse=timestamp:6&limit=24"
    )
    wb_resp = fetch_url(wb_url, timeout=intel_timeout)
    record_fetched_url(raw_collector, url=wb_url, source_type="wayback_cdx", resp=wb_resp)
    if wb_resp.get("ok") and wb_resp["text"].lstrip().startswith("["):
        try:
            rows = json.loads(wb_resp["text"])
            if isinstance(rows, list) and len(rows) > 1:
                timestamps = [str(r[0]) for r in rows[1:] if isinstance(r, list) and r]
                if timestamps:
                    out["wayback_history"] = {
                        "first_snapshot_month": timestamps[0][:6],
                        "latest_snapshot_month": timestamps[-1][:6],
                        "sampled_months_count": len(timestamps),
                        "pricing_history_compare_url": f"https://web.archive.org/web/*/{host_domain}/pricing",
                        "homepage_history_compare_url": f"https://web.archive.org/web/*/{host_domain}",
                    }
        except json.JSONDecodeError:
            pass

    return out


def extract_sitemap_locs(xml_text: str) -> tuple[str, list[str]]:
    """Return (root_tag, all_locs) for a sitemap <sitemapindex> or <urlset>."""
    cleaned = re.sub(r'\sxmlns(:\w+)?="[^"]+"', "", xml_text, count=5)
    root = ET.fromstring(cleaned)
    tag = root.tag.split("}")[-1].lower()
    if tag == "sitemapindex":
        locs = [el.text.strip() for el in root.findall(".//sitemap/loc") if el.text]
        return "sitemapindex", locs
    locs = [el.text.strip() for el in root.findall(".//url/loc") if el.text]
    return "urlset", locs


def parse_sitemap_xml(xml_text: str) -> dict[str, Any]:
    """Parse standard sitemap <urlset> or <sitemapindex> without namespace friction."""
    tag, locs = extract_sitemap_locs(xml_text)

    if tag == "sitemapindex":
        return {
            "type": "sitemapindex",
            "child_sitemap_count": len(locs),
            "sample_child_sitemaps": locs[:12],
            "pseo_likely": len(locs) >= 5,
        }

    prefix_counter: Counter[str] = Counter()
    for loc in locs:
        parsed = urllib.parse.urlparse(loc)
        parts = [p for p in parsed.path.split("/") if p]
        prefix = f"/{parts[0]}" if parts else "/"
        prefix_counter[prefix] += 1

    top_prefixes = dict(prefix_counter.most_common(8))
    intercept_prefixes = [
        p for p in top_prefixes if p.lower() in ("/vs", "/alternatives", "/alternative", "/compare")
    ]
    return {
        "type": "urlset",
        "url_count_in_file": len(locs),
        "capped_at_512kb": len(xml_text.encode("utf-8", errors="ignore")) >= (MAX_BYTES - 1024),
        "top_path_prefixes": top_prefixes,
        "competitor_intercept_prefixes": intercept_prefixes,
        "pseo_likely": len(locs) >= 200,
    }


def rank_child_sitemaps(children: list[str]) -> list[str]:
    """Prioritize likely pSEO / content child sitemaps ahead of static/meta sitemaps."""
    def score(url: str) -> tuple[int, int]:
        low = url.lower()
        if any(h in low for h in HIGH_SIGNAL_SITEMAP_HINTS):
            return (0, len(low))
        if any(h in low for h in LOW_SIGNAL_SITEMAP_HINTS):
            return (2, len(low))
        return (1, len(low))

    return sorted(children, key=score)


def probe_domain(
    raw_url: str,
    timeout: float = 6.0,
    raw_collector: dict[str, Any] | None = None,
    skip_external_intel: bool = False,
) -> dict[str, Any]:
    url = normalize_url(raw_url)
    home_resp = fetch_url(url, timeout=timeout)
    record_fetched_url(raw_collector, url=url, source_type="homepage", resp=home_resp)
    if not home_resp.get("ok"):
        return {
            "target_url": url,
            "reachable": False,
            "anti_bot_or_waf_blocked": home_resp.get("anti_bot_or_waf_blocked", False),
            "reason": home_resp.get("reason"),
        }

    raw_domain_pages = (
        raw_collector["raw_captures"]["domain"]["pages"] if raw_collector is not None else None
    )
    raw_domain_sitemaps = (
        raw_collector["raw_captures"]["domain"]["sitemaps"] if raw_collector is not None else None
    )
    raw_well_known = (
        raw_collector["raw_captures"]["domain"]["well_known_and_ads"]
        if raw_collector is not None
        else None
    )

    final_parsed = urllib.parse.urlparse(home_resp["final_url"])
    final_origin = f"{final_parsed.scheme}://{final_parsed.netloc}"
    host_domain = final_parsed.netloc

    signals = scan_html_signals(home_resp["text"], home_resp["final_url"])
    hosting = extract_hosting_clues(home_resp["headers"])
    csp_info = extract_csp_forensics(home_resp["headers"])
    if csp_info.get("fingerprints"):
        signals["fingerprints"] = merge_fingerprints(signals["fingerprints"], csp_info["fingerprints"])
    key_urls = signals.get("discovered_key_urls") or {}

    if raw_collector is not None and signals.get("media_assets"):
        raw_collector["media_assets"]["web"] = dict(signals["media_assets"])

    if raw_domain_pages is not None:
        raw_domain_pages["homepage"] = {
            "url": url,
            "final_url": home_resp["final_url"],
            "status": home_resp.get("status"),
            "headers": home_resp.get("headers") or {},
            "discovered_key_urls": dict(key_urls),
            "discovered_store_links": list(signals.get("discovered_store_links") or []),
            "plain_text": html_to_plain_text(home_resp["text"]),
        }

    # Scan homepage pricing as baseline, then enrich with dedicated /pricing (or /plans) if present
    home_pricing = extract_pricing_clues(home_resp["text"])
    pricing_forensics: dict[str, Any] = {"checked": False}
    pricing_url = key_urls.get("pricing")
    if pricing_url and urllib.parse.urlparse(pricing_url).netloc == host_domain:
        pr_resp = fetch_url(pricing_url, timeout=timeout)
        record_fetched_url(raw_collector, url=pricing_url, source_type="pricing", resp=pr_resp)
        if pr_resp.get("ok"):
            if raw_domain_pages is not None:
                raw_domain_pages["pricing"] = {
                    "url": pricing_url,
                    "final_url": pr_resp["final_url"],
                    "status": pr_resp.get("status"),
                    "headers": pr_resp.get("headers") or {},
                    "plain_text": html_to_plain_text(pr_resp["text"]),
                }
            pr_sig = scan_html_signals(pr_resp["text"], pr_resp["final_url"])
            signals["fingerprints"] = merge_fingerprints(signals["fingerprints"], pr_sig["fingerprints"])
            merged_pricing = merge_pricing_clues(extract_pricing_clues(pr_resp["text"]), home_pricing)
            pricing_forensics = {
                "checked": True,
                "source": "dedicated_pricing_page",
                "url": pr_resp["final_url"],
                **merged_pricing,
            }
    if not pricing_forensics.get("checked") and has_pricing_signals(home_pricing):
        pricing_forensics = {
            "checked": True,
            "source": "homepage_fallback",
            "url": home_resp["final_url"],
            **home_pricing,
        }

    # Deep probe privacy & legal pages with common path fallbacks + optional /subprocessors
    privacy_forensics: dict[str, Any] = {"checked": False}
    privacy_candidates: list[str] = []
    if key_urls.get("privacy") and urllib.parse.urlparse(key_urls["privacy"]).netloc == host_domain:
        privacy_candidates.append(key_urls["privacy"])
    for fallback_path in ("/privacy", "/privacy-policy", "/legal/privacy"):
        cand = f"{final_origin}{fallback_path}"
        if cand not in privacy_candidates:
            privacy_candidates.append(cand)

    for pv_url in privacy_candidates:
        pv_resp = fetch_url(pv_url, timeout=timeout)
        record_fetched_url(raw_collector, url=pv_url, source_type="privacy", resp=pv_resp)
        if pv_resp.get("ok"):
            key_urls["privacy"] = pv_resp["final_url"]
            if raw_domain_pages is not None:
                raw_domain_pages["privacy"] = {
                    "url": pv_url,
                    "final_url": pv_resp["final_url"],
                    "status": pv_resp.get("status"),
                    "headers": pv_resp.get("headers") or {},
                    "plain_text": html_to_plain_text(pv_resp["text"]),
                }
            pv_sig = scan_html_signals(pv_resp["text"], pv_resp["final_url"])
            signals["fingerprints"] = merge_fingerprints(signals["fingerprints"], pv_sig["fingerprints"])
            privacy_forensics = {
                "checked": True,
                "url": pv_resp["final_url"],
                **extract_privacy_forensics(pv_resp["text"]),
            }
            break

    subproc_url = key_urls.get("subprocessors")
    if subproc_url and urllib.parse.urlparse(subproc_url).netloc == host_domain:
        sp_resp = fetch_url(subproc_url, timeout=timeout)
        record_fetched_url(raw_collector, url=subproc_url, source_type="subprocessors", resp=sp_resp)
        if sp_resp.get("ok"):
            if raw_domain_pages is not None:
                raw_domain_pages["subprocessors"] = {
                    "url": subproc_url,
                    "final_url": sp_resp["final_url"],
                    "status": sp_resp.get("status"),
                    "headers": sp_resp.get("headers") or {},
                    "plain_text": html_to_plain_text(sp_resp["text"]),
                }
            sp_data = extract_privacy_forensics(sp_resp["text"])
            if privacy_forensics.get("checked"):
                existing_sp = list(privacy_forensics.get("ai_and_infra_subprocessors") or [])
                for item in sp_data["ai_and_infra_subprocessors"]:
                    if item not in existing_sp:
                        existing_sp.append(item)
                privacy_forensics["ai_and_infra_subprocessors"] = existing_sp
                privacy_forensics["subprocessors_url"] = sp_resp["final_url"]
            else:
                privacy_forensics = {"checked": True, "url": sp_resp["final_url"], **sp_data}

    # Probe /terms and /refund-policy for billing/renewal clauses, governing law, and fallback legal entities
    terms_forensics: dict[str, Any] = {"checked": False}
    terms_candidates: list[str] = []
    if key_urls.get("terms") and urllib.parse.urlparse(key_urls["terms"]).netloc == host_domain:
        terms_candidates.append(key_urls["terms"])
    else:
        terms_candidates.append(f"{final_origin}/terms")
    for tm_url in terms_candidates:
        tm_resp = fetch_url(tm_url, timeout=timeout)
        record_fetched_url(raw_collector, url=tm_url, source_type="terms", resp=tm_resp)
        if tm_resp.get("ok"):
            key_urls["terms"] = tm_resp["final_url"]
            if raw_domain_pages is not None:
                raw_domain_pages["terms"] = {
                    "url": tm_url,
                    "final_url": tm_resp["final_url"],
                    "status": tm_resp.get("status"),
                    "plain_text": html_to_plain_text(tm_resp["text"]),
                }
            tm_parsed = extract_terms_and_refund_forensics(tm_resp["text"])
            terms_forensics = {"checked": True, "url": tm_resp["final_url"], **tm_parsed}
            if tm_parsed["candidate_legal_entities"]:
                existing_ent = list(privacy_forensics.get("candidate_legal_entities") or [])
                for ent in tm_parsed["candidate_legal_entities"]:
                    if ent not in existing_ent and len(existing_ent) < 6:
                        existing_ent.append(ent)
                if privacy_forensics.get("checked"):
                    privacy_forensics["candidate_legal_entities"] = existing_ent
                else:
                    privacy_forensics = {
                        "checked": True,
                        "url": tm_resp["final_url"],
                        "ai_and_infra_subprocessors": [],
                        "candidate_legal_entities": existing_ent,
                    }
            break

    refund_url = key_urls.get("refund")
    if refund_url and urllib.parse.urlparse(refund_url).netloc == host_domain:
        rf_resp = fetch_url(refund_url, timeout=timeout)
        record_fetched_url(raw_collector, url=refund_url, source_type="refund_policy", resp=rf_resp)
        if rf_resp.get("ok"):
            if raw_domain_pages is not None:
                raw_domain_pages["refund_policy"] = {
                    "url": refund_url,
                    "final_url": rf_resp["final_url"],
                    "status": rf_resp.get("status"),
                    "plain_text": html_to_plain_text(rf_resp["text"]),
                }
            rf_parsed = extract_terms_and_refund_forensics(rf_resp["text"])
            terms_forensics["refund_policy_url"] = rf_resp["final_url"]
            terms_forensics["no_refund_clause_detected"] = bool(
                terms_forensics.get("no_refund_clause_detected") or rf_parsed["no_refund_clause_detected"]
            )
            if rf_parsed["cancellation_or_guarantee_term"] and not terms_forensics.get(
                "cancellation_or_guarantee_term"
            ):
                terms_forensics["cancellation_or_guarantee_term"] = rf_parsed["cancellation_or_guarantee_term"]
            clauses = list(terms_forensics.get("verbatim_clauses") or [])
            for cl in rf_parsed["verbatim_clauses"]:
                if cl not in clauses and len(clauses) < 4:
                    clauses.append(cl)
            terms_forensics["verbatim_clauses"] = clauses
            terms_forensics["checked"] = True

    # Probe discovered /affiliates for exact recurring commission rate & cookie window
    affiliate_forensics: dict[str, Any] = {"checked": False}
    aff_url = key_urls.get("affiliates")
    if aff_url and urllib.parse.urlparse(aff_url).netloc == host_domain:
        af_resp = fetch_url(aff_url, timeout=timeout)
        record_fetched_url(raw_collector, url=aff_url, source_type="affiliates", resp=af_resp)
        if af_resp.get("ok"):
            if raw_domain_pages is not None:
                raw_domain_pages["affiliates"] = {
                    "url": aff_url,
                    "final_url": af_resp["final_url"],
                    "status": af_resp.get("status"),
                    "plain_text": html_to_plain_text(af_resp["text"]),
                }
            af_sig = scan_html_signals(af_resp["text"], af_resp["final_url"])
            signals["fingerprints"] = merge_fingerprints(signals["fingerprints"], af_sig["fingerprints"])
            affiliate_forensics = {
                "checked": True,
                "url": af_resp["final_url"],
                **extract_affiliate_forensics(af_resp["text"]),
            }

    # Probe discovered /changelog or RSS feed for Web product velocity / >180d Abandonware
    changelog_forensics: dict[str, Any] = {"checked": False}
    cl_url = key_urls.get("changelog") or key_urls.get("rss_feed")
    if cl_url and urllib.parse.urlparse(cl_url).netloc == host_domain:
        cl_resp = fetch_url(cl_url, timeout=timeout)
        record_fetched_url(raw_collector, url=cl_url, source_type="changelog_or_rss", resp=cl_resp)
        if cl_resp.get("ok"):
            if raw_domain_pages is not None:
                raw_domain_pages["changelog"] = {
                    "url": cl_url,
                    "final_url": cl_resp["final_url"],
                    "status": cl_resp.get("status"),
                    "plain_text": html_to_plain_text(cl_resp["text"])[:20_000],
                }
            changelog_forensics = {
                "checked": True,
                "url": cl_resp["final_url"],
                **extract_changelog_forensics(cl_resp["text"]),
            }

    # Probe /.well-known/apple-app-site-association, /.well-known/assetlinks.json, and /app-ads.txt
    mobile_bridge: dict[str, Any] = {}
    aasa_url = f"{final_origin}/.well-known/apple-app-site-association"
    aasa_resp = fetch_url(aasa_url, timeout=timeout)
    record_fetched_url(raw_collector, url=aasa_url, source_type="apple_app_site_association", resp=aasa_resp)
    if aasa_resp.get("ok"):
        ios_app_ids = parse_aasa_json(aasa_resp["text"])
        if ios_app_ids:
            mobile_bridge["ios_associated_app_ids"] = ios_app_ids
            if raw_well_known is not None:
                raw_well_known["apple_app_site_association"] = ios_app_ids

    assetlinks_url = f"{final_origin}/.well-known/assetlinks.json"
    al_resp = fetch_url(assetlinks_url, timeout=timeout)
    record_fetched_url(raw_collector, url=assetlinks_url, source_type="android_assetlinks", resp=al_resp)
    if al_resp.get("ok"):
        android_pkgs = parse_assetlinks_json(al_resp["text"])
        if android_pkgs:
            mobile_bridge["android_associated_packages"] = android_pkgs
            if raw_well_known is not None:
                raw_well_known["assetlinks_packages"] = android_pkgs

    app_ads_url = f"{final_origin}/app-ads.txt"
    aa_resp = fetch_url(app_ads_url, timeout=timeout)
    record_fetched_url(raw_collector, url=app_ads_url, source_type="app_ads_txt", resp=aa_resp)
    if aa_resp.get("ok"):
        aa_parsed = parse_app_ads_txt(aa_resp["text"])
        if aa_parsed.get("present"):
            mobile_bridge["app_ads_txt"] = aa_parsed
            if raw_well_known is not None:
                raw_well_known["app_ads_txt"] = aa_parsed

    # Probe /llms.txt for 2025-2026 GEO / AI Search optimization signal
    llms_url = f"{final_origin}/llms.txt"
    llms_resp = fetch_url(llms_url, timeout=timeout)
    record_fetched_url(raw_collector, url=llms_url, source_type="llms_txt", resp=llms_resp)
    llms_txt_present = bool(
        llms_resp.get("ok")
        and len(llms_resp.get("text", "").strip()) > 20
        and "<html" not in llms_resp.get("text", "")[:200].lower()
    )
    if llms_txt_present and raw_domain_pages is not None:
        raw_domain_pages["llms_txt"] = {
            "url": llms_url,
            "final_url": llms_resp["final_url"],
            "status": llms_resp.get("status"),
            "raw_text": llms_resp["text"],
        }

    # Check robots.txt for custom Sitemap URLs
    sitemap_urls: list[str] = []
    robots_url = f"{final_origin}/robots.txt"
    robots_resp = fetch_url(robots_url, timeout=timeout)
    record_fetched_url(raw_collector, url=robots_url, source_type="robots_txt", resp=robots_resp)
    if robots_resp.get("ok"):
        if raw_domain_pages is not None:
            raw_domain_pages["robots_txt"] = {
                "url": robots_url,
                "final_url": robots_resp["final_url"],
                "status": robots_resp.get("status"),
                "raw_text": robots_resp["text"],
            }
        for line in robots_resp["text"].splitlines():
            if line.lower().startswith("sitemap:"):
                sm = line.split(":", 1)[1].strip()
                if sm:
                    sitemap_urls.append(sm)

    target_sitemap = sitemap_urls[0] if sitemap_urls else f"{final_origin}/sitemap.xml"
    sitemap_summary: dict[str, Any] = {"checked_url": target_sitemap, "found": False}
    sm_resp = fetch_url(target_sitemap, timeout=timeout)
    record_fetched_url(raw_collector, url=target_sitemap, source_type="sitemap", resp=sm_resp)
    if sm_resp.get("ok") and "<" in sm_resp["text"][:200]:
        try:
            sm_tag, sm_all_locs = extract_sitemap_locs(sm_resp["text"])
            parsed_sm = parse_sitemap_xml(sm_resp["text"])
            raw_sm_entry: dict[str, Any] = {
                "root_url": target_sitemap,
                "type": sm_tag,
                "all_locs_count": len(sm_all_locs),
            }
            if sm_tag == "sitemapindex":
                raw_sm_entry["all_child_sitemaps"] = sm_all_locs
                raw_sm_entry["drilled_children"] = []
            else:
                raw_sm_entry["urls"] = sm_all_locs

            if parsed_sm.get("type") == "sitemapindex" and parsed_sm.get("sample_child_sitemaps"):
                ranked_children = rank_child_sitemaps(parsed_sm["sample_child_sitemaps"])[:3]
                drilled_list: list[dict[str, Any]] = []
                agg_prefixes: Counter[str] = Counter()
                agg_intercepts: list[str] = []
                total_sampled_urls = 0

                for drill_target in ranked_children:
                    child_resp = fetch_url(drill_target, timeout=timeout)
                    record_fetched_url(
                        raw_collector, url=drill_target, source_type="sitemap_child", resp=child_resp
                    )
                    if child_resp.get("ok") and "<" in child_resp["text"][:200]:
                        try:
                            child_tag, child_locs = extract_sitemap_locs(child_resp["text"])
                            child_parsed = parse_sitemap_xml(child_resp["text"])
                            if child_parsed.get("type") == "urlset":
                                entry = {
                                    "url": drill_target,
                                    "url_count_in_file": child_parsed["url_count_in_file"],
                                    "top_path_prefixes": child_parsed["top_path_prefixes"],
                                    "competitor_intercept_prefixes": child_parsed[
                                        "competitor_intercept_prefixes"
                                    ],
                                }
                                drilled_list.append(entry)
                                total_sampled_urls += child_parsed["url_count_in_file"]
                                agg_prefixes.update(child_parsed["top_path_prefixes"])
                                for ip in child_parsed["competitor_intercept_prefixes"]:
                                    if ip not in agg_intercepts:
                                        agg_intercepts.append(ip)
                                if raw_domain_sitemaps is not None and child_tag == "urlset":
                                    raw_sm_entry["drilled_children"].append(
                                        {
                                            "url": drill_target,
                                            "url_count": len(child_locs),
                                            "urls": child_locs,
                                        }
                                    )
                        except ET.ParseError:
                            pass

                if drilled_list:
                    largest_child = max(drilled_list, key=lambda item: item["url_count_in_file"])
                    parsed_sm["drilled_child_sitemap"] = largest_child
                    parsed_sm["drilled_child_sitemaps"] = drilled_list
                    parsed_sm["sampled_urls_total"] = total_sampled_urls
                    parsed_sm["aggregated_top_prefixes"] = dict(agg_prefixes.most_common(8))
                    parsed_sm["competitor_intercept_prefixes"] = agg_intercepts
                    if total_sampled_urls >= 200:
                        parsed_sm["pseo_likely"] = True

            if raw_domain_sitemaps is not None:
                raw_domain_sitemaps.update(raw_sm_entry)

            top_prefixes = (
                parsed_sm.get("top_path_prefixes")
                or parsed_sm.get("aggregated_top_prefixes")
                or ((parsed_sm.get("drilled_child_sitemap") or {}).get("top_path_prefixes") or {})
            )
            if parsed_sm.get("pseo_likely") and top_prefixes:
                lead_prefix = next((p for p in top_prefixes if p != "/"), "")
                parsed_sm["indexation_verification_query"] = f"site:{host_domain}{lead_prefix}"

            sitemap_summary = {"checked_url": target_sitemap, "found": True, **parsed_sm}
        except ET.ParseError:
            sitemap_summary = {"checked_url": target_sitemap, "found": False, "reason": "XML parse failed"}

    external_intel: dict[str, Any] = {}
    if not skip_external_intel:
        external_intel = probe_external_domain_intel(
            host_domain, timeout=timeout, raw_collector=raw_collector
        )

    result: dict[str, Any] = {
        "target_url": url,
        "final_url": home_resp["final_url"],
        "reachable": True,
        "hosting_headers": hosting,
        "csp_external_domains": csp_info.get("external_domains") or [],
        "llms_txt_present": llms_txt_present,
        **signals,
        "pricing_forensics": pricing_forensics,
        "privacy_forensics": privacy_forensics,
        "terms_and_refund_forensics": terms_forensics,
        "affiliate_forensics": affiliate_forensics,
        "changelog_forensics": changelog_forensics,
        "mobile_and_ad_bridges": mobile_bridge,
        "external_domain_intel": external_intel,
        "sitemap": sitemap_summary,
    }
    return result


def parse_app_store_identifier(app_arg: str, default_country: str) -> tuple[str | None, str, str | None]:
    """Return (numeric_app_id, country_code, search_term)."""
    cleaned = app_arg.strip()
    url_match = re.search(r"apps\.apple\.com/(?:([a-z]{2})/)?app/(?:[^/]+/)?id(\d+)", cleaned, re.IGNORECASE)
    if url_match:
        country = (url_match.group(1) or default_country).lower()
        return url_match.group(2), country, None

    id_match = re.fullmatch(r"(?:id)?(\d{6,15})", cleaned, re.IGNORECASE)
    if id_match:
        return id_match.group(1), default_country.lower(), None

    return None, default_country.lower(), cleaned


def compute_days_since(iso_str: str | None, now: datetime | None = None) -> int | None:
    if not iso_str:
        return None
    try:
        cleaned = iso_str.strip().replace("Z", "+00:00")
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        ref = now or datetime.now(timezone.utc)
        return max(0, (ref - dt).days)
    except ValueError:
        return None


def extract_itunes_media_assets(item: dict[str, Any]) -> dict[str, Any]:
    icon = item.get("artworkUrl512") or item.get("artworkUrl100")
    iphone_shots = [u for u in (item.get("screenshotUrls") or []) if isinstance(u, str)][:6]
    ipad_shots = [u for u in (item.get("ipadScreenshotUrls") or []) if isinstance(u, str)][:4]
    media: dict[str, Any] = {}
    if icon:
        media["icon_url"] = icon
    if iphone_shots:
        media["screenshot_urls"] = iphone_shots
    if ipad_shots:
        media["ipad_screenshot_urls"] = ipad_shots
    return media


def parse_apple_web_iap_tiers(html: str) -> list[dict[str, str]]:
    """Extract official In-App Purchases name/price pairs from apps.apple.com HTML."""
    tiers: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    # Pattern 1: classic & modern App Store numbered list markup
    for match in re.finditer(
        r"list-with-numbers__item__title[^>]*>\s*(?:<span[^>]*>)?([^<]{1,90})</span>.*?"
        r"list-with-numbers__item__price[^>]*>\s*([^<]{1,30})</span>",
        html,
        flags=re.IGNORECASE | re.DOTALL,
    ):
        name = html_lib.unescape(re.sub(r"\s+", " ", match.group(1))).strip()
        price = html_lib.unescape(re.sub(r"\s+", " ", match.group(2))).strip()
        if name and price and (name, price) not in seen:
            seen.add((name, price))
            tiers.append({"name": name, "price": price})
        if len(tiers) >= 10:
            return tiers

    # Pattern 2: localized Svelte/JSON or definition-pair block after "In-App Purchases"
    iap_pos = html.lower().find("in-app purchases")
    if iap_pos != -1:
        window = html[iap_pos : iap_pos + 18_000]
        for match in re.finditer(
            r">([A-Za-z0-9][A-Za-z0-9\s\-+()/&'.]{1,65})</[^>]+>\s*"
            r"(?:<[^>]+>\s*){0,3}((?:US\$|CA\$|A\$|[\$€£¥])\s?\d{1,4}(?:\.\d{2})?)\s*<",
            window,
        ):
            name = html_lib.unescape(re.sub(r"\s+", " ", match.group(1))).strip()
            price = html_lib.unescape(re.sub(r"\s+", " ", match.group(2))).strip()
            if name.lower() != "in-app purchases" and (name, price) not in seen:
                seen.add((name, price))
                tiers.append({"name": name, "price": price})
            if len(tiers) >= 10:
                break

    return tiers


def format_itunes_app(item: dict[str, Any], now: datetime | None = None) -> dict[str, Any]:
    size_bytes = item.get("fileSizeBytes")
    size_mb = round(int(size_bytes) / (1024 * 1024), 1) if str(size_bytes or "").isdigit() else None
    langs = item.get("languageCodesISO2A") or []
    release_date = item.get("releaseDate")
    last_update = item.get("currentVersionReleaseDate")
    days_since_release = compute_days_since(release_date, now=now)
    days_since_update = compute_days_since(last_update, now=now)
    ratings = int(item.get("userRatingCount") or 0)
    abandonware_candidate = bool(
        ratings >= 100 and days_since_update is not None and days_since_update >= 180
    )
    media = extract_itunes_media_assets(item)
    formatted: dict[str, Any] = {
        "trackId": item.get("trackId"),
        "trackName": item.get("trackName"),
        "bundleId": item.get("bundleId"),
        "kind": item.get("kind"),
        "primaryGenreName": item.get("primaryGenreName"),
        "sellerName": item.get("sellerName"),
        "artistName": item.get("artistName"),
        "artistId": item.get("artistId"),
        "price": item.get("price"),
        "formattedPrice": item.get("formattedPrice"),
        "currency": item.get("currency"),
        "averageUserRating": round(float(item["averageUserRating"]), 2) if "averageUserRating" in item else None,
        "userRatingCount": ratings,
        "userRatingCountForCurrentVersion": item.get("userRatingCountForCurrentVersion", 0),
        "version": item.get("version"),
        "releaseDate": release_date,
        "currentVersionReleaseDate": last_update,
        "daysSinceRelease": days_since_release,
        "daysSinceLastUpdate": days_since_update,
        "abandonwareOpportunity": abandonware_candidate,
        "fileSizeMB": size_mb,
        "contentAdvisoryRating": item.get("contentAdvisoryRating"),
        "advisories": item.get("advisories", []),
        "supportedLanguagesCount": len(langs),
        "supportedLanguages": langs[:25],
        "trackViewUrl": item.get("trackViewUrl"),
    }
    if media:
        formatted["media_assets"] = media
    return formatted


def _extract_rss_label(obj: Any) -> str | None:
    if isinstance(obj, dict):
        val = obj.get("label")
        return str(val) if val is not None else None
    if isinstance(obj, (str, int, float)):
        return str(obj)
    return None


def parse_apple_reviews_rss(
    payload: dict[str, Any], country: str, sort_by: str = "mostRecent"
) -> list[dict[str, Any]]:
    """Parse Apple iTunes customer reviews JSON RSS payload into normalized review dicts."""
    feed = payload.get("feed")
    if not isinstance(feed, dict):
        return []
    raw_entries = feed.get("entry")
    if isinstance(raw_entries, dict):
        entries = [raw_entries]
    elif isinstance(raw_entries, list):
        entries = raw_entries
    else:
        return []

    parsed: list[dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, dict) or "im:rating" not in entry:
            continue
        rating_str = _extract_rss_label(entry.get("im:rating"))
        try:
            rating = int(str(rating_str))
        except (TypeError, ValueError):
            continue
        author_obj = entry.get("author")
        author_name = (
            _extract_rss_label(author_obj.get("name")) if isinstance(author_obj, dict) else None
        )
        vote_sum_raw = _extract_rss_label(entry.get("im:voteSum"))
        vote_count_raw = _extract_rss_label(entry.get("im:voteCount"))
        rev = {
            "source": "apple_app_store",
            "country": country,
            "sort_feed": sort_by,
            "id": _extract_rss_label(entry.get("id")),
            "rating": rating,
            "title": _extract_rss_label(entry.get("title")) or "",
            "content": _extract_rss_label(entry.get("content")) or "",
            "author": author_name,
            "version": _extract_rss_label(entry.get("im:version")),
            "updated": _extract_rss_label(entry.get("updated")),
            "vote_sum": int(vote_sum_raw) if str(vote_sum_raw or "").isdigit() else 0,
            "vote_count": int(vote_count_raw) if str(vote_count_raw or "").isdigit() else 0,
        }
        rev["signal_bucket"] = classify_review_signal(rev)
        parsed.append(rev)
    return parsed


def fetch_apple_reviews(
    track_id: int | str,
    country: str,
    timeout: float = 6.0,
    raw_collector: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Fetch both mostRecent and mostHelpful RSS feeds (deduped) so review-prompt spam doesn't bury complaints."""
    combined: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    for sort_mode in ("mostRecent", "mostHelpful"):
        reviews_url = (
            f"https://itunes.apple.com/{country}/rss/customerreviews/id={track_id}/sortBy={sort_mode}/json"
        )
        resp = fetch_url(reviews_url, timeout=timeout)
        record_fetched_url(raw_collector, url=reviews_url, source_type=f"itunes_reviews_{sort_mode}", resp=resp)
        if not resp.get("ok"):
            continue
        try:
            payload = json.loads(resp["text"])
        except json.JSONDecodeError:
            continue
        if not isinstance(payload, dict) or "feed" not in payload:
            continue

        if raw_collector is not None:
            raw_collector["raw_captures"]["apple_itunes"]["reviews_rss_raw"].append(
                {
                    "country": country,
                    "sort_by": sort_mode,
                    "url": reviews_url,
                    "payload": payload,
                }
            )

        feed_reviews = parse_apple_reviews_rss(payload, country=country, sort_by=sort_mode)
        for rev in feed_reviews:
            key = str(rev.get("id") or rev.get("content") or "")
            if key and key not in seen_ids:
                seen_ids.add(key)
                combined.append(rev)

    append_raw_reviews(raw_collector, combined)
    return combined


def probe_apple_store(
    app_arg: str,
    country: str = "us",
    timeout: float = 6.0,
    raw_collector: dict[str, Any] | None = None,
) -> dict[str, Any]:
    app_id, resolved_country, search_term = parse_app_store_identifier(app_arg, country)

    if app_id:
        api_url = f"https://itunes.apple.com/lookup?id={urllib.parse.quote(app_id)}&country={resolved_country}"
        source_type = "itunes_lookup"
    else:
        assert search_term is not None
        q = urllib.parse.quote(search_term)
        api_url = f"https://itunes.apple.com/search?term={q}&entity=software,macSoftware&limit=3&country={resolved_country}"
        source_type = "itunes_search"

    resp = fetch_url(api_url, timeout=timeout)
    record_fetched_url(raw_collector, url=api_url, source_type=source_type, resp=resp)
    if not resp.get("ok"):
        return {"query": app_arg, "found": False, "reason": resp.get("reason")}

    try:
        payload = json.loads(resp["text"])
    except json.JSONDecodeError:
        return {"query": app_arg, "found": False, "reason": "Invalid JSON from iTunes API"}

    if raw_collector is not None:
        raw_collector["raw_captures"]["apple_itunes"]["lookup_or_search_raw"] = payload

    results = payload.get("results") or []
    if not results:
        return {"query": app_arg, "country": resolved_country, "found": False}

    primary = format_itunes_app(results[0])
    other_matches = [format_itunes_app(r) for r in results[1:3]]

    if raw_collector is not None and primary.get("media_assets"):
        raw_collector["media_assets"]["apple_app_store"] = dict(primary["media_assets"])

    # Fetch public App Store web HTML to extract official In-App Purchase (IAP) price tiers
    in_app_purchases: list[dict[str, str]] = []
    track_view_url = primary.get("trackViewUrl")
    if isinstance(track_view_url, str) and "apps.apple.com/" in track_view_url:
        web_resp = fetch_url(track_view_url, timeout=timeout)
        record_fetched_url(raw_collector, url=track_view_url, source_type="apple_store_web_html", resp=web_resp)
        if web_resp.get("ok"):
            in_app_purchases = parse_apple_web_iap_tiers(web_resp["text"])
            if in_app_purchases:
                primary["in_app_purchases"] = in_app_purchases
                if raw_collector is not None:
                    raw_collector["raw_captures"]["apple_itunes"]["web_iap_tiers"] = in_app_purchases

    # Automatically fetch developer sister-app matrix via artistId
    sister_apps: list[dict[str, Any]] = []
    artist_id = results[0].get("artistId")
    if artist_id:
        matrix_url = (
            f"https://itunes.apple.com/lookup?id={artist_id}"
            f"&entity=software,macSoftware&limit=15&country={resolved_country}"
        )
        matrix_resp = fetch_url(matrix_url, timeout=timeout)
        record_fetched_url(
            raw_collector, url=matrix_url, source_type="itunes_artist_matrix", resp=matrix_resp
        )
        if matrix_resp.get("ok"):
            try:
                matrix_payload = json.loads(matrix_resp["text"])
                if raw_collector is not None:
                    raw_collector["raw_captures"]["apple_itunes"]["sister_apps_matrix_raw"] = (
                        matrix_payload
                    )
                matrix_data = matrix_payload.get("results") or []
                for entry in matrix_data:
                    if entry.get("wrapperType") == "software" and entry.get("trackId") != primary["trackId"]:
                        sister_apps.append(
                            {
                                "trackId": entry.get("trackId"),
                                "trackName": entry.get("trackName"),
                                "kind": entry.get("kind"),
                                "primaryGenreName": entry.get("primaryGenreName"),
                                "userRatingCount": entry.get("userRatingCount", 0),
                                "averageUserRating": entry.get("averageUserRating"),
                                "releaseDate": entry.get("releaseDate"),
                                "formattedPrice": entry.get("formattedPrice"),
                            }
                        )
            except json.JSONDecodeError:
                pass

    non_en_langs = [
        lg.upper() for lg in primary.get("supportedLanguages", []) if lg.upper() not in ("EN", "EN-US", "EN-GB")
    ]
    us_ratings = int(primary.get("userRatingCount") or 0)
    non_us_geo_warning = bool(
        resolved_country == "us" and us_ratings < 5 and len(non_en_langs) > 0
    )

    # Sample up to 3 mapped non-US storefronts whenever non-English languages exist (catches both <5 US
    # hidden winners AND apps with 30 US ratings / 3,000 JP or DE ratings)
    non_us_samples: list[dict[str, Any]] = []
    if resolved_country == "us" and len(non_en_langs) > 0 and primary.get("trackId"):
        target_countries: list[str] = []
        max_geo = 2 if us_ratings < 5 else 3
        for lg in non_en_langs:
            cc = LANG_TO_NON_US_COUNTRY.get(lg[:2])
            if cc and cc not in target_countries:
                target_countries.append(cc)
            if len(target_countries) >= max_geo:
                break
        for cc in target_countries:
            geo_url = f"https://itunes.apple.com/lookup?id={primary['trackId']}&country={cc}"
            geo_resp = fetch_url(geo_url, timeout=timeout)
            record_fetched_url(
                raw_collector, url=geo_url, source_type="itunes_geo_sample", resp=geo_resp
            )
            if geo_resp.get("ok"):
                try:
                    geo_payload = json.loads(geo_resp["text"])
                    if raw_collector is not None:
                        raw_collector["raw_captures"]["apple_itunes"]["non_us_storefronts_raw"][cc] = (
                            geo_payload
                        )
                    geo_items = geo_payload.get("results") or []
                    if geo_items:
                        geo_app = geo_items[0]
                        non_us_samples.append(
                            {
                                "country": cc,
                                "userRatingCount": int(geo_app.get("userRatingCount") or 0),
                                "averageUserRating": (
                                    round(float(geo_app["averageUserRating"]), 2)
                                    if "averageUserRating" in geo_app
                                    else None
                                ),
                            }
                        )
                except json.JSONDecodeError:
                    pass

    # Fetch public App Store customer reviews RSS (full reviews archived to disk; counts only in stdout)
    fetched_reviews: list[dict[str, Any]] = []
    review_countries: list[str] = []
    if primary.get("trackId"):
        primary_reviews = fetch_apple_reviews(
            primary["trackId"],
            country=resolved_country,
            timeout=timeout,
            raw_collector=raw_collector,
        )
        review_countries.append(resolved_country)
        fetched_reviews.extend(primary_reviews)

        if non_us_samples:
            top_geo = max(non_us_samples, key=lambda item: item["userRatingCount"])
            should_pull_geo_reviews = (
                top_geo["userRatingCount"] > 0
                and top_geo["country"] not in review_countries
                and (not primary_reviews or top_geo["userRatingCount"] >= max(20, us_ratings * 2))
            )
            if should_pull_geo_reviews:
                geo_reviews = fetch_apple_reviews(
                    primary["trackId"],
                    country=top_geo["country"],
                    timeout=timeout,
                    raw_collector=raw_collector,
                )
                review_countries.append(top_geo["country"])
                fetched_reviews.extend(geo_reviews)

    hidden_winner = any(
        s["userRatingCount"] >= 20 and s["userRatingCount"] > max(5, us_ratings)
        for s in non_us_samples
    )

    return {
        "query": app_arg,
        "country": resolved_country,
        "found": True,
        "primary_app": primary,
        "in_app_purchases_count": len(in_app_purchases),
        "non_us_geo_check_recommended": non_us_geo_warning,
        "non_us_storefront_samples": non_us_samples,
        "non_us_hidden_winner_detected": hidden_winner,
        "developer_sister_apps_count": len(sister_apps),
        "developer_sister_apps": sister_apps,
        "other_search_candidates": other_matches,
        "reviews_summary": summarize_reviews(fetched_reviews, review_countries),
    }


def parse_google_play_identifier(play_arg: str, default_country: str = "us") -> tuple[str | None, str]:
    """Return (package_id, country_code) from a Google Play URL or Android package ID."""
    cleaned = play_arg.strip()
    if "play.google.com/store/apps" in cleaned.lower():
        parsed = urllib.parse.urlparse(normalize_url(cleaned))
        qs = urllib.parse.parse_qs(parsed.query)
        pkg = (qs.get("id") or [None])[0]
        gl = (qs.get("gl") or [default_country])[0]
        return (pkg.strip() if pkg else None), gl.lower()

    if re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z0-9_]+)+", cleaned):
        return cleaned, default_country.lower()

    return None, default_country.lower()


def parse_installs_bracket_lower_bound(bracket: str | None) -> int:
    if not bracket:
        return 0
    m = re.match(r"^\s*([\d,\.]+)\s*([KMB])?\+?\s*$", bracket.strip(), flags=re.IGNORECASE)
    if not m:
        return 0
    try:
        num = float(m.group(1).replace(",", ""))
    except ValueError:
        return 0
    mult = {"K": 1_000, "M": 1_000_000, "B": 1_000_000_000}.get((m.group(2) or "").upper(), 1)
    return int(num * mult)


def extract_google_play_json_ld(html: str) -> list[dict[str, Any]]:
    """Extract all valid JSON-LD objects embedded in a Google Play page."""
    results: list[dict[str, Any]] = []
    for match in re.finditer(
        r'<script[^>]+type=["\']application/ld\+json["\'][^>]*>(.*?)</script>',
        html,
        flags=re.IGNORECASE | re.DOTALL,
    ):
        raw_blob = match.group(1).strip()
        if not raw_blob:
            continue
        try:
            obj = json.loads(raw_blob)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            results.append(obj)
        elif isinstance(obj, list):
            results.extend(item for item in obj if isinstance(item, dict))
    return results


def _walk_play_af_reviews(node: Any, country: str, out: list[dict[str, Any]]) -> None:
    if not isinstance(node, list):
        return
    if (
        len(node) >= 6
        and isinstance(node[0], str)
        and len(node[0]) >= 6
        and isinstance(node[1], list)
        and len(node[1]) >= 1
        and isinstance(node[1][0], str)
        and isinstance(node[2], int)
        and 1 <= node[2] <= 5
        and isinstance(node[4], str)
        and len(node[4].strip()) >= 3
        and isinstance(node[5], list)
        and len(node[5]) >= 1
        and isinstance(node[5][0], int)
        and node[5][0] > 1_000_000_000
    ):
        updated_iso: str | None = None
        try:
            updated_iso = (
                datetime.fromtimestamp(node[5][0], tz=timezone.utc)
                .isoformat()
                .replace("+00:00", "Z")
            )
        except (OSError, OverflowError, ValueError):
            updated_iso = None
        vote_count = node[6] if len(node) > 6 and isinstance(node[6], int) else 0
        version = node[10] if len(node) > 10 and isinstance(node[10], str) else None
        rev = {
            "source": "google_play",
            "country": country,
            "id": node[0],
            "rating": node[2],
            "title": "",
            "content": node[4].strip(),
            "author": node[1][0].strip(),
            "version": version,
            "updated": updated_iso,
            "vote_sum": vote_count,
            "vote_count": vote_count,
        }
        rev["signal_bucket"] = classify_review_signal(rev)
        out.append(rev)
        return

    for child in node:
        if isinstance(child, list):
            _walk_play_af_reviews(child, country, out)


def extract_google_play_reviews(
    html: str, json_ld_list: list[dict[str, Any]], country: str
) -> list[dict[str, Any]]:
    """Extract embedded public reviews from Google Play JSON-LD or AF_initDataCallback blocks."""
    raw_found: list[dict[str, Any]] = []

    for obj in json_ld_list:
        reviews = obj.get("review")
        if isinstance(reviews, dict):
            reviews = [reviews]
        if not isinstance(reviews, list):
            continue
        for rev in reviews:
            if not isinstance(rev, dict):
                continue
            rating_obj = rev.get("reviewRating") or {}
            rating_val = rating_obj.get("ratingValue") if isinstance(rating_obj, dict) else None
            try:
                rating = int(round(float(str(rating_val))))
            except (TypeError, ValueError):
                continue
            body = str(rev.get("reviewBody") or "").strip()
            if not body:
                continue
            author_obj = rev.get("author")
            author = (
                author_obj.get("name")
                if isinstance(author_obj, dict)
                else (str(author_obj) if author_obj else None)
            )
            item = {
                "source": "google_play",
                "country": country,
                "id": rev.get("@id"),
                "rating": rating,
                "title": str(rev.get("name") or ""),
                "content": body,
                "author": author,
                "version": None,
                "updated": rev.get("datePublished"),
                "vote_sum": 0,
                "vote_count": 0,
            }
            item["signal_bucket"] = classify_review_signal(item)
            raw_found.append(item)

    decoder = json.JSONDecoder()
    for match in re.finditer(r"AF_initDataCallback\s*\(\s*\{", html):
        data_pos = html.find("data:", match.end(), min(len(html), match.end() + 400))
        if data_pos == -1:
            continue
        start = data_pos + len("data:")
        while start < len(html) and html[start].isspace():
            start += 1
        if start >= len(html) or html[start] not in ("[", "{"):
            continue
        try:
            parsed_data, _ = decoder.raw_decode(html, start)
        except json.JSONDecodeError:
            continue
        _walk_play_af_reviews(parsed_data, country, raw_found)

    deduped: list[dict[str, Any]] = []
    seen: set[str] = set()
    for rev in raw_found:
        key = str(rev.get("id") or rev.get("content") or "")
        if key and key not in seen:
            seen.add(key)
            deduped.append(rev)
    return deduped


def probe_google_play(
    play_arg: str,
    country: str = "us",
    timeout: float = 6.0,
    raw_collector: dict[str, Any] | None = None,
) -> dict[str, Any]:
    pkg_id, resolved_country = parse_google_play_identifier(play_arg, default_country=country)
    if not pkg_id:
        return {
            "query": play_arg,
            "found": False,
            "reason": "Could not parse Google Play package ID from input",
        }

    play_url = (
        f"https://play.google.com/store/apps/details?id={urllib.parse.quote(pkg_id)}"
        f"&hl=en&gl={resolved_country}"
    )
    resp = fetch_url(play_url, timeout=timeout)
    record_fetched_url(raw_collector, url=play_url, source_type="google_play_store", resp=resp)
    if not resp.get("ok"):
        return {
            "query": play_arg,
            "packageId": pkg_id,
            "country": resolved_country,
            "found": False,
            "anti_bot_or_waf_blocked": resp.get("anti_bot_or_waf_blocked", False),
            "reason": resp.get("reason"),
        }

    html = resp["text"]
    json_ld_list = extract_google_play_json_ld(html)
    app_ld = next(
        (
            obj
            for obj in json_ld_list
            if str(obj.get("@type") or "").lower() in ("softwareapplication", "mobileapplication")
        ),
        json_ld_list[0] if json_ld_list else {},
    )

    title = app_ld.get("name")
    if not title:
        t_match = re.search(r"<title[^>]*>(.*?)</title>", html, flags=re.IGNORECASE | re.DOTALL)
        if t_match:
            title = re.sub(r"\s*-\s*Apps on Google Play\s*$", "", html_lib.unescape(t_match.group(1)).strip())

    author_obj = app_ld.get("author")
    developer = (
        author_obj.get("name")
        if isinstance(author_obj, dict)
        else (str(author_obj) if author_obj else None)
    )

    agg = app_ld.get("aggregateRating") if isinstance(app_ld.get("aggregateRating"), dict) else {}
    rating_val = agg.get("ratingValue")
    rating_count_val = agg.get("ratingCount")
    try:
        rating = round(float(str(rating_val)), 2) if rating_val is not None else None
    except ValueError:
        rating = None
    try:
        rating_count = int(str(rating_count_val).replace(",", "")) if rating_count_val is not None else None
    except ValueError:
        rating_count = None

    offers = app_ld.get("offers")
    offer_obj = offers[0] if isinstance(offers, list) and offers else (offers if isinstance(offers, dict) else {})
    price = str(offer_obj.get("price")) if isinstance(offer_obj, dict) and offer_obj.get("price") is not None else None
    currency = offer_obj.get("priceCurrency") if isinstance(offer_obj, dict) else None

    installs_bracket: str | None = None
    inst_match = re.search(r'\["(\d[\d,\.]*[KMB]?\+)",\s*\d+,\s*\d+', html)
    if not inst_match:
        inst_match = re.search(
            r">(\d[\d,\.]*[KMB]?\+)\s*</[^>]+>\s*<[^>]*>\s*Downloads\b",
            html,
            flags=re.IGNORECASE,
        )
    if inst_match:
        installs_bracket = inst_match.group(1)

    updated_on: str | None = None
    upd_match = re.search(
        r"Updated on\s*</[^>]+>\s*<[^>]*>\s*([A-Z][a-z]{2,8}\s+\d{1,2},\s+\d{4})\s*<",
        html,
    )
    if upd_match:
        updated_on = upd_match.group(1)
    days_since_update = compute_days_from_flexible_date(updated_on)
    installs_lower = parse_installs_bracket_lower_bound(installs_bracket)
    abandonware_candidate = bool(
        days_since_update is not None
        and days_since_update >= 180
        and ((rating_count or 0) >= 100 or installs_lower >= 10_000)
    )

    # Extract official Google Play media assets
    play_media: dict[str, Any] = {}
    if isinstance(app_ld.get("image"), str):
        play_media["icon_url"] = app_ld["image"]
    raw_shots = app_ld.get("screenshot")
    if isinstance(raw_shots, str):
        play_media["screenshot_urls"] = [raw_shots]
    elif isinstance(raw_shots, list):
        play_media["screenshot_urls"] = [s for s in raw_shots if isinstance(s, str)][:6]
    if raw_collector is not None and play_media:
        raw_collector["media_assets"]["google_play"] = play_media

    reviews = extract_google_play_reviews(html, json_ld_list, country=resolved_country)
    append_raw_reviews(raw_collector, reviews)

    full_meta = {
        "packageId": pkg_id,
        "country": resolved_country,
        "url": resp["final_url"],
        "title": title,
        "developer": developer,
        "category": app_ld.get("applicationCategory"),
        "operatingSystem": app_ld.get("operatingSystem"),
        "contentRating": app_ld.get("contentRating"),
        "rating": rating,
        "ratingCount": rating_count,
        "installsBracket": installs_bracket,
        "price": price,
        "currency": currency,
        "updatedOn": updated_on,
        "daysSinceLastUpdate": days_since_update,
        "abandonwareOpportunity": abandonware_candidate,
        "media_assets": play_media,
        "description": app_ld.get("description"),
        "headers": resp.get("headers") or {},
    }

    if raw_collector is not None:
        raw_collector["raw_captures"]["google_play"]["json_ld_raw"] = json_ld_list
        raw_collector["raw_captures"]["google_play"]["metadata_full"] = full_meta

    return {
        "query": play_arg,
        "packageId": pkg_id,
        "country": resolved_country,
        "found": bool(title or json_ld_list or installs_bracket),
        "title": title,
        "developer": developer,
        "category": app_ld.get("applicationCategory"),
        "contentRating": app_ld.get("contentRating"),
        "rating": rating,
        "ratingCount": rating_count,
        "installsBracket": installs_bracket,
        "price": price,
        "currency": currency,
        "updatedOn": updated_on,
        "daysSinceLastUpdate": days_since_update,
        "abandonwareOpportunity": abandonware_candidate,
        "media_assets": play_media,
        "url": resp["final_url"],
        "reviews_summary": summarize_reviews(reviews, [resolved_country]),
    }


def probe_wordpress_plugin(
    wp_arg: str,
    timeout: float = 6.0,
    raw_collector: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Probe official WordPress.org Plugin Information API (zero-auth JSON)."""
    cleaned = wp_arg.strip()
    m = re.search(r"wordpress\.org/plugins/([a-zA-Z0-9_-]+)", cleaned, flags=re.IGNORECASE)
    slug = m.group(1).lower() if m else cleaned.strip("/").lower()
    if not re.fullmatch(r"[a-z0-9_-]{2,80}", slug):
        return {"query": wp_arg, "found": False, "reason": "Could not parse WordPress plugin slug"}

    api_url = (
        f"https://api.wordpress.org/plugins/info/1.2/?action=plugin_information"
        f"&request[slug]={urllib.parse.quote(slug)}"
        "&request[fields][active_installs]=1&request[fields][ratings]=1"
        "&request[fields][banners]=1&request[fields][icons]=1&request[fields][sections]=0"
    )
    resp = fetch_url(api_url, timeout=timeout)
    record_fetched_url(raw_collector, url=api_url, source_type="wordpress_plugin_api", resp=resp)
    if not resp.get("ok"):
        return {"query": wp_arg, "slug": slug, "found": False, "reason": resp.get("reason")}

    try:
        payload = json.loads(resp["text"])
    except json.JSONDecodeError:
        return {"query": wp_arg, "slug": slug, "found": False, "reason": "Invalid JSON from WordPress API"}

    if not isinstance(payload, dict) or payload.get("error"):
        return {"query": wp_arg, "slug": slug, "found": False, "reason": str(payload.get("error"))}

    if raw_collector is not None:
        raw_collector["raw_captures"]["ecosystems"]["wordpress"].append(payload)

    active_installs = int(payload.get("active_installs") or 0)
    last_updated = payload.get("last_updated")
    days_since_update = compute_days_from_flexible_date(str(last_updated) if last_updated else None)
    raw_rating = payload.get("rating")
    star_rating = round(float(raw_rating) / 20.0, 2) if isinstance(raw_rating, (int, float)) else None
    abandonware = bool(
        active_installs >= 5_000 and days_since_update is not None and days_since_update >= 180
    )

    media: dict[str, Any] = {}
    if isinstance(payload.get("icons"), dict):
        icon = payload["icons"].get("2x") or payload["icons"].get("1x") or payload["icons"].get("svg")
        if icon:
            media["icon_url"] = icon
    if isinstance(payload.get("banners"), dict):
        banner = payload["banners"].get("high") or payload["banners"].get("low")
        if banner:
            media["banner_url"] = banner
    if raw_collector is not None and media:
        raw_collector["media_assets"]["ecosystems"][f"wordpress:{slug}"] = media

    return {
        "slug": slug,
        "found": True,
        "name": html_lib.unescape(str(payload.get("name") or slug)),
        "version": payload.get("version"),
        "author": re.sub(r"<[^>]+>", "", str(payload.get("author") or "")).strip() or None,
        "active_installs": active_installs,
        "downloaded": payload.get("downloaded"),
        "average_star_rating": star_rating,
        "num_ratings": int(payload.get("num_ratings") or 0),
        "ratings_breakdown": payload.get("ratings") if isinstance(payload.get("ratings"), dict) else {},
        "tested_wp_version": payload.get("tested"),
        "last_updated": last_updated,
        "daysSinceLastUpdate": days_since_update,
        "abandonwareOpportunity": abandonware,
        "url": f"https://wordpress.org/plugins/{slug}/",
        "reviews_1star_url": f"https://wordpress.org/support/plugin/{slug}/reviews/?filter=1",
        "media_assets": media,
    }


def probe_npm_package(
    npm_arg: str,
    timeout: float = 6.0,
    raw_collector: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Probe official npm Registry & last-month Downloads APIs."""
    cleaned = npm_arg.strip()
    m = re.search(r"npmjs\.com/package/(@[^/?#]+/[^/?#]+|[^/?#]+)", cleaned, flags=re.IGNORECASE)
    pkg = m.group(1) if m else cleaned.strip("/")
    if not pkg or " " in pkg:
        return {"query": npm_arg, "found": False, "reason": "Could not parse npm package name"}

    encoded_pkg = urllib.parse.quote(pkg, safe="@/")
    reg_url = f"https://registry.npmjs.org/{encoded_pkg}"
    reg_resp = fetch_url(reg_url, timeout=timeout)
    record_fetched_url(raw_collector, url=reg_url, source_type="npm_registry_api", resp=reg_resp)
    if not reg_resp.get("ok"):
        return {"query": npm_arg, "package": pkg, "found": False, "reason": reg_resp.get("reason")}

    try:
        reg_json = json.loads(reg_resp["text"])
    except json.JSONDecodeError:
        return {"query": npm_arg, "package": pkg, "found": False, "reason": "Invalid JSON from npm registry"}

    dl_url = f"https://api.npmjs.org/downloads/point/last-month/{encoded_pkg}"
    dl_resp = fetch_url(dl_url, timeout=timeout)
    record_fetched_url(raw_collector, url=dl_url, source_type="npm_downloads_api", resp=dl_resp)
    downloads_30d: int | None = None
    if dl_resp.get("ok"):
        try:
            dl_json = json.loads(dl_resp["text"])
            if isinstance(dl_json.get("downloads"), int):
                downloads_30d = dl_json["downloads"]
        except json.JSONDecodeError:
            pass

    dist_tags = reg_json.get("dist-tags") if isinstance(reg_json.get("dist-tags"), dict) else {}
    latest_ver = dist_tags.get("latest")
    time_map = reg_json.get("time") if isinstance(reg_json.get("time"), dict) else {}
    last_published = time_map.get(str(latest_ver)) or time_map.get("modified")
    days_since_pub = compute_days_since(str(last_published) if last_published else None)
    abandonware = bool(
        (downloads_30d or 0) >= 5_000 and days_since_pub is not None and days_since_pub >= 180
    )

    if raw_collector is not None:
        raw_collector["raw_captures"]["ecosystems"]["npm"].append(
            {"package": pkg, "latest": latest_ver, "time": time_map, "downloads_30d": downloads_30d}
        )

    return {
        "package": pkg,
        "found": True,
        "latest_version": latest_ver,
        "downloads_last_30d": downloads_30d,
        "created_at": time_map.get("created"),
        "last_published_at": last_published,
        "daysSinceLastUpdate": days_since_pub,
        "abandonwareOpportunity": abandonware,
        "license": reg_json.get("license"),
        "homepage": reg_json.get("homepage"),
        "url": f"https://www.npmjs.com/package/{pkg}",
    }


def probe_github_repo(
    gh_arg: str,
    timeout: float = 6.0,
    raw_collector: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Probe public GitHub repository metadata via api.github.com."""
    cleaned = gh_arg.strip()
    m = re.search(r"github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)", cleaned)
    repo_slug = m.group(1) if m else cleaned.strip("/")
    repo_slug = re.sub(r"\.git$", "", repo_slug)
    parts = [p for p in repo_slug.split("/") if p]
    if len(parts) < 2 or parts[0].lower() in GITHUB_NON_REPO_PREFIXES:
        return {"query": gh_arg, "found": False, "reason": "Could not parse GitHub owner/repo"}
    full_name = f"{parts[0]}/{parts[1]}"

    api_url = f"https://api.github.com/repos/{full_name}"
    resp = fetch_url(api_url, timeout=timeout)
    record_fetched_url(raw_collector, url=api_url, source_type="github_repo_api", resp=resp)
    if not resp.get("ok"):
        return {"query": gh_arg, "repo": full_name, "found": False, "reason": resp.get("reason")}

    try:
        data = json.loads(resp["text"])
    except json.JSONDecodeError:
        return {"query": gh_arg, "repo": full_name, "found": False, "reason": "Invalid JSON from GitHub API"}

    if raw_collector is not None:
        raw_collector["raw_captures"]["ecosystems"]["github"].append(data)

    stars = int(data.get("stargazers_count") or 0)
    pushed_at = data.get("pushed_at")
    days_since_push = compute_days_since(str(pushed_at) if pushed_at else None)
    abandonware = bool(
        (stars >= 500 and days_since_push is not None and days_since_push >= 180)
        or bool(data.get("archived"))
    )
    owner = data.get("owner") if isinstance(data.get("owner"), dict) else {}
    lic = data.get("license") if isinstance(data.get("license"), dict) else {}

    return {
        "repo": full_name,
        "found": True,
        "owner_type": owner.get("type"),
        "stars": stars,
        "forks": int(data.get("forks_count") or 0),
        "open_issues": int(data.get("open_issues_count") or 0),
        "language": data.get("language"),
        "license": lic.get("spdx_id"),
        "archived": bool(data.get("archived")),
        "created_at": data.get("created_at"),
        "pushed_at": pushed_at,
        "daysSinceLastUpdate": days_since_push,
        "abandonwareOpportunity": abandonware,
        "homepage": data.get("homepage"),
        "url": data.get("html_url") or f"https://github.com/{full_name}",
    }


def probe_chrome_extension(
    chrome_arg: str,
    timeout: float = 6.0,
    raw_collector: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Probe public Chrome Web Store detail page for WAU, ratings, update date, and trader disclosure."""
    cleaned = chrome_arg.strip()
    if re.fullmatch(r"[a-p]{32}", cleaned):
        ext_url = f"https://chromewebstore.google.com/detail/{cleaned}?hl=en"
    elif "chrome.google.com/webstore/detail" in cleaned or "chromewebstore.google.com/detail" in cleaned:
        ext_url = normalize_url(cleaned)
        if "hl=" not in ext_url:
            ext_url += ("&" if "?" in ext_url else "?") + "hl=en"
    else:
        return {"query": chrome_arg, "found": False, "reason": "Provide Chrome Web Store URL or 32-char ID"}

    resp = fetch_url(ext_url, timeout=timeout)
    record_fetched_url(raw_collector, url=ext_url, source_type="chrome_web_store", resp=resp)
    if not resp.get("ok"):
        return {"query": chrome_arg, "url": ext_url, "found": False, "reason": resp.get("reason")}

    html = resp["text"]
    plain = html_to_plain_text(html)

    t_match = re.search(r"<title[^>]*>(.*?)</title>", html, flags=re.IGNORECASE | re.DOTALL)
    title = (
        re.sub(r"\s*-\s*Chrome Web Store\s*$", "", html_lib.unescape(t_match.group(1)).strip())
        if t_match
        else None
    )

    wau: int | None = None
    wau_match = re.search(r"\b(\d{1,3}(?:,\d{3})+|\d+)\+?\s+users\b", plain, flags=re.IGNORECASE)
    if wau_match:
        try:
            wau = int(wau_match.group(1).replace(",", ""))
        except ValueError:
            wau = None

    rating: float | None = None
    rating_count: int | None = None
    for ld in extract_google_play_json_ld(html):
        agg = ld.get("aggregateRating") if isinstance(ld.get("aggregateRating"), dict) else {}
        if agg.get("ratingValue") is not None:
            try:
                rating = round(float(str(agg["ratingValue"])), 2)
                rating_count = int(str(agg.get("ratingCount") or 0).replace(",", ""))
                break
            except ValueError:
                pass
    if rating is None:
        rm = re.search(r"\b([1-5]\.\d)\s*\(\s*(\d[\d,]*)\s*(?:ratings?)?\)", plain, flags=re.IGNORECASE)
        if rm:
            rating = float(rm.group(1))
            rating_count = int(rm.group(2).replace(",", ""))

    upd_match = re.search(
        r"Updated\s*\n?\s*([A-Z][a-z]{2,8}\s+\d{1,2},\s+\d{4}|\d{4}-\d{2}-\d{2})",
        plain,
    )
    updated_on = upd_match.group(1) if upd_match else None
    days_since_update = compute_days_from_flexible_date(updated_on)
    abandonware = bool((wau or 0) >= 5_000 and days_since_update is not None and days_since_update >= 180)
    trader_disclosed = bool(re.search(r"\bThis developer has identified itself as a trader\b", plain, re.I))
    media = extract_web_media_assets(html, resp["final_url"])

    summary = {
        "url": resp["final_url"],
        "found": bool(title or wau is not None),
        "title": title,
        "weekly_active_users": wau,
        "rating": rating,
        "ratingCount": rating_count,
        "updatedOn": updated_on,
        "daysSinceLastUpdate": days_since_update,
        "abandonwareOpportunity": abandonware,
        "eu_trader_disclosure_present": trader_disclosed,
        "media_assets": media,
    }
    if raw_collector is not None:
        raw_collector["raw_captures"]["ecosystems"]["chrome_web_store"].append(
            {**summary, "plain_text_excerpt": plain[:12_000]}
        )
        if media:
            raw_collector["media_assets"]["ecosystems"][f"chrome:{title or 'ext'}"] = media
    return summary


def probe_shopify_app(
    shopify_arg: str,
    timeout: float = 6.0,
    raw_collector: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Probe public Shopify App Store listing for ratings, pricing tiers, and developer name."""
    cleaned = shopify_arg.strip()
    m = re.search(r"apps\.shopify\.com/([a-zA-Z0-9_-]+)", cleaned, flags=re.IGNORECASE)
    slug = m.group(1).lower() if m else cleaned.strip("/").lower()
    if not re.fullmatch(r"[a-z0-9_-]{2,80}", slug):
        return {"query": shopify_arg, "found": False, "reason": "Could not parse Shopify app slug"}

    app_url = f"https://apps.shopify.com/{slug}"
    resp = fetch_url(app_url, timeout=timeout)
    record_fetched_url(raw_collector, url=app_url, source_type="shopify_app_store", resp=resp)
    if not resp.get("ok"):
        return {"query": shopify_arg, "slug": slug, "found": False, "reason": resp.get("reason")}

    html = resp["text"]
    ld_list = extract_google_play_json_ld(html)
    app_ld = ld_list[0] if ld_list else {}
    agg = app_ld.get("aggregateRating") if isinstance(app_ld.get("aggregateRating"), dict) else {}
    rating = round(float(str(agg["ratingValue"])), 2) if agg.get("ratingValue") is not None else None
    rating_count = (
        int(str(agg["ratingCount"]).replace(",", "")) if agg.get("ratingCount") is not None else None
    )
    pricing = extract_pricing_clues(html)
    media = extract_web_media_assets(html, resp["final_url"])

    summary = {
        "slug": slug,
        "url": resp["final_url"],
        "found": True,
        "name": app_ld.get("name") or slug,
        "rating": rating,
        "ratingCount": rating_count,
        "price_mentions": pricing.get("price_mentions") or [],
        "free_trial_mentioned": pricing.get("free_trial_mentioned"),
        "media_assets": media,
    }
    if raw_collector is not None:
        raw_collector["raw_captures"]["ecosystems"]["shopify_app_store"].append(summary)
        if media:
            raw_collector["media_assets"]["ecosystems"][f"shopify:{slug}"] = media
    return summary


def build_visual_handoff_pack(report: dict[str, Any]) -> dict[str, Any]:
    """Build public evidence manifest, official media asset URLs, shotlist & TTS hints (zero private jargon)."""
    shots: list[dict[str, str]] = []
    tts_hints: dict[str, str] = {}
    media_manifest: dict[str, Any] = {}

    dom = report.get("domain_forensics") or {}
    if dom.get("reachable"):
        final_url = dom.get("final_url") or dom.get("target_url", "")
        if dom.get("media_assets"):
            media_manifest["web"] = dom["media_assets"]
        shots.append(
            {
                "shot_id": "proof_01_aha_landing",
                "url": final_url,
                "focus_target": "首屏核心价值主张、激活摩擦路径与广告像素线索",
                "suggested_duration": "25-30s",
                "visual_pattern": "首屏交互与归因实录",
            }
        )
        key_urls = dom.get("discovered_key_urls") or {}
        pricing_url = (dom.get("pricing_forensics") or {}).get("url") or key_urls.get("pricing")
        if pricing_url:
            shots.append(
                {
                    "shot_id": "proof_02_pricing_paywall",
                    "url": pricing_url,
                    "focus_target": "默认勾选档位（周/年/积分包）、免费层重置规则与收款通道域名高亮",
                    "suggested_duration": "25-30s",
                    "visual_pattern": "定价档位与收款通道特写",
                }
            )
        privacy_url = (dom.get("privacy_forensics") or {}).get("url") or key_urls.get("privacy")
        if privacy_url:
            shots.append(
                {
                    "shot_id": "proof_03_subprocessors_entity",
                    "url": privacy_url,
                    "focus_target": "红框圈出法定公司实名（Legal Entity）与第三方 Subprocessors API 列表",
                    "suggested_duration": "25-30s",
                    "visual_pattern": "隐私条款聚光灯特写",
                }
            )
        terms_info = dom.get("terms_and_refund_forensics") or {}
        if terms_info.get("checked") and (
            terms_info.get("no_refund_clause_detected") or terms_info.get("auto_renewal_clause_detected")
        ):
            shots.append(
                {
                    "shot_id": "proof_03b_terms_refund_clause",
                    "url": terms_info.get("refund_policy_url") or terms_info.get("url", ""),
                    "focus_target": "红框高亮自动续费、退订窗口或拒退免责条款原文（VAMP/拒付合规实锤）",
                    "suggested_duration": "25-30s",
                    "visual_pattern": "计费与退订条款原证特写",
                }
            )
        sm = dom.get("sitemap") or {}
        if sm.get("found") and sm.get("checked_url"):
            shots.append(
                {
                    "shot_id": "proof_04_sitemap_scale",
                    "url": sm["checked_url"],
                    "focus_target": "展示 Sitemap URL 总规模、高频程序化目录前缀与 site: 收录抽检",
                    "suggested_duration": "25-30s",
                    "visual_pattern": "Sitemap 规模滚屏实锤",
                }
            )
        wb = ((dom.get("external_domain_intel") or {}).get("wayback_history") or {})
        if wb.get("pricing_history_compare_url"):
            shots.append(
                {
                    "shot_id": "proof_04b_wayback_pricing_pivot",
                    "url": wb["pricing_history_compare_url"],
                    "focus_target": "前后对比半年前后历史定价档位或定位 Pivot 轨迹",
                    "suggested_duration": "25-30s",
                    "visual_pattern": "历史时光机演进对比",
                }
            )

        for bucket in (dom.get("fingerprints") or {}).values():
            for token in bucket:
                if token in KNOWN_TTS_RESPELLINGS:
                    tts_hints[token] = KNOWN_TTS_RESPELLINGS[token]
        for sp in (dom.get("privacy_forensics") or {}).get("ai_and_infra_subprocessors") or []:
            if sp in KNOWN_TTS_RESPELLINGS:
                tts_hints[sp] = KNOWN_TTS_RESPELLINGS[sp]

    apple = report.get("apple_store_forensics") or {}
    if apple.get("found") and apple.get("primary_app"):
        app = apple["primary_app"]
        if app.get("media_assets"):
            media_manifest["apple_app_store"] = app["media_assets"]
        if app.get("trackViewUrl"):
            shots.append(
                {
                    "shot_id": "proof_05_appstore_receipt",
                    "url": app["trackViewUrl"],
                    "focus_target": (
                        f"特写评分总数 ({app.get('userRatingCount')})、"
                        f"上线天数 ({app.get('daysSinceRelease')}d)、"
                        f"断更天数 ({app.get('daysSinceLastUpdate')}d)、"
                        f"内购价格表 ({len(app.get('in_app_purchases') or [])} 档) 与开发者矩阵 ({apple.get('developer_sister_apps_count', 0)} 款兄弟应用)"
                    ),
                    "suggested_duration": "25-30s",
                    "visual_pattern": "商店评分与矩阵回执卡",
                }
            )
        track_name = str(app.get("trackName") or "")
        camel_split = re.sub(r"([a-z])([A-Z])", r"\1 \2", track_name)
        if camel_split != track_name:
            tts_hints[track_name] = camel_split

    gplay = report.get("google_play_forensics") or {}
    if gplay.get("found") and gplay.get("url"):
        if gplay.get("media_assets"):
            media_manifest["google_play"] = gplay["media_assets"]
        shots.append(
            {
                "shot_id": "proof_06_googleplay_receipt",
                "url": gplay["url"],
                "focus_target": (
                    f"特写官方安装阶梯 ({gplay.get('installsBracket')})、"
                    f"评分数 ({gplay.get('ratingCount')}) 与更新日期 ({gplay.get('updatedOn')})"
                ),
                "suggested_duration": "25-30s",
                "visual_pattern": "Google Play 规模与更新回执卡",
            }
        )

    eco = report.get("ecosystem_forensics") or {}
    for wp_item in eco.get("wordpress") or []:
        if wp_item.get("found") and wp_item.get("url"):
            shots.append(
                {
                    "shot_id": f"proof_wp_{wp_item.get('slug')}",
                    "url": wp_item["url"],
                    "focus_target": (
                        f"特写活跃安装量 ({wp_item.get('active_installs')})、"
                        f"断更天数 ({wp_item.get('daysSinceLastUpdate')}d) 与 1 星报错评论区"
                    ),
                    "suggested_duration": "25-30s",
                    "visual_pattern": "生态插件规模与断更回执卡",
                }
            )
    for ch_item in eco.get("chrome_web_store") or []:
        if ch_item.get("found") and ch_item.get("url"):
            shots.append(
                {
                    "shot_id": "proof_chrome_wau",
                    "url": ch_item["url"],
                    "focus_target": (
                        f"特写周活跃用户 ({ch_item.get('weekly_active_users')} WAU)、"
                        f"评分数 ({ch_item.get('ratingCount')}) 与欧盟交易者实名披露"
                    ),
                    "suggested_duration": "25-30s",
                    "visual_pattern": "Chrome 商店周活与评价回执卡",
                }
            )

    out: dict[str, Any] = {
        "visual_shotlist": shots,
        "tts_pronunciation_hints": tts_hints,
    }
    if media_manifest:
        out["official_media_assets"] = media_manifest
    return out


def write_raw_archive(save_path: str | None, raw_collector: dict[str, Any]) -> dict[str, Any]:
    """Persist complete raw capture JSON to disk with multi-target anti-overwrite protection."""
    fetched_count = len(raw_collector.get("fetched_urls") or [])
    reviews_bucket = raw_collector.get("raw_reviews") or {}
    all_reviews_count = len(reviews_bucket.get("all_reviews") or [])
    neg_reviews_count = len(reviews_bucket.get("negative_reviews") or [])
    pos_wtp_count = len(reviews_bucket.get("positive_wtp_reviews") or [])

    cleaned = (save_path or "").strip()
    if not cleaned or cleaned.lower() in ("none", "-"):
        return {
            "saved": False,
            "path": None,
            "fetched_urls_count": fetched_count,
            "raw_reviews_count": all_reviews_count,
            "negative_reviews_count": neg_reviews_count,
            "positive_wtp_reviews_count": pos_wtp_count,
        }

    target = Path(cleaned)
    preserved_prev_path: str | None = None
    target_slug_copy: str | None = None
    curr_slug = str(raw_collector.get("target_slug") or "target")

    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        # Anti-overwrite guard: if default osint_raw.json already holds a DIFFERENT target from Mode C
        # or Wave 2 competitor probing, preserve the earlier target to osint_raw_<prev_slug>.json first.
        if target.is_file() and target.name == "osint_raw.json":
            try:
                existing = json.loads(target.read_text(encoding="utf-8"))
                prev_slug = existing.get("target_slug") or slugify_target(
                    (existing.get("inputs") or {}).get("url"),
                    (existing.get("inputs") or {}).get("app"),
                    (existing.get("inputs") or {}).get("play"),
                )
                if prev_slug and prev_slug != curr_slug:
                    backup_file = target.parent / f"osint_raw_{prev_slug}.json"
                    if not backup_file.exists():
                        shutil.copyfile(target, backup_file)
                    preserved_prev_path = str(backup_file)
            except (OSError, json.JSONDecodeError):
                pass

        with target.open("w", encoding="utf-8") as fh:
            json.dump(raw_collector, fh, ensure_ascii=False, indent=2)
            fh.write("\n")

        if preserved_prev_path is not None:
            curr_copy_file = target.parent / f"osint_raw_{curr_slug}.json"
            shutil.copyfile(target, curr_copy_file)
            target_slug_copy = str(curr_copy_file)
    except OSError as exc:
        return {
            "saved": False,
            "path": cleaned,
            "fetched_urls_count": fetched_count,
            "raw_reviews_count": all_reviews_count,
            "negative_reviews_count": neg_reviews_count,
            "positive_wtp_reviews_count": pos_wtp_count,
            "error": str(exc),
        }

    meta: dict[str, Any] = {
        "saved": True,
        "path": cleaned,
        "fetched_urls_count": fetched_count,
        "raw_reviews_count": all_reviews_count,
        "negative_reviews_count": neg_reviews_count,
        "positive_wtp_reviews_count": pos_wtp_count,
        "inspect_command": f"python3 scripts/osint_probe.py --inspect-archive {cleaned} --section all",
    }
    if preserved_prev_path:
        meta["preserved_previous_archive"] = preserved_prev_path
    if target_slug_copy:
        meta["target_archive_copy"] = target_slug_copy
    return meta


def inspect_cold_archive(archive_path: str, section: str = "all") -> dict[str, Any]:
    """Zero-network local slicer returning denoised verbatim reviews, clauses, media, and subdomains."""
    path = Path(archive_path)
    if not path.is_file():
        return {"ok": False, "error": f"Archive file not found: {archive_path}"}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return {"ok": False, "error": f"Invalid JSON in archive: {exc}"}

    out: dict[str, Any] = {
        "ok": True,
        "archive_path": archive_path,
        "target_slug": data.get("target_slug"),
        "section": section,
    }

    def rank_key(rev: dict[str, Any]) -> tuple[int, int]:
        return (int(rev.get("vote_sum") or rev.get("vote_count") or 0), min(len(str(rev.get("content") or "")), 400))

    if section in ("all", "reviews"):
        all_revs = (data.get("raw_reviews") or {}).get("all_reviews") or []
        for r in all_revs:
            if "signal_bucket" not in r:
                r["signal_bucket"] = classify_review_signal(r)
        buckets = Counter(str(r.get("signal_bucket")) for r in all_revs)
        neg_total = sum(1 for r in all_revs if isinstance(r.get("rating"), int) and r["rating"] <= 3)
        noise_count = buckets.get("freeloader_paywall_noise", 0)

        def pick_top(bucket_names: tuple[str, ...], limit: int) -> list[dict[str, Any]]:
            cands = [r for r in all_revs if r.get("signal_bucket") in bucket_names]
            cands.sort(key=rank_key, reverse=True)
            return [
                {
                    "source": r.get("source"),
                    "country": r.get("country"),
                    "rating": r.get("rating"),
                    "title": r.get("title"),
                    "content": r.get("content"),
                    "updated": r.get("updated"),
                    "version": r.get("version"),
                    "votes": r.get("vote_sum") or r.get("vote_count") or 0,
                    "bucket": r.get("signal_bucket"),
                }
                for r in cands[:limit]
            ]

        out["reviews_digest"] = {
            "total_reviews": len(all_revs),
            "negative_reviews_total": neg_total,
            "freeloader_noise_discarded": noise_count,
            "freeloader_noise_ratio": round(noise_count / neg_total, 3) if neg_total else 0.0,
            "bucket_counts": dict(buckets),
            "top_billing_and_refund_complaints": pick_top(("billing_and_refund_friction",), 5),
            "top_core_job_and_feature_complaints": pick_top(
                ("core_job_failure_or_bug", "missing_feature_or_workflow_gap", "other_negative"), 6
            ),
            "top_positive_switching_and_wtp_quotes": pick_top(("positive_switching_or_wtp",), 4),
        }

    summary = data.get("summary_report") or {}
    dom_sum = summary.get("domain_forensics") or {}

    if section in ("all", "terms"):
        out["legal_and_billing_receipts"] = {
            "privacy_forensics": dom_sum.get("privacy_forensics"),
            "terms_and_refund_forensics": dom_sum.get("terms_and_refund_forensics"),
            "affiliate_forensics": dom_sum.get("affiliate_forensics"),
            "apple_in_app_purchases": (
                ((data.get("raw_captures") or {}).get("apple_itunes") or {}).get("web_iap_tiers") or []
            ),
        }

    if section in ("all", "media"):
        out["media_assets"] = data.get("media_assets") or (
            (summary.get("video_handoff") or {}).get("official_media_assets") or {}
        )

    if section in ("all", "subdomains"):
        out["infra_and_history"] = {
            "external_domain_intel": dom_sum.get("external_domain_intel"),
            "mobile_and_ad_bridges": dom_sum.get("mobile_and_ad_bridges"),
            "changelog_forensics": dom_sum.get("changelog_forensics"),
            "csp_external_domains": dom_sum.get("csp_external_domains"),
        }

    if section == "urls":
        out["fetched_urls"] = data.get("fetched_urls") or []

    return out


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Deterministic OSINT & asset probe for indie-product-teardown (stdlib only)."
    )
    parser.add_argument("--url", help="Target product website domain or URL (e.g. https://example.com)")
    parser.add_argument(
        "--app",
        help="App Store URL, numeric App Store ID, or exact App name for iTunes API lookup",
    )
    parser.add_argument(
        "--play",
        help="Google Play Store URL or Android package ID (e.g. com.example.app)",
    )
    parser.add_argument("--wp", help="WordPress.org plugin URL or slug")
    parser.add_argument("--npm", help="npm package URL or name (supports @scope/pkg)")
    parser.add_argument("--github", help="GitHub repository URL or owner/repo")
    parser.add_argument("--chrome", help="Chrome Web Store detail URL or 32-char extension ID")
    parser.add_argument("--shopify", help="Shopify App Store URL or app slug")
    parser.add_argument("--country", default="us", help="2-letter store country code (default: us)")
    parser.add_argument("--timeout", type=float, default=6.0, help="Per-request HTTP timeout in seconds")
    parser.add_argument(
        "--skip-external-intel",
        action="store_true",
        help="Skip optional RDAP, DNS DoH TXT, crt.sh subdomain, and Wayback CDX queries",
    )
    parser.add_argument(
        "--save-raw",
        default=DEFAULT_RAW_SAVE_PATH,
        help=(
            "Path to write complete raw OSINT JSON, store metadata, media URLs, and raw reviews "
            f"(default: {DEFAULT_RAW_SAVE_PATH}; pass '' or 'none' to disable)"
        ),
    )
    parser.add_argument(
        "--inspect-archive",
        help="Zero-network mode: path to an existing osint_raw.json to slice denoised reviews/clauses/media",
    )
    parser.add_argument(
        "--section",
        choices=["all", "reviews", "terms", "media", "subdomains", "urls"],
        default="all",
        help="Archive slice to inspect with --inspect-archive (default: all)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.inspect_archive:
        digest = inspect_cold_archive(args.inspect_archive, section=args.section)
        json.dump(digest, sys.stdout, ensure_ascii=False, indent=2)
        sys.stdout.write("\n")
        return 0 if digest.get("ok") else 1

    has_target = any(
        (args.url, args.app, args.play, args.wp, args.npm, args.github, args.chrome, args.shopify)
    )
    if not has_target:
        parser.error(
            "Provide at least one target (--url, --app, --play, --wp, --npm, --github, --chrome, or --shopify) "
            "or use --inspect-archive"
        )

    app_arg = args.app
    play_arg = args.play
    if app_arg and "play.google.com/store/apps" in app_arg.lower() and not play_arg:
        play_arg = app_arg
        app_arg = None

    raw_collector = create_raw_collector(
        url=args.url,
        app=app_arg,
        play=play_arg,
        country=args.country,
        wp=args.wp,
        npm=args.npm,
        github=args.github,
        chrome=args.chrome,
        shopify=args.shopify,
    )
    report: dict[str, Any] = {"network_status": "ok"}

    try:
        discovered_apple_link: str | None = None
        discovered_play_link: str | None = None
        wp_targets: list[str] = [args.wp] if args.wp else []
        npm_targets: list[str] = [args.npm] if args.npm else []
        gh_targets: list[str] = [args.github] if args.github else []
        chrome_targets: list[str] = [args.chrome] if args.chrome else []
        shopify_targets: list[str] = [args.shopify] if args.shopify else []

        if args.url:
            domain_data = probe_domain(
                args.url,
                timeout=args.timeout,
                raw_collector=raw_collector,
                skip_external_intel=args.skip_external_intel,
            )
            report["domain_forensics"] = domain_data
            for link in domain_data.get("discovered_store_links", []):
                low_link = link.lower()
                if not discovered_apple_link and "apps.apple.com/" in low_link:
                    discovered_apple_link = link
                elif not discovered_play_link and "play.google.com/store/apps" in low_link:
                    discovered_play_link = link
                elif "wordpress.org/plugins/" in low_link and link not in wp_targets and len(wp_targets) < 2:
                    wp_targets.append(link)
                elif "npmjs.com/package/" in low_link and link not in npm_targets and len(npm_targets) < 2:
                    npm_targets.append(link)
                elif is_valid_github_repo_url(link) and link not in gh_targets and len(gh_targets) < 2:
                    gh_targets.append(link)
                elif (
                    ("chromewebstore.google.com/detail" in low_link or "chrome.google.com/webstore/detail" in low_link)
                    and link not in chrome_targets
                    and len(chrome_targets) < 2
                ):
                    chrome_targets.append(link)
                elif "apps.shopify.com/" in low_link and link not in shopify_targets and len(shopify_targets) < 2:
                    shopify_targets.append(link)

            # Also auto-bridge hidden Android package ID discovered via /.well-known/assetlinks.json
            bridges = domain_data.get("mobile_and_ad_bridges") or {}
            if not play_arg and not discovered_play_link and bridges.get("android_associated_packages"):
                discovered_play_link = bridges["android_associated_packages"][0]

        app_target = app_arg or discovered_apple_link
        if app_target:
            report["apple_store_forensics"] = probe_apple_store(
                app_target,
                country=args.country,
                timeout=args.timeout,
                raw_collector=raw_collector,
            )

        play_target = play_arg or discovered_play_link
        if play_target:
            report["google_play_forensics"] = probe_google_play(
                play_target,
                country=args.country,
                timeout=args.timeout,
                raw_collector=raw_collector,
            )

        ecosystem_results: dict[str, list[dict[str, Any]]] = {}
        if wp_targets:
            ecosystem_results["wordpress"] = [
                probe_wordpress_plugin(t, timeout=args.timeout, raw_collector=raw_collector)
                for t in wp_targets
            ]
        if npm_targets:
            ecosystem_results["npm"] = [
                probe_npm_package(t, timeout=args.timeout, raw_collector=raw_collector)
                for t in npm_targets
            ]
        if gh_targets:
            ecosystem_results["github"] = [
                probe_github_repo(t, timeout=args.timeout, raw_collector=raw_collector)
                for t in gh_targets
            ]
        if chrome_targets:
            ecosystem_results["chrome_web_store"] = [
                probe_chrome_extension(t, timeout=args.timeout, raw_collector=raw_collector)
                for t in chrome_targets
            ]
        if shopify_targets:
            ecosystem_results["shopify_app_store"] = [
                probe_shopify_app(t, timeout=args.timeout, raw_collector=raw_collector)
                for t in shopify_targets
            ]
        if ecosystem_results:
            report["ecosystem_forensics"] = ecosystem_results

        report["video_handoff"] = build_visual_handoff_pack(report)

    except NetworkUnavailableError as exc:
        report = {
            "network_status": "unavailable",
            "reason": str(exc),
            "fallback_instruction": (
                "Outbound network is disabled in the current sandbox. "
                "Skip shell HTTP probes and proceed immediately with native `search_web`."
            ),
        }
        raw_collector["network_status"] = "unavailable"

    raw_collector["summary_report"] = dict(report)
    report["raw_archive"] = write_raw_archive(args.save_raw, raw_collector)

    json.dump(report, sys.stdout, ensure_ascii=False, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
