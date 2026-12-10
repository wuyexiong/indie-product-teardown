#!/usr/bin/env python3
"""Deterministic OSINT reconnaissance helper for indie-product-teardown.

Zero third-party dependencies (Python 3.8+ standard library only).
Collects publicly verifiable metadata without scraping behind auth or anti-bot gates:
  1. Homepage + /pricing (with homepage fallback) + /privacy (/privacy-policy & /subprocessors)
     deep scan: Ad Pixels/MMPs, Web2App/paywall SDKs, payments/MoR, affiliates, retention/CRO stacks,
     price tiers (incl. weekly/credits/intro offers), AI subprocessors, international legal entities.
  2. /llms.txt GEO detection + robots.txt & sitemap.xml (multi-child <sitemapindex> drill-down
     with prioritized pSEO sampling + Google indexation verification query).
  3. Official Apple iTunes Lookup/Search JSON API metadata, sister-app matrix, >180d Abandonware
     detector, and automatic non-US storefront sampling when US ratings < 5 on multi-language apps.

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
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from typing import Any

USER_AGENT = "Mozilla/5.0 (compatible; IndieProductTeardownOSINT/1.3)"
MAX_BYTES = 524_288  # 512 KB cap per response to keep execution fast and polite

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
        "stripe_js": r"js\.stripe\.com|checkout\.stripe\.com",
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
        "trustmrr_or_openstartup": r"trustmrr\.com|acquire\.com|flippa\.com|indiepage\.co|/open(?:\"|'|/|\s)",
    },
    "retention_cro_and_lifecycle": {
        "microsoft_clarity": r"clarity\.ms/tag",
        "hotjar": r"static\.hotjar\.com",
        "customer_io": r"customer\.io|track\.customer\.io",
        "klaviyo": r"static\.klaviyo\.com|klaviyo\.com",
        "loops_so": r"loops\.so",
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
    "apps.shopify.com/",
    "wordpress.org/plugins/",
    "marketplace.visualstudio.com/items",
    "figma.com/community/",
    "npmjs.com/package/",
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


class NetworkUnavailableError(Exception):
    """Raised when sandbox or local environment blocks outbound network access."""


def fetch_url(url: str, timeout: float = 6.0) -> dict[str, Any]:
    """Fetch a public URL politely with size cap and anti-bot respect."""
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,application/xml,application/json;q=0.9,*/*;q=0.8",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            headers = {k.lower(): v for k, v in resp.headers.items()}
            raw = resp.read(MAX_BYTES)
            if headers.get("content-encoding", "").lower() == "gzip" or url.endswith(".gz"):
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
        # Detect sandbox network restriction / offline environment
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

    # Extract high-signal internal & ecosystem storefront links
    hrefs = re.findall(r'href=["\']([^"\'#]+)["\']', html, flags=re.IGNORECASE)
    key_routes: dict[str, str] = {}
    store_links: list[str] = []
    route_aliases: tuple[tuple[str, tuple[str, ...]], ...] = (
        ("pricing", ("/pricing", "pricing", "/plans", "/upgrade")),
        ("privacy", ("/privacy-policy", "/legal/privacy", "/privacy", "privacy")),
        ("subprocessors", ("/subprocessors", "subprocessors", "/dpa")),
        ("terms", ("/terms", "terms")),
        ("affiliates", ("/affiliates", "/affiliate", "affiliate")),
        ("/lp/", ("/lp/",)),
        ("/try/", ("/try/",)),
        ("/vs/", ("/vs/",)),
        ("/alternatives", ("/alternatives",)),
    )

    for href in hrefs:
        full = urllib.parse.urljoin(base_url, href.strip())
        low = full.lower()
        if any(host in low for host in STORE_HOST_MARKERS):
            if full not in store_links:
                store_links.append(full)
        for canonical, patterns in route_aliases:
            if canonical not in key_routes and any(pat in low for pat in patterns):
                key_routes[canonical] = full

    return {
        "title": title,
        "meta_description": meta_desc,
        "fingerprints": detected,
        "discovered_key_urls": key_routes,
        "discovered_store_links": store_links[:8],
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
    plain = re.sub(r"<[^>]+>", " ", html)
    plain = re.sub(r"\s+", " ", plain)
    price_tokens: list[str] = []
    for match in re.finditer(
        r"\$\d{1,4}(?:\.\d{1,2})?(?:\s*/\s*(?:mo|month|yr|year|wk|week|lifetime|credit))?",
        plain,
        flags=re.IGNORECASE,
    ):
        tok = match.group(0).strip()
        if tok not in price_tokens:
            price_tokens.append(tok)
        if len(price_tokens) >= 10:
            break
    return {
        "price_mentions": price_tokens,
        "weekly_plan_mentioned": bool(
            re.search(r"/\s*(?:wk|week)\b|\bper\s+week\b|\bweekly\s+(?:plan|pass|subscription)\b", plain, re.I)
        ),
        "credits_or_usage_mentioned": bool(
            re.search(r"\b\d+\s+credits?\b|\bcredit\s+pack\b|\bpay\s+as\s+you\s+go\b|\btop[-\s]?up\b", plain, re.I)
        ),
        "intro_offer_mentioned": bool(
            re.search(
                r"\bfirst\s+(?:week|month)\b|\bintro(?:ductory)?\s+offer\b|\$\d+(?:\.\d{2})?\s+for\s+(?:the\s+)?first\b",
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
        if tok not in prices and len(prices) < 10:
            prices.append(tok)
    return {
        "price_mentions": prices,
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
    plain = re.sub(r"<[^>]+>", " ", html)
    plain = re.sub(r"\s+", " ", plain)
    subprocessors = [
        name for name, pat in SUBPROCESSOR_PATTERNS.items() if re.search(pat, plain, flags=re.IGNORECASE)
    ]
    entities: list[str] = []
    # Case-sensitive suffix list so international legal forms (OÜ, Pty Ltd, Sp. z o.o., S.L., AB, ApS, Oy, K.K.) match cleanly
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


def parse_sitemap_xml(xml_text: str) -> dict[str, Any]:
    """Parse standard sitemap <urlset> or <sitemapindex> without namespace friction."""
    cleaned = re.sub(r'\sxmlns(:\w+)?="[^"]+"', "", xml_text, count=5)
    root = ET.fromstring(cleaned)
    tag = root.tag.split("}")[-1].lower()

    if tag == "sitemapindex":
        locs = [el.text.strip() for el in root.findall(".//sitemap/loc") if el.text]
        return {
            "type": "sitemapindex",
            "child_sitemap_count": len(locs),
            "sample_child_sitemaps": locs[:12],
            "pseo_likely": len(locs) >= 5,
        }

    locs = [el.text.strip() for el in root.findall(".//url/loc") if el.text]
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


def probe_domain(raw_url: str, timeout: float = 6.0) -> dict[str, Any]:
    url = normalize_url(raw_url)
    home_resp = fetch_url(url, timeout=timeout)
    if not home_resp.get("ok"):
        return {
            "target_url": url,
            "reachable": False,
            "anti_bot_or_waf_blocked": home_resp.get("anti_bot_or_waf_blocked", False),
            "reason": home_resp.get("reason"),
        }

    # Update origin in case of redirect (e.g. non-www -> www)
    final_parsed = urllib.parse.urlparse(home_resp["final_url"])
    final_origin = f"{final_parsed.scheme}://{final_parsed.netloc}"
    host_domain = final_parsed.netloc

    signals = scan_html_signals(home_resp["text"], home_resp["final_url"])
    hosting = extract_hosting_clues(home_resp["headers"])
    key_urls = signals.get("discovered_key_urls") or {}

    # Scan homepage pricing as baseline, then enrich with dedicated /pricing (or /plans) if present
    home_pricing = extract_pricing_clues(home_resp["text"])
    pricing_forensics: dict[str, Any] = {"checked": False}
    pricing_url = key_urls.get("pricing")
    if pricing_url and urllib.parse.urlparse(pricing_url).netloc == host_domain:
        pr_resp = fetch_url(pricing_url, timeout=timeout)
        if pr_resp.get("ok"):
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
        if pv_resp.get("ok"):
            key_urls["privacy"] = pv_resp["final_url"]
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
        if sp_resp.get("ok"):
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

    # Probe /llms.txt for 2025-2026 GEO / AI Search optimization signal
    llms_resp = fetch_url(f"{final_origin}/llms.txt", timeout=timeout)
    llms_txt_present = bool(
        llms_resp.get("ok")
        and len(llms_resp.get("text", "").strip()) > 20
        and "<html" not in llms_resp.get("text", "")[:200].lower()
    )

    # Check robots.txt for custom Sitemap URLs
    sitemap_urls: list[str] = []
    robots_resp = fetch_url(f"{final_origin}/robots.txt", timeout=timeout)
    if robots_resp.get("ok"):
        for line in robots_resp["text"].splitlines():
            if line.lower().startswith("sitemap:"):
                sm = line.split(":", 1)[1].strip()
                if sm:
                    sitemap_urls.append(sm)

    target_sitemap = sitemap_urls[0] if sitemap_urls else f"{final_origin}/sitemap.xml"
    sitemap_summary: dict[str, Any] = {"checked_url": target_sitemap, "found": False}
    sm_resp = fetch_url(target_sitemap, timeout=timeout)
    if sm_resp.get("ok") and "<" in sm_resp["text"][:200]:
        try:
            parsed_sm = parse_sitemap_xml(sm_resp["text"])
            # Drill into up to 3 prioritized child sitemaps so static child [0] cannot hide pSEO pools
            if parsed_sm.get("type") == "sitemapindex" and parsed_sm.get("sample_child_sitemaps"):
                ranked_children = rank_child_sitemaps(parsed_sm["sample_child_sitemaps"])[:3]
                drilled_list: list[dict[str, Any]] = []
                agg_prefixes: Counter[str] = Counter()
                agg_intercepts: list[str] = []
                total_sampled_urls = 0

                for drill_target in ranked_children:
                    child_resp = fetch_url(drill_target, timeout=timeout)
                    if child_resp.get("ok") and "<" in child_resp["text"][:200]:
                        try:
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

            # Provide exact Google indexation reality-check query when pSEO is suspected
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

    return {
        "target_url": url,
        "final_url": home_resp["final_url"],
        "reachable": True,
        "hosting_headers": hosting,
        "llms_txt_present": llms_txt_present,
        **signals,
        "pricing_forensics": pricing_forensics,
        "privacy_forensics": privacy_forensics,
        "sitemap": sitemap_summary,
    }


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
    return {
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


def probe_apple_store(app_arg: str, country: str = "us", timeout: float = 6.0) -> dict[str, Any]:
    app_id, resolved_country, search_term = parse_app_store_identifier(app_arg, country)

    if app_id:
        api_url = f"https://itunes.apple.com/lookup?id={urllib.parse.quote(app_id)}&country={resolved_country}"
    else:
        assert search_term is not None
        q = urllib.parse.quote(search_term)
        api_url = f"https://itunes.apple.com/search?term={q}&entity=software,macSoftware&limit=3&country={resolved_country}"

    resp = fetch_url(api_url, timeout=timeout)
    if not resp.get("ok"):
        return {"query": app_arg, "found": False, "reason": resp.get("reason")}

    try:
        payload = json.loads(resp["text"])
    except json.JSONDecodeError:
        return {"query": app_arg, "found": False, "reason": "Invalid JSON from iTunes API"}

    results = payload.get("results") or []
    if not results:
        return {"query": app_arg, "country": resolved_country, "found": False}

    primary = format_itunes_app(results[0])
    other_matches = [format_itunes_app(r) for r in results[1:3]]

    # Automatically fetch developer sister-app matrix via artistId
    sister_apps: list[dict[str, Any]] = []
    artist_id = results[0].get("artistId")
    if artist_id:
        matrix_url = (
            f"https://itunes.apple.com/lookup?id={artist_id}"
            f"&entity=software,macSoftware&limit=15&country={resolved_country}"
        )
        matrix_resp = fetch_url(matrix_url, timeout=timeout)
        if matrix_resp.get("ok"):
            try:
                matrix_data = json.loads(matrix_resp["text"]).get("results") or []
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
    non_us_geo_warning = bool(
        resolved_country == "us" and primary.get("userRatingCount", 0) < 5 and len(non_en_langs) > 0
    )

    # Auto-sample up to 2 mapped non-US storefronts so geo-arbitrage winners are caught deterministically
    non_us_samples: list[dict[str, Any]] = []
    if non_us_geo_warning and primary.get("trackId"):
        target_countries: list[str] = []
        for lg in non_en_langs:
            cc = LANG_TO_NON_US_COUNTRY.get(lg[:2])
            if cc and cc not in target_countries:
                target_countries.append(cc)
            if len(target_countries) >= 2:
                break
        for cc in target_countries:
            geo_url = f"https://itunes.apple.com/lookup?id={primary['trackId']}&country={cc}"
            geo_resp = fetch_url(geo_url, timeout=timeout)
            if geo_resp.get("ok"):
                try:
                    geo_items = json.loads(geo_resp["text"]).get("results") or []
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

    return {
        "query": app_arg,
        "country": resolved_country,
        "found": True,
        "primary_app": primary,
        "non_us_geo_check_recommended": non_us_geo_warning,
        "non_us_storefront_samples": non_us_samples,
        "non_us_hidden_winner_detected": any(s["userRatingCount"] >= 20 for s in non_us_samples),
        "developer_sister_apps_count": len(sister_apps),
        "developer_sister_apps": sister_apps,
        "other_search_candidates": other_matches,
    }


def build_visual_handoff_pack(report: dict[str, Any]) -> dict[str, Any]:
    """Build public evidence manifest plus optional video shotlist & TTS hints (zero private jargon)."""
    shots: list[dict[str, str]] = []
    tts_hints: dict[str, str] = {}

    dom = report.get("domain_forensics") or {}
    if dom.get("reachable"):
        final_url = dom.get("final_url") or dom.get("target_url", "")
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
        if app.get("trackViewUrl"):
            shots.append(
                {
                    "shot_id": "proof_05_appstore_receipt",
                    "url": app["trackViewUrl"],
                    "focus_target": (
                        f"特写评分总数 ({app.get('userRatingCount')})、"
                        f"上线天数 ({app.get('daysSinceRelease')}d)、"
                        f"断更天数 ({app.get('daysSinceLastUpdate')}d)、"
                        f"年龄分级 ({app.get('contentAdvisoryRating')}) 与开发者矩阵 ({apple.get('developer_sister_apps_count', 0)} 款兄弟应用)"
                    ),
                    "suggested_duration": "25-30s",
                    "visual_pattern": "商店评分与矩阵回执卡",
                }
            )
        track_name = str(app.get("trackName") or "")
        camel_split = re.sub(r"([a-z])([A-Z])", r"\1 \2", track_name)
        if camel_split != track_name:
            tts_hints[track_name] = camel_split

    return {
        "visual_shotlist": shots,
        "tts_pronunciation_hints": tts_hints,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Deterministic OSINT probe for indie-product-teardown (stdlib only)."
    )
    parser.add_argument("--url", help="Target product website domain or URL (e.g. https://example.com)")
    parser.add_argument(
        "--app",
        help="App Store URL, numeric App Store ID, or exact App name for iTunes API lookup",
    )
    parser.add_argument("--country", default="us", help="2-letter App Store country code (default: us)")
    parser.add_argument("--timeout", type=float, default=6.0, help="Per-request HTTP timeout in seconds")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.url and not args.app:
        parser.error("Provide at least one of --url or --app")

    report: dict[str, Any] = {"network_status": "ok"}

    try:
        discovered_apple_link: str | None = None
        if args.url:
            domain_data = probe_domain(args.url, timeout=args.timeout)
            report["domain_forensics"] = domain_data
            for link in domain_data.get("discovered_store_links", []):
                if "apps.apple.com/" in link:
                    discovered_apple_link = link
                    break

        app_target = args.app or discovered_apple_link
        if app_target:
            report["apple_store_forensics"] = probe_apple_store(
                app_target, country=args.country, timeout=args.timeout
            )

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

    json.dump(report, sys.stdout, ensure_ascii=False, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
