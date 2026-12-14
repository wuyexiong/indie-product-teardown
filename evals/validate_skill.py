#!/usr/bin/env python3
"""Zero-dependency repository validator & report linter for indie-product-teardown.

Checks:
  1. SKILL.md frontmatter, token-hygiene line caps, relative links, and zero-leakage
     isolation (SKILL.md must NOT auto-load examples/ or evals/ at runtime).
  2. LICENSE presence and evals/benchmark-cases.json schema integrity.
  3. Unit & mock tests for scripts/osint_probe.py:
     - Ad Pixels/MMPs/Web2App/CRO fingerprint detection
     - Dedicated /pricing AND homepage pricing fallback (weekly/credits/intro offers)
     - /privacy-policy fallback + international legal entities (LLC, OÜ, Pty Ltd)
     - Ecosystem storefront links (Shopify, WordPress, Apple, Chrome)
     - Multi-child <sitemapindex> prioritized drill-down (skipping static child [0])
     - Automatic non-US App Storefront sampling & hidden winner detection
     - >180d Abandonware detector, WAF compliance stop, and zero-jargon handoff
  4. Structural, financial, anti-hallucination, Direct English Receipts & zero-private-jargon
     linting on Mode A, Mode B, and Mode C showcase samples (or any `--check-report`).
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from typing import Any
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from scripts import osint_probe  # noqa: E402

FORBIDDEN_HALLUCINATION_PATTERNS = [
    (
        r"SimilarWeb\s*后台显示精确转化率",
        "Fabricated private conversion rate attributed to SimilarWeb",
    ),
]

FORBIDDEN_PRIVATE_COMPONENT_IDS = (
    "before_after_transformer",
    "stack_slice_builder",
    "pr_checks_gate_card",
    "spotlight_window_tour",
    "annotated_ui_tour",
    "live_web_showcase",
    "traffic_gate_box",
    "flow_3node",
    "terminal_code_live",
)


def fail(msg: str) -> None:
    print(f"[FAIL] {msg}", file=sys.stderr)
    raise SystemExit(1)


def ok(msg: str) -> None:
    print(f"[PASS] {msg}")


def check_skill_structure() -> None:
    skill_path = REPO_ROOT / "SKILL.md"
    playbook_path = REPO_ROOT / "references" / "verification-playbook.md"
    template_path = REPO_ROOT / "references" / "report-template.md"
    license_path = REPO_ROOT / "LICENSE"

    for required in (skill_path, playbook_path, template_path, license_path):
        if not required.is_file():
            fail(f"Missing required file: {required.relative_to(REPO_ROOT)}")

    skill_text = skill_path.read_text(encoding="utf-8")
    skill_lines = skill_text.splitlines()

    if not skill_text.startswith("---\n"):
        fail("SKILL.md must start with YAML frontmatter ('---')")
    parts = skill_text.split("---", 2)
    if len(parts) < 3:
        fail("SKILL.md YAML frontmatter is not properly closed")
    frontmatter = parts[1]
    if "name: indie-product-teardown" not in frontmatter:
        fail("SKILL.md frontmatter missing exact `name: indie-product-teardown`")
    if "一人公司" not in frontmatter or "出海独立开发" not in frontmatter:
        fail("SKILL.md frontmatter description missing Chinese trigger keywords")

    # Token hygiene line-count budgets + zero private jargon check across all core docs
    budgets = {
        skill_path: 100,
        playbook_path: 120,
        template_path: 120,
    }
    for path, max_lines in budgets.items():
        content = path.read_text(encoding="utf-8")
        count = len(content.splitlines())
        if count > max_lines:
            fail(f"{path.relative_to(REPO_ROOT)} has {count} lines (exceeds budget of {max_lines})")
        for pid in FORBIDDEN_PRIVATE_COMPONENT_IDS:
            if pid in content:
                fail(f"{path.relative_to(REPO_ROOT)} leaks private internal component ID `{pid}`")

    # Verify relative links in SKILL.md exist AND do not leak examples/ or evals/
    links = re.findall(r"\]\((\./[^)]+)\)", skill_text)
    if not links:
        fail("SKILL.md should link to scripts/ and references/ using relative paths")
    for rel in links:
        if rel.startswith(("./examples/", "./evals/")):
            fail(f"Token-hygiene violation: SKILL.md must not load {rel} at runtime")
        resolved = (REPO_ROOT / rel).resolve()
        if not resolved.exists():
            fail(f"Broken relative link in SKILL.md: {rel}")

    # Verify cold-archive deliverables spec in SKILL.md
    for required_token in (
        "./sources/osint_raw.json",
        "./sources/SOURCES.md",
        "./sources/snapshots/",
        "来源类型",
        "抓取日期",
        "是否采纳",
        "对应报告章节/结论",
        "下游消费方默认禁止全量读取",
    ):
        if required_token not in skill_text:
            fail(f"SKILL.md missing required cold-archive specification token: {required_token}")

    ok(
        f"Skill structure, MIT LICENSE, relative links, cold-archive spec, zero private jargon, "
        f"and token budgets verified "
        f"(SKILL.md={len(skill_lines)}L, playbook={len(playbook_path.read_text(encoding='utf-8').splitlines())}L, "
        f"template={len(template_path.read_text(encoding='utf-8').splitlines())}L)"
    )


def check_osint_probe_units() -> None:
    assert osint_probe.parse_app_store_identifier(
        "https://apps.apple.com/de/app/sample/id654321987", "us"
    ) == ("654321987", "de", None)
    assert osint_probe.parse_app_store_identifier("123456789", "us") == ("123456789", "us", None)

    # 1. Test deep probe_domain: Ad Pixels, Web2App/CRO stacks, /pricing, /privacy-policy,
    #    international entities, ecosystem links, /llms.txt, and multi-child <sitemapindex> drill-down
    static_urls = "".join(f"<url><loc>https://demo.app/about-{i}</loc></url>" for i in range(4))
    child_urls = "".join(
        f"<url><loc>https://demo.app/convert/item-{i}</loc></url>" for i in range(215)
    ) + "<url><loc>https://demo.app/alternatives/rival</loc></url>"

    mock_pages: dict[str, dict[str, Any]] = {
        "https://demo.app": {
            "ok": True,
            "status": 200,
            "final_url": "https://demo.app/",
            "headers": {"x-vercel-id": "iad1::123"},
            "text": (
                "<html><head><title>Demo</title></head><body>"
                "<script>fbq('init','123'); ttq.load('456');</script>"
                "<script src='https://www.googletagmanager.com/gtag/js?id=AW-123456789'></script>"
                "<script src='https://www.clarity.ms/tag/abc'></script>"
                "<script src='https://r.wdfl.co/rw.js' data-rewardful='123'></script>"
                "<a href='https://apps.shopify.com/demo-app'>Shopify</a>"
                "<a href='https://wordpress.org/plugins/demo-wp/'>WordPress</a>"
                "<a href='/pricing'>Pricing</a>"
                "</body></html>"
            ),
        },
        "https://demo.app/pricing": {
            "ok": True,
            "status": 200,
            "final_url": "https://demo.app/pricing",
            "headers": {},
            "text": (
                "<html><body>Pro $12/mo or $49 Lifetime Deal with Bring Your Own Key (BYOK). "
                "<a href='https://app.lemonsqueezy.com/checkout'>Buy</a></body></html>"
            ),
        },
        "https://demo.app/privacy-policy": {
            "ok": True,
            "status": 200,
            "final_url": "https://demo.app/privacy-policy",
            "headers": {},
            "text": (
                "<html><body>Operated by Nordic Craft OÜ and Harbor Apps Pty Ltd. "
                "Subprocessors: Deepgram, ElevenLabs, Stripe, Inc., and OpenAI, L.L.C.</body></html>"
            ),
        },
        "https://demo.app/llms.txt": {
            "ok": True,
            "status": 200,
            "final_url": "https://demo.app/llms.txt",
            "headers": {},
            "text": "# Demo App\n> Fast converter and AI workflow tool for researchers.",
        },
        "https://demo.app/robots.txt": {
            "ok": True,
            "status": 200,
            "final_url": "https://demo.app/robots.txt",
            "headers": {},
            "text": "User-agent: *\nSitemap: https://demo.app/sitemap.xml\n",
        },
        "https://demo.app/sitemap.xml": {
            "ok": True,
            "status": 200,
            "final_url": "https://demo.app/sitemap.xml",
            "headers": {},
            "text": (
                "<sitemapindex>"
                "<sitemap><loc>https://demo.app/sitemap-static.xml</loc></sitemap>"
                "<sitemap><loc>https://demo.app/sitemap-tools.xml</loc></sitemap>"
                "</sitemapindex>"
            ),
        },
        "https://demo.app/sitemap-static.xml": {
            "ok": True,
            "status": 200,
            "final_url": "https://demo.app/sitemap-static.xml",
            "headers": {},
            "text": f"<urlset>{static_urls}</urlset>",
        },
        "https://demo.app/sitemap-tools.xml": {
            "ok": True,
            "status": 200,
            "final_url": "https://demo.app/sitemap-tools.xml",
            "headers": {},
            "text": f"<urlset>{child_urls}</urlset>",
        },
    }

    def fake_fetch(url: str, timeout: float = 6.0) -> dict[str, Any]:
        return mock_pages.get(url, {"ok": False, "status": 404, "reason": "Not Found"})

    with patch.object(osint_probe, "fetch_url", side_effect=fake_fetch):
        dom = osint_probe.probe_domain("https://demo.app")
        assert dom["llms_txt_present"] is True
        assert "meta_pixel" in dom["fingerprints"].get("ad_pixels_and_attribution", [])
        assert "tiktok_pixel" in dom["fingerprints"].get("ad_pixels_and_attribution", [])
        assert "google_ads_tag" in dom["fingerprints"].get("ad_pixels_and_attribution", [])
        assert "microsoft_clarity" in dom["fingerprints"].get("retention_cro_and_lifecycle", [])
        assert "rewardful" in dom["fingerprints"].get("affiliate_and_growth", [])
        assert "lemonsqueezy" in dom["fingerprints"].get("payments_and_mor", [])
        assert any("apps.shopify.com/" in s for s in dom["discovered_store_links"])
        assert any("wordpress.org/plugins/" in s for s in dom["discovered_store_links"])
        assert dom["pricing_forensics"]["source"] == "dedicated_pricing_page"
        assert dom["pricing_forensics"]["lifetime_deal_mentioned"] is True
        assert dom["pricing_forensics"]["byok_mentioned"] is True
        assert "deepgram" in dom["privacy_forensics"]["ai_and_infra_subprocessors"]
        assert "elevenlabs" in dom["privacy_forensics"]["ai_and_infra_subprocessors"]
        assert "Nordic Craft OÜ" in dom["privacy_forensics"]["candidate_legal_entities"]
        assert "Harbor Apps Pty Ltd" in dom["privacy_forensics"]["candidate_legal_entities"]
        assert dom["sitemap"]["pseo_likely"] is True
        assert dom["sitemap"]["drilled_child_sitemap"]["url"] == "https://demo.app/sitemap-tools.xml"
        assert dom["sitemap"]["drilled_child_sitemap"]["url_count_in_file"] == 216
        assert "/alternatives" in dom["sitemap"]["competitor_intercept_prefixes"]
        assert dom["sitemap"]["indexation_verification_query"] == "site:demo.app/convert"

    # 2. Test homepage pricing fallback (no /pricing link; weekly + intro offer + credits on homepage)
    single_page_mocks: dict[str, dict[str, Any]] = {
        "https://onepager.app": {
            "ok": True,
            "status": 200,
            "final_url": "https://onepager.app/",
            "headers": {},
            "text": (
                "<html><body>Try our intro offer: $1.99 for the first week, then $6.99/wk, "
                "or buy 100 credits top-up! <script src='https://web2wave.com/sdk.js'></script></body></html>"
            ),
        },
    }
    with patch.object(
        osint_probe,
        "fetch_url",
        side_effect=lambda u, timeout=6.0: single_page_mocks.get(u, {"ok": False, "status": 404}),
    ):
        hp = osint_probe.probe_domain("https://onepager.app")
        assert hp["pricing_forensics"]["checked"] is True
        assert hp["pricing_forensics"]["source"] == "homepage_fallback"
        assert hp["pricing_forensics"]["weekly_plan_mentioned"] is True
        assert hp["pricing_forensics"]["intro_offer_mentioned"] is True
        assert hp["pricing_forensics"]["credits_or_usage_mentioned"] is True
        assert "web2wave" in hp["fingerprints"].get("paywall_and_web2app", [])

    # 3. Test automatic non-US geo storefront sampling when US ratings < 5 on multi-language app
    def fake_itunes_geo(url: str, timeout: float = 6.0) -> dict[str, Any]:
        if "country=jp" in url:
            return {
                "ok": True,
                "status": 200,
                "text": json.dumps(
                    {
                        "results": [
                            {
                                "wrapperType": "software",
                                "trackId": 777777,
                                "userRatingCount": 185,
                                "averageUserRating": 4.7,
                            }
                        ]
                    }
                ),
            }
        if "country=de" in url:
            return {
                "ok": True,
                "status": 200,
                "text": json.dumps(
                    {
                        "results": [
                            {
                                "wrapperType": "software",
                                "trackId": 777777,
                                "userRatingCount": 12,
                                "averageUserRating": 4.4,
                            }
                        ]
                    }
                ),
            }
        return {
            "ok": True,
            "status": 200,
            "text": json.dumps(
                {
                    "results": [
                        {
                            "wrapperType": "software",
                            "trackId": 777777,
                            "artistId": 888888,
                            "trackName": "KanaMaster",
                            "userRatingCount": 2,
                            "languageCodesISO2A": ["EN", "JA", "DE"],
                        }
                    ]
                }
            ),
        }

    with patch.object(osint_probe, "fetch_url", side_effect=fake_itunes_geo):
        geo_res = osint_probe.probe_apple_store("777777", country="us")
        assert geo_res["non_us_geo_check_recommended"] is True
        assert geo_res["non_us_hidden_winner_detected"] is True
        assert any(s["country"] == "jp" and s["userRatingCount"] == 185 for s in geo_res["non_us_storefront_samples"])

    # 4. Test Abandonware detector (>180 days since update + >=100 ratings)
    ref_now = datetime(2026, 12, 4, tzinfo=timezone.utc)
    stale_app = osint_probe.format_itunes_app(
        {
            "trackId": 999,
            "trackName": "LinkFlow",
            "userRatingCount": 420,
            "averageUserRating": 4.1,
            "releaseDate": "2024-01-10T00:00:00Z",
            "currentVersionReleaseDate": "2026-03-01T00:00:00Z",
            "languageCodesISO2A": ["EN", "JA"],
            "trackViewUrl": "https://apps.apple.com/us/app/linkflow/id999",
            "contentAdvisoryRating": "4+",
        },
        now=ref_now,
    )
    assert stale_app["daysSinceLastUpdate"] == 278
    assert stale_app["abandonwareOpportunity"] is True

    # 5. Verify strict anti-bot compliance stop on HTTP 403 / cf-mitigated
    err_403 = osint_probe.urllib.error.HTTPError(
        url="https://protected.app",
        code=403,
        msg="Forbidden",
        hdrs={"cf-mitigated": "challenge"},  # type: ignore[arg-type]
        fp=None,
    )
    with patch.object(osint_probe.urllib.request, "urlopen", side_effect=err_403):
        blocked = osint_probe.fetch_url("https://protected.app")
        assert blocked["ok"] is False and blocked["anti_bot_or_waf_blocked"] is True

    # 6. Verify visual_shotlist & tts_pronunciation_hints generation (zero private jargon)
    handoff = osint_probe.build_visual_handoff_pack(
        {
            "domain_forensics": dom,
            "apple_store_forensics": {
                "found": True,
                "developer_sister_apps_count": 2,
                "primary_app": stale_app,
            },
        }
    )
    handoff_json = json.dumps(handoff, ensure_ascii=False)
    assert len(handoff["visual_shotlist"]) >= 4
    assert "suggested_primitive" not in handoff_json
    for pid in FORBIDDEN_PRIVATE_COMPONENT_IDS:
        assert pid not in handoff_json
    assert handoff["tts_pronunciation_hints"].get("lemonsqueezy") == "Lemon Squeezy"
    assert handoff["tts_pronunciation_hints"].get("deepgram") == "Deep gram"
    assert handoff["tts_pronunciation_hints"].get("LinkFlow") == "Link Flow"

    # 7. Verify --save-raw default & custom path, raw HTTP/iTunes/Play metadata & raw negative reviews,
    #    and concise stdout (never flooding stdout with raw review bodies or descriptions)
    apple_secret_desc = "FULL_RAW_ITUNES_DESCRIPTION_ONLY_ON_DISK"
    play_secret_desc = "FULL_RAW_PLAY_DESCRIPTION_ONLY_ON_DISK"
    apple_bad_review = "Charged me $69.99 automatically without warning and support never replied."
    play_bad_review = "Export crashes every time on Android 15 after the paid upgrade."
    raw_test_mocks: dict[str, dict[str, Any]] = {
        **mock_pages,
        "https://demo.app": {
            "ok": True,
            "status": 200,
            "final_url": "https://demo.app/",
            "headers": {"x-vercel-id": "iad1::123"},
            "text": (
                "<html><head><title>Demo</title></head><body>"
                "<a href='/pricing'>Pricing</a>"
                "<a href='https://apps.apple.com/us/app/demo/id555555'>iOS</a>"
                "<a href='https://play.google.com/store/apps/details?id=app.demo.android'>Android</a>"
                "</body></html>"
            ),
        },
        "https://itunes.apple.com/lookup?id=555555&country=us": {
            "ok": True,
            "status": 200,
            "final_url": "https://itunes.apple.com/lookup?id=555555&country=us",
            "text": json.dumps(
                {
                    "resultCount": 1,
                    "results": [
                        {
                            "wrapperType": "software",
                            "trackId": 555555,
                            "artistId": 666666,
                            "trackName": "DemoApp",
                            "userRatingCount": 320,
                            "averageUserRating": 4.2,
                            "description": apple_secret_desc,
                            "languageCodesISO2A": ["EN"],
                            "trackViewUrl": "https://apps.apple.com/us/app/demo/id555555",
                        }
                    ],
                }
            ),
        },
        "https://itunes.apple.com/lookup?id=666666&entity=software,macSoftware&limit=15&country=us": {
            "ok": True,
            "status": 200,
            "final_url": "https://itunes.apple.com/lookup?id=666666&entity=software,macSoftware&limit=15&country=us",
            "text": json.dumps({"resultCount": 1, "results": [{"wrapperType": "software", "trackId": 555555}]}),
        },
        "https://itunes.apple.com/us/rss/customerreviews/id=555555/sortBy=mostRecent/json": {
            "ok": True,
            "status": 200,
            "final_url": "https://itunes.apple.com/us/rss/customerreviews/id=555555/sortBy=mostRecent/json",
            "text": json.dumps(
                {
                    "feed": {
                        "entry": [
                            {
                                "id": {"label": "rev-1"},
                                "im:rating": {"label": "1"},
                                "title": {"label": "Hidden annual charge"},
                                "content": {"label": apple_bad_review},
                                "author": {"name": {"label": "alice"}},
                                "im:version": {"label": "2.1.0"},
                                "updated": {"label": "2026-12-01T10:00:00Z"},
                                "im:voteSum": {"label": "3"},
                                "im:voteCount": {"label": "4"},
                            },
                            {
                                "id": {"label": "rev-2"},
                                "im:rating": {"label": "5"},
                                "title": {"label": "Great"},
                                "content": {"label": "Works nicely."},
                                "author": {"name": {"label": "bob"}},
                                "im:version": {"label": "2.1.0"},
                                "updated": {"label": "2026-12-02T10:00:00Z"},
                            },
                        ]
                    }
                }
            ),
        },
        "https://play.google.com/store/apps/details?id=app.demo.android&hl=en&gl=us": {
            "ok": True,
            "status": 200,
            "final_url": "https://play.google.com/store/apps/details?id=app.demo.android&hl=en&gl=us",
            "headers": {"content-type": "text/html"},
            "text": (
                "<html><head>"
                '<script type="application/ld+json">'
                + json.dumps(
                    {
                        "@type": "SoftwareApplication",
                        "name": "DemoApp Android",
                        "applicationCategory": "PRODUCTIVITY",
                        "operatingSystem": "ANDROID",
                        "description": play_secret_desc,
                        "author": {"@type": "Person", "name": "Nordic Craft"},
                        "aggregateRating": {"ratingValue": "4.3", "ratingCount": "1420"},
                        "offers": [{"price": "0", "priceCurrency": "USD"}],
                    }
                )
                + "</script></head><body>"
                "<div>100K+</div><div>Downloads</div>"
                "<div>Updated on</div><div>Nov 18, 2026</div>"
                "<script>AF_initDataCallback({key: 'ds:9', data:[[["
                '"gp:review-001", ["charlie", null], 2, null, '
                + json.dumps(play_bad_review)
                + ', [1796000000, 0], 5, null, null, null, "2.1.0"'
                "]]]});</script>"
                "</body></html>"
            ),
        },
    }

    with tempfile.TemporaryDirectory() as tmpdir:
        old_cwd = os.getcwd()
        os.chdir(tmpdir)
        try:
            buf = io.StringIO()
            with (
                patch.object(
                    osint_probe,
                    "fetch_url",
                    side_effect=lambda u, timeout=6.0: raw_test_mocks.get(u, {"ok": False, "status": 404}),
                ),
                patch.object(sys, "stdout", buf),
            ):
                rc = osint_probe.main(["--url", "https://demo.app"])
            assert rc == 0

            # Default cold archive path ./sources/osint_raw.json must exist and hold full raw data
            default_raw_file = Path(tmpdir) / "sources" / "osint_raw.json"
            assert default_raw_file.is_file(), "Default --save-raw ./sources/osint_raw.json was not written"
            raw_archive = json.loads(default_raw_file.read_text(encoding="utf-8"))
            assert "下游消费方默认禁止全量读取" in raw_archive["archive_notice"]
            assert len(raw_archive["fetched_urls"]) >= 10
            assert "# Demo App" in raw_archive["raw_captures"]["domain"]["pages"]["llms_txt"]["raw_text"]
            assert (
                raw_archive["raw_captures"]["apple_itunes"]["lookup_or_search_raw"]["results"][0]["description"]
                == apple_secret_desc
            )
            assert (
                raw_archive["raw_captures"]["google_play"]["metadata_full"]["description"]
                == play_secret_desc
            )
            assert len(raw_archive["raw_reviews"]["all_reviews"]) == 3
            assert len(raw_archive["raw_reviews"]["negative_reviews"]) == 2
            neg_texts = [r["content"] for r in raw_archive["raw_reviews"]["negative_reviews"]]
            assert apple_bad_review in neg_texts
            assert play_bad_review in neg_texts

            # Terminal stdout must stay concise and NEVER dump full descriptions or review text
            stdout_text = buf.getvalue()
            stdout_json = json.loads(stdout_text)
            assert stdout_json["raw_archive"]["saved"] is True
            assert stdout_json["raw_archive"]["path"] == "./sources/osint_raw.json"
            assert stdout_json["raw_archive"]["raw_reviews_count"] == 3
            assert stdout_json["raw_archive"]["negative_reviews_count"] == 2
            assert stdout_json["apple_store_forensics"]["reviews_summary"]["negative_1_to_3_star_count"] == 1
            assert stdout_json["google_play_forensics"]["installsBracket"] == "100K+"
            assert stdout_json["google_play_forensics"]["reviews_summary"]["negative_1_to_3_star_count"] == 1
            assert apple_secret_desc not in stdout_text
            assert play_secret_desc not in stdout_text
            assert apple_bad_review not in stdout_text
            assert play_bad_review not in stdout_text

            # Custom --save-raw path test
            custom_raw_file = Path(tmpdir) / "custom_dir" / "probe_dump.json"
            buf2 = io.StringIO()
            with (
                patch.object(
                    osint_probe,
                    "fetch_url",
                    side_effect=lambda u, timeout=6.0: raw_test_mocks.get(u, {"ok": False, "status": 404}),
                ),
                patch.object(sys, "stdout", buf2),
            ):
                rc2 = osint_probe.main(
                    ["--play", "app.demo.android", "--save-raw", str(custom_raw_file)]
                )
            assert rc2 == 0 and custom_raw_file.is_file()
            stdout2 = json.loads(buf2.getvalue())
            assert stdout2["raw_archive"]["saved"] is True
            assert stdout2["raw_archive"]["path"] == str(custom_raw_file)
        finally:
            os.chdir(old_cwd)

    ok(
        "scripts/osint_probe.py Ad Pixels/Web2App/CRO, homepage pricing fallback, intl entities, "
        "multi-child sitemap drill-down, auto non-US storefront sampling, Abandonware, WAF, "
        "Google Play, Apple RSS reviews, and --save-raw cold-archive tests passed"
    )


def check_benchmark_schema() -> None:
    bench_path = REPO_ROOT / "evals" / "benchmark-cases.json"
    if not bench_path.is_file():
        fail("Missing evals/benchmark-cases.json")
    data = json.loads(bench_path.read_text(encoding="utf-8"))
    cases = data.get("cases", [])
    if len(cases) < 9:
        fail("evals/benchmark-cases.json must contain at least 9 regression cases")

    seen_ids: set[str] = set()
    modes_covered: set[str] = set()
    for case in cases:
        cid = case.get("id")
        mode = case.get("expected_mode")
        if not cid or cid in seen_ids:
            fail(f"Duplicate or missing benchmark case id: {cid}")
        if mode not in ("A", "B", "C"):
            fail(f"Invalid expected_mode `{mode}` in {cid}")
        if not case.get("prompt") or not case.get("assertions"):
            fail(f"Incomplete prompt or assertions in {cid}")
        seen_ids.add(cid)
        modes_covered.add(mode)

    if modes_covered != {"A", "B", "C"}:
        fail(f"Benchmarks must cover all 3 output modes (A, B, C); got {modes_covered}")

    ok(f"evals/benchmark-cases.json schema verified ({len(cases)} cases covering Modes A, B, C)")


def lint_report(report_path: Path, mode: str) -> None:
    if not report_path.is_file():
        fail(f"Report file not found: {report_path}")
    text = report_path.read_text(encoding="utf-8")

    for pat, desc in FORBIDDEN_HALLUCINATION_PATTERNS:
        if re.search(pat, text, flags=re.IGNORECASE):
            fail(f"{report_path.name}: {desc}")

    for pid in FORBIDDEN_PRIVATE_COMPONENT_IDS:
        if pid in text:
            fail(f"{report_path.name} leaks private internal component ID `{pid}`")

    if mode == "A":
        required_headings = ["0.", "1.", "2.", "3.", "4.", "5.", "6.", "7."]
        for h in required_headings:
            if not re.search(rf"^##+\s*{re.escape(h)}", text, flags=re.MULTILINE):
                fail(f"{report_path.name} (Mode A) missing section heading starting with `{h}`")
        if "无公开" not in text and "盈亏平衡" not in text and "机会成本" not in text:
            fail(f"{report_path.name} (Mode A) missing anti-hallucination tag or break-even math")
        if "退款" not in text and "Refund" not in text:
            fail(f"{report_path.name} (Mode A) missing refund-rate unit-economics check")
        if "拒付" not in text and "Chargeback" not in text and "VAMP" not in text and "IAP" not in text:
            fail(f"{report_path.name} (Mode A) missing channel Chargeback / VAMP / IAP risk check")
        if "Day 1" not in text or "Day 7" not in text:
            fail(f"{report_path.name} (Mode A) missing Day 1 ~ Day 7 validation checklist")

    elif mode == "B":
        if re.search(r"最早期的?\s*100\s*个种子付费用户", text):
            fail(f"{report_path.name} (Mode B) must not fabricate a 100-seed-user cold-start history")
        for h in ("0.", "1.", "2.", "3.", "4."):
            if not re.search(rf"^##+\s*{re.escape(h)}", text, flags=re.MULTILINE):
                fail(f"{report_path.name} (Mode B) missing compact section `{h}`")
        if "Day 1" not in text:
            fail(f"{report_path.name} (Mode B) missing validation stop-loss checklist")

    elif mode == "C":
        for h in ("0.", "1.", "2.", "3.", "4."):
            if not re.search(rf"^##+\s*{re.escape(h)}", text, flags=re.MULTILINE):
                fail(f"{report_path.name} (Mode C) missing triage section `{h}`")
        if "|" not in text or "Day 1" not in text or "Day 7" not in text:
            fail(f"{report_path.name} (Mode C) must include comparison table and Day 1 ~ Day 7 checklist")

    # Universal Executive Clarity, Verifiable Receipts & On-Demand Video Storyboard Checks
    if "Friend Pitch" not in text and "定性金句" not in text and "社交僚机" not in text:
        fail(f"{report_path.name} missing 5s Executive 1-liner / Friend Pitch")
    if "实锤" not in text and "溯源清单" not in text and "visual_shotlist" not in text:
        fail(f"{report_path.name} missing 4-item public proof manifest")
    if "Direct English Receipts" not in text and "一手英文原证" not in text and "一手英文实证" not in text:
        fail(f"{report_path.name} missing verbatim Direct English Receipts section")
    if re.search(r"接下来(我们)?看第[一二三四五六1-6]部分", text):
        fail(f"{report_path.name} contains banned laundry-list video transition")

    # If the optional full video storyboard is expanded in the report, verify causal locks
    if "S1 [开场埋坑]" in text or "Hook Lab" in text:
        if "[埋坑" not in text:
            fail(f"{report_path.name} storyboard missing 0-2s Hook information-gap marker (`[埋坑`)")
        if "[但是" not in text or "[因此" not in text:
            fail(f"{report_path.name} storyboard missing `[但是]` / `[因此]` causal locks")

    ok(
        f"Report lint passed for "
        f"{report_path.relative_to(REPO_ROOT) if report_path.is_relative_to(REPO_ROOT) else report_path} "
        f"(Mode {mode})"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate indie-product-teardown skill & reports.")
    parser.add_argument("--check-report", type=Path, help="Optional path to a generated Markdown report to lint")
    parser.add_argument("--mode", choices=["A", "B", "C"], default="A", help="Expected output mode for --check-report")
    args = parser.parse_args(argv)

    if args.check_report:
        lint_report(args.check_report.resolve(), args.mode)
        return 0

    check_skill_structure()
    check_osint_probe_units()
    check_benchmark_schema()
    lint_report(REPO_ROOT / "examples" / "golden-teardown-sample.md", "A")
    lint_report(REPO_ROOT / "examples" / "fast-kill-sample.md", "B")
    lint_report(REPO_ROOT / "examples" / "triage-matrix-sample.md", "C")
    print("\nAll skill, OSINT probe, benchmark, and golden-example (Modes A/B/C) checks passed!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
