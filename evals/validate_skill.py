#!/usr/bin/env python3
"""Zero-dependency repository validator & report linter for indie-product-teardown.

Checks:
  1. SKILL.md frontmatter, token-hygiene line caps, relative links, and zero-leakage
     isolation (SKILL.md must NOT auto-load examples/ or evals/ at runtime).
  2. LICENSE presence and evals/benchmark-cases.json schema integrity.
  3. Unit & mock tests for scripts/osint_probe.py (App Store ID parsing, deep /pricing
     & /privacy subprocessor scan, /llms.txt GEO detection, <sitemapindex> child drill-down,
     >180d Abandonware & non-US geo flags, WAF compliance, and zero private jargon).
  4. Structural, financial, anti-hallucination & zero-private-jargon linting on showcase
     samples (and any custom report passed via `--check-report <path> --mode <A|B|C>`).
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sys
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

    ok(
        f"Skill structure, MIT LICENSE, relative links, zero private jargon, and token budgets verified "
        f"(SKILL.md={len(skill_lines)} lines)"
    )


def check_osint_probe_units() -> None:
    assert osint_probe.parse_app_store_identifier(
        "https://apps.apple.com/de/app/sample/id654321987", "us"
    ) == ("654321987", "de", None)
    assert osint_probe.parse_app_store_identifier("123456789", "us") == ("123456789", "us", None)

    # Test deep probe_domain: SPA homepage + /pricing + /privacy + /llms.txt + <sitemapindex> 1-child drill-down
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
                "<script src='https://r.wdfl.co/rw.js' data-rewardful='123'></script>"
                "<a href='/pricing'>Pricing</a><a href='/privacy'>Privacy</a>"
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
        "https://demo.app/privacy": {
            "ok": True,
            "status": 200,
            "final_url": "https://demo.app/privacy",
            "headers": {},
            "text": (
                "<html><body>Operated by Northstar Indie Labs, LLC. "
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
                "<sitemapindex><sitemap><loc>https://demo.app/sitemap-0.xml</loc></sitemap></sitemapindex>"
            ),
        },
        "https://demo.app/sitemap-0.xml": {
            "ok": True,
            "status": 200,
            "final_url": "https://demo.app/sitemap-0.xml",
            "headers": {},
            "text": f"<urlset>{child_urls}</urlset>",
        },
    }

    def fake_fetch(url: str, timeout: float = 6.0) -> dict[str, Any]:
        return mock_pages.get(url, {"ok": False, "status": 404, "reason": "Not Found"})

    with patch.object(osint_probe, "fetch_url", side_effect=fake_fetch):
        dom = osint_probe.probe_domain("https://demo.app")
        assert dom["llms_txt_present"] is True
        assert "rewardful" in dom["fingerprints"].get("affiliate_and_growth", [])
        assert "lemonsqueezy" in dom["fingerprints"].get("payments_and_mor", [])
        assert dom["pricing_forensics"]["lifetime_deal_mentioned"] is True
        assert dom["pricing_forensics"]["byok_mentioned"] is True
        assert "deepgram" in dom["privacy_forensics"]["ai_and_infra_subprocessors"]
        assert "elevenlabs" in dom["privacy_forensics"]["ai_and_infra_subprocessors"]
        assert dom["privacy_forensics"]["candidate_legal_entities"] == ["Northstar Indie Labs, LLC"]
        assert dom["sitemap"]["pseo_likely"] is True
        assert dom["sitemap"]["drilled_child_sitemap"]["url_count_in_file"] == 216
        assert "/alternatives" in dom["sitemap"]["drilled_child_sitemap"]["competitor_intercept_prefixes"]
        assert dom["sitemap"]["indexation_verification_query"] == "site:demo.app/convert"

    # Test non-US geo check warning when US ratings < 5 on multi-language app
    mock_itunes_geo = {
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
    with patch.object(osint_probe, "fetch_url", return_value=mock_itunes_geo):
        geo_res = osint_probe.probe_apple_store("777777", country="us")
        assert geo_res["non_us_geo_check_recommended"] is True

    # Test Abandonware detector (>180 days since update + >=100 ratings)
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

    # Verify strict anti-bot compliance stop on HTTP 403 / cf-mitigated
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

    # Verify visual_shotlist & tts_pronunciation_hints generation (zero private jargon)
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

    ok(
        "scripts/osint_probe.py deep subpage scan, <sitemapindex> drill-down, Abandonware, "
        "GEO /llms.txt, WAF compliance, and zero-jargon handoff tests passed"
    )


def check_benchmark_schema() -> None:
    bench_path = REPO_ROOT / "evals" / "benchmark-cases.json"
    if not bench_path.is_file():
        fail("Missing evals/benchmark-cases.json")
    data = json.loads(bench_path.read_text(encoding="utf-8"))
    cases = data.get("cases", [])
    if len(cases) < 6:
        fail("evals/benchmark-cases.json must contain at least 6 regression cases")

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
        if "拒付" not in text and "Chargeback" not in text and "IAP" not in text:
            fail(f"{report_path.name} (Mode A) missing channel Chargeback / IAP risk check")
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
        if "|" not in text or "Day 1" not in text:
            fail(f"{report_path.name} (Mode C) must include comparison table and 7-day checklist")

    # Universal Shareability & On-Demand Video Storyboard Checks
    if "Friend Pitch" not in text and "社交僚机" not in text:
        fail(f"{report_path.name} missing 5s Friend Pitch / Wingman Social Currency")
    if "实锤清单" not in text and "visual_shotlist" not in text:
        fail(f"{report_path.name} missing 4-shot forensic visual proof list")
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
    print("\nAll skill, OSINT probe, benchmark, and golden-example checks passed!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
