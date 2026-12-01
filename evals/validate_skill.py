#!/usr/bin/env python3
"""Zero-dependency repository validator & report linter for indie-product-teardown.

Checks:
  1. SKILL.md frontmatter, token-hygiene line caps, relative links, and zero-leakage
     isolation (SKILL.md must NOT auto-load examples/ or evals/ at runtime).
  2. LICENSE presence and evals/benchmark-cases.json schema integrity.
  3. Unit & mock tests for scripts/osint_probe.py (App Store ID parsing, HTML SDK
     fingerprints, sitemap pSEO detection, sister-app matrix, and WAF compliance).
  4. Structural & anti-hallucination linting on showcase samples (and any custom
     report passed via `--check-report <path> --mode <A|B|C>`).
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys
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

    # Token hygiene line-count budgets
    budgets = {
        skill_path: 100,
        playbook_path: 120,
        template_path: 120,
    }
    for path, max_lines in budgets.items():
        count = len(path.read_text(encoding="utf-8").splitlines())
        if count > max_lines:
            fail(f"{path.relative_to(REPO_ROOT)} has {count} lines (exceeds budget of {max_lines})")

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
        f"Skill structure, MIT LICENSE, relative links, and token budgets verified "
        f"(SKILL.md={len(skill_lines)} lines)"
    )


def check_osint_probe_units() -> None:
    assert osint_probe.parse_app_store_identifier(
        "https://apps.apple.com/de/app/sample/id654321987", "us"
    ) == ("654321987", "de", None)
    assert osint_probe.parse_app_store_identifier("123456789", "us") == ("123456789", "us", None)

    sample_html = (
        "<html><head><title>Demo</title></head><body>"
        "<script src='https://r.wdfl.co/rw.js' data-rewardful='123'></script>"
        "<a href='https://app.lemonsqueezy.com/checkout'>Buy</a>"
        "<a href='/privacy'>Privacy</a>"
        "</body></html>"
    )
    sig = osint_probe.scan_html_signals(sample_html, "https://demo.app")
    assert "rewardful" in sig["fingerprints"].get("affiliate_and_growth", [])
    assert "lemonsqueezy" in sig["fingerprints"].get("payments_and_mor", [])
    assert sig["discovered_key_urls"].get("privacy") == "https://demo.app/privacy"

    urls_xml = "".join(f"<url><loc>https://demo.app/convert/p-{i}</loc></url>" for i in range(210))
    sm = osint_probe.parse_sitemap_xml(f"<urlset>{urls_xml}</urlset>")
    assert sm["pseo_likely"] is True and sm["top_path_prefixes"]["/convert"] == 210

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

    # Verify visual_shotlist & tts_pronunciation_hints generation
    handoff = osint_probe.build_visual_handoff_pack(
        {
            "domain_forensics": {
                "reachable": True,
                "final_url": "https://demo.app/",
                "discovered_key_urls": sig["discovered_key_urls"],
                "fingerprints": sig["fingerprints"],
                "sitemap": {"found": True, "checked_url": "https://demo.app/sitemap.xml"},
            },
            "apple_store_forensics": {
                "found": True,
                "developer_sister_apps_count": 2,
                "primary_app": {
                    "trackName": "LinkFlow",
                    "trackViewUrl": "https://apps.apple.com/us/app/linkflow/id123",
                    "userRatingCount": 42,
                    "contentAdvisoryRating": "4+",
                },
            },
        }
    )
    assert len(handoff["visual_shotlist"]) >= 3
    assert handoff["tts_pronunciation_hints"].get("lemonsqueezy") == "Lemon Squeezy"
    assert handoff["tts_pronunciation_hints"].get("LinkFlow") == "Link Flow"

    ok("scripts/osint_probe.py unit, fingerprint, sitemap, video-handoff, and compliance tests passed")


def check_benchmark_schema() -> None:
    bench_path = REPO_ROOT / "evals" / "benchmark-cases.json"
    if not bench_path.is_file():
        fail("Missing evals/benchmark-cases.json")
    data = json.loads(bench_path.read_text(encoding="utf-8"))
    cases = data.get("cases", [])
    if len(cases) < 5:
        fail("evals/benchmark-cases.json must contain at least 5 regression cases")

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

    if mode == "A":
        required_headings = ["0.", "1.", "2.", "3.", "4.", "5.", "6.", "7."]
        for h in required_headings:
            if not re.search(rf"^##+\s*{re.escape(h)}", text, flags=re.MULTILINE):
                fail(f"{report_path.name} (Mode A) missing section heading starting with `{h}`")
        if "无公开数据" not in text and "盈亏平衡" not in text:
            fail(f"{report_path.name} (Mode A) missing anti-hallucination tag or break-even math")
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

    # Universal 5-Dimension Video-Readiness Checks across all modes
    if "Friend Pitch" not in text and "社交僚机" not in text:
        fail(f"{report_path.name} missing 5s Friend Pitch / Wingman Social Currency")
    if "[埋坑" not in text:
        fail(f"{report_path.name} missing 0-2s Hook information-gap marker (`[埋坑`)")
    if "[但是" not in text or "[因此" not in text:
        fail(f"{report_path.name} missing `[但是]` / `[因此]` causal storyboard locks")
    if re.search(r"接下来(我们)?看第[一二三四五六1-6]部分", text):
        fail(f"{report_path.name} contains banned laundry-list video transition")

    ok(f"Report lint passed for {report_path.relative_to(REPO_ROOT) if report_path.is_relative_to(REPO_ROOT) else report_path} (Mode {mode})")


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
