"""Verification tests for static Landing Page, Live Demo Reports, and JSON Diff utility."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from pathlib import Path

SITE_DIR = Path(__file__).resolve().parents[2] / "docs" / "site"

FORBIDDEN_JS_PATTERNS = (
    r"\binnerHTML\b",
    r"\bouterHTML\b",
    r"\binsertAdjacentHTML\b",
    r"document\.write\b",
    r"\beval\s*\(",
    r"new\s+Function\b",
)


def test_landing_site_files_exist_and_contain_required_sections_and_benchmarks() -> None:
    index_html = (SITE_DIR / "index.html").read_text(encoding="utf-8")
    styles_css = (SITE_DIR / "styles.css").read_text(encoding="utf-8")
    app_js = (SITE_DIR / "app.js").read_text(encoding="utf-8")

    assert styles_css.strip()
    assert "ghcr.io/bespokify/websec-injection" in index_html
    for token in (
        "docker pull",
        "doctor",
        "scan",
        "predeploy",
        "20/20",
        "8/8",
        "21/24",
        "87.5%",
        "5/6",
        "83.3%",
        "10/12",
        "3/3 PASS",
        "2/2 PASS",
        "demo/scan-report.html",
        "demo/predeploy-report.html",
    ):
        assert token in index_html, f"Missing expected landing content: {token}"

    for pat in FORBIDDEN_JS_PATTERNS:
        assert not re.search(pat, app_js), f"Forbidden DOM sink in docs/site/app.js: {pat}"


def test_demo_html_reports_have_valid_sha256_csp_and_no_leaked_secrets() -> None:
    for name in ("scan-report.html", "predeploy-report.html"):
        doc = (SITE_DIR / "demo" / name).read_text(encoding="utf-8")
        scripts = re.findall(r"<script[^>]*>(.*?)</script>", doc, flags=re.S | re.I)
        assert len(scripts) == 1, f"{name} must contain exactly one <script> tag"
        digest = base64.b64encode(
            hashlib.sha256(scripts[0].encode("utf-8")).digest()
        ).decode("ascii")
        assert f"script-src 'sha256-{digest}'" in doc
        assert "BEGIN PRIVATE KEY" not in doc
        assert "lab-demo-token" not in doc


def test_demo_sample_diff_jsons_are_valid_and_show_fixed_new_unchanged() -> None:
    before = json.loads((SITE_DIR / "demo" / "sample-before.json").read_text(encoding="utf-8"))
    after = json.loads((SITE_DIR / "demo" / "sample-after.json").read_text(encoding="utf-8"))
    b_ids = {f["finding_id"] for f in before["findings"]}
    a_ids = {f["finding_id"] for f in after["findings"]}
    assert b_ids - a_ids, "Sample diff must include at least one Fixed finding"
    assert a_ids - b_ids, "Sample diff must include at least one New finding"
    assert b_ids & a_ids, "Sample diff must include at least one Unchanged finding"


def test_landing_site_supports_dark_light_monochrome_theme_and_contour_blobs() -> None:
    index_html = (SITE_DIR / "index.html").read_text(encoding="utf-8")
    styles_css = (SITE_DIR / "styles.css").read_text(encoding="utf-8")
    app_js = (SITE_DIR / "app.js").read_text(encoding="utf-8")

    # Dark + Light tokens
    assert 'html[data-theme="light"]' in styles_css
    for token in ("--bg:", "--ink:", "--line-stroke:", "--pill-bg:", "--pill-ink:"):
        assert token in styles_css, f"Missing CSS token: {token}"

    # No rainbow/neon accents on headings/tags
    for neon in ("#38bdf8", "#6366f1"):
        assert neon not in styles_css.lower(), f"Unexpected neon accent in styles.css: {neon}"

    # Contour blob wireframe SVG + theme toggle button
    assert "bg-contours" in index_html
    assert "data-theme-toggle" in index_html
    assert "<svg" in index_html and "<path" in index_html

    # Safe theme toggle persistence in app.js
    assert "data-theme" in app_js
    assert "localStorage" in app_js
    for pat in FORBIDDEN_JS_PATTERNS:
        assert not re.search(pat, app_js), f"Forbidden DOM sink in docs/site/app.js: {pat}"


def test_landing_site_strix_modes_keygraph_layers_and_nonfixed_blobs() -> None:
    index_html = (SITE_DIR / "index.html").read_text(encoding="utf-8")
    styles_css = (SITE_DIR / "styles.css").read_text(encoding="utf-8")
    app_js = (SITE_DIR / "app.js").read_text(encoding="utf-8")

    # Non-fixed background contour blobs
    bg_block = re.search(r"\.bg-contours\s*\{([^}]*)\}", styles_css)
    assert bg_block is not None
    assert "position: absolute" in bg_block.group(1)
    assert "position: fixed" not in bg_block.group(1)

    # Icon-only light/dark toggle
    assert "icon-sun" in index_html and "icon-moon" in index_html

    # Strix-style 3 CLI Modes showcase
    for token in ("modes-showcase", "data-mode-step", "data-mode-panel", "modes-window"):
        assert token in index_html, f"Missing Strix mode hook: {token}"

    # Keygraph-style stacked 3-layer diagram
    for token in ("layer-stack", "layer-row", "layer-disc"):
        assert token in index_html, f"Missing Keygraph layer hook: {token}"

    # Safe JS with mode switching and zero unsafe sinks
    assert "data-mode-step" in app_js and "data-mode-panel" in app_js
    for pat in FORBIDDEN_JS_PATTERNS:
        assert not re.search(pat, app_js), f"Forbidden DOM sink in docs/site/app.js: {pat}"
