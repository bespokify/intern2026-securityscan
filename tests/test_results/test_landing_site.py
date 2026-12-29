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
    assert "ghcr.io/bespokify/websec-injection:v0.4.0" in index_html
    for token in (
        "docker pull",
        "doctor",
        "audit",
        "scan",
        "full",
        "Express Lab",
        "DVNA",
        "OWASP PyGoat",
        "OWASP Juice Shop",
        "$0.025",
        "$0.016",
        "$0.059",
        "$0.063",
        "$0.099",
        "gpt-6.1-terra",
        "zero false positives",
        "demo/scan-report.html",
        "demo/predeploy-report.html",
    ):
        assert token in index_html, f"Missing expected landing content: {token}"

    docs_html = (SITE_DIR / "docs.html").read_text(encoding="utf-8")
    for doc_token in (
        'id="cost"',
        "--auth-user-field",
        "--deterministic",
        "llm_usage",
        "$0.0991",
        "gpt-6.1-terra",
    ):
        assert doc_token in docs_html, f"Missing expected docs content: {doc_token}"
    for target_id in re.findall(r'data-copy-target="([^"]+)"', docs_html):
        assert f'id="{target_id}"' in docs_html, (
            f"Broken data-copy-target in docs.html: {target_id}"
        )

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

    # Strix-style 3 Core Modes showcase (audit, scan, full)
    for token in (
        "modes-showcase",
        'data-mode-step="audit"',
        'data-mode-step="scan"',
        'data-mode-step="full"',
        'data-mode-panel="audit"',
        'data-mode-panel="scan"',
        'data-mode-panel="full"',
        "modes-window",
    ):
        assert token in index_html, f"Missing Strix mode hook: {token}"

    # Scroll-highlighted converging architecture pipeline
    for token in ("arch-scroll-track", "arch-diagram", "data-arch-step"):
        assert token in index_html, f"Missing architecture pipeline hook: {token}"

    # Safe JS with mode switching and zero unsafe sinks
    assert "data-mode-step" in app_js and "data-mode-panel" in app_js
    for pat in FORBIDDEN_JS_PATTERNS:
        assert not re.search(pat, app_js), f"Forbidden DOM sink in docs/site/app.js: {pat}"


def test_architecture_isometric_svg_has_markers_hit_targets_and_four_stages() -> None:
    index_html = (SITE_DIR / "index.html").read_text(encoding="utf-8")
    styles_css = (SITE_DIR / "styles.css").read_text(encoding="utf-8")

    assert 'id="arch-arrow"' in index_html
    assert 'marker-end="url(#arch-arrow)"' in index_html
    assert "iso-shadow" in index_html
    assert "iso-hit" in index_html
    for idx in range(4):
        assert f'data-stage="{idx}"' in index_html
        assert f'data-arch-detail="{idx}"' in index_html

    for token in (
        "--iso-top:",
        "--iso-left:",
        "--iso-right:",
        "--iso-shadow:",
        ".arch-stage:focus-visible",
        "translateY(",
    ):
        assert token in styles_css, f"Missing isometric CSS token/rule: {token}"


def test_architecture_svg_uses_soft_shadows_and_smooth_bezier_connectors() -> None:
    index_html = (SITE_DIR / "index.html").read_text(encoding="utf-8")
    styles_css = (SITE_DIR / "styles.css").read_text(encoding="utf-8")
    app_js = (SITE_DIR / "app.js").read_text(encoding="utf-8")

    assert 'id="iso-soft-shadow"' in index_html
    assert "feGaussianBlur" in index_html
    assert 'filter="url(#iso-soft-shadow)"' in index_html
    assert 'id="arch-split"' in index_html

    edge_paths = re.findall(r'<path class="arch-edge[^"]*"[^>]*\sd="([^"]+)"', index_html)
    assert len(edge_paths) >= 8
    for d in edge_paths:
        assert "Q" in d or "C" in d, f"Expected smooth Bezier curve in edge path: {d}"

    assert "--mono-accent-soft:" in styles_css
    for color_token in ("--bk-red:", "--bk-blue:", "--bk-gold:"):
        assert color_token not in styles_css, f"Unexpected color token left behind: {color_token}"

    assert "data-active-stage" in app_js
    assert "data-active-stage" in index_html
    for pat in FORBIDDEN_JS_PATTERNS:
        assert not re.search(pat, app_js), f"Forbidden DOM sink in docs/site/app.js: {pat}"


def test_landing_backdrop_uses_report_style_blobs_and_two_smooth_vortices() -> None:
    index_html = (SITE_DIR / "index.html").read_text(encoding="utf-8")
    styles_css = (SITE_DIR / "styles.css").read_text(encoding="utf-8")
    app_js = (SITE_DIR / "app.js").read_text(encoding="utf-8")

    # Must not use the old body-level giant stretched SVG
    assert 'viewBox="0 0 1440 6800"' not in index_html

    # Five section-anchored backdrop layers totaling 26 smooth contour paths
    assert len(re.findall(r'<div class="section-bg"', index_html)) == 5
    contour_svgs = re.findall(
        r'<svg class="bg-contours"[^>]*>(.*?)</svg>',
        index_html,
        flags=re.S,
    )
    assert len(contour_svgs) == 5, f"Expected 5 bg-contours SVGs, got {len(contour_svgs)}"
    total_blob_paths = sum(len(re.findall(r"<path\b", svg)) for svg in contour_svgs)
    assert total_blob_paths == 26, f"Expected 26 contour blob paths, got {total_blob_paths}"

    # Sticky scroll wrappers must directly own their backdrop so blobs stay static during scroll
    assert re.search(
        r'<div class="modes-sticky">\s*<div class="section-bg"', index_html
    )
    assert re.search(
        r'<div class="arch-sticky">\s*<div class="section-bg"', index_html
    )

    # Exactly 2 dedicated fixed vortex SVG hosts (hero + benchmarks)
    vortex_hosts = re.findall(r'<svg class="vortex-svg[^"]*"[^>]*>', index_html)
    assert len(vortex_hosts) == 2
    assert 'data-vortex="hero"' in index_html
    assert 'data-vortex="benchmarks"' in index_html

    # Non-fixed CSS rules + radial fade mask + clipped normal sections
    section_bg_block = re.search(r"\.section-bg\s*\{([^}]*)\}", styles_css)
    assert section_bg_block is not None
    assert "position: absolute" in section_bg_block.group(1)
    assert "overflow: hidden" in section_bg_block.group(1)

    bg_block = re.search(r"\.bg-contours\s*\{([^}]*)\}", styles_css)
    assert bg_block is not None
    assert "position: absolute" in bg_block.group(1)
    assert "position: fixed" not in bg_block.group(1)

    vortex_block = re.search(r"\.vortex-svg\s*\{([^}]*)\}", styles_css)
    assert vortex_block is not None
    assert "closest-side" in vortex_block.group(1)
    assert "mask-image:" in vortex_block.group(1)
    assert "pointer-events: none" in vortex_block.group(1)

    for sticky_sel in (r"\.modes-sticky\s*\{", r"\.arch-sticky\s*\{"):
        s_block = re.search(sticky_sel + r"([^}]*)\}", styles_css)
        assert s_block is not None and "overflow: hidden" not in s_block.group(1)

    assert "--line-stroke: rgba(237, 241, 247, 0.13);" in styles_css
    for selector in (r"\.hero\s*\{", r"#benchmarks\s*\{", r"#demo\s*\{"):
        block = re.search(selector + r"([^}]*)\}", styles_css)
        assert block is not None and "overflow: hidden" in block.group(1), (
            f"Expected overflow: hidden on {selector}"
        )

    assert "[data-vortex]" in app_js
    assert '" Q"' in app_js
    assert "Math.random" not in app_js, "Dotted vortices must use fixed positions, not random"
    for pat in FORBIDDEN_JS_PATTERNS:
        assert not re.search(pat, app_js), f"Forbidden DOM sink in docs/site/app.js: {pat}"


def test_docs_page_exists_and_all_copy_targets_resolve() -> None:
    docs_path = SITE_DIR / "docs.html"
    assert docs_path.is_file(), "docs/site/docs.html must exist for primary nav link"
    docs_html = docs_path.read_text(encoding="utf-8")
    target_ids = re.findall(r'data-copy-target="([^"]+)"', docs_html)
    assert target_ids, "Expected copy buttons in docs.html"
    for target_id in target_ids:
        assert f'id="{target_id}"' in docs_html, f"Missing copy target #{target_id} in docs.html"
    assert 'id="audit"' in docs_html
    assert 'id="scan"' in docs_html
    assert 'id="full"' in docs_html
    assert "predeploy" in docs_html
    assert "full-summary.json" in docs_html
    assert "operational errors" in docs_html
    assert "--approved-by" in docs_html
    assert "--model" in docs_html
    assert "--env-file" in docs_html
    assert "--title" in docs_html
    assert "--login-url" in docs_html
    assert "WEBSEC_AUTH_PASS" in docs_html
    assert "v0.4.0" in docs_html


def test_architecture_internals_page_exists_and_cross_links_cleanly() -> None:
    arch_path = SITE_DIR / "architecture.html"
    assert arch_path.is_file(), "docs/site/architecture.html must exist"
    arch_html = arch_path.read_text(encoding="utf-8")
    index_html = (SITE_DIR / "index.html").read_text(encoding="utf-8")
    docs_html = (SITE_DIR / "docs.html").read_text(encoding="utf-8")
    app_js = (SITE_DIR / "app.js").read_text(encoding="utf-8")

    for section_id in (
        'id="pipeline"',
        'id="static-engine"',
        'id="supply-chain"',
        'id="dynamic-recon"',
        'id="active-verification"',
        'id="guardrails"',
        'id="open-source-stack"',
    ):
        assert section_id in arch_html, f"Missing section {section_id} in architecture.html"

    # Sidebar-free visual blueprint layout with 3 interactive monochrome SVG diagrams
    assert "docs-side" not in arch_html, "architecture.html should use sidebar-free full width"
    assert "int-shell" in arch_html
    assert "int-jumpbar" in arch_html
    assert 'class="sw-svg"' in arch_html
    assert 'class="td-vsvg"' in arch_html
    assert 'class="fn-svg"' in arch_html
    assert len(re.findall(r'class="sw-node', arch_html)) == 7
    assert len(re.findall(r'class="eco-node ', arch_html)) == 8
    assert 'class="ext-band"' in arch_html
    assert 'class="grd-band"' in arch_html
    assert 'role="img"' not in arch_html, "Interactive SVGs must use role='group', not role='img'"
    assert "data-fn-close" in arch_html and "data-fn-close" in app_js
    for jump_target in re.findall(r'class="int-jumpbar"[\s\S]*?</nav>', arch_html):
        for href_id in re.findall(r'href="#([^"]+)"', jump_target):
            assert f'id="{href_id}"' in arch_html, f"Broken jumpbar anchor #{href_id}"
    styles_css = (SITE_DIR / "styles.css").read_text(encoding="utf-8")
    assert ".bp-" not in styles_css, "Dead .bp-* CSS rules should remain pruned"
    inspect_nodes = set(re.findall(r'data-inspect-node="([^"]+)"', arch_html))
    inspect_panels = set(re.findall(r'data-inspect-panel="([^"]+)"', arch_html))
    assert len(inspect_nodes) == 13
    assert inspect_nodes == inspect_panels, (
        f"Mismatched inspector nodes/panels: {inspect_nodes ^ inspect_panels}"
    )

    for keyword in (
        "Opengrep",
        "AST",
        "4-Hop",
        "RepoAstCache",
        "CachedOSVCVEProvider",
        "LiveOSVCVEProvider",
        "--live-osv",
        "--with-nuclei",
        "NucleiCveAdapter",
        "ScopeGuard",
        "X-CSRFToken",
        "gpt-6.1-terra",
        "sqlmap",
        "dalfox",
        "nuclei",
        "Playwright",
        "SAFE_HTTP_VERIFY",
        "not_validated",
        "second-order",
        "data-int-pipeline",
        "data-int-mode",
        "data-inspect-group",
        "NO VERDICT ACCESS",
        "Where to Plug In",
    ):
        assert keyword in arch_html, f"Missing internals keyword '{keyword}' in architecture.html"

    for page_name, html_doc in (
        ("index.html", index_html),
        ("docs.html", docs_html),
        ("architecture.html", arch_html),
    ):
        assert 'href="styles.css?v=28"' in html_doc, f"{page_name} must cache-bust styles.css?v=28"
        assert 'src="app.js?v=11"' in html_doc, f"{page_name} must cache-bust app.js?v=11"
        assert 'href="logo.svg?v=2"' in html_doc, f"{page_name} must cache-bust logo.svg?v=2"
        assert "v0.4.0" in html_doc, f"{page_name} must reference v0.4.0"
        assert "v0.3.0" not in html_doc, f"{page_name} must not retain stale v0.3.0"
        assert "architecture.html" in html_doc, f"{page_name} must link to architecture.html"
        assert "docs.html" in html_doc, f"{page_name} must link to docs.html"

    for doc_flag in ("--live-osv", "--with-nuclei", "CVE"):
        assert doc_flag in docs_html, f"docs.html must document {doc_flag}"

    for target_id in re.findall(r'data-copy-target="([^"]+)"', arch_html):
        assert f'id="{target_id}"' in arch_html, (
            f"Broken data-copy-target in architecture.html: {target_id}"
        )

    for pat in FORBIDDEN_JS_PATTERNS:
        assert not re.search(pat, app_js), f"Forbidden DOM sink in docs/site/app.js: {pat}"
