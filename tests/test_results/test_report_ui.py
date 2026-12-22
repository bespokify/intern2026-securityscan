"""Tests for shared report UI tokens, SHA-256 CSP, and zero-XSS interactive JS."""

from __future__ import annotations

import base64
import hashlib
import re

from websecuritycheck.results.report_ui import (
    REPORT_BASE_CSS,
    REPORT_CSP_META,
    REPORT_INTERACTIVE_JS,
    build_report_csp_meta,
    compute_script_sha256,
    render_interactive_script_tag,
)

FORBIDDEN_JS_PATTERNS = (
    r"\binnerHTML\b",
    r"\bouterHTML\b",
    r"\binsertAdjacentHTML\b",
    r"document\.write\b",
    r"\beval\s*\(",
    r"new\s+Function\b",
    r"\bfetch\s*\(",
    r"\bXMLHttpRequest\b",
)


def test_csp_meta_matches_exact_sha256_of_interactive_script() -> None:
    expected_b64 = base64.b64encode(
        hashlib.sha256(REPORT_INTERACTIVE_JS.encode("utf-8")).digest()
    ).decode("ascii")
    assert compute_script_sha256(REPORT_INTERACTIVE_JS) == f"sha256-{expected_b64}"
    assert f"script-src 'sha256-{expected_b64}'" in REPORT_CSP_META
    assert "default-src 'none'" in REPORT_CSP_META
    assert "style-src 'unsafe-inline'" in REPORT_CSP_META
    assert "img-src data:" in REPORT_CSP_META
    assert "form-action 'none'" in REPORT_CSP_META
    script_src = re.search(r"script-src ([^;\"]+)", REPORT_CSP_META)
    assert script_src is not None
    assert "unsafe-inline" not in script_src.group(1)
    assert "unsafe-eval" not in script_src.group(1)


def test_build_report_csp_meta_without_script_omits_script_src() -> None:
    meta = build_report_csp_meta(None)
    assert "default-src 'none'" in meta
    assert "form-action 'none'" in meta
    assert "script-src" not in meta


def test_interactive_js_has_zero_dom_xss_sinks_and_renders_single_script_tag() -> None:
    for pat in FORBIDDEN_JS_PATTERNS:
        assert not re.search(pat, REPORT_INTERACTIVE_JS), f"Forbidden JS pattern: {pat}"
    assert "navigator.clipboard.writeText" in REPORT_INTERACTIVE_JS
    assert "textContent" in REPORT_INTERACTIVE_JS
    tag = render_interactive_script_tag()
    assert tag.startswith("<script>") and tag.endswith("</script>")
    assert tag.count("<script>") == 1 and tag.count("</script>") == 1


def test_base_css_hides_interactive_controls_in_print_and_supports_view_modes() -> None:
    assert "@media print" in REPORT_BASE_CSS
    assert ".toolbar" in REPORT_BASE_CSS
    assert ".copy-btn" in REPORT_BASE_CSS
    assert "body.view-exec" in REPORT_BASE_CSS
    assert "body.view-dev" in REPORT_BASE_CSS
    assert "body.view-full" in REPORT_BASE_CSS


def test_report_ui_has_landing_dark_light_tokens_and_theme_toggle() -> None:
    from websecuritycheck.results.report_ui import render_report_blobs_svg

    assert 'html[data-theme="light"]' in REPORT_BASE_CSS
    assert "#000000" in REPORT_BASE_CSS
    assert "#ffffff" in REPORT_BASE_CSS
    assert "#090908" not in REPORT_BASE_CSS
    assert ".theme-toggle" in REPORT_BASE_CSS
    assert ".report-blobs" in REPORT_BASE_CSS
    print_section = REPORT_BASE_CSS.split("@media print", 1)[1]
    assert ".theme-toggle" in print_section
    assert ".report-blobs" in print_section
    assert "data-theme-toggle" in REPORT_INTERACTIVE_JS
    assert "localStorage" in REPORT_INTERACTIVE_JS
    for pat in FORBIDDEN_JS_PATTERNS:
        assert not re.search(pat, REPORT_INTERACTIVE_JS), f"Forbidden JS pattern: {pat}"

    b1 = render_report_blobs_svg("seed-a")
    b2 = render_report_blobs_svg("seed-b")
    assert 'class="report-blobs"' in b1 and "<path" in b1
    assert b1 != b2


def test_render_distribution_pie_svg_handles_empty_and_nonzero_segments() -> None:
    from websecuritycheck.results.report_ui import render_distribution_pie_svg

    empty_svg = render_distribution_pie_svg([], total_label="findings")
    assert 'class="dist-chart"' in empty_svg
    assert ">0<" in empty_svg

    chart = render_distribution_pie_svg(
        [("CRITICAL", 2, "--sev-critical"), ("LOW", 1, "--sev-low")],
        total_label="findings",
    )
    assert 'class="dist-chart"' in chart
    assert "stroke-dasharray=" in chart
    assert "stroke-dashoffset=" in chart
    assert "CRITICAL" in chart and "67%" in chart
    assert "LOW" in chart and "33%" in chart
    assert ">3<" in chart
