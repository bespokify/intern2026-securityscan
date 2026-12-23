"""Tests for dark-hero interactive predeploy-report.html renderer."""

from __future__ import annotations

import base64
import hashlib
import re

from websecuritycheck.results.predeploy import PreDeployScanReport
from websecuritycheck.results.report_ui import REPORT_CSP_META
from websecuritycheck.results.unified import UnifiedFinding


def _extract_scripts(html_doc: str) -> list[str]:
    return re.findall(r"<script[^>]*>(.*?)</script>", html_doc, flags=re.S | re.I)


def _sample_report() -> PreDeployScanReport:
    return PreDeployScanReport(
        target_url="https://admin:pw@app.example.com/?token=tok123",
        findings=(
            UnifiedFinding(
                finding_id="UF-001",
                source_layers=("SECRETS",),
                owasp_category="OWASP A02:2025 Security Misconfiguration / Secrets",
                cwe_id="CWE-798",
                severity="CRITICAL",
                confidence="HIGH",
                title="Hardcoded API Key",
                location="src/config.py:12",
                evidence_excerpt="preview=sk_****9999",
                remediation="Move API key to environment variable and rotate immediately.",
                rule_id="SECRET:api_key",
                category="SECRETS",
                file_path="src/config.py",
                line=12,
                is_deploy_blocker=True,
            ),
            UnifiedFinding(
                finding_id="UF-002",
                source_layers=("MISCONFIG_DYNAMIC",),
                owasp_category="OWASP A02:2025 Security Misconfiguration",
                cwe_id="CWE-16",
                severity="MEDIUM",
                confidence="MEDIUM",
                title="Missing CSP Header",
                location="GET /",
                evidence_excerpt="Content-Security-Policy absent",
                remediation="Add a strict Content-Security-Policy header.",
                rule_id="MISSING_CSP",
                category="MISSING_CSP",
                endpoint="GET /",
                is_deploy_blocker=False,
            ),
        ),
        operational_errors=["Timeout probing https://admin:pw@app.example.com/.env?token=tok123"],
        suppressed_count=4,
        baseline_filtered_count=2,
    )


def test_predeploy_html_renders_dark_hero_gate_stats_details_and_copy_remediation() -> None:
    doc = _sample_report().to_html()
    assert REPORT_CSP_META in doc
    assert 'class="hero"' in doc
    assert "BLOCK" in doc and "exit=1" in doc
    assert "Deploy Blockers" in doc
    assert "Suppressed" in doc and "Baseline Filtered" in doc
    assert "Operational Errors" in doc
    assert 'href="#uf1"' in doc and 'id="uf1"' in doc
    assert "Remediation" in doc
    assert "data-copy-for=" in doc
    assert "<details" in doc and "data-audit-details" in doc
    assert "data-report-search" in doc
    assert "data-blocker-toggle" in doc
    assert 'data-view-mode="exec"' in doc
    assert 'data-view-mode="dev"' in doc
    assert 'data-view-mode="full"' in doc
    assert "data-theme-toggle" in doc
    assert "tok123" not in doc and "admin:pw" not in doc


def test_predeploy_html_csp_sha256_matches_sole_script_even_with_xss_payloads() -> None:
    report = PreDeployScanReport(
        target_url="https://app.example.com",
        findings=(
            UnifiedFinding(
                finding_id="UF-XSS",
                source_layers=("CANARY",),
                owasp_category="OWASP A05:2025 Injection",
                cwe_id="CWE-79",
                severity="HIGH",
                confidence="HIGH",
                title="</script><script>alert(1)</script>",
                location="GET /search",
                evidence_excerpt='"><img src=x onerror=alert(1)>',
                remediation="Escape output before </script> context.",
                rule_id="XSS",
                category="XSS",
                endpoint="GET /search",
                is_deploy_blocker=False,
            ),
        ),
    )
    doc = report.to_html()
    scripts = _extract_scripts(doc)
    assert len(scripts) == 1
    digest = base64.b64encode(hashlib.sha256(scripts[0].encode("utf-8")).digest()).decode("ascii")
    assert f"script-src 'sha256-{digest}'" in doc
    assert "<script>alert(1)</script>" not in doc
    assert "&lt;/script&gt;&lt;script&gt;alert(1)&lt;/script&gt;" in doc


def test_predeploy_html_gate_badge_classes_match_block_warn_pass() -> None:
    block_html = _sample_report().to_html()
    assert "badge-eyebrow eyebrow gate-block" in block_html

    pass_html = PreDeployScanReport(target_url="https://app.example.com").to_html()
    assert "badge-eyebrow eyebrow gate-pass" in pass_html

    warn_finding = _sample_report().findings[1]
    warn_html = PreDeployScanReport(
        target_url="https://app.example.com",
        findings=(warn_finding,),
    ).to_html()
    assert "badge-eyebrow eyebrow gate-warn" in warn_html
