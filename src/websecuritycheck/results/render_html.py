"""HTML rendering for PreDeployScanReport with strict escaping, redaction, and CSP."""

from __future__ import annotations

import html
from typing import Any

from websecuritycheck.results.unified_mappers import (
    _safe_redact_url,
    redact_endpoint,
    redact_inline_text,
)

REPORT_CSP_META = (
    '<meta http-equiv="Content-Security-Policy" '
    'content="default-src \'none\'; style-src \'unsafe-inline\'; img-src data:">'
)


def render_predeploy_html(report: Any) -> str:
    """Render a self-contained HTML security report from UnifiedFindings."""
    safe_target = html.escape(_safe_redact_url(report.target_url), quote=True)
    sev_counts: dict[str, int] = {
        lvl: sum(1 for f in report.findings if f.severity == lvl)
        for lvl in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
    }
    blocker_badge = ' <span class="blocker">Blocker</span>'
    unified_rows = "".join(
        "<tr>"
        f"<td><b>{html.escape(f.severity, quote=True)}</b>"
        f"{blocker_badge if f.is_deploy_blocker else ''}</td>"
        f"<td>{html.escape(f.confidence, quote=True)}</td>"
        f"<td>{html.escape(f.owasp_category, quote=True)}<br>"
        f"<code>{html.escape(f.cwe_id, quote=True)}</code></td>"
        f"<td><code>{html.escape(', '.join(f.source_layers), quote=True)}</code></td>"
        f"<td><b>{html.escape(redact_inline_text(f.title, max_chars=240), quote=True)}</b><br>"
        f"<small>{html.escape(redact_inline_text(f.evidence_excerpt, max_chars=240), quote=True)}"
        "</small></td>"
        f"<td><code>{html.escape(redact_endpoint(f.location), quote=True)}</code></td>"
        f"<td>{html.escape(redact_inline_text(f.remediation, max_chars=490), quote=True)}</td>"
        "</tr>"
        for f in report.findings
    )
    errors_html = ""
    if report.operational_errors:
        err_items = "".join(
            f"<li>{html.escape(redact_inline_text(e, max_chars=400), quote=True)}</li>"
            for e in report.operational_errors
        )
        errors_html = (
            "<div style='background:#fef2f2;border:1px solid #fecaca;padding:12px;"
            "margin-bottom:16px;color:#991b1b'><b>Operational Errors:</b>"
            f"<ul>{err_items}</ul></div>"
        )
    return (
        "<!doctype html><html><head><meta charset='utf-8'>"
        f"{REPORT_CSP_META}"
        "<title>WebSecuritySDK Scan Report</title>"
        "<style>body{font-family:system-ui,sans-serif;margin:24px;color:#111}"
        "table{border-collapse:collapse;width:100%;margin-bottom:20px}"
        "th,td{border:1px solid #ddd;padding:8px;text-align:left;"
        "font-size:14px;vertical-align:top}"
        "th{background:#f5f5f5}code{background:#f3f4f6;padding:2px 4px}"
        ".blocker{background:#fee2e2;color:#991b1b;padding:1px 6px;"
        "border-radius:4px;font-size:12px}"
        "</style>"
        f"</head><body><h1>WebSecuritySDK Security Scan Report</h1>"
        f"<p><b>Target:</b> <code>{safe_target}</code> | "
        f"<b>Total Findings:</b> {len(report.findings)} "
        f"(CRITICAL: {sev_counts['CRITICAL']}, HIGH: {sev_counts['HIGH']}, "
        f"MEDIUM: {sev_counts['MEDIUM']}, LOW: {sev_counts['LOW']}, "
        f"INFO: {sev_counts['INFO']}) | "
        f"<b>Suppressed:</b> {report.suppressed_count} | "
        f"<b>Baseline Filtered:</b> {report.baseline_filtered_count} | "
        f"<b>Summary Gate:</b> <b>{report.gate_decision}</b> (exit={report.exit_code})</p>"
        f"{errors_html}"
        "<h2>Unified Security Findings</h2>"
        "<table><thead><tr><th>Severity</th><th>Confidence</th><th>OWASP / CWE</th>"
        "<th>Source Layers</th><th>Title &amp; Evidence</th><th>Location</th>"
        "<th>Remediation</th></tr></thead>"
        f"<tbody>{unified_rows or '<tr><td colspan=7>No findings detected.</td></tr>'}"
        "</tbody></table>"
        "</body></html>"
    )
