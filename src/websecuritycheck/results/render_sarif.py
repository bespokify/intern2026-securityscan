"""SARIF 2.1.0 rendering for PreDeployScanReport with redacted properties."""

from __future__ import annotations

from typing import Any

from websecuritycheck.results.unified_mappers import (
    _safe_redact_url,
    redact_endpoint,
    redact_inline_text,
)

_SEVERITY_TO_LEVEL = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}


def render_predeploy_sarif(report: Any) -> dict[str, Any]:
    """Export UnifiedFindings in SARIF 2.1.0 format sorted CRITICAL -> INFO."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    safe_target_url = _safe_redact_url(report.target_url)

    for item in report.findings:
        rule_id = item.rule_id or item.cwe_id or item.category or "WEBSEC"
        safe_title = redact_inline_text(item.title, max_chars=490)
        safe_evidence = redact_inline_text(item.evidence_excerpt, max_chars=490)
        safe_location = redact_endpoint(item.location)
        safe_remediation = redact_inline_text(item.remediation, max_chars=490)
        safe_parameter = (
            redact_inline_text(item.parameter, max_chars=240)
            if item.parameter is not None
            else None
        )
        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": item.category or rule_id,
                "shortDescription": {"text": safe_title},
                "help": {"text": safe_remediation},
                "properties": {
                    "owasp_category": item.owasp_category,
                    "cwe_id": item.cwe_id,
                    "tags": [item.cwe_id, item.owasp_category],
                },
            }
        if item.file_path:
            artifact_uri = redact_inline_text(item.file_path, max_chars=490)
        elif item.endpoint:
            safe_ep = redact_endpoint(item.endpoint)
            parts = safe_ep.split(" ", 1)
            artifact_uri = parts[1] if len(parts) == 2 and parts[0].isupper() else safe_ep
        else:
            artifact_uri = safe_target_url
        phys_loc: dict[str, Any] = {
            "artifactLocation": {"uri": artifact_uri},
            **({"region": {"startLine": item.line}} if item.line is not None else {}),
        }
        results.append(
            {
                "ruleId": rule_id,
                "level": _SEVERITY_TO_LEVEL.get(item.severity, "warning"),
                "message": {
                    "text": redact_inline_text(
                        f"[{item.severity}/{item.confidence}] {safe_title} — {safe_evidence}",
                        max_chars=500,
                    )
                },
                "locations": [{"physicalLocation": phys_loc}],
                "partialFingerprints": {"websec/v1": item.finding_id},
                "properties": {
                    "finding_id": item.finding_id,
                    "rule_id": item.rule_id,
                    "owasp_category": item.owasp_category,
                    "cwe_id": item.cwe_id,
                    "severity": item.severity,
                    "confidence": item.confidence,
                    "source_layers": list(item.source_layers),
                    "location": safe_location,
                    "parameter": safe_parameter,
                    "remediation": safe_remediation,
                },
            }
        )

    invocations: list[dict[str, Any]] = [
        {
            "executionSuccessful": not report.operational_errors,
            "toolExecutionNotifications": [
                *(
                    {
                        "level": "error",
                        "message": {"text": redact_inline_text(err, max_chars=490)},
                    }
                    for err in report.operational_errors
                ),
                *(
                    {
                        "level": "warning",
                        "message": {"text": redact_inline_text(warn, max_chars=490)},
                    }
                    for warn in getattr(report, "warnings", ())
                ),
            ],
        }
    ]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "WebSecurityCheck Pre-Deploy Scanner",
                        "version": report.schema_version,
                        "rules": list(rules_by_id.values()),
                    }
                },
                "invocations": invocations,
                "results": results,
            }
        ],
    }
