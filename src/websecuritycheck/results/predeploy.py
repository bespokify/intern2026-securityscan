"""Unified Pre-Deploy Scan Report contract (JSON, SARIF 2.1.0, HTML, exit code)."""

from __future__ import annotations

import html
import json
from datetime import UTC, datetime
from typing import Any

from pydantic import Field

from websecuritycheck.domain.models import StrictModel
from websecuritycheck.policy.redaction import redact_text, redact_url


class ConfirmedFinding(StrictModel):
    """Proof-verified vulnerability confirmed by Module 3."""

    finding_id: str = Field(min_length=1)
    category: str = Field(min_length=1)
    cwe: str = Field(default="CWE-74")
    severity: str = Field(default="HIGH")
    endpoint: str = Field(min_length=1)
    parameter: str | None = None
    file_path: str | None = None
    line: int | None = Field(default=None, ge=1)
    proof_summary: str = Field(min_length=1)
    source: str = Field(default="M3_VERIFIED")
    refinement_applied: bool = False


class PotentialFinding(StrictModel):
    """Unverified static, CVE, or blackbox canary finding for developer review."""

    finding_id: str = Field(min_length=1)
    category: str = Field(min_length=1)
    source: str = Field(min_length=1)
    endpoint: str = Field(min_length=1)
    parameter: str | None = None
    file_path: str | None = None
    line: int | None = Field(default=None, ge=1)
    confidence: str = Field(default="MEDIUM")
    rationale: str = Field(min_length=1)


class ConfigFinding(StrictModel):
    """Passive web configuration finding (headers, cookies, tls, cors)."""

    check: str = Field(min_length=1)
    severity: str = Field(default="LOW")
    title: str = Field(min_length=1)
    detail: str = Field(default="")


class PreDeployScanReport(StrictModel):
    """Unified Pre-Deploy AI Security Scanner output contract."""

    schema_version: str = "1.0.0"
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    target_url: str = Field(min_length=1)
    mode: str = Field(default="HYBRID")
    confirmed_vulnerabilities: list[ConfirmedFinding] = Field(default_factory=list)
    potential_findings: list[PotentialFinding] = Field(default_factory=list)
    config_findings: list[ConfigFinding] = Field(default_factory=list)
    operational_errors: list[str] = Field(default_factory=list)
    requests_budget_used: int = Field(default=0, ge=0)

    @property
    def exit_code(self) -> int:
        """Pre-deploy gate exit code: 1=operational error, 2=confirmed vuln, 0=clean."""
        if self.operational_errors:
            return 1
        if self.confirmed_vulnerabilities:
            return 2
        return 0

    def to_json(self, *, indent: int = 2) -> str:
        return self.model_dump_json(indent=indent)

    def to_sarif(self) -> dict[str, Any]:
        """Export confirmed vulnerabilities in SARIF 2.1.0 format."""
        rules_by_id: dict[str, dict[str, Any]] = {}
        results: list[dict[str, Any]] = []
        for item in self.confirmed_vulnerabilities:
            rule_id = item.cwe or item.category
            if rule_id not in rules_by_id:
                rules_by_id[rule_id] = {
                    "id": rule_id,
                    "name": item.category,
                    "shortDescription": {"text": f"Confirmed {item.category} ({rule_id})"},
                }
            loc: dict[str, Any] = {
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": item.file_path or redact_url(self.target_url),
                    },
                    **(
                        {"region": {"startLine": item.line}}
                        if item.line is not None
                        else {}
                    ),
                }
            }
            results.append(
                {
                    "ruleId": rule_id,
                    "level": "error",
                    "message": {
                        "text": redact_text(
                            f"[{item.category}] {item.endpoint}"
                            + (f" param={item.parameter}" if item.parameter else "")
                            + f" — {item.proof_summary}",
                            max_chars=500,
                        )
                    },
                    "locations": [loc],
                    "properties": {
                        "finding_id": item.finding_id,
                        "endpoint": item.endpoint,
                        "parameter": item.parameter,
                        "refinement_applied": item.refinement_applied,
                    },
                }
            )
        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "WebSecurityCheck Pre-Deploy Scanner",
                            "version": self.schema_version,
                            "rules": list(rules_by_id.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }

    def to_sarif_json(self, *, indent: int = 2) -> str:
        return json.dumps(self.to_sarif(), indent=indent)

    def to_html(self) -> str:
        """Render a concise self-contained HTML pre-deploy report for developers."""
        safe_target = html.escape(redact_url(self.target_url))
        confirmed_rows = "".join(
            "<tr>"
            f"<td><b>CONFIRMED</b></td>"
            f"<td>{html.escape(item.category)} ({html.escape(item.cwe)})</td>"
            f"<td><code>{html.escape(item.endpoint)}</code></td>"
            f"<td><code>{html.escape(item.parameter or '-')}</code></td>"
            f"<td><code>{html.escape(item.file_path or '-')}"
            f"{f':{item.line}' if item.line else ''}</code></td>"
            f"<td>{html.escape(redact_text(item.proof_summary, max_chars=240))}</td>"
            "</tr>"
            for item in self.confirmed_vulnerabilities
        )
        potential_rows = "".join(
            "<tr>"
            f"<td>{html.escape(item.source)}</td>"
            f"<td>{html.escape(item.category)} ({html.escape(item.confidence)})</td>"
            f"<td><code>{html.escape(item.endpoint)}</code></td>"
            f"<td><code>{html.escape(item.parameter or '-')}</code></td>"
            f"<td>{html.escape(redact_text(item.rationale, max_chars=240))}</td>"
            "</tr>"
            for item in self.potential_findings
        )
        config_rows = "".join(
            "<tr>"
            f"<td>{html.escape(item.check)}</td>"
            f"<td>{html.escape(item.severity)}</td>"
            f"<td>{html.escape(item.title)}</td>"
            f"<td>{html.escape(redact_text(item.detail, max_chars=240))}</td>"
            "</tr>"
            for item in self.config_findings
        )
        return (
            "<!doctype html><html><head><meta charset='utf-8'>"
            "<title>Pre-Deploy Security Scan Report</title>"
            "<style>body{font-family:system-ui,sans-serif;margin:24px;color:#111}"
            "table{border-collapse:collapse;width:100%;margin-bottom:20px}"
            "th,td{border:1px solid #ddd;padding:8px;text-align:left;font-size:14px}"
            "th{background:#f5f5f5}code{background:#f3f4f6;padding:2px 4px}</style>"
            f"</head><body><h1>Pre-Deploy Security Scan Report</h1>"
            f"<p><b>Target:</b> <code>{safe_target}</code> | "
            f"<b>Exit Code:</b> {self.exit_code} | "
            f"<b>Confirmed:</b> {len(self.confirmed_vulnerabilities)} | "
            f"<b>Potential:</b> {len(self.potential_findings)} | "
            f"<b>Config:</b> {len(self.config_findings)}</p>"
            "<h2>Confirmed Vulnerabilities</h2>"
            "<table><thead><tr><th>Status</th><th>Category</th><th>Endpoint</th>"
            "<th>Param</th><th>Source</th><th>Proof</th></tr></thead>"
            f"<tbody>{confirmed_rows or '<tr><td colspan=6>None</td></tr>'}</tbody></table>"
            "<h2>Potential Findings (Needs Review)</h2>"
            "<table><thead><tr><th>Source</th><th>Category</th><th>Endpoint</th>"
            "<th>Param</th><th>Rationale</th></tr></thead>"
            f"<tbody>{potential_rows or '<tr><td colspan=5>None</td></tr>'}</tbody></table>"
            "<h2>Web Configuration Findings</h2>"
            "<table><thead><tr><th>Check</th><th>Severity</th><th>Title</th>"
            "<th>Detail</th></tr></thead>"
            f"<tbody>{config_rows or '<tr><td colspan=4>None</td></tr>'}</tbody></table>"
            "</body></html>"
        )


__all__ = [
    "ConfigFinding",
    "ConfirmedFinding",
    "PotentialFinding",
    "PreDeployScanReport",
]
