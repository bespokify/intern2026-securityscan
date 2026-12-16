"""Unified Pre-Deploy Scan Report contract (JSON, SARIF 2.1.0, HTML, exit code)."""

from __future__ import annotations

import html
import json
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import Field

from websecuritycheck.analysis.auth_guard.models import AuthGuardSurfaceRecord
from websecuritycheck.analysis.misconfig.models import MisconfigAuditRecord
from websecuritycheck.analysis.secrets.models import SecretFindingRecord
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


class DeployGatePolicy(StrictModel):
    """Configurable pre-deploy CI/local gate policy (Plan 2 Phase 4)."""

    fail_on_confirmed: bool = True
    fail_on_confirmed_severities: tuple[str, ...] = ("CRITICAL", "HIGH")
    fail_on_real_secrets: bool = True
    fail_on_blocker_misconfig: bool = True


class PreDeployScanReport(StrictModel):
    """Unified Pre-Deploy AI Security Scanner output contract."""

    schema_version: str = "1.1.0"
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    target_url: str = Field(min_length=1)
    mode: str = Field(default="HYBRID")
    confirmed_vulnerabilities: list[ConfirmedFinding] = Field(default_factory=list)
    potential_findings: list[PotentialFinding] = Field(default_factory=list)
    config_findings: list[ConfigFinding] = Field(default_factory=list)
    secret_findings: list[SecretFindingRecord] = Field(default_factory=list)
    auth_guard_anomalies: list[AuthGuardSurfaceRecord] = Field(default_factory=list)
    misconfig_findings: list[MisconfigAuditRecord] = Field(default_factory=list)
    gate_policy: DeployGatePolicy = Field(default_factory=DeployGatePolicy)
    operational_errors: list[str] = Field(default_factory=list)
    requests_budget_used: int = Field(default=0, ge=0)

    def _has_blocking_findings(self) -> bool:
        policy = self.gate_policy
        if policy.fail_on_confirmed and any(
            item.severity.upper() in {s.upper() for s in policy.fail_on_confirmed_severities}
            for item in self.confirmed_vulnerabilities
        ):
            return True
        if policy.fail_on_real_secrets and any(
            not sec.is_test_or_example_path for sec in self.secret_findings
        ):
            return True
        return bool(
            policy.fail_on_blocker_misconfig
            and any(m.is_deploy_blocker for m in self.misconfig_findings)
        )

    @property
    def gate_decision(self) -> Literal["BLOCK", "WARN", "PASS"]:
        """High-level deploy gate verdict based on ``gate_policy``."""
        if self.operational_errors or self._has_blocking_findings():
            return "BLOCK"
        if (
            self.confirmed_vulnerabilities
            or self.potential_findings
            or self.config_findings
            or self.secret_findings
            or self.auth_guard_anomalies
            or self.misconfig_findings
        ):
            return "WARN"
        return "PASS"

    @property
    def exit_code(self) -> int:
        """Pre-deploy gate exit code: 1=operational error, 2=blocking finding, 0=pass/warn."""
        if self.operational_errors:
            return 1
        if self._has_blocking_findings():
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
        for sec in self.secret_findings:
            if sec.is_test_or_example_path:
                continue
            rule_id = f"SECRET:{sec.detector_id}"
            if rule_id not in rules_by_id:
                rules_by_id[rule_id] = {
                    "id": rule_id,
                    "name": sec.detector_id,
                    "shortDescription": {"text": f"Potential leaked secret ({sec.detector_id})"},
                }
            results.append(
                {
                    "ruleId": rule_id,
                    "level": "error",
                    "message": {
                        "text": (
                            f"[SECRET] {sec.detector_id} preview={sec.masked_preview} "
                            f"(entropy={sec.entropy})"
                        )
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": sec.file_path},
                                "region": {"startLine": sec.line},
                            }
                        }
                    ],
                    "properties": {"secret_id": sec.secret_id},
                }
            )
        for mis in self.misconfig_findings:
            if not mis.is_deploy_blocker:
                continue
            rule_id = f"MISCONFIG:{mis.category}"
            if rule_id not in rules_by_id:
                rules_by_id[rule_id] = {
                    "id": rule_id,
                    "name": mis.category,
                    "shortDescription": {"text": mis.title},
                }
            phys_loc: dict[str, Any] = {
                "artifactLocation": {"uri": mis.target_or_file},
                **({"region": {"startLine": mis.line}} if mis.line is not None else {}),
            }
            results.append(
                {
                    "ruleId": rule_id,
                    "level": "error",
                    "message": {
                        "text": redact_text(f"[{mis.category}] {mis.title}", max_chars=400)
                    },
                    "locations": [{"physicalLocation": phys_loc}],
                    "properties": {"audit_id": mis.audit_id},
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
        secret_rows = "".join(
            "<tr>"
            f"<td>{'Info (Test/Example)' if s.is_test_or_example_path else '<b>Blocker</b>'}</td>"
            f"<td>{html.escape(s.detector_id)}</td>"
            f"<td><code>{html.escape(s.file_path)}:{s.line}</code></td>"
            f"<td><code>{html.escape(s.masked_preview)}</code></td>"
            f"<td>{s.entropy}</td>"
            "</tr>"
            for s in self.secret_findings
        )
        auth_rows = "".join(
            "<tr>"
            f"<td>Warning</td>"
            f"<td><code>{html.escape(a.method)} {html.escape(a.path)}</code></td>"
            f"<td><code>{html.escape(a.file_path)}:{a.start_line}</code></td>"
            f"<td>{html.escape(a.route_group_prefix)} ({a.route_group_auth_ratio:.0%})</td>"
            "</tr>"
            for a in self.auth_guard_anomalies
        )
        misconfig_rows = "".join(
            "<tr>"
            f"<td>{'<b>Blocker</b>' if m.is_deploy_blocker else 'Warning'}</td>"
            f"<td>{html.escape(m.category)} ({html.escape(m.severity)})</td>"
            f"<td><code>{html.escape(m.target_or_file)}"
            f"{f':{m.line}' if m.line else ''}</code></td>"
            f"<td>{html.escape(m.title)}</td>"
            "</tr>"
            for m in self.misconfig_findings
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
            f"<b>Gate:</b> <b>{self.gate_decision}</b> | "
            f"<b>Exit Code:</b> {self.exit_code} | "
            f"<b>Confirmed:</b> {len(self.confirmed_vulnerabilities)} | "
            f"<b>Secrets:</b> {len(self.secret_findings)} | "
            f"<b>Missing-Auth Anomalies:</b> {len(self.auth_guard_anomalies)} | "
            f"<b>Misconfig:</b> {len(self.misconfig_findings)}</p>"
            "<h2>Blocker — Confirmed Vulnerabilities</h2>"
            "<table><thead><tr><th>Status</th><th>Category</th><th>Endpoint</th>"
            "<th>Param</th><th>Source</th><th>Proof</th></tr></thead>"
            f"<tbody>{confirmed_rows or '<tr><td colspan=6>None</td></tr>'}</tbody></table>"
            "<h2>Secrets Leakage (Masked)</h2>"
            "<table><thead><tr><th>Tier</th><th>Detector</th><th>Location</th>"
            "<th>Masked Preview</th><th>Entropy</th></tr></thead>"
            f"<tbody>{secret_rows or '<tr><td colspan=5>None</td></tr>'}</tbody></table>"
            "<h2>App &amp; API Misconfiguration Audit</h2>"
            "<table><thead><tr><th>Tier</th><th>Category</th><th>Target / File</th>"
            "<th>Title</th></tr></thead>"
            f"<tbody>{misconfig_rows or '<tr><td colspan=4>None</td></tr>'}</tbody></table>"
            "<h2>Warning — Missing-Auth Route Anomalies</h2>"
            "<table><thead><tr><th>Tier</th><th>Route</th><th>Source</th>"
            "<th>Group Auth Ratio</th></tr></thead>"
            f"<tbody>{auth_rows or '<tr><td colspan=4>None</td></tr>'}</tbody></table>"
            "<h2>Warning — Potential Findings (Needs Review)</h2>"
            "<table><thead><tr><th>Source</th><th>Category</th><th>Endpoint</th>"
            "<th>Param</th><th>Rationale</th></tr></thead>"
            f"<tbody>{potential_rows or '<tr><td colspan=5>None</td></tr>'}</tbody></table>"
            "<h2>Info — Web Configuration Findings</h2>"
            "<table><thead><tr><th>Check</th><th>Severity</th><th>Title</th>"
            "<th>Detail</th></tr></thead>"
            f"<tbody>{config_rows or '<tr><td colspan=4>None</td></tr>'}</tbody></table>"
            "</body></html>"
        )


__all__ = [
    "ConfigFinding",
    "ConfirmedFinding",
    "DeployGatePolicy",
    "PotentialFinding",
    "PreDeployScanReport",
]
