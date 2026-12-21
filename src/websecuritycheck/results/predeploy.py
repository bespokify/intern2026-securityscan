"""Unified Pre-Deploy Scan Report contract (JSON, SARIF 2.1.0, HTML, exit code)."""

from __future__ import annotations

import html
import json
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import Field, model_validator

from websecuritycheck.analysis.auth_guard.models import AuthGuardSurfaceRecord
from websecuritycheck.analysis.misconfig.models import MisconfigAuditRecord
from websecuritycheck.analysis.secrets.models import SecretFindingRecord
from websecuritycheck.domain.models import StrictModel
from websecuritycheck.results.unified import (
    UnifiedFinding,
    _safe_redact_url,
    finalize_unified_findings,
    map_auth_guard_to_unified,
    map_config_to_unified,
    map_confirmed_to_unified,
    map_misconfig_to_unified,
    map_potential_to_unified,
    map_secret_to_unified,
    redact_endpoint,
    redact_inline_text,
    sort_unified_findings,
)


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

    schema_version: str = "2.0.0"
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    target_url: str = Field(min_length=1)
    mode: str = Field(default="HYBRID")
    findings: tuple[UnifiedFinding, ...] = ()
    confirmed_vulnerabilities: list[ConfirmedFinding] = Field(default_factory=list)
    potential_findings: list[PotentialFinding] = Field(default_factory=list)
    config_findings: list[ConfigFinding] = Field(default_factory=list)
    secret_findings: list[SecretFindingRecord] = Field(default_factory=list)
    auth_guard_anomalies: list[AuthGuardSurfaceRecord] = Field(default_factory=list)
    misconfig_findings: list[MisconfigAuditRecord] = Field(default_factory=list)
    gate_policy: DeployGatePolicy = Field(default_factory=DeployGatePolicy)
    operational_errors: list[str] = Field(default_factory=list)
    requests_budget_used: int = Field(default=0, ge=0)
    suppressed_count: int = Field(default=0, ge=0)
    baseline_filtered_count: int = Field(default=0, ge=0)

    @model_validator(mode="after")
    def _ensure_unified_findings(self) -> PreDeployScanReport:
        if "findings" not in self.model_fields_set and not self.findings:
            collected: list[UnifiedFinding] = []
            collected.extend(map_confirmed_to_unified(c) for c in self.confirmed_vulnerabilities)
            collected.extend(map_potential_to_unified(p) for p in self.potential_findings)
            collected.extend(map_secret_to_unified(s) for s in self.secret_findings)
            collected.extend(map_auth_guard_to_unified(a) for a in self.auth_guard_anomalies)
            collected.extend(map_misconfig_to_unified(m) for m in self.misconfig_findings)
            collected.extend(
                map_config_to_unified(cfg, target_url=self.target_url)
                for cfg in self.config_findings
            )
            object.__setattr__(self, "findings", finalize_unified_findings(collected))
        elif self.findings:
            object.__setattr__(self, "findings", sort_unified_findings(self.findings))
        return self

    def _has_blocking_findings(self) -> bool:
        policy = self.gate_policy
        confirmed_sevs = {s.upper() for s in policy.fail_on_confirmed_severities}
        for item in self.findings:
            layers = set(item.source_layers)
            if (
                policy.fail_on_confirmed
                and item.confidence == "CONFIRMED"
                and item.severity.upper() in confirmed_sevs
            ):
                return True
            if (
                policy.fail_on_real_secrets
                and "SECRETS" in layers
                and item.is_deploy_blocker
            ):
                return True
            if (
                policy.fail_on_blocker_misconfig
                and ({"MISCONFIG_STATIC", "MISCONFIG_DYNAMIC"} & layers)
                and item.is_deploy_blocker
            ):
                return True
        return False

    @property
    def gate_decision(self) -> Literal["BLOCK", "WARN", "PASS"]:
        """Optional summary deploy gate verdict based on ``gate_policy``."""
        if self.operational_errors or self._has_blocking_findings():
            return "BLOCK"
        if self.findings:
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

    def _redacted_dump(self) -> dict[str, Any]:
        payload = self.model_dump(mode="json")
        payload["target_url"] = _safe_redact_url(self.target_url)
        payload["operational_errors"] = [
            redact_inline_text(str(err), max_chars=490) for err in self.operational_errors
        ]
        for item in payload.get("findings", []):
            item["title"] = redact_inline_text(str(item.get("title") or ""), max_chars=490)
            item["location"] = redact_endpoint(str(item.get("location") or ""))
            if item.get("endpoint") is not None:
                item["endpoint"] = redact_endpoint(str(item["endpoint"]))
            if item.get("parameter") is not None:
                item["parameter"] = redact_inline_text(str(item["parameter"]), max_chars=240)
            item["evidence_excerpt"] = redact_inline_text(
                str(item.get("evidence_excerpt") or ""), max_chars=490
            )
            item["remediation"] = redact_inline_text(
                str(item.get("remediation") or ""), max_chars=490
            )
        for item in payload.get("confirmed_vulnerabilities", []):
            item["endpoint"] = redact_endpoint(str(item.get("endpoint") or ""))
            if item.get("parameter") is not None:
                item["parameter"] = redact_inline_text(str(item["parameter"]), max_chars=240)
            item["proof_summary"] = redact_inline_text(
                str(item.get("proof_summary") or ""), max_chars=490
            )
        for item in payload.get("potential_findings", []):
            item["endpoint"] = redact_endpoint(str(item.get("endpoint") or ""))
            if item.get("parameter") is not None:
                item["parameter"] = redact_inline_text(str(item["parameter"]), max_chars=240)
            item["rationale"] = redact_inline_text(
                str(item.get("rationale") or ""), max_chars=490
            )
        for item in payload.get("config_findings", []):
            item["title"] = redact_inline_text(str(item.get("title") or ""), max_chars=490)
            item["detail"] = redact_inline_text(str(item.get("detail") or ""), max_chars=490)
        for item in payload.get("misconfig_findings", []):
            item["title"] = redact_inline_text(str(item.get("title") or ""), max_chars=490)
            item["detail"] = redact_inline_text(str(item.get("detail") or ""), max_chars=490)
            if item.get("source") == "DYNAMIC_PROBE":
                item["target_or_file"] = _safe_redact_url(str(item.get("target_or_file") or ""))
            else:
                item["target_or_file"] = redact_inline_text(
                    str(item.get("target_or_file") or ""), max_chars=490
                )
            item["evidence_excerpt"] = redact_inline_text(
                str(item.get("evidence_excerpt") or ""), max_chars=490
            )
        for item in payload.get("auth_guard_anomalies", []):
            if item.get("path") is not None:
                item["path"] = redact_inline_text(str(item["path"]), max_chars=490)
        return payload

    def to_json(self, *, indent: int = 2) -> str:
        return json.dumps(self._redacted_dump(), indent=indent)

    def to_sarif(self) -> dict[str, Any]:
        """Export UnifiedFindings in SARIF 2.1.0 format sorted CRITICAL -> INFO."""
        rules_by_id: dict[str, dict[str, Any]] = {}
        results: list[dict[str, Any]] = []
        severity_to_level = {
            "CRITICAL": "error",
            "HIGH": "error",
            "MEDIUM": "warning",
            "LOW": "note",
            "INFO": "note",
        }
        safe_target_url = _safe_redact_url(self.target_url)
        for item in self.findings:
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
                    "level": severity_to_level.get(item.severity, "warning"),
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
                "executionSuccessful": not self.operational_errors,
                "toolExecutionNotifications": [
                    {
                        "level": "error",
                        "message": {"text": redact_inline_text(err, max_chars=490)},
                    }
                    for err in self.operational_errors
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
                            "version": self.schema_version,
                            "rules": list(rules_by_id.values()),
                        }
                    },
                    "invocations": invocations,
                    "results": results,
                }
            ],
        }

    def to_sarif_json(self, *, indent: int = 2) -> str:
        return json.dumps(self.to_sarif(), indent=indent)

    def to_html(self) -> str:
        """Render a self-contained HTML security report from UnifiedFindings."""
        safe_target = html.escape(_safe_redact_url(self.target_url))
        sev_counts: dict[str, int] = {
            lvl: sum(1 for f in self.findings if f.severity == lvl)
            for lvl in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
        }
        blocker_badge = ' <span class="blocker">Blocker</span>'
        unified_rows = "".join(
            "<tr>"
            f"<td><b>{html.escape(f.severity)}</b>"
            f"{blocker_badge if f.is_deploy_blocker else ''}</td>"
            f"<td>{html.escape(f.confidence)}</td>"
            f"<td>{html.escape(f.owasp_category)}<br><code>{html.escape(f.cwe_id)}</code></td>"
            f"<td><code>{html.escape(', '.join(f.source_layers))}</code></td>"
            f"<td><b>{html.escape(redact_inline_text(f.title, max_chars=240))}</b><br>"
            f"<small>{html.escape(redact_inline_text(f.evidence_excerpt, max_chars=240))}"
            "</small></td>"
            f"<td><code>{html.escape(redact_endpoint(f.location))}</code></td>"
            f"<td>{html.escape(redact_inline_text(f.remediation, max_chars=490))}</td>"
            "</tr>"
            for f in self.findings
        )
        errors_html = ""
        if self.operational_errors:
            err_items = "".join(
                f"<li>{html.escape(redact_inline_text(e, max_chars=400))}</li>"
                for e in self.operational_errors
            )
            errors_html = (
                "<div style='background:#fef2f2;border:1px solid #fecaca;padding:12px;"
                "margin-bottom:16px;color:#991b1b'><b>Operational Errors:</b>"
                f"<ul>{err_items}</ul></div>"
            )
        return (
            "<!doctype html><html><head><meta charset='utf-8'>"
            '<meta http-equiv="Content-Security-Policy" '
            'content="default-src \'none\'; style-src \'unsafe-inline\'; img-src data:">'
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
            f"<b>Total Findings:</b> {len(self.findings)} "
            f"(CRITICAL: {sev_counts['CRITICAL']}, HIGH: {sev_counts['HIGH']}, "
            f"MEDIUM: {sev_counts['MEDIUM']}, LOW: {sev_counts['LOW']}, "
            f"INFO: {sev_counts['INFO']}) | "
            f"<b>Suppressed:</b> {self.suppressed_count} | "
            f"<b>Baseline Filtered:</b> {self.baseline_filtered_count} | "
            f"<b>Summary Gate:</b> <b>{self.gate_decision}</b> (exit={self.exit_code})</p>"
            f"{errors_html}"
            "<h2>Unified Security Findings</h2>"
            "<table><thead><tr><th>Severity</th><th>Confidence</th><th>OWASP / CWE</th>"
            "<th>Source Layers</th><th>Title &amp; Evidence</th><th>Location</th>"
            "<th>Remediation</th></tr></thead>"
            f"<tbody>{unified_rows or '<tr><td colspan=7>No findings detected.</td></tr>'}"
            "</tbody></table>"
            "</body></html>"
        )


__all__ = [
    "ConfigFinding",
    "ConfirmedFinding",
    "DeployGatePolicy",
    "PotentialFinding",
    "PreDeployScanReport",
    "UnifiedFinding",
]
