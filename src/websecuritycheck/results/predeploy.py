"""Unified Pre-Deploy Scan Report contract (JSON, SARIF 2.1.0, HTML, exit code)."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import Field, model_validator

from websecuritycheck.analysis.auth_guard.models import AuthGuardSurfaceRecord
from websecuritycheck.analysis.cve.repo_audit import DependencyCveRecord
from websecuritycheck.analysis.misconfig.models import MisconfigAuditRecord
from websecuritycheck.analysis.secrets.models import SecretFindingRecord
from websecuritycheck.domain.models import StrictModel
from websecuritycheck.results.predeploy_inputs import (
    ConfigFinding as ConfigFinding,
)
from websecuritycheck.results.predeploy_inputs import (
    ConfirmedFinding as ConfirmedFinding,
)
from websecuritycheck.results.predeploy_inputs import (
    PotentialFinding as PotentialFinding,
)
from websecuritycheck.results.render_html import render_predeploy_html
from websecuritycheck.results.render_sarif import render_predeploy_sarif
from websecuritycheck.results.unified import (
    UnifiedFinding as UnifiedFinding,
)
from websecuritycheck.results.unified import (
    _safe_redact_url,
    finalize_unified_findings,
    map_auth_guard_to_unified,
    map_config_to_unified,
    map_confirmed_to_unified,
    map_cve_to_unified,
    map_misconfig_to_unified,
    map_potential_to_unified,
    map_secret_to_unified,
    redact_endpoint,
    redact_inline_text,
    sort_unified_findings,
)


class DeployGatePolicy(StrictModel):
    """Configurable pre-deploy CI/local gate policy (Plan 2 Phase 4)."""

    fail_on_confirmed: bool = True
    fail_on_confirmed_severities: tuple[str, ...] = ("CRITICAL", "HIGH")
    fail_on_real_secrets: bool = True
    fail_on_blocker_misconfig: bool = True
    fail_on_critical_cve: bool = True
    fail_on_cve_severities: tuple[str, ...] = ("CRITICAL",)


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
    cve_findings: list[DependencyCveRecord] = Field(default_factory=list)
    gate_policy: DeployGatePolicy = Field(default_factory=DeployGatePolicy)
    warnings: list[str] = Field(default_factory=list)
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
            collected.extend(map_cve_to_unified(cve) for cve in self.cve_findings)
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
        cve_sevs = {s.upper() for s in policy.fail_on_cve_severities}
        for item in self.findings:
            layers = set(item.source_layers)
            if (
                policy.fail_on_confirmed
                and item.confidence == "CONFIRMED"
                and item.severity.upper() in confirmed_sevs
            ):
                return True
            if policy.fail_on_real_secrets and "SECRETS" in layers and item.is_deploy_blocker:
                return True
            if (
                policy.fail_on_blocker_misconfig
                and ({"MISCONFIG_STATIC", "MISCONFIG_DYNAMIC"} & layers)
                and item.is_deploy_blocker
            ):
                return True
            if (
                policy.fail_on_critical_cve
                and "CVE_DEPENDENCY" in layers
                and item.confidence == "HIGH"
                and item.severity.upper() in cve_sevs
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
        payload["warnings"] = [
            redact_inline_text(str(w), max_chars=490) for w in self.warnings
        ]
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
            if item.get("file_path") is not None:
                item["file_path"] = redact_inline_text(str(item["file_path"]), max_chars=490)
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
        for item in payload.get("secret_findings", []):
            if item.get("file_path") is not None:
                item["file_path"] = redact_inline_text(str(item["file_path"]), max_chars=490)
            if item.get("masked_preview") is not None:
                item["masked_preview"] = redact_inline_text(
                    str(item["masked_preview"]), max_chars=490
                )
            if isinstance(item.get("redacted_context_lines"), list):
                item["redacted_context_lines"] = [
                    redact_inline_text(str(line), max_chars=490)
                    for line in item["redacted_context_lines"]
                ]
        for item in payload.get("cve_findings", []):
            item["summary"] = redact_inline_text(str(item.get("summary") or ""), max_chars=490)
            if item.get("manifest_file") is not None:
                item["manifest_file"] = redact_inline_text(
                    str(item["manifest_file"]), max_chars=490
                )
            if item.get("advisory_url") is not None:
                item["advisory_url"] = _safe_redact_url(str(item["advisory_url"]))
        return payload

    def to_json(self, *, indent: int = 2) -> str:
        return json.dumps(self._redacted_dump(), indent=indent)

    def to_sarif(self) -> dict[str, Any]:
        """Export UnifiedFindings in SARIF 2.1.0 format sorted CRITICAL -> INFO."""
        return render_predeploy_sarif(self)

    def to_sarif_json(self, *, indent: int = 2) -> str:
        return json.dumps(self.to_sarif(), indent=indent)

    def to_html(self) -> str:
        """Render a self-contained HTML security report from UnifiedFindings."""
        return render_predeploy_html(self)


__all__ = [
    "ConfigFinding",
    "ConfirmedFinding",
    "DeployGatePolicy",
    "PotentialFinding",
    "PreDeployScanReport",
    "UnifiedFinding",
]
