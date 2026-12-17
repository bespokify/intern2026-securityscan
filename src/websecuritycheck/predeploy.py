"""Unified Pre-Deploy Security Scanner report aggregator and artifact writer."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from .analysis.auth_guard import AuthGuardSurfaceRecord, analyze_auth_guard_surface
from .analysis.misconfig import MisconfigAuditRecord, scan_repository_misconfigurations
from .analysis.secrets import SecretFindingRecord, scan_repository_secrets
from .checks.misconfig_audit import run_misconfig_probes
from .results.predeploy import (
    ConfigFinding,
    ConfirmedFinding,
    DeployGatePolicy,
    PotentialFinding,
    PreDeployScanReport,
)
from .triage.models import CanaryRunResult
from .validation.models import PlanExecutionResult, ValidationOutcome


def _proof_summary(result: PlanExecutionResult) -> str:
    for proof in result.proofs:
        if getattr(proof, "verified", False):
            for attr in (
                "redacted_payload_summary",
                "verification_method",
                "evidence_excerpt",
                "matched_payload",
                "template_id",
            ):
                val = getattr(proof, attr, None)
                if val:
                    return str(val)
    return f"Verified proof ({result.stop_reason or result.outcome.value})"


def _proof_parameter(result: PlanExecutionResult) -> str | None:
    for proof in result.proofs:
        val = getattr(proof, "parameter_name", None)
        if val:
            return str(val)
    return None


def build_predeploy_report(
    *,
    target_url: str,
    mode: str = "HYBRID",
    m3_results: Sequence[tuple[PlanExecutionResult, Mapping[str, Any]]] = (),
    canary_result: CanaryRunResult | None = None,
    potential_findings: Sequence[PotentialFinding] = (),
    config_findings: Sequence[ConfigFinding | Mapping[str, Any]] = (),
    secret_findings: Sequence[SecretFindingRecord] = (),
    auth_guard_anomalies: Sequence[AuthGuardSurfaceRecord] = (),
    misconfig_findings: Sequence[MisconfigAuditRecord] = (),
    gate_policy: DeployGatePolicy | None = None,
    operational_errors: Sequence[str] = (),
) -> PreDeployScanReport:
    """Aggregate M3 confirmed proofs, Canary/static potentials, and web config findings."""
    confirmed: list[ConfirmedFinding] = []
    potentials: list[PotentialFinding] = list(potential_findings)
    configs: list[ConfigFinding] = []
    budget_used = 0

    for idx, (res, meta) in enumerate(m3_results, start=1):
        budget_used += res.estimated_requests_budget_used
        if res.outcome == ValidationOutcome.CONFIRMED:
            confirmed.append(
                ConfirmedFinding(
                    finding_id=f"CNF-{idx:03d}",
                    category=str(meta.get("category") or "INJECTION"),
                    cwe=str(meta.get("cwe") or "CWE-74"),
                    severity=str(meta.get("severity") or "HIGH"),
                    endpoint=str(meta.get("endpoint") or target_url),
                    parameter=(
                        str(meta["parameter"])
                        if meta.get("parameter")
                        else _proof_parameter(res)
                    ),
                    file_path=str(meta["file_path"]) if meta.get("file_path") else None,
                    line=int(meta["line"]) if meta.get("line") is not None else None,
                    proof_summary=_proof_summary(res),
                    refinement_applied=bool(meta.get("refinement_applied", False)),
                )
            )

    if canary_result is not None:
        budget_used += canary_result.total_requests_sent
        for idx, sig in enumerate(canary_result.signals, start=1):
            potentials.append(
                PotentialFinding(
                    finding_id=f"POT-CAN-{idx:03d}",
                    category=sig.vulnerability_category.value,
                    source="BLACKBOX_CANARY",
                    endpoint=sig.endpoint_id,
                    parameter=sig.parameter_name,
                    confidence=sig.confidence.value,
                    rationale=sig.rationale,
                )
            )

    for item in config_findings:
        if isinstance(item, ConfigFinding):
            configs.append(item)
        else:
            configs.append(ConfigFinding.model_validate(dict(item)))

    return PreDeployScanReport(
        target_url=target_url,
        mode=mode,
        confirmed_vulnerabilities=confirmed,
        potential_findings=potentials,
        config_findings=configs,
        secret_findings=list(secret_findings),
        auth_guard_anomalies=list(auth_guard_anomalies),
        misconfig_findings=list(misconfig_findings),
        gate_policy=gate_policy or DeployGatePolicy(),
        operational_errors=list(operational_errors),
        requests_budget_used=budget_used,
    )


async def run_predeploy_sdk_checklist(
    target_url: str,
    *,
    source_dir: str | Path | None = None,
    authorized_scope: Sequence[str] | None = None,
    auth_headers: Mapping[str, str] | None = None,
    gate_policy: DeployGatePolicy | None = None,
    timeout_seconds: float = 10.0,
    transport: Any = None,
) -> PreDeployScanReport:
    """Run deterministic Plan 2 SDK checklist (Secrets + Auth-Guard + Misconfig)."""
    scope = list(authorized_scope) if authorized_scope else [target_url]
    secrets: list[SecretFindingRecord] = []
    auth_anomalies: list[AuthGuardSurfaceRecord] = []
    misconfigs: list[MisconfigAuditRecord] = []
    op_errors: list[str] = []

    if source_dir is not None:
        repo = Path(source_dir)
        if not repo.is_dir():
            op_errors.append(f"source_dir does not exist: {source_dir}")
        else:
            sec_res = scan_repository_secrets(repo)
            secrets.extend(sec_res.findings)
            ag_res = analyze_auth_guard_surface(repo)
            auth_anomalies.extend(ag_res.anomalies)
            misconfigs.extend(scan_repository_misconfigurations(repo))

    try:
        dyn_misconfigs = await run_misconfig_probes(
            target_url,
            authorized_scope=scope,
            headers=auth_headers,
            timeout_seconds=timeout_seconds,
            transport=transport,
        )
        misconfigs.extend(dyn_misconfigs)
    except Exception as exc:
        op_errors.append(f"Dynamic misconfig probes failed: {exc}")

    return build_predeploy_report(
        target_url=target_url,
        mode="WHITEBOX_CHECKLIST" if source_dir is not None else "BLACKBOX_CHECKLIST",
        secret_findings=secrets,
        auth_guard_anomalies=auth_anomalies,
        misconfig_findings=misconfigs,
        gate_policy=gate_policy,
        operational_errors=op_errors,
    )


def write_predeploy_artifacts(
    report: PreDeployScanReport,
    *,
    output_dir: str | Path,
    stem: str = "predeploy-report",
) -> dict[str, Path]:
    """Write JSON, SARIF 2.1.0, and HTML pre-deploy reports to ``output_dir``."""
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / f"{stem}.json"
    sarif_path = out_dir / f"{stem}.sarif.json"
    html_path = out_dir / f"{stem}.html"
    json_path.write_text(report.to_json(), encoding="utf-8")
    sarif_path.write_text(report.to_sarif_json(), encoding="utf-8")
    html_path.write_text(report.to_html(), encoding="utf-8")
    return {"json": json_path, "sarif": sarif_path, "html": html_path}


__all__ = [
    "build_predeploy_report",
    "run_predeploy_sdk_checklist",
    "write_predeploy_artifacts",
]
