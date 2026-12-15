"""Unified Pre-Deploy Security Scanner report aggregator and artifact writer."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from .results.predeploy import (
    ConfigFinding,
    ConfirmedFinding,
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
    config_findings: Sequence[ConfigFinding | Mapping[str, Any]] = (),
    operational_errors: Sequence[str] = (),
) -> PreDeployScanReport:
    """Aggregate M3 confirmed proofs, Canary/static potentials, and web config findings."""
    confirmed: list[ConfirmedFinding] = []
    potentials: list[PotentialFinding] = []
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
        operational_errors=list(operational_errors),
        requests_budget_used=budget_used,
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


__all__ = ["build_predeploy_report", "write_predeploy_artifacts"]
