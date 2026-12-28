"""Unified Pre-Deploy Security Scanner report aggregator and artifact writer."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Awaitable, Callable, Mapping, Sequence
from collections.abc import Set as AbstractSet
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .analysis.auth_guard import AuthGuardSurfaceRecord, analyze_auth_guard_surface
from .analysis.cve.repo_audit import DependencyCveRecord, scan_repository_cves
from .analysis.misconfig import MisconfigAuditRecord, scan_repository_misconfigurations
from .analysis.secrets import SecretFindingRecord, scan_repository_secrets
from .checks.misconfig_audit import run_misconfig_probes_detailed
from .policy.redaction import redact_text
from .results.export import _assert_not_symlink, _assert_safe_directory, safe_write_text
from .results.filtering import (
    apply_ignore_rules,
    filter_baseline_findings,
    load_baseline_entries,
)
from .results.predeploy import (
    ConfigFinding,
    ConfirmedFinding,
    DeployGatePolicy,
    PotentialFinding,
    PreDeployScanReport,
)
from .results.unified import (
    UnifiedFinding,
    deduplicate_unified_findings,
    group_static_auth_guard_findings,
    map_auth_guard_to_unified,
    map_config_to_unified,
    map_confirmed_to_unified,
    map_cve_to_unified,
    map_misconfig_to_unified,
    map_potential_to_unified,
    map_secret_to_unified,
)
from .triage.models import CanaryRunResult
from .validation.models import PlanExecutionResult, ValidationOutcome

_SAFE_ARTIFACT_STEM_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_TLS_ERROR_MARKERS = (
    "sslerror",
    "sslcertverificationerror",
    "ssl:",
    "tls",
    "certificate_verify_failed",
    "certificate verify",
)


def _compute_scope_signature_hash(authorized_scope: Sequence[str], approved_by: str) -> str:
    canonical = json.dumps(
        {
            "approved_by": approved_by,
            "authorized_scope": sorted({s.strip() for s in authorized_scope if s.strip()}),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _is_tls_error_message(message: str) -> bool:
    lowered = message.casefold()
    return any(marker in lowered for marker in _TLS_ERROR_MARKERS)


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
    confirmed_findings: Sequence[ConfirmedFinding] = (),
    canary_result: CanaryRunResult | None = None,
    endpoint_lookup: Mapping[str, str] | None = None,
    potential_findings: Sequence[PotentialFinding] = (),
    config_findings: Sequence[ConfigFinding | Mapping[str, Any]] = (),
    secret_findings: Sequence[SecretFindingRecord] = (),
    auth_guard_anomalies: Sequence[AuthGuardSurfaceRecord] = (),
    misconfig_findings: Sequence[MisconfigAuditRecord] = (),
    cve_findings: Sequence[DependencyCveRecord] = (),
    gate_policy: DeployGatePolicy | None = None,
    warnings: Sequence[str] = (),
    operational_errors: Sequence[str] = (),
    source_dir: str | Path | None = None,
    baseline_ids: AbstractSet[str] | Mapping[str, str] | None = None,
) -> PreDeployScanReport:
    """Aggregate M3 confirmed proofs, Canary/static potentials, and web config findings."""
    confirmed: list[ConfirmedFinding] = list(confirmed_findings)
    potentials: list[PotentialFinding] = list(potential_findings)
    configs: list[ConfigFinding] = []
    budget_used = 0

    for idx, (res, meta) in enumerate(m3_results, start=1):
        budget_used += res.estimated_requests_budget_used
        if res.outcome == ValidationOutcome.CONFIRMED:
            is_unauth_proof = any(
                type(p).__name__ == "UnauthAccessProof" for p in res.proofs
            )
            default_source = "UNAUTH_ACCESS_CHECK" if is_unauth_proof else "M3_VERIFIED"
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
                    source=str(meta.get("source") or default_source),
                    refinement_applied=bool(meta.get("refinement_applied", False)),
                )
            )

    if canary_result is not None:
        budget_used += canary_result.total_requests_sent
        ep_map = endpoint_lookup or {}
        for idx, sig in enumerate(canary_result.signals, start=1):
            resolved_ep = ep_map.get(sig.endpoint_id, sig.endpoint_id)
            potentials.append(
                PotentialFinding(
                    finding_id=f"POT-CAN-{idx:03d}",
                    category=sig.vulnerability_category.value,
                    source="BLACKBOX_CANARY",
                    endpoint=resolved_ep,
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

    raw_unified: list[UnifiedFinding] = []
    raw_unified.extend(map_confirmed_to_unified(c) for c in confirmed)
    raw_unified.extend(map_potential_to_unified(p) for p in potentials)
    raw_unified.extend(map_secret_to_unified(s) for s in secret_findings)
    raw_unified.extend(map_auth_guard_to_unified(a) for a in auth_guard_anomalies)
    raw_unified.extend(map_misconfig_to_unified(m) for m in misconfig_findings)
    raw_unified.extend(map_cve_to_unified(cve) for cve in cve_findings)
    raw_unified.extend(map_config_to_unified(cfg, target_url=target_url) for cfg in configs)

    # Order: static ignore (exempting dynamic/confirmed runtime findings)
    # -> cross-layer dedup -> AuthGuard grouping -> baseline
    suppressed_count = 0
    if source_dir is not None:
        dynamic_or_confirmed = frozenset(
            {
                "M3_CONFIRMED",
                "CVE_NUCLEI_CONFIRMED",
                "AUTH_M3_UNAUTH",
                "CANARY",
                "MISCONFIG_DYNAMIC",
                "CONFIG_PASSIVE",
            }
        )
        static_only = [
            f for f in raw_unified if not (dynamic_or_confirmed & set(f.source_layers))
        ]
        runtime_findings = [
            f for f in raw_unified if (dynamic_or_confirmed & set(f.source_layers))
        ]
        kept_static, suppressed_count = apply_ignore_rules(static_only, source_dir=source_dir)
        filtered_raw = list(runtime_findings) + list(kept_static)
    else:
        filtered_raw = raw_unified

    unified = deduplicate_unified_findings(filtered_raw)
    unified = group_static_auth_guard_findings(unified)

    baseline_filtered_count = 0
    if baseline_ids:
        unified, baseline_filtered_count = filter_baseline_findings(unified, baseline_ids)

    return PreDeployScanReport(
        target_url=target_url,
        mode=mode,
        findings=unified,
        confirmed_vulnerabilities=confirmed,
        potential_findings=potentials,
        config_findings=configs,
        secret_findings=list(secret_findings),
        auth_guard_anomalies=list(auth_guard_anomalies),
        misconfig_findings=list(misconfig_findings),
        cve_findings=list(cve_findings),
        gate_policy=gate_policy or DeployGatePolicy(),
        warnings=list(warnings),
        operational_errors=list(operational_errors),
        requests_budget_used=budget_used,
        suppressed_count=suppressed_count,
        baseline_filtered_count=baseline_filtered_count,
    )


async def _run_default_canary_for_predeploy(
    target_url: str,
    *,
    authorized_scope: list[str],
    auth_headers: dict[str, str] | None = None,
    storage_state_path: str | None = None,
    timeout_seconds: float = 10.0,
) -> tuple[CanaryRunResult, dict[str, str]]:
    """Run M1 recon + bounded A05 Canary Triage for ``predeploy --with-canary``."""
    from .analysis import extract_input_candidates
    from .domain import AssessmentConfig, Id, ScopeApprovalRecord, TestingMode
    from .pipeline import (
        ReconAuthConfig,
        build_multi_source_recon_steps,
        collect_m1_with_diagnostics,
    )
    from .triage import (
        CanaryConfig,
        build_default_a05_canary_detectors,
        run_blackbox_canary_triage,
    )

    approved_by = "websecuritycheck predeploy"
    scope_list = list(authorized_scope)
    assessment = AssessmentConfig(
        assessment_id=Id("ASM-001"),
        target=target_url,  # type: ignore[arg-type]
        authorized_scope=scope_list,
        scope_approval=ScopeApprovalRecord(
            is_approved=True,
            approved_by=approved_by,
            approval_timestamp=datetime.now(UTC),
            scope_signature_hash=_compute_scope_signature_hash(scope_list, approved_by),
        ),
        testing_mode=TestingMode.BLACKBOX,
    )
    auth = (
        ReconAuthConfig(
            headers=dict(auth_headers or {}),
            storage_state_path=storage_state_path,
        )
        if (auth_headers or storage_state_path)
        else None
    )
    steps = build_multi_source_recon_steps(
        target_url,
        include_whatweb=False,
        include_openapi=True,
        include_html_spider=True,
        include_browser=bool(storage_state_path),
        auth=auth,
    )
    collected = await collect_m1_with_diagnostics(
        assessment,
        steps,
        target_id=Id("TGT-001"),
        source_repo_path=None,
    )
    extracted = extract_input_candidates(collected.request)
    canary_cfg = CanaryConfig(
        enable_blackbox_canary=True,
        max_requests_per_input=15,
        max_total_requests=260,
        timeout_seconds=timeout_seconds,
        extra_headers=dict(auth_headers or {}),
    )
    canary_res = await run_blackbox_canary_triage(
        collected.request.target_model,
        extracted.inputs,
        config=canary_cfg,
        detectors=build_default_a05_canary_detectors(),
    )
    ep_lookup = {
        ep.endpoint_id: f"{ep.method.upper()} {ep.path}"
        for ep in collected.request.target_model.endpoints
    }
    return canary_res, ep_lookup


async def run_predeploy_sdk_checklist(
    target_url: str,
    *,
    source_dir: str | Path | None = None,
    authorized_scope: Sequence[str] | None = None,
    auth_headers: Mapping[str, str] | None = None,
    auth_config_path: str | Path | None = None,
    gate_policy: DeployGatePolicy | None = None,
    timeout_seconds: float = 10.0,
    transport: Any = None,
    with_canary: bool = False,
    live_osv: bool = False,
    with_nuclei: bool = False,
    baseline_path: str | Path | None = None,
    canary_runner: Callable[..., Awaitable[tuple[CanaryRunResult, Mapping[str, str]]]]
    | None = None,
) -> PreDeployScanReport:
    """Run deterministic SDK checklist (Secrets, Auth-Guard, Misconfig, CVE, optional Canary)."""
    scope = list(authorized_scope) if authorized_scope else [target_url]
    secrets: list[SecretFindingRecord] = []
    auth_anomalies: list[AuthGuardSurfaceRecord] = []
    misconfigs: list[MisconfigAuditRecord] = []
    cves: list[DependencyCveRecord] = []
    nuclei_confirmed: list[ConfirmedFinding] = []
    op_warnings: list[str] = []
    op_errors: list[str] = []
    canary_result: CanaryRunResult | None = None
    endpoint_lookup: dict[str, str] = {}
    baseline_entries: dict[str, str] | None = None
    valid_source: Path | None = None
    effective_headers: dict[str, str] = dict(auth_headers or {})
    storage_state_path: str | None = None
    auth_mgr: Any = None

    if auth_config_path is not None:
        from .recon.auth_bootstrap import AuthBootstrapError, AuthSessionManager, load_auth_config

        try:
            auth_cfg = load_auth_config(auth_config_path)
            auth_mgr = AuthSessionManager(
                auth_cfg,
                target_url=target_url,
                authorized_scope=scope,
                transport=transport,
            )
            bootstrapped = await auth_mgr.bootstrap()
            effective_headers = {**bootstrapped.headers, **effective_headers}
            storage_state_path = bootstrapped.storage_state_path
        except (AuthBootstrapError, ValueError) as exc:
            op_errors.append(f"Auth bootstrap failed: {redact_text(str(exc), max_chars=400)}")
            return build_predeploy_report(
                target_url=target_url,
                mode="WHITEBOX_CHECKLIST" if source_dir is not None else "BLACKBOX_CHECKLIST",
                gate_policy=gate_policy,
                operational_errors=op_errors,
            )

    if baseline_path is not None:
        try:
            baseline_entries = load_baseline_entries(baseline_path)
        except ValueError as exc:
            op_errors.append(redact_text(str(exc), max_chars=400))

    if source_dir is not None:
        repo = Path(source_dir)
        if not repo.is_dir():
            op_errors.append(redact_text(f"source_dir does not exist: {source_dir}", max_chars=400))
        else:
            valid_source = repo
            sec_res = scan_repository_secrets(repo)
            secrets.extend(sec_res.findings)
            ag_res = analyze_auth_guard_surface(repo)
            auth_anomalies.extend(ag_res.anomalies)
            misconfigs.extend(scan_repository_misconfigurations(repo))
            try:
                cve_res = await scan_repository_cves(
                    repo,
                    live_osv=live_osv,
                    timeout_seconds=min(timeout_seconds, 5.0),
                )
                cves.extend(cve_res.findings)
                op_warnings.extend(cve_res.warnings)
            except Exception as exc:
                op_errors.append(
                    f"Dependency CVE audit failed: {redact_text(str(exc), max_chars=400)}"
                )

    try:
        probe_result = await run_misconfig_probes_detailed(
            target_url,
            authorized_scope=scope,
            headers=effective_headers or None,
            timeout_seconds=timeout_seconds,
            transport=transport,
        )
        misconfigs.extend(probe_result.findings)
        if probe_result.probes_attempted > 0 and probe_result.probes_succeeded == 0:
            summary = "; ".join(probe_result.errors[:3]) or "all dynamic probes failed"
            op_errors.append(
                redact_text(
                    "Dynamic misconfig probes failed "
                    f"(0/{probe_result.probes_attempted} succeeded): {summary}",
                    max_chars=490,
                )
            )
        else:
            tls_errors = [err for err in probe_result.errors if _is_tls_error_message(err)]
            if tls_errors:
                op_errors.append(
                    redact_text(
                        f"Dynamic misconfig TLS error: {'; '.join(tls_errors[:3])}",
                        max_chars=490,
                    )
                )
    except Exception as exc:
        op_errors.append(
            f"Dynamic misconfig probes failed: {redact_text(str(exc), max_chars=400)}"
        )

    if with_canary:
        runner = canary_runner or _run_default_canary_for_predeploy
        canary_kwargs: dict[str, Any] = {
            "authorized_scope": scope,
            "auth_headers": effective_headers or None,
            "timeout_seconds": timeout_seconds,
        }
        if storage_state_path is not None and canary_runner is None:
            canary_kwargs["storage_state_path"] = storage_state_path
        try:
            canary_result, raw_lookup = await runner(target_url, **canary_kwargs)
            if (
                canary_result.stop_reason.value == "AUTH_FAILURE"
                and auth_mgr is not None
                and await auth_mgr.handle_auth_failure()
            ):
                effective_headers = {**auth_mgr.current_headers, **dict(auth_headers or {})}
                canary_kwargs["auth_headers"] = effective_headers or None
                canary_result, raw_lookup = await runner(target_url, **canary_kwargs)
            endpoint_lookup = dict(raw_lookup)
            if canary_result.stop_reason.value in {
                "AUTH_FAILURE",
                "RATE_LIMITED",
                "OUT_OF_SCOPE",
            }:
                detail = "; ".join(canary_result.warnings) if canary_result.warnings else ""
                suffix = f": {detail}" if detail else ""
                op_errors.append(
                    redact_text(
                        f"A05 Canary stopped early ({canary_result.stop_reason.value}){suffix}",
                        max_chars=490,
                    )
                )
        except Exception as exc:
            op_errors.append(
                f"A05 Canary triage failed: {redact_text(str(exc), max_chars=400)}"
            )

    if with_nuclei:
        from .checks.nuclei_audit import run_allowlisted_nuclei_audit

        try:
            nuclei_res = await run_allowlisted_nuclei_audit(
                target_url,
                authorized_scope=scope,
                cve_findings=cves,
                auth_headers=effective_headers or None,
                timeout_seconds=max(timeout_seconds, 15.0),
            )
            nuclei_confirmed.extend(nuclei_res.confirmed_findings)
            op_warnings.extend(nuclei_res.warnings)
            op_errors.extend(nuclei_res.errors)
        except Exception as exc:
            op_errors.append(
                f"Allowlisted Nuclei check failed: {redact_text(str(exc), max_chars=400)}"
            )

    mode_base = "WHITEBOX_CHECKLIST" if source_dir is not None else "BLACKBOX_CHECKLIST"
    if with_canary:
        mode_base = f"{mode_base}_CANARY"

    return build_predeploy_report(
        target_url=target_url,
        mode=mode_base,
        confirmed_findings=nuclei_confirmed,
        canary_result=canary_result,
        endpoint_lookup=endpoint_lookup,
        secret_findings=secrets,
        auth_guard_anomalies=auth_anomalies,
        misconfig_findings=misconfigs,
        cve_findings=cves,
        gate_policy=gate_policy,
        warnings=op_warnings,
        operational_errors=op_errors,
        source_dir=valid_source,
        baseline_ids=baseline_entries,
    )


def write_predeploy_artifacts(
    report: PreDeployScanReport,
    *,
    output_dir: str | Path,
    stem: str = "predeploy-report",
) -> dict[str, Path]:
    """Write JSON, SARIF 2.1.0, and HTML pre-deploy reports to ``output_dir``."""
    if not _SAFE_ARTIFACT_STEM_RE.fullmatch(stem) or ".." in stem:
        raise ValueError(f"Invalid artifact stem: {stem!r}")
    out_dir = Path(output_dir)
    _assert_safe_directory(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    _assert_safe_directory(out_dir)
    json_path = out_dir / f"{stem}.json"
    sarif_path = out_dir / f"{stem}.sarif.json"
    html_path = out_dir / f"{stem}.html"
    for dest in (json_path, sarif_path, html_path):
        _assert_not_symlink(dest)
    safe_write_text(json_path, report.to_json(), encoding="utf-8")
    safe_write_text(sarif_path, report.to_sarif_json(), encoding="utf-8")
    safe_write_text(html_path, report.to_html(), encoding="utf-8")
    return {"json": json_path, "sarif": sarif_path, "html": html_path}


__all__ = [
    "build_predeploy_report",
    "run_predeploy_sdk_checklist",
    "write_predeploy_artifacts",
]
