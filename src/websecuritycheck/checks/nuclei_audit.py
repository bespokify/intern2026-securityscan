"""Opt-in allowlisted Nuclei safe CVE and exposure validation for audit/full."""

from __future__ import annotations

import json
import math
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from websecuritycheck.analysis.cve.repo_audit import DependencyCveRecord
from websecuritycheck.domain.models import StrictModel
from websecuritycheck.policy.redaction import redact_text
from websecuritycheck.results.predeploy_inputs import ConfirmedFinding
from websecuritycheck.validation import (
    CveSafeCheckCapabilityInput,
    DetectionStatus,
    InMemoryRequestMaterializer,
    NucleiCveAdapter,
    ResolvedAuthContext,
    RiskProfile,
)

_DEFAULT_ALLOWLIST_ROOT = Path(__file__).resolve().parents[3] / "config" / "nuclei_templates"


class NucleiAuditResult(StrictModel):
    """Structured outcome of allowlisted GET-only Nuclei audit checks."""

    confirmed_findings: tuple[ConfirmedFinding, ...] = ()
    executed_templates: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()


def _load_allowlist_entries(allowlist_root: Path) -> dict[str, dict[str, Any]]:
    index_file = allowlist_root / "allowlist.json"
    if not index_file.is_file():
        return {}
    try:
        payload = json.loads(index_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    raw = payload.get("templates") if isinstance(payload, dict) else None
    if not isinstance(raw, dict):
        return {}
    return {str(k): v for k, v in raw.items() if isinstance(v, dict)}


def _category_for_template(
    cve_id: str | None,
    template_id: str,
    cve_meta: Mapping[str, DependencyCveRecord] | None = None,
) -> tuple[str, str, str]:
    if cve_id:
        matched = (cve_meta or {}).get(cve_id.strip().upper())
        if matched is not None:
            return ("KNOWN_CVE", matched.cwe_id, matched.severity)
        return ("KNOWN_CVE", "CWE-1395", "HIGH")
    lowered = template_id.casefold()
    if "openapi" in lowered or "swagger" in lowered:
        return ("EXPOSED_API_DOCS", "CWE-538", "MEDIUM")
    return ("SECURITY_MISCONFIGURATION", "CWE-16", "MEDIUM")


async def run_allowlisted_nuclei_audit(
    target_url: str,
    *,
    authorized_scope: Sequence[str],
    cve_findings: Sequence[DependencyCveRecord] = (),
    auth_headers: Mapping[str, str] | None = None,
    allowlist_root: Path | None = None,
    timeout_seconds: float = 15.0,
    check_fn: Any = None,
) -> NucleiAuditResult:
    """Execute SHA-256-allowlisted GET-only Nuclei checks for matching CVEs and safe exposures."""
    root = allowlist_root or _DEFAULT_ALLOWLIST_ROOT
    entries = _load_allowlist_entries(root)
    if not entries:
        return NucleiAuditResult(
            errors=(
                redact_text(
                    f"Allowlisted Nuclei templates missing or invalid at {root}",
                    max_chars=400,
                ),
            ),
        )

    selected_refs: list[tuple[str, str | None]] = []
    seen_refs: set[str] = set()

    # 1. CVE-driven refs matching discovered dependency CVEs
    for cve in cve_findings:
        for ref in NucleiCveAdapter.resolve_refs_for_cve(cve.cve_id, allowlist_root=root):
            if ref in entries and ref not in seen_refs:
                seen_refs.add(ref)
                selected_refs.append((ref, cve.cve_id))

    # 2. Safe exposure refs (explicitly tagged "exposure")
    for ref, meta in sorted(entries.items()):
        if ref in seen_refs:
            continue
        tags = {str(t).strip().casefold() for t in (meta.get("tags") or ())}
        if "exposure" in tags:
            seen_refs.add(ref)
            selected_refs.append((ref, None))

    if not selected_refs:
        return NucleiAuditResult(
            warnings=("No matching CVE or safe exposure templates in Nuclei allowlist",),
        )

    materializer = InMemoryRequestMaterializer()
    auth_ref: str | None = None
    if auth_headers:
        auth_ref = "nuclei-audit-auth"
        materializer.register_auth(auth_ref, ResolvedAuthContext(headers=dict(auth_headers)))

    valid_refs: list[tuple[str, str | None]] = []
    errors: list[str] = []
    for ref, cve_id in selected_refs:
        rel_file = str(entries[ref].get("file") or "").strip()
        if not rel_file:
            errors.append(
                redact_text(
                    f"Nuclei allowlist entry '{ref}' has blank file path (E_POLICY_BLOCKED)",
                    max_chars=400,
                )
            )
            continue
        materializer.register_template_allowlist(
            ref, root / rel_file, allowlist_root=root
        )
        valid_refs.append((ref, cve_id))

    adapter = NucleiCveAdapter(
        authorized_scope=list(authorized_scope),
        materializer=materializer,
        check_fn=check_fn,
    )

    confirmed: list[ConfirmedFinding] = []
    executed_templates: list[str] = []
    warnings: list[str] = []
    cve_by_id = {c.cve_id.strip().upper(): c for c in cve_findings}
    bounded_timeout = (
        max(5, min(300, math.ceil(timeout_seconds)))
        if math.isfinite(timeout_seconds)
        else 15
    )
    proof_counter = 0

    for ref, cve_id in valid_refs:
        req = CveSafeCheckCapabilityInput(
            target_url=target_url,
            template_allowlist_refs=[ref],
            cve_id=cve_id,
            risk_profile=RiskProfile.LOW,
            timeout_seconds=bounded_timeout,
            auth_ref=auth_ref,
        )
        out = await adapter.execute(req)
        executed_templates.append(ref)

        if out.error_code:
            errors.append(
                redact_text(
                    f"Nuclei safe check ({ref}) failed with {out.error_code}",
                    max_chars=400,
                )
            )
            continue

        if out.detection_status != DetectionStatus.CONFIRMED:
            continue

        for proof in out.proofs:
            if not getattr(proof, "verified", False):
                continue
            proof_counter += 1
            resolved_cve = proof.cve_id or cve_id
            category, cwe, severity = _category_for_template(
                resolved_cve, proof.template_id, cve_by_id
            )
            summary_raw = (
                proof.redacted_evidence_summary
                or f"Allowlisted Nuclei template '{proof.template_id}' confirmed on target"
            )
            if resolved_cve and resolved_cve not in summary_raw:
                summary_raw = f"{resolved_cve}: {summary_raw}"
            confirmed.append(
                ConfirmedFinding(
                    finding_id=f"NUC-{proof_counter:03d}",
                    category=category,
                    cwe=cwe,
                    severity=severity,
                    endpoint=proof.matched_at or target_url,
                    proof_summary=redact_text(summary_raw, max_chars=490),
                    source="NUCLEI_SAFE_CHECK",
                    rule_id=f"NUCLEI:{resolved_cve or proof.template_id}",
                )
            )

    return NucleiAuditResult(
        confirmed_findings=tuple(confirmed),
        executed_templates=tuple(executed_templates),
        warnings=tuple(warnings),
        errors=tuple(errors),
    )


__all__ = [
    "NucleiAuditResult",
    "run_allowlisted_nuclei_audit",
]
