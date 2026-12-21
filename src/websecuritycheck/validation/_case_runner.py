"""Shared case-runner helpers for deterministic Module 3 plan execution."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

from websecuritycheck.domain.enums import InputLocation

from .models import (
    CapabilityExecutionStatus,
    DetectionStatus,
    HttpRequestCapabilityOutput,
    SafeHttpProof,
    SQLiProof,
    SQLiTechnique,
    TemplateProof,
    TestCaseExecutionRecord,
    UnauthAccessProof,
    XSSProof,
)


def append_unique(target: list[Any], items: Sequence[Any]) -> None:
    """Append items to ``target`` preserving first-seen order without duplicates."""
    for item in items:
        if item not in target:
            target.append(item)


@dataclass
class _PlanRunContext:
    """Mutable execution state for a single handoff plan run."""

    plan_id: str
    hypothesis_ref: str
    target_url: str
    method: str
    param_name: str
    param_location: InputLocation | None
    request_template_ref: str | None
    auth_ref: str | None
    resolved_cve: dict[str, Any]
    plan_caps: set[str]
    aggregate_budget: int
    baseline_output: HttpRequestCapabilityOutput | None = None
    baseline_refs: list[str] = field(default_factory=list)
    executed_ok: set[str] = field(default_factory=set)
    case_results: list[TestCaseExecutionRecord] = field(default_factory=list)
    all_proofs: list[
        SQLiProof | XSSProof | TemplateProof | SafeHttpProof | UnauthAccessProof
    ] = field(default_factory=list)
    all_artifacts: list[str] = field(default_factory=list)
    tested_techniques: list[SQLiTechnique] = field(default_factory=list)
    confirmed_techniques: list[SQLiTechnique] = field(default_factory=list)
    matched_template_ids: list[str] = field(default_factory=list)
    dbms_identified: str | None = None
    heuristic_seen: bool = False
    xss_tested: bool = False
    xss_needs_browser: bool = False
    xss_last_status: DetectionStatus | None = None
    xss_heuristic_unresolved: bool = False
    capabilities_executed: int = 0
    error_codes: list[str] = field(default_factory=list)
    stop_reason: str | None = None
    budget_used: int = 0

    def record_skip(
        self,
        tc_id: str,
        step_ref: str,
        cap_id: str,
        reason: str,
        *,
        triggered: list[str] | None = None,
    ) -> None:
        self.case_results.append(
            TestCaseExecutionRecord(
                test_case_id=tc_id,
                tactic_step_ref=step_ref,
                capability_id=cap_id,
                status="SKIPPED",
                skip_reason=reason,
                triggered_stop_conditions=list(triggered or ()),
            )
        )


def extract_case_meta(
    case: dict[str, Any],
) -> tuple[str, str, list[str], dict[str, Any]]:
    """Extract common identifiers, stop conditions, and capability arguments from a test case."""
    tc_id = str(case["test_case_id"])
    step_ref = str(case.get("tactic_step_ref") or "")
    stop_conds = [str(cond) for cond in (case.get("stop_conditions") or [])]
    cap_args = dict(case.get("capability_arguments") or {})
    return tc_id, step_ref, stop_conds, cap_args


def clamp_case_budget(
    case: dict[str, Any],
    cap_args: dict[str, Any],
    *,
    default_max: int = 1,
    min_case_req: int = 1,
    min_arg_req: int = 1,
    max_allowed: int,
) -> int | None:
    """Clamp per-case request budget against case and capability ceilings.

    Returns ``None`` when the case's own request budget falls below ``min_case_req``.
    """
    clamped_case_max = max(1, int(case.get("max_requests") or default_max))
    if clamped_case_max < min_case_req:
        return None
    requested = int(cap_args.get("max_requests", clamped_case_max))
    return min(max_allowed, clamped_case_max, max(min_arg_req, requested))


def evaluate_simple_stops(
    output: Any,
    stop_conds: list[str],
    *,
    check_auth_failure: bool = False,
) -> list[str]:
    """Evaluate stop conditions shared by safe HTTP and unauthenticated access checks."""
    triggered: list[str] = []
    if "VERIFIED_PROOF_FOUND" in stop_conds and any(p.verified for p in output.proofs):
        triggered.append("VERIFIED_PROOF_FOUND")
    if output.error_code == "E_RATE_LIMITED" and "RATE_LIMITED" in stop_conds:
        triggered.append("RATE_LIMITED")
    if (
        check_auth_failure
        and output.error_code == "E_AUTH_EXPIRED"
        and "AUTH_FAILURE" in stop_conds
    ):
        triggered.append("AUTH_FAILURE")
    return triggered


def finalize_case_execution(
    ctx: _PlanRunContext,
    *,
    tc_id: str,
    step_ref: str,
    cap_id: str,
    output: Any,
    output_field: str,
    triggered: list[str],
    failure_reason: str,
    increment_executed: bool = True,
    mark_executed_ok: bool | None = None,
    on_completed: Callable[[], None] | None = None,
) -> bool:
    """Record a case execution outcome and return ``True`` when plan execution must stop."""
    ctx.case_results.append(
        TestCaseExecutionRecord(
            test_case_id=tc_id,
            tactic_step_ref=step_ref,
            capability_id=cap_id,
            status="EXECUTED",
            triggered_stop_conditions=triggered,
            **{output_field: output},
        )
    )
    if output.execution_status == CapabilityExecutionStatus.COMPLETED:
        if on_completed is not None:
            on_completed()
        if mark_executed_ok is None or mark_executed_ok:
            ctx.executed_ok.add(tc_id)
        if increment_executed:
            ctx.capabilities_executed += 1

    if output.error_code in {"E_SCOPE", "E_POLICY_BLOCKED"}:
        ctx.stop_reason = output.error_code
        return True
    if triggered:
        ctx.stop_reason = triggered[0]
        return True
    if output.execution_status != CapabilityExecutionStatus.COMPLETED:
        ctx.stop_reason = output.error_code or failure_reason
        return True
    return False
