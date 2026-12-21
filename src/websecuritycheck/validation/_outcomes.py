"""Stop-condition evaluation, refinement feedback, and terminal outcome resolution for M3."""

from __future__ import annotations

from typing import Any

from websecuritycheck.policy.redaction import redact_text

from .models import (
    BrowserInteractionCapabilityOutput,
    CveSafeCheckCapabilityOutput,
    DetectionStatus,
    HttpRequestCapabilityOutput,
    SafeHttpProof,
    SingleStepRefinementFeedback,
    SqliDetectionCapabilityOutput,
    SQLiProof,
    TemplateProof,
    UnauthAccessProof,
    ValidationOutcome,
    XssDetectionCapabilityOutput,
    XSSProof,
)

INCONCLUSIVE_STOPS = frozenset(
    {
        "BASELINE_NOT_READY",
        "AUTH_FAILURE",
        "RATE_LIMITED",
        "WAF_OR_FILTER_DETECTED",
        "TARGET_UNSTABLE",
        "BUDGET_EXHAUSTED",
    }
)

INCONCLUSIVE_ERROR_CODES = frozenset(
    {
        "E_AUTH_EXPIRED",
        "E_RATE_LIMITED",
        "E_WAF_BLOCKED",
        "E_TARGET_UNSTABLE",
    }
)

ERR_TO_STOP_CONDITION = {
    "E_AUTH_EXPIRED": "AUTH_FAILURE",
    "E_RATE_LIMITED": "RATE_LIMITED",
    "E_WAF_BLOCKED": "WAF_OR_FILTER_DETECTED",
    "E_TARGET_UNSTABLE": "TARGET_UNSTABLE",
}

REFINEMENT_BLOCKED_STOPS = frozenset(
    {
        "BUDGET_EXHAUSTED",
        "RATE_LIMITED",
        "AUTH_FAILURE",
        "OUT_OF_SCOPE",
        "E_SCOPE",
        "E_POLICY_BLOCKED",
        "BASELINE_NOT_READY",
    }
)
MIN_REFINEMENT_BUDGET = 15


def evaluate_http_stops(
    output: HttpRequestCapabilityOutput, stop_conditions: list[str]
) -> list[str]:
    triggered: list[str] = []
    if "BASELINE_NOT_READY" in stop_conditions and not output.baseline_ready:
        triggered.append("BASELINE_NOT_READY")
    if "AUTH_FAILURE" in stop_conditions and output.auth_failure_detected:
        triggered.append("AUTH_FAILURE")
    if "RATE_LIMITED" in stop_conditions and output.rate_limited:
        triggered.append("RATE_LIMITED")
    if "WAF_OR_FILTER_DETECTED" in stop_conditions and output.waf_or_filter_detected:
        triggered.append("WAF_OR_FILTER_DETECTED")
    if "TARGET_UNSTABLE" in stop_conditions and output.target_stable is False:
        triggered.append("TARGET_UNSTABLE")
    return triggered


def evaluate_sqli_stops(
    output: SqliDetectionCapabilityOutput, stop_conditions: list[str]
) -> list[str]:
    triggered: list[str] = []
    if "VERIFIED_PROOF_FOUND" in stop_conditions and any(p.verified for p in output.proofs):
        triggered.append("VERIFIED_PROOF_FOUND")
    if "AUTH_FAILURE" in stop_conditions and output.auth_failure_detected:
        triggered.append("AUTH_FAILURE")
    if "RATE_LIMITED" in stop_conditions and output.rate_limited:
        triggered.append("RATE_LIMITED")
    if "WAF_OR_FILTER_DETECTED" in stop_conditions and output.waf_or_filter_detected:
        triggered.append("WAF_OR_FILTER_DETECTED")
    if "TARGET_UNSTABLE" in stop_conditions and output.target_stable is False:
        triggered.append("TARGET_UNSTABLE")
    return triggered


def evaluate_xss_stops(
    output: XssDetectionCapabilityOutput, stop_conditions: list[str]
) -> list[str]:
    triggered: list[str] = []
    if (
        "VERIFIED_PROOF_FOUND" in stop_conditions
        and any(p.verified for p in output.proofs)
        and not output.needs_browser_verification
    ):
        triggered.append("VERIFIED_PROOF_FOUND")
    mapped = ERR_TO_STOP_CONDITION.get(output.error_code or "")
    if mapped and mapped in stop_conditions:
        triggered.append(mapped)
    return triggered


def evaluate_browser_stops(
    output: BrowserInteractionCapabilityOutput, stop_conditions: list[str]
) -> list[str]:
    triggered: list[str] = []
    if any(p.verified for p in output.proofs):
        for cond in ("VERIFIED_PROOF_FOUND", "MATCHED_CANARY_TOKEN"):
            if cond in stop_conditions:
                triggered.append(cond)
    if "CSP_BLOCKED" in stop_conditions and output.csp_blocked is True:
        triggered.append("CSP_BLOCKED")
    return triggered


def evaluate_cve_stops(
    output: CveSafeCheckCapabilityOutput, stop_conditions: list[str]
) -> list[str]:
    triggered: list[str] = []
    if any(p.verified for p in output.proofs):
        for cond in ("VERIFIED_PROOF_FOUND", "TEMPLATE_MATCHED"):
            if cond in stop_conditions:
                triggered.append(cond)
    mapped = ERR_TO_STOP_CONDITION.get(output.error_code or "")
    if mapped and mapped in stop_conditions:
        triggered.append(mapped)
    return triggered


def build_refinement_feedback(
    ctx: Any,
    outcome: ValidationOutcome,
) -> SingleStepRefinementFeedback:
    """Build bounded, redacted refinement feedback for at most 1 Stage B retry."""
    remaining = max(0, ctx.aggregate_budget - ctx.budget_used)
    eligible = (
        outcome in {ValidationOutcome.INCONCLUSIVE, ValidationOutcome.NOT_CONFIRMED}
        and ctx.stop_reason not in REFINEMENT_BLOCKED_STOPS
        and remaining >= MIN_REFINEMENT_BUDGET
    )
    http_status: int | None = None
    excerpt = ""
    if ctx.baseline_output is not None and ctx.baseline_output.http_status is not None:
        http_status = ctx.baseline_output.http_status
    for rec in reversed(ctx.case_results):
        if rec.safe_http_output is not None:
            if rec.safe_http_output.last_http_status is not None:
                http_status = rec.safe_http_output.last_http_status
            if rec.safe_http_output.last_response_excerpt:
                excerpt = redact_text(rec.safe_http_output.last_response_excerpt, max_chars=240)
                break
        if rec.unauth_access_output is not None:
            if rec.unauth_access_output.last_http_status is not None and http_status is None:
                http_status = rec.unauth_access_output.last_http_status
            if rec.unauth_access_output.last_response_excerpt:
                excerpt = redact_text(
                    rec.unauth_access_output.last_response_excerpt, max_chars=240
                )
                break
    signal_class = ctx.stop_reason or (ctx.error_codes[-1] if ctx.error_codes else None)
    return SingleStepRefinementFeedback(
        plan_id=ctx.plan_id,
        outcome=outcome,
        stop_reason=ctx.stop_reason,
        requests_consumed=ctx.budget_used,
        remaining_budget=remaining,
        http_status_observed=http_status,
        signal_class=signal_class[:64] if signal_class else None,
        redacted_excerpt=excerpt[:256],
        refinement_eligible=eligible,
    )


def resolve_final_outcome(ctx: Any) -> ValidationOutcome:
    """Resolve the terminal ValidationOutcome from accumulated proofs, errors, and stops."""
    has_verified_sqli = bool(
        ctx.confirmed_techniques
        and any(isinstance(p, SQLiProof) and p.verified for p in ctx.all_proofs)
    )
    has_verified_xss = any(isinstance(p, XSSProof) and p.verified for p in ctx.all_proofs)
    has_verified_cve = any(isinstance(p, TemplateProof) and p.verified for p in ctx.all_proofs)
    has_verified_safe_http = any(
        isinstance(p, SafeHttpProof) and p.verified for p in ctx.all_proofs
    )
    has_verified_unauth = any(
        isinstance(p, UnauthAccessProof) and p.verified for p in ctx.all_proofs
    )
    if (
        has_verified_sqli
        or has_verified_xss
        or has_verified_cve
        or has_verified_safe_http
        or has_verified_unauth
    ):
        return ValidationOutcome.CONFIRMED
    if (
        "E_SCOPE" in ctx.error_codes
        or "E_POLICY_BLOCKED" in ctx.error_codes
        or ctx.stop_reason in {"E_SCOPE", "E_POLICY_BLOCKED"}
    ):
        return ValidationOutcome.POLICY_BLOCKED
    if "E_UNSUPPORTED_INPUT" in ctx.error_codes:
        return ValidationOutcome.UNSUPPORTED

    real_errors = [code for code in ctx.error_codes if code not in INCONCLUSIVE_ERROR_CODES]
    if real_errors:
        return ValidationOutcome.ERROR
    if (
        ctx.stop_reason in INCONCLUSIVE_STOPS
        or any(code in INCONCLUSIVE_ERROR_CODES for code in ctx.error_codes)
        or ctx.heuristic_seen
        or ctx.xss_heuristic_unresolved
    ):
        return ValidationOutcome.INCONCLUSIVE

    has_inconclusive_detection = any(
        (
            rec.sqli_output is not None
            and rec.sqli_output.detection_status
            in {DetectionStatus.INCONCLUSIVE, DetectionStatus.HEURISTIC_ONLY}
        )
        or (
            rec.xss_output is not None
            and rec.xss_output.detection_status == DetectionStatus.INCONCLUSIVE
        )
        or (
            rec.cve_output is not None
            and rec.cve_output.detection_status == DetectionStatus.INCONCLUSIVE
        )
        or (
            rec.safe_http_output is not None
            and rec.safe_http_output.detection_status == DetectionStatus.INCONCLUSIVE
        )
        or (
            rec.unauth_access_output is not None
            and rec.unauth_access_output.detection_status == DetectionStatus.INCONCLUSIVE
        )
        for rec in ctx.case_results
    )
    if has_inconclusive_detection or ctx.capabilities_executed == 0:
        return ValidationOutcome.INCONCLUSIVE
    return ValidationOutcome.NOT_CONFIRMED
