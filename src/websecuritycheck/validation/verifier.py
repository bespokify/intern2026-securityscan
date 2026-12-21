"""Deterministic Module 3 SQLi proof verifier enforcing all 6 safety invariants."""

from __future__ import annotations

from mcp_servers.websec_tools.validation._common import redact_sensitive_text
from websecuritycheck.domain.models import _validate_opaque_artifact_ref

from .models import (
    BrowserInteractionCapabilityOutput,
    CapabilityExecutionStatus,
    CveSafeCheckCapabilityOutput,
    DetectionStatus,
    HttpRequestCapabilityOutput,
    ReflectionContext,
    SafeHttpProof,
    SafeHttpVerifyCapabilityOutput,
    SqliDetectionCapabilityOutput,
    SQLiProof,
    SQLiTechnique,
    TemplateProof,
    UnauthAccessCapabilityOutput,
    UnauthAccessProof,
    XssDetectionCapabilityOutput,
    XSSProof,
)

_EXPECTED_METHODS = {
    SQLiTechnique.ERROR: "error_signature_match",
    SQLiTechnique.BOOLEAN: "boolean_differential_pairs",
    SQLiTechnique.UNION: "union_marker_reflection",
    SQLiTechnique.TIME: "timing_delay_contrast",
}


def _are_valid_opaque_refs(refs: list[str]) -> bool:
    if not refs:
        return False
    for ref in refs:
        if not isinstance(ref, str) or not ref.strip():
            return False
        try:
            _validate_opaque_artifact_ref(ref)
        except ValueError:
            return False
    return True


def _proof_passes_technique_rules(
    proof: SQLiProof,
    *,
    output: SqliDetectionCapabilityOutput,
    baseline: HttpRequestCapabilityOutput | None,
) -> bool:
    if proof.verification_method != _EXPECTED_METHODS[proof.technique]:
        return False

    if not (
        _are_valid_opaque_refs(proof.control_observation_refs)
        and _are_valid_opaque_refs(proof.test_observation_refs)
        and _are_valid_opaque_refs(proof.evidence_refs)
    ):
        return False

    if proof.technique == SQLiTechnique.ERROR:
        # Must carry DBMS fingerprint or be backed by non-empty evidence after anomaly check.
        return bool(output.dbms_identified and output.dbms_identified.strip())

    stability_ok = output.target_stable is True and (
        baseline is None or (baseline.baseline_ready and baseline.target_stable is True)
    )
    if proof.technique == SQLiTechnique.BOOLEAN:
        return stability_ok and proof.repeatable is True

    if proof.technique == SQLiTechnique.TIME:
        # Invariant #5: TIME requires target_stable == True and repeatable == True.
        return stability_ok and proof.repeatable is True

    if proof.technique == SQLiTechnique.UNION:
        return not output.auth_failure_detected and not output.rate_limited

    return False


def verify_sqli_proofs(
    output: SqliDetectionCapabilityOutput,
    *,
    baseline: HttpRequestCapabilityOutput | None = None,
    candidate_proofs: list[SQLiProof] | None = None,
) -> SqliDetectionCapabilityOutput:
    """Apply all 6 verification invariants deterministically and compute final status.

    Only this deterministic verifier is permitted to emit ``verified=True`` proofs
    and ``DetectionStatus.CONFIRMED``.
    """

    source_proofs = list(candidate_proofs if candidate_proofs is not None else output.proofs)
    anomalies_present = bool(
        output.auth_failure_detected
        or output.rate_limited
        or output.waf_or_filter_detected
        or output.target_stable is False
        or (
            baseline is not None
            and (
                not baseline.baseline_ready
                or baseline.auth_failure_detected
                or baseline.rate_limited
                or baseline.waf_or_filter_detected
                or baseline.target_stable is False
            )
        )
    )

    verified_proofs: list[SQLiProof] = []
    confirmed_techniques: list[SQLiTechnique] = []

    for proof in source_proofs:
        redacted_summary = (
            redact_sensitive_text(proof.redacted_payload_summary)
            if proof.redacted_payload_summary is not None
            else None
        )
        can_verify = (
            output.execution_status == CapabilityExecutionStatus.COMPLETED
            and not anomalies_present
            and _proof_passes_technique_rules(proof, output=output, baseline=baseline)
        )
        updated = proof.model_copy(
            update={
                "redacted_payload_summary": redacted_summary,
                "verified": can_verify,
            }
        )
        verified_proofs.append(updated)
        if can_verify and updated.technique not in confirmed_techniques:
            confirmed_techniques.append(updated.technique)

    if output.execution_status != CapabilityExecutionStatus.COMPLETED or anomalies_present:
        detection_status = DetectionStatus.INCONCLUSIVE
    elif confirmed_techniques:
        detection_status = DetectionStatus.CONFIRMED
    elif output.heuristic_signal_detected:
        detection_status = DetectionStatus.HEURISTIC_ONLY
    elif output.tested_techniques:
        detection_status = DetectionStatus.NOT_DETECTED
    else:
        detection_status = DetectionStatus.INCONCLUSIVE

    return output.model_copy(
        update={
            "confirmed_techniques": confirmed_techniques,
            "detection_status": detection_status,
            "proofs": verified_proofs,
        }
    )


_XSS_HTTP_METHODS = frozenset({"dalfox_unencoded_reflection", "http_unencoded_reflection"})
_XSS_BROWSER_METHOD = "playwright_canary_callback"


def _baseline_has_anomalies(baseline: HttpRequestCapabilityOutput | None) -> bool:
    return bool(
        baseline is not None
        and (
            not baseline.baseline_ready
            or baseline.auth_failure_detected
            or baseline.rate_limited
            or baseline.waf_or_filter_detected
            or baseline.target_stable is False
        )
    )


def _xss_http_proof_passes_rules(
    proof: XSSProof,
    *,
    output: XssDetectionCapabilityOutput,
    has_executable_poc: bool,
) -> bool:
    if proof.verification_method not in _XSS_HTTP_METHODS:
        return False
    if not _are_valid_opaque_refs(proof.evidence_refs):
        return False
    if not output.reflection_detected or not has_executable_poc:
        return False
    if output.csp_observed is True:
        return False

    ctx = proof.reflection_context or ReflectionContext.UNKNOWN
    chars = set(proof.unencoded_chars or output.unencoded_chars)
    if ctx == ReflectionContext.HTML_TEXT:
        return "<" in chars and ">" in chars
    if ctx == ReflectionContext.HTML_ATTR:
        return bool(chars & {'"', "'", ">", "<"})
    if ctx == ReflectionContext.SCRIPT_STRING:
        return bool(chars & {'"', "'", "\\", "<"})
    if ctx == ReflectionContext.URL_ATTR:
        return bool(chars & {":", '"', "'", "<"})
    return False


def verify_xss_detection_proofs(
    output: XssDetectionCapabilityOutput,
    *,
    baseline: HttpRequestCapabilityOutput | None = None,
    candidate_proofs: list[XSSProof] | None = None,
    anomalies_present: bool = False,
    has_executable_poc: bool = False,
) -> XssDetectionCapabilityOutput:
    """Deterministically verify HTTP ``XSS_DETECTION`` proofs and browser-escalation flag."""

    source_proofs = list(candidate_proofs if candidate_proofs is not None else output.proofs)
    anomalies = anomalies_present or _baseline_has_anomalies(baseline)

    verified_proofs: list[XSSProof] = []
    has_verified = False
    for proof in source_proofs:
        redacted_summary = (
            redact_sensitive_text(proof.redacted_payload_summary)
            if proof.redacted_payload_summary is not None
            else None
        )
        can_verify = (
            output.execution_status == CapabilityExecutionStatus.COMPLETED
            and not anomalies
            and _xss_http_proof_passes_rules(
                proof, output=output, has_executable_poc=has_executable_poc
            )
        )
        updated = proof.model_copy(
            update={
                "redacted_payload_summary": redacted_summary,
                "verified": can_verify,
            }
        )
        verified_proofs.append(updated)
        if can_verify:
            has_verified = True

    complex_contexts = {
        ReflectionContext.SCRIPT_STRING,
        ReflectionContext.URL_ATTR,
        ReflectionContext.STYLE,
        ReflectionContext.UNKNOWN,
    }
    has_unencoded_dangerous = bool(set(output.unencoded_chars) & {"<", ">", '"', "'", ":"})
    needs_browser = output.needs_browser_verification
    if not anomalies and output.execution_status == CapabilityExecutionStatus.COMPLETED:
        if has_verified:
            needs_browser = bool(output.needs_browser_verification)
        elif (
            output.csp_observed is True and (output.reflection_detected or has_executable_poc)
        ) or (
            output.reflection_detected
            and (
                has_unencoded_dangerous
                or bool(set(output.reflection_contexts) & complex_contexts)
            )
        ):
            needs_browser = True
    else:
        needs_browser = False

    if output.execution_status != CapabilityExecutionStatus.COMPLETED or anomalies:
        detection_status = DetectionStatus.INCONCLUSIVE
    elif has_verified:
        detection_status = DetectionStatus.CONFIRMED
    elif (
        source_proofs
        or has_executable_poc
        or needs_browser
        or (output.reflection_detected and bool(output.unencoded_chars))
    ):
        detection_status = DetectionStatus.HEURISTIC_ONLY
    else:
        detection_status = DetectionStatus.NOT_DETECTED

    return output.model_copy(
        update={
            "detection_status": detection_status,
            "needs_browser_verification": needs_browser,
            "proofs": verified_proofs,
        }
    )


def verify_browser_xss_proofs(
    output: BrowserInteractionCapabilityOutput,
    *,
    baseline: HttpRequestCapabilityOutput | None = None,
    candidate_proofs: list[XSSProof] | None = None,
) -> BrowserInteractionCapabilityOutput:
    """Deterministically verify ``BROWSER_INTERACTION`` JS-execution proofs."""

    source_proofs = list(candidate_proofs if candidate_proofs is not None else output.proofs)
    anomalies = _baseline_has_anomalies(baseline)
    browser_ok = (
        output.execution_status == CapabilityExecutionStatus.COMPLETED
        and not anomalies
        and output.js_execution_confirmed is True
        and output.matched_canary_token is True
        and output.csp_blocked is not True
        and bool(output.execution_sink and output.execution_sink.strip())
    )

    verified_proofs: list[XSSProof] = []
    for proof in source_proofs:
        redacted_summary = (
            redact_sensitive_text(proof.redacted_payload_summary)
            if proof.redacted_payload_summary is not None
            else None
        )
        can_verify = (
            browser_ok
            and proof.verification_method == _XSS_BROWSER_METHOD
            and proof.matched_canary_token is True
            and _are_valid_opaque_refs(proof.evidence_refs)
        )
        verified_proofs.append(
            proof.model_copy(
                update={
                    "redacted_payload_summary": redacted_summary,
                    "verified": can_verify,
                }
            )
        )

    return output.model_copy(update={"proofs": verified_proofs})


_CVE_TEMPLATE_METHOD = "nuclei_allowlisted_template_match"


def _redact_optional(text: str | None) -> str | None:
    return redact_sensitive_text(text) if text is not None else None


def verify_cve_safe_check_proofs(
    output: CveSafeCheckCapabilityOutput,
    *,
    allowed_template_ids: set[str] | frozenset[str],
    baseline: HttpRequestCapabilityOutput | None = None,
    candidate_proofs: list[TemplateProof] | None = None,
    anomalies_present: bool = False,
) -> CveSafeCheckCapabilityOutput:
    """Deterministically verify allowlisted ``CVE_SAFE_CHECK`` template proofs."""

    source_proofs = list(candidate_proofs if candidate_proofs is not None else output.proofs)
    baseline_blocked = bool(
        baseline is not None
        and (
            baseline.reachable is False
            or baseline.auth_failure_detected
            or baseline.rate_limited
            or baseline.waf_or_filter_detected
        )
    )
    anomalies = anomalies_present or baseline_blocked

    matched_set = set(output.matched_template_ids)
    verified_proofs: list[TemplateProof] = []
    verified_template_ids: list[str] = []

    for proof in source_proofs:
        can_verify = (
            output.execution_status == CapabilityExecutionStatus.COMPLETED
            and not anomalies
            and proof.verification_method == _CVE_TEMPLATE_METHOD
            and proof.template_id in allowed_template_ids
            and proof.template_id in matched_set
            and bool(proof.matcher_name or proof.matched_at)
            and _are_valid_opaque_refs(proof.evidence_refs)
        )
        updated = proof.model_copy(
            update={
                "redacted_evidence_summary": _redact_optional(proof.redacted_evidence_summary),
                "verified": can_verify,
            }
        )
        verified_proofs.append(updated)
        if can_verify and updated.template_id not in verified_template_ids:
            verified_template_ids.append(updated.template_id)

    if output.execution_status != CapabilityExecutionStatus.COMPLETED or anomalies:
        detection_status = DetectionStatus.INCONCLUSIVE
    elif verified_template_ids:
        detection_status = DetectionStatus.CONFIRMED
    elif output.matched_template_ids or source_proofs:
        detection_status = DetectionStatus.INCONCLUSIVE
    else:
        detection_status = DetectionStatus.NOT_DETECTED

    return output.model_copy(
        update={
            "detection_status": detection_status,
            "proofs": verified_proofs,
        }
    )


def verify_safe_http_proofs(
    output: SafeHttpVerifyCapabilityOutput,
    *,
    candidate_proofs: list[SafeHttpProof] | None = None,
    artifact_refs: list[str] | None = None,
) -> SafeHttpVerifyCapabilityOutput:
    """Deterministically verify ``SAFE_HTTP_VERIFY`` proofs with opaque artifact backing."""

    source_proofs = list(candidate_proofs if candidate_proofs is not None else output.proofs)
    refs = list(artifact_refs if artifact_refs is not None else output.artifact_refs)
    has_valid_refs = _are_valid_opaque_refs(refs)
    completed_ok = (
        output.execution_status == CapabilityExecutionStatus.COMPLETED
        and not output.error_code
    )

    verified_proofs: list[SafeHttpProof] = []
    for proof in source_proofs:
        redacted_payload = redact_sensitive_text(proof.matched_payload)[:256]
        redacted_excerpt = redact_sensitive_text(proof.evidence_excerpt)[:512]
        can_verify = (
            completed_ok
            and has_valid_refs
            and proof.verify_mode == output.verify_mode
            and bool(redacted_payload.strip())
            and bool(redacted_excerpt.strip())
        )
        verified_proofs.append(
            proof.model_copy(
                update={
                    "matched_payload": redacted_payload,
                    "evidence_excerpt": redacted_excerpt,
                    "verified": can_verify,
                }
            )
        )

    if not completed_ok:
        detection_status = DetectionStatus.INCONCLUSIVE
    elif any(p.verified for p in verified_proofs):
        detection_status = DetectionStatus.CONFIRMED
    elif source_proofs:
        detection_status = DetectionStatus.INCONCLUSIVE
    elif output.requests_sent > 1:
        detection_status = DetectionStatus.NOT_DETECTED
    else:
        detection_status = DetectionStatus.INCONCLUSIVE

    return output.model_copy(
        update={
            "detection_status": detection_status,
            "proofs": verified_proofs,
            "artifact_refs": refs,
        }
    )


def verify_unauth_access_proofs(
    output: UnauthAccessCapabilityOutput,
    *,
    candidate_proofs: list[UnauthAccessProof] | None = None,
    artifact_refs: list[str] | None = None,
) -> UnauthAccessCapabilityOutput:
    """Deterministically verify ``UNAUTH_ACCESS_CHECK`` proofs with opaque artifact backing."""

    source_proofs = list(candidate_proofs if candidate_proofs is not None else output.proofs)
    refs = list(artifact_refs if artifact_refs is not None else output.artifact_refs)
    has_valid_refs = _are_valid_opaque_refs(refs)
    completed_ok = (
        output.execution_status == CapabilityExecutionStatus.COMPLETED
        and not output.error_code
    )

    verified_proofs: list[UnauthAccessProof] = []
    for proof in source_proofs:
        redacted_excerpt = redact_sensitive_text(proof.evidence_excerpt)[:512]
        can_verify = (
            completed_ok
            and has_valid_refs
            and proof.http_status == 200
            and 0.0 < proof.similarity_score <= 1.0
            and bool(redacted_excerpt.strip())
        )
        verified_proofs.append(
            proof.model_copy(
                update={
                    "evidence_excerpt": redacted_excerpt,
                    "verified": can_verify,
                }
            )
        )

    if not completed_ok:
        detection_status = DetectionStatus.INCONCLUSIVE
    elif any(p.verified for p in verified_proofs):
        detection_status = DetectionStatus.CONFIRMED
    elif source_proofs or output.detection_status == DetectionStatus.CONFIRMED:
        detection_status = DetectionStatus.INCONCLUSIVE
    else:
        detection_status = output.detection_status

    return output.model_copy(
        update={
            "detection_status": detection_status,
            "proofs": verified_proofs,
            "artifact_refs": refs,
        }
    )
