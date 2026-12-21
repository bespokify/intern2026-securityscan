"""Module 3 XSS_DETECTION adapter wrapping constrained Layer 6 Dalfox."""

from __future__ import annotations

import hashlib
from collections.abc import Awaitable, Callable, Sequence
from typing import Any

from mcp_servers.websec_tools.errors import ToolError
from mcp_servers.websec_tools.validation import dalfox as l6_dalfox
from websecuritycheck.domain.enums import CapabilityType
from websecuritycheck.domain.models import ExecutionPolicy

from ._policy import (
    check_scope_and_policy,
    classify_anomaly_error,
    effective_timeout_seconds,
    execution_status_for_tool_error,
    record_artifact_manifests,
)
from .models import (
    SUPPORTED_XSS_DETECTION_LOCATIONS,
    CapabilityExecutionStatus,
    DetectionStatus,
    HttpRequestCapabilityOutput,
    ReflectionContext,
    RiskProfile,
    XssDetectionCapabilityInput,
    XssDetectionCapabilityOutput,
    XSSProof,
)
from .resolvers import InMemoryRequestMaterializer, RequestMaterializerProtocol
from .verifier import verify_xss_detection_proofs

L6DetectXssFn = Callable[..., Awaitable[dict[str, Any]]]


def _parse_contexts(raw_contexts: Sequence[str] | None) -> list[ReflectionContext]:
    parsed: list[ReflectionContext] = []
    for raw in raw_contexts or ():
        try:
            ctx = ReflectionContext(str(raw).upper())
        except ValueError:
            ctx = ReflectionContext.UNKNOWN
        if ctx not in parsed:
            parsed.append(ctx)
    return parsed


def _parse_single_context(raw: Any) -> ReflectionContext:
    if not raw:
        return ReflectionContext.UNKNOWN
    try:
        return ReflectionContext(str(raw).upper())
    except ValueError:
        return ReflectionContext.UNKNOWN


class DalfoxDetectionAdapter:
    """SDK adapter executing ``XSS_DETECTION`` via Layer 6 ``dalfox.detect_xss``."""

    def __init__(
        self,
        *,
        authorized_scope: Sequence[str] | None = None,
        policy: ExecutionPolicy | None = None,
        materializer: RequestMaterializerProtocol | None = None,
        detect_fn: L6DetectXssFn | None = None,
    ) -> None:
        self._scope = list(authorized_scope) if authorized_scope is not None else None
        self._policy = policy
        self._materializer = materializer or InMemoryRequestMaterializer()
        self._detect_fn = detect_fn or l6_dalfox.detect_xss

    @property
    def materializer(self) -> RequestMaterializerProtocol:
        return self._materializer

    def _check_preconditions(self, request: XssDetectionCapabilityInput) -> str | None:
        policy_err = check_scope_and_policy(
            request.target_url,
            method=request.method,
            authorized_scope=self._scope,
            policy=self._policy,
            tool_ids=("dalfox", "detect_xss"),
            capability_type=CapabilityType.HTTP_REQUEST,
        )
        if policy_err is not None:
            return policy_err
        if request.risk_profile != RiskProfile.LOW:
            return "E_INVALID_ARGUMENT"
        if request.parameter_location not in SUPPORTED_XSS_DETECTION_LOCATIONS:
            return "E_UNSUPPORTED_INPUT"
        return None

    async def execute(
        self,
        request: XssDetectionCapabilityInput,
        *,
        baseline: HttpRequestCapabilityOutput | None = None,
    ) -> XssDetectionCapabilityOutput:
        """Execute bounded Dalfox + HTTP reflection detection and verify XSS proofs."""

        pre_err = self._check_preconditions(request)
        if pre_err is not None:
            return XssDetectionCapabilityOutput(
                execution_status=CapabilityExecutionStatus.FAILED,
                detection_status=DetectionStatus.INCONCLUSIVE,
                error_code=pre_err,
            )

        materialized = self._materializer.resolve_request(
            request_artifact_ref=request.request_artifact_ref,
            auth_ref=request.auth_ref,
        )

        effective_timeout = effective_timeout_seconds(request.timeout_seconds, self._policy)

        try:
            envelope_res = await self._detect_fn(
                request.target_url,
                request.parameter_name,
                parameter_location=request.parameter_location.value,
                method=request.method,
                timeout_seconds=effective_timeout,
                risk_profile=request.risk_profile.value,
                headers=materialized.headers or None,
                cookies=materialized.cookies or None,
                body=materialized.body,
                raw_request=materialized.raw_request,
                max_requests=request.max_requests,
            )
        except ToolError as exc:
            return XssDetectionCapabilityOutput(
                execution_status=execution_status_for_tool_error(exc),
                detection_status=DetectionStatus.INCONCLUSIVE,
                error_code=exc.code,
            )

        data = envelope_res.get("data") or {}
        artifact_refs = record_artifact_manifests(
            self._materializer, data.get("artifact_manifests")
        )

        anomalies_present = (
            not bool(data.get("target_stable", True))
            or bool(data.get("auth_failure_detected", False))
            or bool(data.get("rate_limited", False))
            or bool(data.get("waf_or_filter_detected", False))
        )

        error_code = classify_anomaly_error(data)

        top_contexts = _parse_contexts(data.get("reflection_contexts"))
        top_unencoded = [str(ch) for ch in (data.get("unencoded_chars") or [])]
        csp_observed = data.get("csp_observed")

        candidate_proofs: list[XSSProof] = []
        has_executable_poc = False
        recorder = getattr(self._materializer, "record_candidate_payload", None)

        for finding in data.get("findings") or []:
            ctx = _parse_single_context(finding.get("reflection_context"))
            if ctx not in top_contexts:
                top_contexts.append(ctx)

            finding_chars = [str(ch) for ch in (finding.get("unencoded_chars") or top_unencoded)]
            for ch in finding_chars:
                if ch not in top_unencoded:
                    top_unencoded.append(ch)

            poc_raw = finding.get("executable_poc")
            if isinstance(poc_raw, bool):
                is_executable_poc = poc_raw or finding.get("finding_type") == "V"
                poc_payload = finding.get("redacted_payload_summary")
            else:
                poc_payload = (
                    poc_raw
                    if isinstance(poc_raw, str) and poc_raw.strip()
                    else finding.get("redacted_payload_summary")
                )
                is_executable_poc = (
                    (isinstance(poc_raw, str) and bool(poc_raw.strip()))
                    or finding.get("finding_type") == "V"
                )
            if is_executable_poc:
                has_executable_poc = True
                if isinstance(poc_payload, str) and poc_payload.strip() and callable(recorder):
                    digest = hashlib.sha256(poc_payload.encode("utf-8")).hexdigest()[:12]
                    recorder(
                        f"art-dalfox-poc-{digest}",
                        poc_payload,
                        target_url=request.target_url,
                        parameter_name=request.parameter_name,
                    )

            evidence_slice = (
                artifact_refs[:2] if artifact_refs else list(request.baseline_artifact_refs[:1])
            )
            candidate_proofs.append(
                XSSProof(
                    parameter_name=str(finding.get("parameter_name") or request.parameter_name),
                    verification_method="dalfox_unencoded_reflection",
                    reflection_context=ctx,
                    unencoded_chars=finding_chars,
                    evidence_refs=evidence_slice,
                    redacted_payload_summary=finding.get("redacted_payload_summary"),
                    verified=False,
                )
            )

        raw_output = XssDetectionCapabilityOutput(
            execution_status=CapabilityExecutionStatus.COMPLETED,
            detection_status=DetectionStatus.NOT_DETECTED,
            reflection_detected=bool(data.get("reflection_detected", False) or candidate_proofs),
            reflection_contexts=top_contexts,
            unencoded_chars=top_unencoded,
            csp_observed=csp_observed if isinstance(csp_observed, bool) else None,
            needs_browser_verification=bool(
                csp_observed is True
                and (data.get("reflection_detected") or candidate_proofs)
            ),
            proofs=candidate_proofs,
            artifact_refs=artifact_refs,
            error_code=error_code,
        )
        return verify_xss_detection_proofs(
            raw_output,
            baseline=baseline,
            candidate_proofs=candidate_proofs,
            anomalies_present=anomalies_present,
            has_executable_poc=has_executable_poc,
        )
