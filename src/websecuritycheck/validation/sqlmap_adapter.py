"""Module 3 SQLI_DETECTION adapter wrapping constrained Layer 6 SQLMap."""

from __future__ import annotations

import time
from collections.abc import Awaitable, Callable, Sequence
from typing import Any

from mcp_servers.websec_tools.errors import ToolError
from mcp_servers.websec_tools.validation import sqlmap as l6_sqlmap
from websecuritycheck.domain.enums import CapabilityType, InputLocation
from websecuritycheck.domain.models import ExecutionPolicy

from ._policy import (
    check_scope_and_policy,
    effective_timeout_seconds,
    execution_status_for_tool_error,
    record_artifact_manifests,
)
from .models import (
    SUPPORTED_SQLI_LOCATIONS,
    CapabilityExecutionStatus,
    DetectionStatus,
    HttpRequestCapabilityOutput,
    RiskProfile,
    SqliDetectionCapabilityInput,
    SqliDetectionCapabilityOutput,
    SQLiProof,
    SQLiTechnique,
)
from .resolvers import InMemoryRequestMaterializer, RequestMaterializerProtocol
from .verifier import verify_sqli_proofs

L6DetectSqliFn = Callable[..., Awaitable[dict[str, Any]]]

_ESCALATION_MIN_BUDGET = 80
_ESCALATION_MIN_REMAINING_TIMEOUT = 20.0
_ESCALATION_BOUNDARY_LEVEL = 3

_TECHNIQUE_VERIFICATION_METHOD = {
    SQLiTechnique.ERROR: "error_signature_match",
    SQLiTechnique.BOOLEAN: "boolean_differential_pairs",
    SQLiTechnique.UNION: "union_marker_reflection",
    SQLiTechnique.TIME: "timing_delay_contrast",
}


class SqlmapDetectionAdapter:
    """SDK adapter executing ``SQLI_DETECTION`` via Layer 6 ``sqlmap.detect_sqli``."""

    def __init__(
        self,
        *,
        authorized_scope: Sequence[str] | None = None,
        policy: ExecutionPolicy | None = None,
        materializer: RequestMaterializerProtocol | None = None,
        detect_fn: L6DetectSqliFn | None = None,
    ) -> None:
        self._scope = list(authorized_scope) if authorized_scope is not None else None
        self._policy = policy
        self._materializer = materializer or InMemoryRequestMaterializer()
        self._detect_fn = detect_fn or l6_sqlmap.detect_sqli
        self.last_pass_count: int = 1

    @property
    def materializer(self) -> RequestMaterializerProtocol:
        return self._materializer

    def _check_policy_and_scope(self, request: SqliDetectionCapabilityInput) -> str | None:
        policy_err = check_scope_and_policy(
            request.target_url,
            method=request.method,
            authorized_scope=self._scope,
            policy=self._policy,
            tool_ids=("sqlmap", "detect_sqli"),
            capability_type=CapabilityType.HTTP_REQUEST,
        )
        if policy_err is not None:
            return policy_err

        if request.risk_profile == RiskProfile.MEDIUM:
            if getattr(self._policy, "max_risk_profile", "LOW") != "MEDIUM":
                return "E_POLICY_BLOCKED"
        elif request.risk_profile != RiskProfile.LOW:
            return "E_INVALID_ARGUMENT"

        if request.parameter_location not in SUPPORTED_SQLI_LOCATIONS:
            return "E_UNSUPPORTED_INPUT"

        return None

    async def execute(
        self,
        request: SqliDetectionCapabilityInput,
        *,
        baseline: HttpRequestCapabilityOutput | None = None,
    ) -> SqliDetectionCapabilityOutput:
        """Execute bounded SQLMap detection and verify proofs deterministically."""

        policy_error = self._check_policy_and_scope(request)
        if policy_error is not None:
            return SqliDetectionCapabilityOutput(
                execution_status=CapabilityExecutionStatus.FAILED,
                detection_status=DetectionStatus.INCONCLUSIVE,
                error_code=policy_error,
            )

        materialized = self._materializer.resolve_request(
            request_artifact_ref=request.request_artifact_ref,
            auth_ref=request.auth_ref,
        )

        effective_timeout = effective_timeout_seconds(request.timeout_seconds, self._policy)

        common_kwargs: dict[str, Any] = {
            "parameter_location": request.parameter_location.value,
            "method": request.method,
            "techniques": [tech.value for tech in request.techniques],
            "dbms_hint": request.dbms_hint,
            "injection_prefix": request.injection_prefix,
            "injection_suffix": request.injection_suffix,
            "union_columns": request.union_columns,
            "risk_profile": request.risk_profile.value,
            "headers": materialized.headers or None,
            "cookies": materialized.cookies or None,
            "body": materialized.body,
            "raw_request": materialized.raw_request,
        }

        self.last_pass_count = 1
        started = time.monotonic()
        try:
            envelope_res = await self._detect_fn(
                request.target_url,
                request.parameter_name,
                timeout_seconds=effective_timeout,
                **common_kwargs,
            )
        except ToolError as exc:
            return SqliDetectionCapabilityOutput(
                execution_status=execution_status_for_tool_error(exc),
                detection_status=DetectionStatus.INCONCLUSIVE,
                error_code=exc.code,
            )

        data = envelope_res.get("data") or {}
        artifact_refs = record_artifact_manifests(
            self._materializer, data.get("artifact_manifests")
        )

        pass1_heuristic = bool(data.get("heuristic_signal_detected", False))
        pass1_server_error = bool(data.get("server_error_detected", False))
        pass1_level = int(data.get("level_used", 1))
        pass1_anomalies = (
            not bool(data.get("target_stable", True))
            or (bool(request.auth_ref) and bool(data.get("auth_failure_detected", False)))
            or bool(data.get("rate_limited", False))
            or bool(data.get("waf_or_filter_detected", False))
        )
        remaining_timeout = effective_timeout - (time.monotonic() - started)

        should_escalate = (
            not (data.get("findings") or [])
            and not pass1_anomalies
            and (
                pass1_heuristic
                or pass1_server_error
                or request.parameter_location in {InputLocation.FORM, InputLocation.JSON_BODY}
            )
            and pass1_level < _ESCALATION_BOUNDARY_LEVEL
            and request.parameter_location != InputLocation.HEADER
            and request.max_requests >= _ESCALATION_MIN_BUDGET
            and remaining_timeout >= _ESCALATION_MIN_REMAINING_TIMEOUT
        )
        if should_escalate:
            self.last_pass_count = 2
            try:
                pass2_res = await self._detect_fn(
                    request.target_url,
                    request.parameter_name,
                    timeout_seconds=remaining_timeout,
                    boundary_level=_ESCALATION_BOUNDARY_LEVEL,
                    **common_kwargs,
                )
            except ToolError as exc:
                exec_status = (
                    CapabilityExecutionStatus.TIMEOUT
                    if exc.code == "E_TIMEOUT"
                    else CapabilityExecutionStatus.FAILED
                )
                return SqliDetectionCapabilityOutput(
                    execution_status=exec_status,
                    detection_status=DetectionStatus.INCONCLUSIVE,
                    artifact_refs=artifact_refs,
                    error_code=exc.code,
                )
            pass2_data = pass2_res.get("data") or {}
            for manifest in pass2_data.get("artifact_manifests") or []:
                ref = self._materializer.record_artifact(manifest)
                if ref not in artifact_refs:
                    artifact_refs.append(ref)
            data = pass2_data

        target_stable = bool(data.get("target_stable", True))
        auth_failed = bool(request.auth_ref) and bool(data.get("auth_failure_detected", False))
        rate_limited = bool(data.get("rate_limited", False))
        waf_detected = bool(data.get("waf_or_filter_detected", False))
        anomalies = not target_stable or auth_failed or rate_limited or waf_detected
        heuristic_signal = pass1_heuristic or bool(data.get("heuristic_signal_detected", False))

        candidate_proofs: list[SQLiProof] = []
        for raw_finding in data.get("findings") or []:
            technique = SQLiTechnique(raw_finding["technique"])
            evidence_refs = list(artifact_refs)
            test_refs = list(artifact_refs)
            repeatable = target_stable and not anomalies
            candidate_proofs.append(
                SQLiProof(
                    technique=technique,
                    parameter_name=raw_finding.get("parameter_name") or request.parameter_name,
                    verification_method=_TECHNIQUE_VERIFICATION_METHOD[technique],
                    control_observation_refs=list(request.baseline_artifact_refs),
                    test_observation_refs=test_refs,
                    evidence_refs=evidence_refs,
                    redacted_payload_summary=raw_finding.get("redacted_payload_summary"),
                    repeatable=repeatable,
                    verified=False,
                )
            )

        tested_techniques = [
            SQLiTechnique(item)
            for item in (data.get("requested_techniques") or [t.value for t in request.techniques])
        ]

        raw_output = SqliDetectionCapabilityOutput(
            execution_status=CapabilityExecutionStatus.COMPLETED,
            detection_status=DetectionStatus.INCONCLUSIVE,
            tested_techniques=tested_techniques,
            confirmed_techniques=[],
            heuristic_signal_detected=heuristic_signal,
            target_stable=target_stable,
            auth_failure_detected=auth_failed,
            rate_limited=rate_limited,
            waf_or_filter_detected=waf_detected,
            dbms_identified=data.get("dbms_identified"),
            proofs=candidate_proofs,
            artifact_refs=artifact_refs,
            error_code=None,
        )

        return verify_sqli_proofs(
            raw_output,
            baseline=baseline,
            candidate_proofs=candidate_proofs,
        )
