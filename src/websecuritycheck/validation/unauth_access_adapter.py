"""Module 3 ``UNAUTH_ACCESS_CHECK`` adapter for Missing-Auth verification (Plan 2 Contract B)."""

from __future__ import annotations

import re
from collections.abc import Sequence
from difflib import SequenceMatcher
from typing import Any

import httpx

from mcp_servers.websec_tools.errors import ToolError
from websecuritycheck.domain.enums import CapabilityType
from websecuritycheck.domain.models import ExecutionPolicy
from websecuritycheck.policy.redaction import redact_text

from ._policy import (
    check_scope_and_policy,
    effective_http_timeout_seconds,
    effective_max_capture_bytes,
    merge_materialized_headers,
    record_http_exchange_artifact,
    stream_bounded_http_request,
)
from .models import (
    CapabilityExecutionStatus,
    DetectionStatus,
    RiskProfile,
    UnauthAccessCapabilityInput,
    UnauthAccessCapabilityOutput,
    UnauthAccessMode,
    UnauthAccessProof,
)
from .resolvers import InMemoryRequestMaterializer, RequestMaterializerProtocol
from .verifier import verify_unauth_access_proofs

_ALLOWED_METHODS = frozenset({"GET", "HEAD"})
_LOGIN_OR_DENIED_RE = re.compile(
    r"(?:<form[^>]+login|type=['\"]password['\"]|unauthorized|access\s+denied|"
    r"forbidden|not\s+authenticated|please\s+log\s*in|invalid\s+token)",
    re.IGNORECASE,
)


def _media_type(resp: httpx.Response) -> str:
    raw = resp.headers.get("content-type") or ""
    return raw.split(";", 1)[0].strip().casefold()


def _is_meaningful_json(payload: Any) -> bool:
    if isinstance(payload, list):
        return len(payload) > 0
    if isinstance(payload, dict):
        if not payload:
            return False
        low_keys = {str(k).casefold() for k in payload}
        return not (low_keys <= {"error", "message", "detail", "status", "ok", "success"})
    return False


def _compare_responses(
    baseline: httpx.Response | None,
    probe: httpx.Response,
) -> tuple[bool, float]:
    """Return (matches_protected_data, similarity_score) with strict FP guards."""
    if probe.status_code != 200:
        return False, 0.0
    probe_text = (probe.text or "").strip()
    if not probe_text:
        return False, 0.0
    if _LOGIN_OR_DENIED_RE.search(probe_text[:2000]):
        return False, 0.0

    probe_ctype = _media_type(probe)
    if baseline is not None:
        base_ctype = _media_type(baseline)
        if base_ctype and probe_ctype and base_ctype != probe_ctype:
            return False, 0.0

    if "json" in probe_ctype:
        try:
            probe_json = probe.json()
        except Exception:
            return False, 0.0
        if not _is_meaningful_json(probe_json):
            return False, 0.0
        if baseline is None:
            return True, 1.0
        try:
            base_json = baseline.json()
        except Exception:
            return False, 0.0
        if not _is_meaningful_json(base_json):
            return False, 0.0
        if isinstance(base_json, dict) and isinstance(probe_json, dict):
            base_keys = set(base_json.keys())
            probe_keys = set(probe_json.keys())
            if not base_keys or not probe_keys:
                return False, 0.0
            overlap = len(base_keys & probe_keys) / len(base_keys | probe_keys)
            return overlap >= 0.7, round(overlap, 3)
        if isinstance(base_json, list) and isinstance(probe_json, list):
            ratio = min(len(base_json), len(probe_json)) / max(len(base_json), len(probe_json))
            return ratio >= 0.5, round(ratio, 3)
        return False, 0.0

    if baseline is None:
        return len(probe_text) >= 20, 0.8
    base_text = (baseline.text or "").strip()
    if not base_text:
        return False, 0.0
    ratio = SequenceMatcher(None, base_text[:4000], probe_text[:4000]).ratio()
    return ratio >= 0.75, round(ratio, 3)


class UnauthAccessAdapter:
    """Bounded, read-only (GET/HEAD) missing-auth verifier for Module 3."""

    def __init__(
        self,
        *,
        authorized_scope: Sequence[str] | None = None,
        policy: ExecutionPolicy | None = None,
        materializer: RequestMaterializerProtocol | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._scope = list(authorized_scope) if authorized_scope is not None else None
        self._policy = policy
        self._materializer = materializer or InMemoryRequestMaterializer()
        self._transport = transport

    @property
    def materializer(self) -> RequestMaterializerProtocol:
        return self._materializer

    async def execute(self, request: UnauthAccessCapabilityInput) -> UnauthAccessCapabilityOutput:
        method = request.method.upper().strip()
        if method not in _ALLOWED_METHODS:
            return UnauthAccessCapabilityOutput(
                execution_status=CapabilityExecutionStatus.FAILED,
                detection_status=DetectionStatus.INCONCLUSIVE,
                error_code="E_UNSUPPORTED_INPUT",
            )
        policy_err = check_scope_and_policy(
            request.target_url,
            method=method,
            authorized_scope=self._scope,
            policy=self._policy,
            tool_ids=("unauth_access_check",),
            capability_type=CapabilityType.HTTP_REQUEST,
        )
        if policy_err is not None:
            return UnauthAccessCapabilityOutput(
                execution_status=CapabilityExecutionStatus.FAILED,
                detection_status=DetectionStatus.INCONCLUSIVE,
                error_code=policy_err,
            )
        if request.risk_profile != RiskProfile.LOW:
            return UnauthAccessCapabilityOutput(
                execution_status=CapabilityExecutionStatus.FAILED,
                detection_status=DetectionStatus.INCONCLUSIVE,
                error_code="E_INVALID_ARGUMENT",
            )

        effective_timeout = effective_http_timeout_seconds(request.timeout_seconds, self._policy)
        max_capture_bytes = effective_max_capture_bytes(self._policy)

        client_kwargs: dict[str, Any] = {
            "timeout": effective_timeout,
            "follow_redirects": False,
        }
        if self._transport is not None:
            client_kwargs["transport"] = self._transport

        requests_sent = 0
        last_status: int | None = None
        last_excerpt = ""
        artifact_refs: list[str] = []

        def _record(
            req_headers: dict[str, str],
            resp: httpx.Response,
            truncated: bool,
            stage: str,
        ) -> None:
            ref = record_http_exchange_artifact(
                self._materializer,
                prefix="unauth-exchange",
                method=method,
                url=request.target_url,
                request_headers=req_headers,
                response=resp,
                truncated=truncated,
                metadata={"stage": stage},
            )
            if ref not in artifact_refs:
                artifact_refs.append(ref)

        try:
            async with httpx.AsyncClient(**client_kwargs) as client:
                baseline: httpx.Response | None = None
                if request.compare_with_authenticated_baseline:
                    if not request.auth_ref:
                        return UnauthAccessCapabilityOutput(
                            execution_status=CapabilityExecutionStatus.COMPLETED,
                            detection_status=DetectionStatus.INCONCLUSIVE,
                            requests_sent=0,
                        )
                    mat_req = self._materializer.resolve_request(auth_ref=request.auth_ref)
                    if not mat_req.headers and not mat_req.cookies:
                        return UnauthAccessCapabilityOutput(
                            execution_status=CapabilityExecutionStatus.COMPLETED,
                            detection_status=DetectionStatus.INCONCLUSIVE,
                            requests_sent=0,
                        )
                    try:
                        auth_headers = merge_materialized_headers(mat_req)
                    except ToolError as exc:
                        return UnauthAccessCapabilityOutput(
                            execution_status=CapabilityExecutionStatus.FAILED,
                            detection_status=DetectionStatus.INCONCLUSIVE,
                            error_code=exc.code,
                        )
                    baseline, base_trunc = await stream_bounded_http_request(
                        client,
                        method,
                        request.target_url,
                        max_bytes=max_capture_bytes,
                        headers=auth_headers,
                    )
                    requests_sent += 1
                    last_status = baseline.status_code
                    last_excerpt = redact_text(baseline.text or "", max_chars=240)
                    _record(auth_headers, baseline, base_trunc, "auth-baseline")
                    if baseline.status_code != 200:
                        return UnauthAccessCapabilityOutput(
                            execution_status=CapabilityExecutionStatus.COMPLETED,
                            detection_status=DetectionStatus.INCONCLUSIVE,
                            requests_sent=requests_sent,
                            artifact_refs=artifact_refs,
                            last_http_status=last_status,
                            last_response_excerpt=last_excerpt,
                        )

                probes_sent = 0
                for mode in request.check_modes:
                    if requests_sent >= request.max_requests:
                        break
                    client.cookies.clear()
                    probe_headers: dict[str, str] = {}
                    if mode == UnauthAccessMode.INVALID_BEARER_TOKEN:
                        probe_headers["Authorization"] = "Bearer invalid-websec-probe-token-0000"
                    probe, probe_trunc = await stream_bounded_http_request(
                        client,
                        method,
                        request.target_url,
                        max_bytes=max_capture_bytes,
                        headers=probe_headers,
                    )
                    requests_sent += 1
                    probes_sent += 1
                    last_status = probe.status_code
                    last_excerpt = redact_text(probe.text or "", max_chars=240)
                    _record(probe_headers, probe, probe_trunc, f"probe-{mode.value}")

                    if probe.status_code == 429:
                        return UnauthAccessCapabilityOutput(
                            execution_status=CapabilityExecutionStatus.FAILED,
                            detection_status=DetectionStatus.INCONCLUSIVE,
                            requests_sent=requests_sent,
                            artifact_refs=artifact_refs,
                            last_http_status=last_status,
                            last_response_excerpt=last_excerpt,
                            error_code="E_RATE_LIMITED",
                        )

                    matched, score = _compare_responses(baseline, probe)
                    if matched:
                        proof = UnauthAccessProof(
                            check_mode=mode,
                            http_status=probe.status_code,
                            similarity_score=score,
                            evidence_excerpt=redact_text(probe.text or "", max_chars=480),
                            verified=False,
                        )
                        raw_output = UnauthAccessCapabilityOutput(
                            execution_status=CapabilityExecutionStatus.COMPLETED,
                            detection_status=DetectionStatus.INCONCLUSIVE,
                            requests_sent=requests_sent,
                            proofs=[proof],
                            artifact_refs=artifact_refs,
                            last_http_status=last_status,
                            last_response_excerpt=last_excerpt,
                        )
                        return verify_unauth_access_proofs(
                            raw_output,
                            candidate_proofs=[proof],
                            artifact_refs=artifact_refs,
                        )
        except httpx.TimeoutException:
            return UnauthAccessCapabilityOutput(
                execution_status=CapabilityExecutionStatus.TIMEOUT,
                detection_status=DetectionStatus.INCONCLUSIVE,
                requests_sent=requests_sent,
                artifact_refs=artifact_refs,
                last_http_status=last_status,
                last_response_excerpt=last_excerpt,
                error_code="E_TIMEOUT",
            )
        except httpx.HTTPError:
            return UnauthAccessCapabilityOutput(
                execution_status=CapabilityExecutionStatus.FAILED,
                detection_status=DetectionStatus.INCONCLUSIVE,
                requests_sent=requests_sent,
                artifact_refs=artifact_refs,
                last_http_status=last_status,
                last_response_excerpt=last_excerpt,
                error_code="E_TOOL_FAILED",
            )

        return verify_unauth_access_proofs(
            UnauthAccessCapabilityOutput(
                execution_status=CapabilityExecutionStatus.COMPLETED,
                detection_status=(
                    DetectionStatus.NOT_DETECTED
                    if probes_sent > 0
                    else DetectionStatus.INCONCLUSIVE
                ),
                requests_sent=requests_sent,
                artifact_refs=artifact_refs,
                last_http_status=last_status,
                last_response_excerpt=last_excerpt,
            ),
            candidate_proofs=[],
            artifact_refs=artifact_refs,
        )


__all__ = ["UnauthAccessAdapter"]
