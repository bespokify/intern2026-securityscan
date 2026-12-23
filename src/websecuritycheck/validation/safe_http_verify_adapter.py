"""Module 3 SAFE_HTTP_VERIFY adapter for location-aware non-destructive verification."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from typing import Any
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

import httpx

from mcp_servers.websec_tools.errors import ToolError
from websecuritycheck.domain.enums import CapabilityType, InputLocation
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
    SafeHttpProof,
    SafeHttpVerifyCapabilityInput,
    SafeHttpVerifyCapabilityOutput,
    SafeHttpVerifyMode,
)
from .resolvers import (
    InMemoryRequestMaterializer,
    RequestMaterializerProtocol,
)
from .verifier import verify_safe_http_proofs

SUPPORTED_SAFE_HTTP_LOCATIONS = frozenset(
    {
        InputLocation.QUERY,
        InputLocation.FORM,
        InputLocation.JSON_BODY,
        InputLocation.HEADER,
        InputLocation.PATH,
    }
)

_SENSITIVE_OR_TRANSPORT_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "host",
        "content-length",
        "transfer-encoding",
        "connection",
        "x-csrf-token",
        "x-xsrf-token",
        "x-api-key",
        "x-auth-token",
        "x-access-token",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-original-url",
        "x-rewrite-url",
    }
)


def _inject_location(
    *,
    target_url: str,
    location: InputLocation,
    parameter_name: str,
    value: str,
    base_headers: Mapping[str, str],
) -> tuple[str, dict[str, str], dict[str, str] | None, Any]:
    headers = dict(base_headers)
    form_data: dict[str, str] | None = None
    json_body: Any = None
    url = target_url

    if location == InputLocation.QUERY:
        parts = urlsplit(target_url)
        if value.startswith("[") and "=" in value:
            op_suffix, op_val = value.split("=", 1)
            extra = urlencode([(f"{parameter_name}{op_suffix}", op_val)])
            query_pairs = [
                (k, v)
                for k, v in parse_qsl(parts.query, keep_blank_values=True)
                if k != parameter_name
            ]
            base_q = urlencode(query_pairs)
            new_q = f"{base_q}&{extra}" if base_q else extra
        else:
            pairs = parse_qsl(parts.query, keep_blank_values=True)
            replaced = False
            out_pairs: list[tuple[str, str]] = []
            for k, v in pairs:
                if k == parameter_name:
                    out_pairs.append((k, value))
                    replaced = True
                else:
                    out_pairs.append((k, v))
            if not replaced:
                out_pairs.append((parameter_name, value))
            new_q = urlencode(out_pairs)
        url = urlunsplit((parts.scheme, parts.netloc, parts.path, new_q, parts.fragment))
    elif location == InputLocation.FORM:
        form_data = {parameter_name: value}
        csrf_val: str | None = None
        for hk, hv in headers.items():
            if hk.casefold() == "cookie":
                for part in hv.split(";"):
                    cname, sep, cval = part.strip().partition("=")
                    if sep and cname.strip() == "csrftoken" and cval.strip():
                        csrf_val = cval.strip()
                        break
                if csrf_val:
                    break
        if csrf_val:
            if not any(k.casefold() == "x-csrftoken" for k in headers):
                headers["X-CSRFToken"] = csrf_val
            if parameter_name != "csrfmiddlewaretoken":
                form_data["csrfmiddlewaretoken"] = csrf_val
    elif location == InputLocation.JSON_BODY:
        if value.startswith("{") and value.endswith("}"):
            try:
                json_body = {parameter_name: json.loads(value)}
            except json.JSONDecodeError:
                json_body = {parameter_name: value}
        else:
            json_body = {parameter_name: value}
    elif location == InputLocation.HEADER:
        headers[parameter_name] = value
    elif location == InputLocation.PATH:
        placeholder = f"{{{parameter_name}}}"
        encoded = quote(value, safe="")
        if placeholder in url:
            url = url.replace(placeholder, encoded)
        else:
            parts = urlsplit(url)
            url = urlunsplit(
                (parts.scheme, parts.netloc, f"{parts.path.rstrip('/')}/{encoded}", parts.query, "")
            )

    return url, headers, form_data, json_body


_SAFE_CMD_CANARY_RE = re.compile(
    r"\A[A-Za-z0-9._-]{0,32}[ \t]*"
    r"(?:"
    r"(?:;|\|\||&&|\|)[ \t]*echo[ \t]+\$\(\([ \t]*\d{1,6}[ \t]*[*+-][ \t]*\d{1,6}[ \t]*\)\)"
    r"|\$\([ \t]*echo[ \t]+\$\(\([ \t]*\d{1,6}[ \t]*[*+-][ \t]*\d{1,6}[ \t]*\)\)[ \t]*\)"
    r")[ \t]*\Z"
)


def _is_safe_cmd_canary_payload(payload: str) -> bool:
    return bool(_SAFE_CMD_CANARY_RE.match(payload))


def _count_json_items(payload: Any) -> int:
    if isinstance(payload, list):
        return len(payload)
    if isinstance(payload, dict):
        return sum(len(v) for v in payload.values() if isinstance(v, list))
    return 0


def _extract_crlf_header_names(payload: str) -> frozenset[str]:
    names: set[str] = set()
    lines = payload.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    for line in lines[1:]:
        hdr_name, sep, _ = line.partition(":")
        cleaned = hdr_name.strip().casefold()
        if sep and cleaned:
            names.add(cleaned)
    return frozenset(names)


def _is_login_redirect(resp: httpx.Response) -> bool:
    if resp.status_code not in {301, 302, 303, 307, 308}:
        return False
    location = str(resp.headers.get("location") or "").casefold()
    return "/login" in location or "/signin" in location


class SafeHttpVerifyAdapter:
    """SDK adapter executing ``SAFE_HTTP_VERIFY`` with location-aware HTTP probes."""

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

    def _check_preconditions(self, request: SafeHttpVerifyCapabilityInput) -> str | None:
        policy_err = check_scope_and_policy(
            request.target_url,
            method=request.method,
            authorized_scope=self._scope,
            policy=self._policy,
            tool_ids=("safe_http_verify",),
            capability_type=CapabilityType.HTTP_REQUEST,
        )
        if policy_err is not None:
            return policy_err
        if request.risk_profile != RiskProfile.LOW:
            return "E_INVALID_ARGUMENT"
        if request.parameter_location not in SUPPORTED_SAFE_HTTP_LOCATIONS:
            return "E_UNSUPPORTED_INPUT"
        if (
            request.parameter_location == InputLocation.HEADER
            and request.parameter_name.casefold().strip() in _SENSITIVE_OR_TRANSPORT_HEADERS
        ):
            return "E_UNSUPPORTED_INPUT"
        if request.verify_mode == SafeHttpVerifyMode.CMD_ECHO_CANARY and any(
            not _is_safe_cmd_canary_payload(p) for p in request.payload_candidates
        ):
            return "E_INVALID_ARGUMENT"
        return None

    async def _send(
        self,
        client: httpx.AsyncClient,
        *,
        request: SafeHttpVerifyCapabilityInput,
        value: str,
        base_headers: Mapping[str, str],
        max_capture_bytes: int,
    ) -> tuple[httpx.Response, bool, dict[str, str], str]:
        url, headers, form_data, json_body = _inject_location(
            target_url=request.target_url,
            location=request.parameter_location,
            parameter_name=request.parameter_name,
            value=value,
            base_headers=base_headers,
        )
        response, truncated = await stream_bounded_http_request(
            client,
            request.method,
            url,
            max_bytes=max_capture_bytes,
            headers=headers,
            data=form_data,
            json_body=json_body,
        )
        return response, truncated, headers, url

    def _evaluate_proof(
        self,
        *,
        mode: SafeHttpVerifyMode,
        payload: str,
        expected_marker: str | None,
        baseline: httpx.Response,
        probe: httpx.Response,
    ) -> SafeHttpProof | None:
        if mode == SafeHttpVerifyMode.CRLF_HEADER_INJECTION:
            base_header_keys = {k.casefold() for k in baseline.headers}
            injected_names = _extract_crlf_header_names(payload)
            if not expected_marker and not injected_names:
                return None
            for hk, hv in probe.headers.items():
                low = hk.casefold()
                if low in base_header_keys:
                    continue
                if expected_marker:
                    marker_matched = expected_marker in hv or expected_marker in hk
                else:
                    marker_matched = low in injected_names
                if marker_matched:
                    return SafeHttpProof(
                        verify_mode=mode,
                        matched_payload=redact_text(payload, max_chars=240),
                        evidence_excerpt=redact_text(f"{hk}: {hv}", max_chars=480),
                        verified=False,
                    )
            return None

        if mode in {
            SafeHttpVerifyMode.SSTI_ARITHMETIC,
            SafeHttpVerifyMode.CODE_EVAL_ARITHMETIC,
            SafeHttpVerifyMode.CMD_ECHO_CANARY,
        }:
            marker = (expected_marker or "").strip()
            if not marker:
                return None
            if (
                mode == SafeHttpVerifyMode.CMD_ECHO_CANARY
                and marker.casefold() in payload.casefold()
            ):
                return None
            max_status = 400 if mode == SafeHttpVerifyMode.CMD_ECHO_CANARY else 500
            probe_body = probe.text or ""
            base_body = baseline.text or ""
            if marker.isdigit():
                pat = re.compile(rf"(?<!\d){re.escape(marker)}(?!\d)")
                marker_in_probe = bool(pat.search(probe_body))
                marker_in_base = bool(pat.search(base_body))
            else:
                marker_in_probe = marker in probe_body
                marker_in_base = marker in base_body
            if (
                probe.status_code < max_status
                and marker_in_probe
                and not marker_in_base
                and payload not in probe_body
            ):
                return SafeHttpProof(
                    verify_mode=mode,
                    matched_payload=redact_text(payload, max_chars=240),
                    evidence_excerpt=redact_text(probe_body, max_chars=480),
                    verified=False,
                )
            return None

        if mode == SafeHttpVerifyMode.NOSQL_OPERATOR_DIFF:
            if baseline.status_code >= 400 or probe.status_code >= 400:
                return None
            try:
                base_json = baseline.json()
                probe_json = probe.json()
                base_count = _count_json_items(base_json)
                probe_count = _count_json_items(probe_json)
                if probe_count > base_count and probe_count >= 2:
                    return SafeHttpProof(
                        verify_mode=mode,
                        matched_payload=redact_text(payload, max_chars=240),
                        evidence_excerpt=redact_text(probe.text, max_chars=480),
                        verified=False,
                    )
            except Exception:
                return None
        return None

    async def execute(
        self,
        request: SafeHttpVerifyCapabilityInput,
    ) -> SafeHttpVerifyCapabilityOutput:
        """Execute bounded, location-aware single-step HTTP verification."""
        pre_err = self._check_preconditions(request)
        if pre_err is not None:
            return SafeHttpVerifyCapabilityOutput(
                execution_status=CapabilityExecutionStatus.FAILED,
                detection_status=DetectionStatus.INCONCLUSIVE,
                verify_mode=request.verify_mode,
                error_code=pre_err,
            )

        base_headers: dict[str, str] = {}
        if request.auth_ref:
            mat_req = self._materializer.resolve_request(auth_ref=request.auth_ref)
            try:
                base_headers = merge_materialized_headers(mat_req)
            except ToolError as exc:
                return SafeHttpVerifyCapabilityOutput(
                    execution_status=CapabilityExecutionStatus.FAILED,
                    detection_status=DetectionStatus.INCONCLUSIVE,
                    verify_mode=request.verify_mode,
                    error_code=exc.code,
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
            url: str,
            req_headers: Mapping[str, str],
            resp: httpx.Response,
            truncated: bool,
            stage: str,
        ) -> None:
            ref = record_http_exchange_artifact(
                self._materializer,
                prefix="safe-http-exchange",
                method=request.method,
                url=url,
                request_headers=req_headers,
                response=resp,
                truncated=truncated,
                metadata={
                    "verify_mode": request.verify_mode.value,
                    "stage": stage,
                },
            )
            if ref not in artifact_refs:
                artifact_refs.append(ref)

        try:
            async with httpx.AsyncClient(**client_kwargs) as client:
                baseline, base_trunc, base_req_hdrs, base_url = await self._send(
                    client,
                    request=request,
                    value="wsc_baseline_1",
                    base_headers=base_headers,
                    max_capture_bytes=max_capture_bytes,
                )
                requests_sent += 1
                last_status = baseline.status_code
                last_excerpt = redact_text(baseline.text or "", max_chars=240)
                _record(base_url, base_req_hdrs, baseline, base_trunc, "baseline")

                if baseline.status_code in {401, 403} or _is_login_redirect(baseline):
                    return SafeHttpVerifyCapabilityOutput(
                        execution_status=CapabilityExecutionStatus.FAILED,
                        detection_status=DetectionStatus.INCONCLUSIVE,
                        verify_mode=request.verify_mode,
                        requests_sent=requests_sent,
                        artifact_refs=artifact_refs,
                        last_http_status=last_status,
                        last_response_excerpt=last_excerpt,
                        error_code="E_AUTH_EXPIRED",
                    )
                if baseline.status_code == 429:
                    return SafeHttpVerifyCapabilityOutput(
                        execution_status=CapabilityExecutionStatus.FAILED,
                        detection_status=DetectionStatus.INCONCLUSIVE,
                        verify_mode=request.verify_mode,
                        requests_sent=requests_sent,
                        artifact_refs=artifact_refs,
                        last_http_status=last_status,
                        last_response_excerpt=last_excerpt,
                        error_code="E_RATE_LIMITED",
                    )

                probes_sent = 0
                for payload in request.payload_candidates:
                    if requests_sent >= request.max_requests:
                        break
                    probe, probe_trunc, probe_req_hdrs, probe_url = await self._send(
                        client,
                        request=request,
                        value=payload,
                        base_headers=base_headers,
                        max_capture_bytes=max_capture_bytes,
                    )
                    requests_sent += 1
                    probes_sent += 1
                    last_status = probe.status_code
                    last_excerpt = redact_text(probe.text or "", max_chars=240)
                    _record(probe_url, probe_req_hdrs, probe, probe_trunc, f"probe-{probes_sent}")

                    if probe.status_code in {401, 403} or _is_login_redirect(probe):
                        return SafeHttpVerifyCapabilityOutput(
                            execution_status=CapabilityExecutionStatus.FAILED,
                            detection_status=DetectionStatus.INCONCLUSIVE,
                            verify_mode=request.verify_mode,
                            requests_sent=requests_sent,
                            artifact_refs=artifact_refs,
                            last_http_status=last_status,
                            last_response_excerpt=last_excerpt,
                            error_code="E_AUTH_EXPIRED",
                        )
                    if probe.status_code == 429:
                        return SafeHttpVerifyCapabilityOutput(
                            execution_status=CapabilityExecutionStatus.FAILED,
                            detection_status=DetectionStatus.INCONCLUSIVE,
                            verify_mode=request.verify_mode,
                            requests_sent=requests_sent,
                            artifact_refs=artifact_refs,
                            last_http_status=last_status,
                            last_response_excerpt=last_excerpt,
                            error_code="E_RATE_LIMITED",
                        )

                    proof = self._evaluate_proof(
                        mode=request.verify_mode,
                        payload=payload,
                        expected_marker=request.expected_marker,
                        baseline=baseline,
                        probe=probe,
                    )
                    if proof is not None:
                        raw_output = SafeHttpVerifyCapabilityOutput(
                            execution_status=CapabilityExecutionStatus.COMPLETED,
                            detection_status=DetectionStatus.INCONCLUSIVE,
                            verify_mode=request.verify_mode,
                            requests_sent=requests_sent,
                            proofs=[proof],
                            artifact_refs=artifact_refs,
                            last_http_status=last_status,
                            last_response_excerpt=last_excerpt,
                        )
                        return verify_safe_http_proofs(
                            raw_output,
                            candidate_proofs=[proof],
                            artifact_refs=artifact_refs,
                        )
        except httpx.TimeoutException:
            return SafeHttpVerifyCapabilityOutput(
                execution_status=CapabilityExecutionStatus.TIMEOUT,
                detection_status=DetectionStatus.INCONCLUSIVE,
                verify_mode=request.verify_mode,
                requests_sent=requests_sent,
                artifact_refs=artifact_refs,
                last_http_status=last_status,
                last_response_excerpt=last_excerpt,
                error_code="E_TIMEOUT",
            )
        except httpx.HTTPError:
            return SafeHttpVerifyCapabilityOutput(
                execution_status=CapabilityExecutionStatus.FAILED,
                detection_status=DetectionStatus.INCONCLUSIVE,
                verify_mode=request.verify_mode,
                requests_sent=requests_sent,
                artifact_refs=artifact_refs,
                last_http_status=last_status,
                last_response_excerpt=last_excerpt,
                error_code="E_TOOL_FAILED",
            )

        final_status = (
            DetectionStatus.NOT_DETECTED if probes_sent > 0 else DetectionStatus.INCONCLUSIVE
        )
        return verify_safe_http_proofs(
            SafeHttpVerifyCapabilityOutput(
                execution_status=CapabilityExecutionStatus.COMPLETED,
                detection_status=final_status,
                verify_mode=request.verify_mode,
                requests_sent=requests_sent,
                artifact_refs=artifact_refs,
                last_http_status=last_status,
                last_response_excerpt=last_excerpt,
            ),
            candidate_proofs=[],
            artifact_refs=artifact_refs,
        )


__all__ = ["SUPPORTED_SAFE_HTTP_LOCATIONS", "SafeHttpVerifyAdapter"]
