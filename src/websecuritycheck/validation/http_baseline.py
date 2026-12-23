"""Module 3 baseline HTTP_REQUEST adapter wrapping Layer 6 ``probes.probe_http``."""

from __future__ import annotations

import asyncio
import inspect
import time
from collections.abc import Awaitable, Callable, Sequence
from typing import Any
from urllib.parse import urlsplit

import httpx

from mcp_servers.websec_tools import probes as l6_probes
from mcp_servers.websec_tools.errors import ToolError
from websecuritycheck.domain.enums import CapabilityType
from websecuritycheck.domain.models import ExecutionPolicy

from ._policy import (
    check_scope_and_policy,
    effective_http_timeout_seconds,
    effective_max_capture_bytes,
    execution_status_for_tool_error,
    merge_materialized_headers,
    record_artifact_manifests,
)
from .models import (
    CapabilityExecutionStatus,
    HttpRequestCapabilityInput,
    HttpRequestCapabilityOutput,
)
from .resolvers import (
    InMemoryRequestMaterializer,
    MaterializedRequest,
    RequestMaterializerProtocol,
)

ProbeCallable = Callable[..., Awaitable[dict[str, Any]]]

_WAF_SIGNATURES = (
    "access denied",
    "attention required! | cloudflare",
    "cloudflare ray id",
    "blocked by waf",
    "request blocked",
    "web application firewall",
    "mod_security",
)
_AUTH_SIGNATURES = (
    "unauthorized",
    "authentication required",
    "session expired",
    "please log in",
    "invalid token",
)


def _is_waf_blocked(status: int, headers: dict[str, str], body_text: str | None) -> bool:
    if any(key.startswith("cf-mitigated") or "waf" in key for key in headers):
        return True
    if status in {403, 406, 503} and body_text:
        lowered = body_text.casefold()
        return any(sig in lowered for sig in _WAF_SIGNATURES)
    return False


_AUTH_TERMINAL_SEGMENTS = frozenset(
    {
        "login",
        "signin",
        "sign-in",
        "sign_in",
        "log-in",
        "log_in",
        "authenticate",
    }
)
_AUTH_TOKEN_PARENTS = frozenset({"auth", "oauth", "oauth2", "oidc", "jwt"})


def _is_auth_endpoint_path(target_url: str | None) -> bool:
    if not target_url:
        return False
    path = urlsplit(target_url).path.strip("/")
    if not path:
        return False
    segments = [seg.casefold() for seg in path.split("/") if seg]
    last = segments[-1]
    for ext in (".php", ".aspx", ".jsp", ".html", ".htm"):
        if last.endswith(ext):
            last = last[: -len(ext)]
            break
    if last in _AUTH_TERMINAL_SEGMENTS:
        return True
    return last == "token" and len(segments) >= 2 and segments[-2] in _AUTH_TOKEN_PARENTS


def _is_auth_failure(
    status: int,
    redirects: list[dict[str, Any]],
    body_text: str | None,
    *,
    target_url: str | None = None,
) -> bool:
    if status == 401:
        return not _is_auth_endpoint_path(target_url)
    for hop in redirects:
        dest = str(hop.get("to") or "").casefold()
        if "/login" in dest or "/signin" in dest:
            return True
    if status == 403 and body_text:
        lowered = body_text.casefold()
        return any(sig in lowered for sig in _AUTH_SIGNATURES)
    return False


def _samples_are_stable(samples: list[dict[str, Any]], latencies_ms: list[float]) -> bool:
    if len(samples) < 2:
        return False
    statuses = {int(sample["status"]) for sample in samples}
    if len(statuses) != 1:
        return False

    sizes = [int(sample.get("response_body_size", 0)) for sample in samples]
    max_size = max(sizes)
    min_size = min(sizes)
    if max_size > 0 and (max_size - min_size) > max(256, int(max_size * 0.25)):
        return False

    if latencies_ms:
        min_lat = max(latencies_ms[0], 1.0)
        if max(latencies_ms) > max(min_lat * 5.0, 2000.0):
            return False
    return True


class HttpBaselineAdapter:
    """Adapter implementing ``ValidationCapability``/``HTTP_REQUEST`` baseline checks."""

    def __init__(
        self,
        *,
        authorized_scope: Sequence[str] | None = None,
        policy: ExecutionPolicy | None = None,
        materializer: RequestMaterializerProtocol | None = None,
        probe_fn: ProbeCallable | None = None,
    ) -> None:
        self._scope = list(authorized_scope) if authorized_scope is not None else None
        self._policy = policy
        self._materializer = materializer or InMemoryRequestMaterializer()
        self._probe_fn = probe_fn or l6_probes.probe_http

    @property
    def materializer(self) -> RequestMaterializerProtocol:
        return self._materializer

    async def execute(self, request: HttpRequestCapabilityInput) -> HttpRequestCapabilityOutput:
        """Send 1..3 benign baseline requests and evaluate target stability."""

        policy_err = check_scope_and_policy(
            request.target_url,
            method=request.method,
            authorized_scope=self._scope,
            policy=self._policy,
            capability_type=CapabilityType.HTTP_REQUEST,
        )
        if policy_err is not None:
            return HttpRequestCapabilityOutput(
                execution_status=CapabilityExecutionStatus.FAILED,
                http_status=None,
                reachable=False,
                auth_failure_detected=None,
                rate_limited=None,
                waf_or_filter_detected=None,
                target_stable=None,
                baseline_ready=False,
                artifact_refs=[],
                error_code=policy_err,
            )

        materialized = self._materializer.resolve_request(
            request_artifact_ref=request.request_artifact_ref,
            headers_ref=request.headers_ref,
            body_ref=request.body_ref,
            auth_ref=request.auth_ref,
        )
        headers = dict(materialized.headers)
        req_body = materialized.body
        if materialized.raw_request:
            line_sep = "\r\n"
            head_block, sep, raw_body = materialized.raw_request.partition("\r\n\r\n")
            if not sep:
                line_sep = "\n"
                head_block, sep, raw_body = materialized.raw_request.partition("\n\n")
            if sep:
                if req_body is None:
                    req_body = raw_body or None
                raw_lines = head_block.split(line_sep)
                if any(ch in raw_lines[0] for ch in ("\r", "\n", "\x00")):
                    return HttpRequestCapabilityOutput(
                        execution_status=CapabilityExecutionStatus.FAILED,
                        http_status=None,
                        reachable=False,
                        auth_failure_detected=None,
                        rate_limited=None,
                        waf_or_filter_detected=None,
                        target_stable=None,
                        baseline_ready=False,
                        artifact_refs=[],
                        error_code="E_INVALID_ARGUMENT",
                    )
                for raw_line in raw_lines[1:]:
                    if raw_line == "":
                        continue
                    if ":" not in raw_line or any(ch in raw_line for ch in ("\r", "\n", "\x00")):
                        return HttpRequestCapabilityOutput(
                            execution_status=CapabilityExecutionStatus.FAILED,
                            http_status=None,
                            reachable=False,
                            auth_failure_detected=None,
                            rate_limited=None,
                            waf_or_filter_detected=None,
                            target_stable=None,
                            baseline_ready=False,
                            artifact_refs=[],
                            error_code="E_INVALID_ARGUMENT",
                        )
                    h_name, h_val = raw_line.split(":", 1)
                    h_name = h_name.strip()
                    if not h_name or any(
                        ch.isspace() or ch == ":" or ord(ch) < 32 or ord(ch) == 127
                        for ch in h_name
                    ):
                        return HttpRequestCapabilityOutput(
                            execution_status=CapabilityExecutionStatus.FAILED,
                            http_status=None,
                            reachable=False,
                            auth_failure_detected=None,
                            rate_limited=None,
                            waf_or_filter_detected=None,
                            target_stable=None,
                            baseline_ready=False,
                            artifact_refs=[],
                            error_code="E_INVALID_ARGUMENT",
                        )
                    if h_name.casefold() != "host" and not any(
                        k.casefold() == h_name.casefold() for k in headers
                    ):
                        headers[h_name] = h_val.strip()

        try:
            headers = merge_materialized_headers(
                MaterializedRequest(headers=headers, cookies=materialized.cookies)
            )
        except ToolError as exc:
            return HttpRequestCapabilityOutput(
                execution_status=execution_status_for_tool_error(exc),
                http_status=None,
                reachable=False,
                auth_failure_detected=None,
                rate_limited=None,
                waf_or_filter_detected=None,
                target_stable=None,
                baseline_ready=False,
                artifact_refs=[],
                error_code=exc.code,
            )

        effective_timeout = effective_http_timeout_seconds(request.timeout_seconds, self._policy)
        max_capture_bytes = effective_max_capture_bytes(self._policy)
        probe_sig = inspect.signature(self._probe_fn)
        accepts_timeout_kw = "timeout_seconds" in probe_sig.parameters or any(
            param.kind == inspect.Parameter.VAR_KEYWORD
            for param in probe_sig.parameters.values()
        )
        accepts_max_bytes_kw = "max_bytes" in probe_sig.parameters or any(
            param.kind == inspect.Parameter.VAR_KEYWORD
            for param in probe_sig.parameters.values()
        )
        uses_default_probe = self._probe_fn is l6_probes.probe_http

        samples: list[dict[str, Any]] = []
        latencies_ms: list[float] = []
        artifact_refs: list[str] = []

        for _ in range(request.sample_count):
            start = time.monotonic()
            try:
                call_kwargs: dict[str, Any] = {
                    "method": request.method,
                    "headers": headers or None,
                    "body": req_body,
                }
                if accepts_timeout_kw:
                    call_kwargs["timeout_seconds"] = effective_timeout
                if self._policy is not None and accepts_max_bytes_kw:
                    call_kwargs["max_bytes"] = max_capture_bytes
                if uses_default_probe:
                    async with httpx.AsyncClient(
                        follow_redirects=False,
                        timeout=effective_timeout,
                    ) as client:
                        envelope_res = await asyncio.wait_for(
                            self._probe_fn(request.target_url, client=client, **call_kwargs),
                            timeout=effective_timeout,
                        )
                else:
                    envelope_res = await asyncio.wait_for(
                        self._probe_fn(request.target_url, **call_kwargs),
                        timeout=effective_timeout,
                    )
            except TimeoutError:
                return HttpRequestCapabilityOutput(
                    execution_status=CapabilityExecutionStatus.TIMEOUT,
                    http_status=None,
                    reachable=False,
                    auth_failure_detected=None,
                    rate_limited=None,
                    waf_or_filter_detected=None,
                    target_stable=None,
                    baseline_ready=False,
                    artifact_refs=artifact_refs,
                    error_code="E_TIMEOUT",
                )
            except ToolError as exc:
                return HttpRequestCapabilityOutput(
                    execution_status=execution_status_for_tool_error(exc),
                    http_status=None,
                    reachable=False,
                    auth_failure_detected=None,
                    rate_limited=None,
                    waf_or_filter_detected=None,
                    target_stable=None,
                    baseline_ready=False,
                    artifact_refs=artifact_refs,
                    error_code=exc.code,
                )
            latencies_ms.append((time.monotonic() - start) * 1000.0)
            data = dict(envelope_res.get("data") or {})
            body_text = data.get("response_body_text")
            if isinstance(body_text, str) and self._policy is not None:
                encoded = body_text.encode("utf-8", errors="replace")
                if len(encoded) > max_capture_bytes:
                    data["response_body_text"] = encoded[:max_capture_bytes].decode(
                        "utf-8", errors="ignore"
                    )
                    data["body_truncated"] = True
            samples.append(data)
            artifact_refs = record_artifact_manifests(
                self._materializer,
                data.get("artifact_manifests"),
                existing_refs=artifact_refs,
            )

        last = samples[-1]
        http_status = int(last["status"])
        auth_failed = any(
            _is_auth_failure(
                int(s["status"]),
                s.get("redirects") or [],
                s.get("response_body_text"),
                target_url=request.target_url,
            )
            for s in samples
        )
        rate_limited = any(
            int(s["status"]) == 429 or "retry-after" in (s.get("response_headers") or {})
            for s in samples
        )
        waf_detected = any(
            _is_waf_blocked(
                int(s["status"]), s.get("response_headers") or {}, s.get("response_body_text")
            )
            for s in samples
        )

        # Three-valued logic: null if sample_count < 2 per docs/CAPABILITY_CONTRACTS.md
        target_stable: bool | None = (
            None if request.sample_count < 2 else _samples_are_stable(samples, latencies_ms)
        )
        baseline_ready = (
            target_stable is True
            and not auth_failed
            and not rate_limited
            and not waf_detected
        )

        return HttpRequestCapabilityOutput(
            execution_status=CapabilityExecutionStatus.COMPLETED,
            http_status=http_status,
            reachable=True,
            auth_failure_detected=auth_failed,
            rate_limited=rate_limited,
            waf_or_filter_detected=waf_detected,
            target_stable=target_stable,
            baseline_ready=baseline_ready,
            artifact_refs=artifact_refs,
            error_code=None,
        )
