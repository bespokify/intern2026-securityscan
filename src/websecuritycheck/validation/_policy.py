"""Shared scope, policy, timeout, HTTP streaming, and artifact helpers for Module 3 adapters."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from typing import Any

import httpx

from mcp_servers.websec_tools._http import read_bounded_stream
from mcp_servers.websec_tools.errors import ToolError
from websecuritycheck.domain.enums import ArtifactType, CapabilityType
from websecuritycheck.domain.models import ExecutionPolicy
from websecuritycheck.policy.redaction import redact_headers, redact_text, redact_url
from websecuritycheck.policy.scope_guard import in_scope

from .models import CapabilityExecutionStatus
from .resolvers import MaterializedRequest, RequestMaterializerProtocol


def check_scope_and_policy(
    target_url: str,
    *,
    method: str | None = None,
    authorized_scope: Sequence[str] | None,
    policy: ExecutionPolicy | None,
    tool_ids: tuple[str, ...] = (),
    capability_type: CapabilityType | None = None,
) -> str | None:
    """Return an error code if scope, HTTP method, capability, or tool policy blocks execution."""

    if authorized_scope is not None:
        decision = in_scope(target_url, list(authorized_scope))
        if not decision.allowed:
            return "E_SCOPE"

    if policy is not None:
        if capability_type is not None:
            if policy.allowed_capabilities and capability_type not in policy.allowed_capabilities:
                return "E_POLICY_BLOCKED"
            if (
                capability_type == CapabilityType.BROWSER_INTERACTION
                and not policy.browser_policy.enabled
            ):
                return "E_POLICY_BLOCKED"
            if capability_type in policy.blocked_capabilities:
                return "E_SCOPE"
        if method is not None:
            allowed_methods = {m.upper() for m in policy.http_policy.allowed_methods}
            if method.upper() not in allowed_methods:
                return "E_INVALID_ARGUMENT"
        if tool_ids:
            if policy.allowed_tool_ids and not any(
                tid in policy.allowed_tool_ids for tid in tool_ids
            ):
                return "E_SCOPE"
            if any(tid in policy.blocked_tool_ids for tid in tool_ids):
                return "E_SCOPE"

    return None


def classify_anomaly_error(data: Mapping[str, Any]) -> str | None:
    """Map Layer 6 anomaly flags into a canonical Module 3 error code."""

    if data.get("auth_failure_detected"):
        return "E_AUTH_EXPIRED"
    if data.get("rate_limited"):
        return "E_RATE_LIMITED"
    if data.get("waf_or_filter_detected"):
        return "E_WAF_BLOCKED"
    if data.get("target_stable") is False:
        return "E_TARGET_UNSTABLE"
    return None


def _validate_header_pair(name: str, value: str) -> tuple[str, str]:
    cleaned_name = name.strip()
    if not cleaned_name or any(
        ch.isspace() or ch == ":" or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned_name
    ):
        raise ToolError("E_INVALID_ARGUMENT", "invalid HTTP header name")
    if any(ch in {"\r", "\n", "\x00"} for ch in value):
        raise ToolError("E_INVALID_ARGUMENT", "invalid HTTP header value")
    return cleaned_name, value


def merge_materialized_headers(
    mat_req: MaterializedRequest,
    *,
    base_headers: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Validate and merge headers and cookies without dropping existing Cookie pairs."""

    merged: dict[str, str] = {}
    cookie_pairs: dict[str, str] = {}

    def _fold_cookie_string(raw_cookie: str) -> None:
        if any(ch in {"\r", "\n", "\x00"} for ch in raw_cookie):
            raise ToolError("E_INVALID_ARGUMENT", "invalid Cookie header value")
        for chunk in raw_cookie.split(";"):
            part = chunk.strip()
            if not part:
                continue
            cname, sep, cval = part.partition("=")
            if not sep or not cname.strip():
                raise ToolError("E_INVALID_ARGUMENT", "invalid Cookie header entry")
            if any(ch in cname for ch in "\r\n\x00=; \t") or any(
                ch in cval for ch in "\r\n\x00;"
            ):
                raise ToolError("E_INVALID_ARGUMENT", "invalid Cookie header entry")
            cookie_pairs[cname.strip()] = cval.strip()

    for source in (base_headers or {}, mat_req.headers):
        for raw_name, raw_val in source.items():
            name, value = _validate_header_pair(str(raw_name), str(raw_val))
            if name.casefold() == "cookie":
                _fold_cookie_string(value)
                continue
            for existing in list(merged):
                if existing.casefold() == name.casefold():
                    del merged[existing]
            merged[name] = value

    for raw_cname, raw_cval in mat_req.cookies.items():
        cname = str(raw_cname).strip()
        cval = str(raw_cval)
        if not cname or any(ch in cname for ch in "\r\n\x00=; \t"):
            raise ToolError("E_INVALID_ARGUMENT", "invalid cookie name")
        if any(ch in cval for ch in "\r\n\x00;"):
            raise ToolError("E_INVALID_ARGUMENT", "invalid cookie value")
        cookie_pairs[cname] = cval

    if cookie_pairs:
        merged["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookie_pairs.items())
    return merged


def effective_timeout_seconds(requested: int | float, policy: ExecutionPolicy | None) -> float:
    """Clamp requested timeout against ExecutionPolicy.max_execution_seconds when present."""

    effective = float(requested)
    if policy is not None:
        effective = min(effective, float(policy.max_execution_seconds))
    return effective


def effective_http_timeout_seconds(
    requested: int | float,
    policy: ExecutionPolicy | None,
) -> float:
    """Clamp requested timeout against both max_execution_seconds and http_policy.timeout."""

    effective = effective_timeout_seconds(requested, policy)
    if policy is not None:
        effective = min(effective, float(policy.http_policy.timeout_seconds))
    return effective


def effective_max_capture_bytes(
    policy: ExecutionPolicy | None,
    *,
    default: int = 1_000_000,
) -> int:
    """Resolve response capture byte limit from ExecutionPolicy.http_policy."""

    if policy is not None:
        return int(policy.http_policy.max_capture_bytes)
    return default


async def stream_bounded_http_request(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    max_bytes: int,
    headers: Mapping[str, str] | None = None,
    data: Mapping[str, str] | None = None,
    json_body: Any = None,
) -> tuple[httpx.Response, bool]:
    """Execute an HTTP request streaming at most ``max_bytes`` of response body."""

    req_kwargs: dict[str, Any] = {}
    if headers is not None:
        req_kwargs["headers"] = headers
    if data is not None:
        req_kwargs["data"] = data
    if json_body is not None:
        req_kwargs["json"] = json_body

    async with client.stream(method, url, **req_kwargs) as response:
        if max_bytes <= 0:
            body_bytes, truncated = b"", False
        else:
            body_bytes, truncated = await read_bounded_stream(response, max_bytes)
        raw_headers = [
            (k, v)
            for k, v in response.headers.raw
            if k.lower() not in {b"content-encoding", b"content-length"}
        ]
        bounded = httpx.Response(
            status_code=response.status_code,
            headers=raw_headers,
            content=body_bytes,
            request=response.request,
        )
        return bounded, truncated


def record_http_exchange_artifact(
    materializer: RequestMaterializerProtocol,
    *,
    prefix: str,
    method: str,
    url: str,
    request_headers: Mapping[str, str],
    response: httpx.Response,
    truncated: bool,
    metadata: dict[str, Any] | None = None,
) -> str:
    """Persist a redacted ``HTTP_RAW_EXCHANGE`` manifest into ``materializer``."""

    exchange = {
        "method": method,
        "url": redact_url(url),
        "request_headers": redact_headers(request_headers),
        "status": response.status_code,
        "response_headers": redact_headers(dict(response.headers)),
        "response_excerpt": redact_text(response.text or "", max_chars=500),
    }
    content = json.dumps(exchange, sort_keys=True)
    raw_bytes = content.encode("utf-8", errors="replace")
    digest = hashlib.sha256(raw_bytes).hexdigest()
    manifest = {
        "artifact_ref": f"{prefix}-{digest[:16]}",
        "artifact_type": ArtifactType.HTTP_RAW_EXCHANGE.value,
        "content": content,
        "sha256_hash": digest,
        "size_bytes": len(raw_bytes),
        "media_type": "application/json",
        "redaction_applied": True,
        "truncated": truncated,
        "metadata": metadata or {},
    }
    return materializer.record_artifact(manifest)


def execution_status_for_tool_error(exc: ToolError) -> CapabilityExecutionStatus:
    """Map a Layer 6 ToolError to a Module 3 CapabilityExecutionStatus."""

    return (
        CapabilityExecutionStatus.TIMEOUT
        if exc.code == "E_TIMEOUT"
        else CapabilityExecutionStatus.FAILED
    )


def record_artifact_manifests(
    materializer: RequestMaterializerProtocol,
    manifests: Sequence[dict[str, Any]] | None,
    *,
    existing_refs: list[str] | None = None,
) -> list[str]:
    """Record Layer 6 artifact manifests into materializer and return deduplicated refs."""

    refs = list(existing_refs) if existing_refs is not None else []
    for manifest in manifests or ():
        ref = materializer.record_artifact(manifest)
        if ref not in refs:
            refs.append(ref)
    return refs
