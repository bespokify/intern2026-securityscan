"""Scope-guarded, budgeted, circuit-broken runner for Blackbox Canary Triage (Stage 7)."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

from websecuritycheck.domain.analysis_models import InputCandidate
from websecuritycheck.domain.enums import InputLocation
from websecuritycheck.domain.models import EndpointDefinition, TargetModel
from websecuritycheck.policy.redaction import redact_url
from websecuritycheck.policy.scope_guard import ScopeEntry, in_scope, normalize_scope

from .models import (
    CanaryBaseline,
    CanaryConfig,
    CanaryDetector,
    CanaryEvidence,
    CanaryRunResult,
    CanarySignalRecord,
    CanarySkipDiagnostic,
    CanaryStopReason,
    redact_headers,
    redact_text,
)

_SAFE_READONLY_METHODS = frozenset({"GET", "HEAD"})
_UNSAFE_METHODS = frozenset({"DELETE", "PUT", "PATCH"})
MAX_CANARY_RESPONSE_BYTES = 1 * 1024 * 1024


async def _read_bounded_text(response: httpx.Response, max_bytes: int) -> str:
    chunks: list[bytes] = []
    received = 0
    async for chunk in response.aiter_bytes():
        if not chunk:
            continue
        remaining = max_bytes - received
        if len(chunk) > remaining:
            if remaining > 0:
                chunks.append(chunk[:remaining])
            break
        chunks.append(chunk)
        received += len(chunk)
    return b"".join(chunks).decode("utf-8", errors="replace")
_PRG_BLOCKED_PATH_TOKENS = (
    "/login",
    "/signin",
    "/sign-in",
    "/authenticate",
    "/oauth/token",
    "/logout",
    "/signout",
)
_CREDENTIAL_ENDPOINT_SUFFIXES = ("/login", "/signin", "/sign-in", "/authenticate", "/oauth/token")


def _is_credential_submission_endpoint(url: str) -> bool:
    """Return True for login/token endpoints where HTTP 401 signals invalid credentials."""
    path_low = urlsplit(url).path.casefold().rstrip("/")
    return path_low == "/token" or any(
        path_low.endswith(suffix) for suffix in _CREDENTIAL_ENDPOINT_SUFFIXES
    )


class CanaryBudgetExhaustedError(RuntimeError):
    """Raised internally when total or per-input request budget is exhausted."""


class CanaryCircuitOpenError(RuntimeError):
    """Raised internally when rate-limiting (429) or auth failure trips the circuit breaker."""

    def __init__(self, reason: CanaryStopReason, detail: str) -> None:
        super().__init__(detail)
        self.reason = reason
        self.detail = detail


class CanaryScopeViolationError(RuntimeError):
    """Raised internally when a target URL falls outside authorized_scope."""


class CanaryHttpResponse:
    """In-memory HTTP response wrapper carrying redacted evidence."""

    __slots__ = (
        "body_length",
        "body_sha256",
        "body_text",
        "evidence",
        "headers",
        "method",
        "status_code",
        "url",
    )

    def __init__(
        self,
        *,
        method: str,
        url: str,
        status_code: int,
        headers: dict[str, str],
        body_text: str,
        evidence: CanaryEvidence,
    ) -> None:
        self.method = method
        self.url = url
        self.status_code = status_code
        self.headers = headers
        self.body_text = body_text
        encoded_body = body_text.encode("utf-8", errors="replace")
        self.body_length = len(encoded_body)
        self.body_sha256 = hashlib.sha256(encoded_body).hexdigest()
        self.evidence = evidence


def is_safe_canary_target(
    endpoint: EndpointDefinition,
    config: CanaryConfig,
) -> tuple[bool, str | None]:
    """Return (allowed, skip_reason) enforcing safe HTTP methods and destructive path filters."""
    method = endpoint.method.upper().strip()
    if method in _UNSAFE_METHODS and not config.allow_unsafe_methods:
        return False, f"HTTP method {method} blocked unless allow_unsafe_methods=True"
    if (
        method not in _SAFE_READONLY_METHODS
        and method != "POST"
        and not config.allow_unsafe_methods
    ):
        return False, f"HTTP method {method} is not allowed for canary probing"

    if not config.allow_unsafe_methods:
        low_path = endpoint.path.casefold()
        for token in config.destructive_path_tokens:
            if token.casefold() in low_path:
                return False, f"Path {endpoint.path!r} matches destructive token {token!r}"

    return True, None


_HIGH_PRIORITY_CANARY_LOCATIONS = frozenset(
    {InputLocation.QUERY, InputLocation.FORM, InputLocation.JSON_BODY}
)
_HIGH_PRIORITY_PATH_TOKENS = (
    "/login",
    "/search",
    "/rest/",
    "/api/",
    "/app/",
    "_lab",
    "/xss",
)


def _canary_input_priority_key(
    ep: EndpointDefinition | None,
    cand: InputCandidate,
) -> tuple[int, int, str, str, str, str]:
    """Deterministic priority key placing dynamic API/form/query inputs before headers/assets."""
    if cand.location in _HIGH_PRIORITY_CANARY_LOCATIONS:
        loc_rank = 0
    elif cand.location == InputLocation.PATH:
        loc_rank = 1
    else:
        loc_rank = 2

    path_str = ep.path if ep is not None else ""
    path_low = path_str.casefold()
    route_rank = 0 if any(tok in path_low for tok in _HIGH_PRIORITY_PATH_TOKENS) else 1
    return (loc_rank, route_rank, path_str, cand.endpoint_id, cand.parameter_name, cand.input_id)


def _is_url_allowed(
    url: str,
    authorized_scope: Sequence[ScopeEntry],
    excluded_scope: Sequence[ScopeEntry],
) -> bool:
    return in_scope(url, authorized_scope).allowed and not (
        excluded_scope and in_scope(url, excluded_scope).allowed
    )


def _extract_csrf_cookie(headers: Mapping[str, str]) -> str | None:
    """Extract `csrftoken` value from a Cookie header (for Django double-submit CSRF)."""
    for k, v in headers.items():
        if k.casefold() != "cookie":
            continue
        for part in v.split(";"):
            name, sep, val = part.strip().partition("=")
            if sep and name.strip() == "csrftoken" and val.strip():
                return val.strip()
    return None


class CanaryProbeClient:
    """Budgeted, scope-guarded, no-redirect HTTP client for canary baseline and probes."""

    def __init__(
        self,
        *,
        http_client: httpx.AsyncClient,
        scope_entries: Sequence[ScopeEntry],
        excluded_entries: Sequence[ScopeEntry] = (),
        config: CanaryConfig,
    ) -> None:
        self._http = http_client
        self._scope = list(scope_entries)
        self._excluded_scope = list(excluded_entries)
        self._config = config
        self._total_sent = 0
        self._input_sent = 0
        self._consecutive_auth_failures = 0
        self._evd_seq = 0
        self._baseline_bodies: dict[tuple[str, str, str], str] = {}

    @property
    def total_requests_sent(self) -> int:
        return self._total_sent

    @property
    def remaining_input_budget(self) -> int:
        return max(0, self._config.max_requests_per_input - self._input_sent)

    @property
    def remaining_total_budget(self) -> int:
        return max(0, self._config.max_total_requests - self._total_sent)

    def reset_input_budget(self) -> None:
        self._input_sent = 0
        self._baseline_bodies.clear()

    def record_baseline_body(self, baseline: CanaryBaseline, body_text: str) -> None:
        """Store bounded in-memory baseline match text outside serialized models."""
        if len(self._baseline_bodies) >= 16:
            self._baseline_bodies.clear()
        key = (baseline.method, baseline.url, baseline.body_sha256)
        self._baseline_bodies[key] = body_text[:MAX_CANARY_RESPONSE_BYTES]

    def get_baseline_body(self, baseline: CanaryBaseline) -> str:
        """Return bounded in-memory baseline match text, falling back to body_excerpt."""
        key = (baseline.method, baseline.url, baseline.body_sha256)
        return self._baseline_bodies.get(key, baseline.body_excerpt)

    async def send_probe(
        self,
        *,
        method: str,
        url: str,
        params: Mapping[str, str] | None = None,
        data: Mapping[str, str] | None = None,
        json_body: Any = None,
        headers: Mapping[str, str] | None = None,
        payload_summary: str = "",
    ) -> CanaryHttpResponse:
        if not _is_url_allowed(url, self._scope, self._excluded_scope):
            raise CanaryScopeViolationError(
                f"Target URL {redact_url(url)!r} is outside authorized_scope"
            )

        if self._total_sent >= self._config.max_total_requests:
            raise CanaryBudgetExhaustedError("max_total_requests budget exhausted")
        if self._input_sent >= self._config.max_requests_per_input:
            raise CanaryBudgetExhaustedError("max_requests_per_input budget exhausted")

        merged_headers = dict(self._config.extra_headers)
        if headers:
            merged_headers.update(headers)

        if method.upper().strip() in {"POST", "PUT", "PATCH", "DELETE"} and not any(
            k.casefold() == "x-csrftoken" for k in merged_headers
        ):
            csrf_token = _extract_csrf_cookie(merged_headers)
            if csrf_token:
                merged_headers["X-CSRFToken"] = csrf_token

        merged_data: Mapping[str, str] | None = data
        if (
            method.upper().strip() == "POST"
            and data is not None
            and self._config.default_form_fields
        ):
            merged_data = {**self._config.default_form_fields, **data}

        self._total_sent += 1
        self._input_sent += 1
        self._evd_seq += 1
        evd_ref = f"CAN-EVD-{self._evd_seq:03d}"

        redirect_target: str | None = None
        async with self._http.stream(
            method.upper().strip(),
            url,
            params=params,
            data=merged_data,
            json=json_body,
            headers=merged_headers or None,
            follow_redirects=False,
        ) as resp:
            status_code = resp.status_code
            resp_url = str(resp.url)
            raw_resp_headers = {str(k).lower(): str(v) for k, v in resp.headers.items()}
            if (
                self._config.follow_same_origin_post_redirect
                and method.upper().strip() == "POST"
                and status_code in {302, 303}
                and self.remaining_total_budget > 0
                and self.remaining_input_budget > 0
            ):
                location = resp.headers.get("location")
                if location:
                    try:
                        candidate_redirect = urljoin(resp_url, location)
                        orig_parts = urlsplit(resp_url)
                        redir_parts = urlsplit(candidate_redirect)
                        orig_scheme = orig_parts.scheme.lower()
                        redir_scheme = redir_parts.scheme.lower()
                        orig_port = (
                            orig_parts.port
                            if orig_parts.port is not None
                            else (443 if orig_scheme == "https" else 80)
                        )
                        redir_port = (
                            redir_parts.port
                            if redir_parts.port is not None
                            else (443 if redir_scheme == "https" else 80)
                        )
                    except ValueError:
                        same_origin = False
                        candidate_redirect = ""
                        redir_path = ""
                    else:
                        same_origin = (
                            orig_scheme in {"http", "https"}
                            and orig_scheme == redir_scheme
                            and (orig_parts.hostname or "").rstrip(".").lower()
                            == (redir_parts.hostname or "").rstrip(".").lower()
                            and orig_port == redir_port
                        )
                        redir_path = (redir_parts.path or "/").casefold()
                    blocked_tokens = (
                        *_PRG_BLOCKED_PATH_TOKENS,
                        *self._config.destructive_path_tokens,
                    )
                    if (
                        same_origin
                        and candidate_redirect
                        and _is_url_allowed(
                            candidate_redirect, self._scope, self._excluded_scope
                        )
                        and not any(tok.casefold() in redir_path for tok in blocked_tokens)
                    ):
                        redirect_target = candidate_redirect
            body_text = (
                ""
                if redirect_target is not None
                else await _read_bounded_text(resp, MAX_CANARY_RESPONSE_BYTES)
            )

        if redirect_target is not None:
            self._total_sent += 1
            self._input_sent += 1
            async with self._http.stream(
                "GET",
                redirect_target,
                headers=merged_headers or None,
                follow_redirects=False,
            ) as redir_resp:
                status_code = redir_resp.status_code
                resp_url = str(redir_resp.url)
                raw_resp_headers = {
                    str(k).lower(): str(v) for k, v in redir_resp.headers.items()
                }
                body_text = await _read_bounded_text(redir_resp, MAX_CANARY_RESPONSE_BYTES)

        safe_url = redact_text(redact_url(resp_url), max_chars=300)

        evidence = CanaryEvidence(
            evidence_ref=evd_ref,
            method=method.upper().strip(),
            url=safe_url,
            status_code=status_code,
            request_headers=redact_headers(merged_headers),
            response_headers=redact_headers(raw_resp_headers),
            body_excerpt=redact_text(body_text, max_chars=500),
            payload_summary=redact_text(payload_summary, max_chars=120),
        )

        if status_code == 429:
            raise CanaryCircuitOpenError(
                CanaryStopReason.RATE_LIMITED,
                f"Received HTTP 429 Too Many Requests from {safe_url}",
            )

        if status_code in {401, 403}:
            is_login_401 = (
                status_code == 401 and _is_credential_submission_endpoint(resp_url)
            )
            if not is_login_401:
                self._consecutive_auth_failures += 1
                if self._consecutive_auth_failures >= self._config.max_consecutive_auth_failures:
                    raise CanaryCircuitOpenError(
                        CanaryStopReason.AUTH_FAILURE,
                        f"Circuit breaker tripped after {self._consecutive_auth_failures} "
                        "consecutive 401/403 responses",
                    )
        else:
            self._consecutive_auth_failures = 0

        return CanaryHttpResponse(
            method=method.upper().strip(),
            url=resp_url,
            status_code=status_code,
            headers=raw_resp_headers,
            body_text=body_text,
            evidence=evidence,
        )


async def _capture_baseline(
    endpoint: EndpointDefinition,
    candidate: InputCandidate,
    client: CanaryProbeClient,
) -> CanaryBaseline:
    base_url = f"{endpoint.origin.rstrip('/')}/{endpoint.path.lstrip('/')}"
    method = endpoint.method.upper().strip()
    kwargs: dict[str, Any] = {"payload_summary": "baseline"}
    if candidate.location == InputLocation.QUERY:
        kwargs["params"] = {candidate.parameter_name: "wsc_baseline_1"}
    elif candidate.location == InputLocation.FORM:
        kwargs["data"] = {candidate.parameter_name: "wsc_baseline_1"}
    elif candidate.location == InputLocation.JSON_BODY:
        kwargs["json_body"] = {candidate.parameter_name: "wsc_baseline_1"}

    resp = await client.send_probe(method=method, url=base_url, **kwargs)
    baseline = CanaryBaseline(
        url=resp.evidence.url,
        method=resp.method,
        status_code=resp.status_code,
        content_type=resp.headers.get("content-type"),
        body_length=resp.body_length,
        body_sha256=resp.body_sha256,
        headers=resp.evidence.response_headers,
        body_excerpt=resp.evidence.body_excerpt,
    )
    client.record_baseline_body(baseline, resp.body_text)
    return baseline


async def run_blackbox_canary_triage(
    target_model: TargetModel,
    inputs: Sequence[InputCandidate],
    *,
    config: CanaryConfig | None = None,
    detectors: Sequence[CanaryDetector] = (),
    transport: httpx.AsyncBaseTransport | None = None,
) -> CanaryRunResult:
    """Execute bounded, scope-guarded blackbox canary triage over `inputs`."""
    cfg = config or CanaryConfig()
    if not cfg.enable_blackbox_canary:
        return CanaryRunResult(stop_reason=CanaryStopReason.DISABLED)

    rules = target_model.scope_rules
    if rules is None or not rules.authorized_scope:
        return CanaryRunResult(
            stop_reason=CanaryStopReason.OUT_OF_SCOPE,
            warnings=(
                "Missing authorized_scope on TargetModel; canary triage refused fail-closed.",
            ),
        )

    try:
        scope_entries = normalize_scope(rules.authorized_scope)
        excluded_entries = normalize_scope(rules.excluded_scope) if rules.excluded_scope else []
    except ValueError as exc:
        return CanaryRunResult(
            stop_reason=CanaryStopReason.OUT_OF_SCOPE,
            warnings=(
                f"Invalid authorized_scope or excluded_scope: "
                f"{redact_text(str(exc), max_chars=200)}",
            ),
        )

    ep_map = {ep.endpoint_id: ep for ep in target_model.endpoints}
    sorted_inputs = sorted(
        inputs,
        key=lambda i: _canary_input_priority_key(ep_map.get(i.endpoint_id), i),
    )

    signals: list[CanarySignalRecord] = []
    diagnostics: list[CanarySkipDiagnostic] = []
    warnings: list[str] = []
    inputs_tested = 0
    inputs_skipped = 0
    stop_reason = CanaryStopReason.COMPLETED

    async with httpx.AsyncClient(
        follow_redirects=False,
        timeout=cfg.timeout_seconds,
        limits=httpx.Limits(max_keepalive_connections=0),
        transport=transport,
    ) as http_client:
        probe_client = CanaryProbeClient(
            http_client=http_client,
            scope_entries=scope_entries,
            excluded_entries=excluded_entries,
            config=cfg,
        )

        for cand in sorted_inputs:
            if probe_client.remaining_total_budget <= 0:
                stop_reason = CanaryStopReason.BUDGET_EXHAUSTED
                break

            ep = ep_map.get(cand.endpoint_id)
            if ep is None:
                inputs_skipped += 1
                diagnostics.append(
                    CanarySkipDiagnostic(
                        endpoint_id=cand.endpoint_id,
                        input_ref=cand.input_id,
                        reason=CanaryStopReason.OUT_OF_SCOPE,
                        detail=f"Input {cand.input_id} references unknown endpoint",
                    )
                )
                continue

            ep_url = f"{ep.origin.rstrip('/')}/{ep.path.lstrip('/')}"
            if not _is_url_allowed(ep_url, scope_entries, excluded_entries):
                inputs_skipped += 1
                diagnostics.append(
                    CanarySkipDiagnostic(
                        endpoint_id=ep.endpoint_id,
                        input_ref=cand.input_id,
                        reason=CanaryStopReason.OUT_OF_SCOPE,
                        detail=(
                            f"Endpoint {redact_url(ep_url)!r} is outside "
                            "authorized_scope or matched excluded_scope"
                        ),
                    )
                )
                continue

            safe, unsafe_reason = is_safe_canary_target(ep, cfg)
            if not safe:
                inputs_skipped += 1
                diagnostics.append(
                    CanarySkipDiagnostic(
                        endpoint_id=ep.endpoint_id,
                        input_ref=cand.input_id,
                        reason=CanaryStopReason.UNSAFE_METHOD_SKIPPED,
                        detail=unsafe_reason or "Skipped unsafe target",
                    )
                )
                continue

            probe_client.reset_input_budget()
            inputs_tested += 1

            try:
                baseline = await _capture_baseline(ep, cand, probe_client)
                for detector in detectors:
                    if probe_client.remaining_total_budget <= 0:
                        raise CanaryBudgetExhaustedError("max_total_requests budget exhausted")
                    if probe_client.remaining_input_budget <= 0:
                        break
                    try:
                        found = await detector.probe(
                            endpoint=ep,
                            candidate=cand,
                            baseline=baseline,
                            client=probe_client,
                        )
                    except httpx.HTTPError as exc:
                        warnings.append(
                            f"HTTP error probing {ep.endpoint_id}/{cand.parameter_name}: "
                            f"{redact_text(str(exc), max_chars=200)}"
                        )
                        continue
                    signals.extend(found)
            except CanaryCircuitOpenError as exc:
                stop_reason = exc.reason
                warnings.append(exc.detail)
                break
            except CanaryBudgetExhaustedError:
                if probe_client.remaining_total_budget <= 0:
                    stop_reason = CanaryStopReason.BUDGET_EXHAUSTED
                    break
                continue
            except CanaryScopeViolationError as exc:
                diagnostics.append(
                    CanarySkipDiagnostic(
                        endpoint_id=ep.endpoint_id,
                        input_ref=cand.input_id,
                        reason=CanaryStopReason.OUT_OF_SCOPE,
                        detail=str(exc),
                    )
                )
                continue
            except httpx.HTTPError as exc:
                warnings.append(
                    f"HTTP error probing {ep.endpoint_id}/{cand.parameter_name}: "
                    f"{redact_text(str(exc), max_chars=200)}"
                )
                continue

    return CanaryRunResult(
        signals=tuple(signals),
        diagnostics=tuple(diagnostics),
        stop_reason=stop_reason,
        total_requests_sent=probe_client.total_requests_sent,
        inputs_tested=inputs_tested,
        inputs_skipped=inputs_skipped,
        warnings=tuple(warnings),
    )


__all__ = [
    "CanaryBudgetExhaustedError",
    "CanaryCircuitOpenError",
    "CanaryHttpResponse",
    "CanaryProbeClient",
    "CanaryScopeViolationError",
    "is_safe_canary_target",
    "run_blackbox_canary_triage",
]
