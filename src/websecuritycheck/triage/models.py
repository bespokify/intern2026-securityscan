"""Strict Pydantic contracts and redaction helpers for Blackbox Canary Triage (Stage 7)."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from enum import StrEnum
from typing import TYPE_CHECKING, Literal, Protocol, runtime_checkable

from pydantic import Field, field_validator

from websecuritycheck.domain.analysis_models import (
    ConfidenceLevel,
    InputCandidate,
    InputId,
    StrictModel,
    VulnerabilityCategory,
)
from websecuritycheck.domain.enums import InputLocation
from websecuritycheck.domain.models import EndpointDefinition, EndpointId

if TYPE_CHECKING:
    from .runner import CanaryProbeClient

DEFAULT_DESTRUCTIVE_PATH_TOKENS: tuple[str, ...] = (
    "/delete",
    "/remove",
    "/logout",
    "/checkout",
    "/password",
    "/reset",
    "/destroy",
    "/drop",
    "/cancel",
)

_SENSITIVE_HEADER_NAMES: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-access-token",
        "x-csrf-token",
        "x-xsrf-token",
    }
)

_BEARER_TOKEN_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*")
_BASIC_AUTH_RE = re.compile(r"(?i)\bBasic\s+[A-Za-z0-9+/=]{6,}")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b")
_URL_USERINFO_RE = re.compile(r"(https?://)([^/\s@]+@)")
_COOKIE_KV_RE = re.compile(
    r"(?i)(?:^|(?<=[\s?&;,]))"
    r"([A-Za-z0-9_-]*(?:session|session_id|sessionid|sid|jwt|token|auth|api_key|apikey|secret|password|passwd))"
    r"=([^\s;,&\"']+)"
)


class CanaryStopReason(StrEnum):
    """Terminal reason why a blackbox canary triage run or target check stopped."""

    COMPLETED = "COMPLETED"
    DISABLED = "DISABLED"
    BUDGET_EXHAUSTED = "BUDGET_EXHAUSTED"
    RATE_LIMITED = "RATE_LIMITED"
    AUTH_FAILURE = "AUTH_FAILURE"
    OUT_OF_SCOPE = "OUT_OF_SCOPE"
    UNSAFE_METHOD_SKIPPED = "UNSAFE_METHOD_SKIPPED"


def redact_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """Return a copy of HTTP headers with credential/session values replaced by [REDACTED]."""
    out: dict[str, str] = {}
    for k, v in headers.items():
        key = str(k)
        val = str(v)
        low = key.casefold().strip()
        if low in _SENSITIVE_HEADER_NAMES or any(
            tok in low for tok in ("token", "secret", "auth", "cookie", "session", "api-key")
        ):
            out[key] = "[REDACTED]"
        else:
            out[key] = redact_text(val, max_chars=300)
    return out


def redact_text(text: str, *, max_chars: int = 500) -> str:
    """Scrub bearer/Basic tokens, JWTs, URL userinfo, and secret key-value pairs."""
    if not text:
        return ""
    cleaned = _BEARER_TOKEN_RE.sub("Bearer [REDACTED]", text)
    cleaned = _BASIC_AUTH_RE.sub("Basic [REDACTED]", cleaned)
    cleaned = _JWT_RE.sub("[REDACTED_JWT]", cleaned)
    cleaned = _URL_USERINFO_RE.sub(r"\1[REDACTED]@", cleaned)
    cleaned = _COOKIE_KV_RE.sub(r"\1=[REDACTED]", cleaned)
    if len(cleaned) > max_chars:
        return cleaned[:max_chars] + "...[truncated]"
    return cleaned


class CanaryConfig(StrictModel):
    """Bounded, opt-in configuration for blackbox lightweight canary triage."""

    enable_blackbox_canary: bool = False
    max_total_requests: int = Field(default=80, ge=1, le=500)
    max_requests_per_input: int = Field(default=5, ge=1, le=20)
    timeout_seconds: float = Field(default=10.0, gt=0.0, le=60.0)
    allow_unsafe_methods: bool = False
    max_consecutive_auth_failures: int = Field(default=3, ge=1, le=10)
    destructive_path_tokens: tuple[str, ...] = DEFAULT_DESTRUCTIVE_PATH_TOKENS
    extra_headers: dict[str, str] = Field(default_factory=dict)

    @field_validator("extra_headers")
    @classmethod
    def _validate_extra_headers(cls, headers: dict[str, str]) -> dict[str, str]:
        validated: dict[str, str] = {}
        for k, v in headers.items():
            name = k.strip()
            if not name or any(
                ch.isspace() or ch == ":" or ord(ch) < 32 or ord(ch) == 127 for ch in name
            ):
                raise ValueError(f"invalid canary header name: {k!r}")
            if any(ch in {"\r", "\n", "\x00"} for ch in v):
                raise ValueError(f"invalid canary header value for {name!r}")
            validated[name] = v
        return validated


class CanaryBaseline(StrictModel):
    """Benign baseline HTTP response captured before sending canary probes."""

    url: str
    method: str
    status_code: int
    content_type: str | None = None
    body_length: int = Field(ge=0)
    body_sha256: str
    headers: dict[str, str] = Field(default_factory=dict)
    body_excerpt: str = ""


class CanaryEvidence(StrictModel):
    """Redacted HTTP exchange evidence attached to a CanarySignalRecord."""

    evidence_ref: str = Field(min_length=1)
    method: str = Field(min_length=1)
    url: str = Field(min_length=1)
    status_code: int
    request_headers: dict[str, str] = Field(default_factory=dict)
    response_headers: dict[str, str] = Field(default_factory=dict)
    body_excerpt: str = ""
    payload_summary: str = ""


class CanarySignalRecord(StrictModel):
    """Blackbox canary finding emitted to Partner AI Agent (strictly capped <= MEDIUM)."""

    signal_id: str = Field(min_length=1)
    provenance: Literal["BLACKBOX_CANARY"] = "BLACKBOX_CANARY"
    detector_id: str = Field(min_length=1)
    vulnerability_category: VulnerabilityCategory
    endpoint_id: EndpointId
    input_ref: InputId
    parameter_name: str = Field(min_length=1)
    location: InputLocation
    confidence: ConfidenceLevel
    confidence_cap: Literal["MEDIUM"] = "MEDIUM"
    is_confirmed_vulnerability: Literal[False] = False
    rationale: str = Field(min_length=1)
    evidence: tuple[CanaryEvidence, ...] = ()
    evidence_refs: tuple[str, ...] = ()

    @field_validator("confidence")
    @classmethod
    def _enforce_medium_cap(cls, value: ConfidenceLevel) -> ConfidenceLevel:
        if value not in {ConfidenceLevel.LOW, ConfidenceLevel.MEDIUM}:
            raise ValueError(
                f"CanarySignalRecord confidence cannot exceed MEDIUM (got {value.value})"
            )
        return value


class CanarySkipDiagnostic(StrictModel):
    """Structured diagnostic explaining why an endpoint/input was skipped or stopped."""

    endpoint_id: EndpointId
    input_ref: InputId | None = None
    reason: CanaryStopReason
    detail: str


class CanaryRunResult(StrictModel):
    """Complete, Partner-consumable output of a blackbox canary triage run."""

    schema_id: Literal["websecuritycheck.blackbox_canary.v1"] = (
        "websecuritycheck.blackbox_canary.v1"
    )
    signals: tuple[CanarySignalRecord, ...] = ()
    diagnostics: tuple[CanarySkipDiagnostic, ...] = ()
    stop_reason: CanaryStopReason
    total_requests_sent: int = Field(default=0, ge=0)
    inputs_tested: int = Field(default=0, ge=0)
    inputs_skipped: int = Field(default=0, ge=0)
    warnings: tuple[str, ...] = ()


@runtime_checkable
class CanaryDetector(Protocol):
    """Protocol implemented by Stage 8 lightweight canary detectors."""

    detector_id: str

    async def probe(
        self,
        *,
        endpoint: EndpointDefinition,
        candidate: InputCandidate,
        baseline: CanaryBaseline,
        client: CanaryProbeClient,
    ) -> Sequence[CanarySignalRecord]: ...


__all__ = [
    "DEFAULT_DESTRUCTIVE_PATH_TOKENS",
    "CanaryBaseline",
    "CanaryConfig",
    "CanaryDetector",
    "CanaryEvidence",
    "CanaryRunResult",
    "CanarySignalRecord",
    "CanarySkipDiagnostic",
    "CanaryStopReason",
    "redact_headers",
    "redact_text",
]
