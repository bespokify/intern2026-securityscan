"""Canonical Pydantic I/O contract models for Module 3 validation capabilities."""

from __future__ import annotations

import re
from enum import StrEnum
from typing import Literal

from pydantic import Field, field_validator

from websecuritycheck.domain.enums import InputLocation
from websecuritycheck.domain.models import StrictModel, _validate_opaque_artifact_ref

_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_CLI_FLAG_LIKE_RE = re.compile(r"^\s*-+[A-Za-z]")
_MAX_INJECTION_HINT_LENGTH = 64

SUPPORTED_SQLI_LOCATIONS = frozenset(
    {
        InputLocation.QUERY,
        InputLocation.FORM,
        InputLocation.JSON_BODY,
        InputLocation.COOKIE,
        InputLocation.HEADER,
    }
)

SUPPORTED_XSS_DETECTION_LOCATIONS = frozenset(
    {
        InputLocation.QUERY,
        InputLocation.FORM,
        InputLocation.HEADER,
    }
)

SUPPORTED_BROWSER_XSS_LOCATIONS = frozenset(
    {
        InputLocation.QUERY,
        InputLocation.FORM,
        InputLocation.DOM,
    }
)

SUPPORTED_CVE_LOCATIONS = frozenset(
    {
        InputLocation.QUERY,
        InputLocation.FORM,
        InputLocation.JSON_BODY,
        InputLocation.HEADER,
        InputLocation.PATH,
    }
)


class SQLiTechnique(StrEnum):
    """Supported non-destructive SQLi detection techniques in v0.1."""

    ERROR = "ERROR"
    BOOLEAN = "BOOLEAN"
    UNION = "UNION"
    TIME = "TIME"


class CapabilityExecutionStatus(StrEnum):
    """Execution lifecycle status for Module 3 capabilities."""

    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    TIMEOUT = "TIMEOUT"
    CANCELLED = "CANCELLED"


class DetectionStatus(StrEnum):
    """Capability-level security detection status."""

    CONFIRMED = "CONFIRMED"
    NOT_DETECTED = "NOT_DETECTED"
    HEURISTIC_ONLY = "HEURISTIC_ONLY"
    INCONCLUSIVE = "INCONCLUSIVE"


class RiskProfile(StrEnum):
    """Permitted execution risk profile."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"


class HttpRequestCapabilityInput(StrictModel):
    """Input contract for ``HTTP_REQUEST`` baseline verification."""

    request_artifact_ref: str | None = None
    target_url: str = Field(min_length=1)
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE"] = "GET"
    headers_ref: str | None = None
    body_ref: str | None = None
    auth_ref: str | None = None
    sample_count: int = Field(default=2, ge=1, le=3)
    timeout_seconds: int = Field(default=15, ge=1, le=60)

    @field_validator("request_artifact_ref", "headers_ref", "body_ref")
    @classmethod
    def validate_optional_opaque_ref(cls, value: str | None) -> str | None:
        if value is not None:
            _validate_opaque_artifact_ref(value)
        return value


class HttpRequestCapabilityOutput(StrictModel):
    """Output contract for ``HTTP_REQUEST`` matching ``docs/CAPABILITY_CONTRACTS.md``."""

    execution_status: CapabilityExecutionStatus
    http_status: int | None = Field(default=None, ge=100, le=599)
    reachable: bool | None = None
    auth_failure_detected: bool | None = None
    rate_limited: bool | None = None
    waf_or_filter_detected: bool | None = None
    target_stable: bool | None = None
    baseline_ready: bool
    artifact_refs: list[str] = Field(default_factory=list)
    error_code: str | None = None


class SQLiProof(StrictModel):
    """Structured per-technique SQLi verification proof."""

    technique: SQLiTechnique
    parameter_name: str = Field(min_length=1)
    verification_method: str = Field(min_length=1)
    control_observation_refs: list[str] = Field(default_factory=list)
    test_observation_refs: list[str] = Field(default_factory=list)
    evidence_refs: list[str] = Field(default_factory=list)
    redacted_payload_summary: str | None = None
    repeatable: bool | None = None
    verified: bool = False


class SqliDetectionCapabilityInput(StrictModel):
    """Input contract for ``SQLI_DETECTION`` matching ``docs/CAPABILITY_CONTRACTS.md``."""

    request_artifact_ref: str | None = None
    target_url: str = Field(min_length=1)
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE"] = "GET"
    parameter_name: str = Field(min_length=1)
    parameter_location: InputLocation
    auth_ref: str | None = None
    baseline_artifact_refs: list[str] = Field(min_length=1)
    techniques: list[SQLiTechnique] = Field(
        default_factory=lambda: [SQLiTechnique.ERROR, SQLiTechnique.BOOLEAN, SQLiTechnique.UNION],
        min_length=1,
    )
    dbms_hint: str | None = None
    injection_prefix: str | None = Field(default=None, max_length=_MAX_INJECTION_HINT_LENGTH)
    injection_suffix: str | None = Field(default=None, max_length=_MAX_INJECTION_HINT_LENGTH)
    union_columns: int | None = Field(default=None, ge=1, le=20)
    max_requests: int = Field(default=150, ge=10, le=500)
    timeout_seconds: int = Field(default=120, ge=5, le=300)
    risk_profile: RiskProfile = RiskProfile.LOW

    @field_validator("request_artifact_ref")
    @classmethod
    def validate_request_ref(cls, value: str | None) -> str | None:
        if value is not None:
            _validate_opaque_artifact_ref(value)
        return value

    @field_validator("dbms_hint")
    @classmethod
    def validate_dbms_hint(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            return None
        if cleaned.startswith("-"):
            raise ValueError(
                "dbms_hint must be null or a valid DBMS name, "
                "not a CLI flag or placeholder like '--'"
            )
        return cleaned

    @field_validator("injection_prefix", "injection_suffix")
    @classmethod
    def validate_injection_affix(cls, value: str | None) -> str | None:
        if value is None or value == "":
            return None
        if len(value) > _MAX_INJECTION_HINT_LENGTH:
            raise ValueError(
                f"injection prefix/suffix must be at most {_MAX_INJECTION_HINT_LENGTH} characters"
            )
        if any(ord(ch) < 32 or ch == "\x7f" for ch in value):
            raise ValueError("injection prefix/suffix must not contain control characters")
        if _CLI_FLAG_LIKE_RE.match(value):
            raise ValueError(
                "injection prefix/suffix must not look like a CLI flag (e.g. '--dump', '-r')"
            )
        return value

    @field_validator("union_columns", mode="before")
    @classmethod
    def validate_union_columns(cls, value: object) -> object:
        if isinstance(value, bool):
            raise ValueError("union_columns must be an integer between 1 and 20, not bool")
        return value

    @field_validator("baseline_artifact_refs")
    @classmethod
    def validate_baseline_refs(cls, value: list[str]) -> list[str]:
        for item in value:
            if not item:
                raise ValueError("baseline_artifact_refs entries must be non-empty")
            _validate_opaque_artifact_ref(item)
        return value


class SqliDetectionCapabilityOutput(StrictModel):
    """Output contract for ``SQLI_DETECTION`` matching ``docs/CAPABILITY_CONTRACTS.md``."""

    execution_status: CapabilityExecutionStatus
    detection_status: DetectionStatus
    tested_techniques: list[SQLiTechnique] = Field(default_factory=list)
    confirmed_techniques: list[SQLiTechnique] = Field(default_factory=list)
    heuristic_signal_detected: bool = False
    target_stable: bool | None = None
    auth_failure_detected: bool | None = None
    rate_limited: bool | None = None
    waf_or_filter_detected: bool | None = None
    dbms_identified: str | None = None
    proofs: list[SQLiProof] = Field(default_factory=list)
    artifact_refs: list[str] = Field(default_factory=list)
    error_code: str | None = None


class ReflectionContext(StrEnum):
    """Supported HTTP/DOM reflection contexts from ``docs/CAPABILITY_CONTRACTS.md``."""

    HTML_TEXT = "HTML_TEXT"
    HTML_ATTR = "HTML_ATTR"
    SCRIPT_STRING = "SCRIPT_STRING"
    URL_ATTR = "URL_ATTR"
    STYLE = "STYLE"
    UNKNOWN = "UNKNOWN"


class XSSProof(StrictModel):
    """Structured XSS verification proof produced by HTTP or browser capabilities."""

    parameter_name: str = Field(min_length=1)
    verification_method: str = Field(min_length=1)
    reflection_context: ReflectionContext | None = None
    unencoded_chars: list[str] = Field(default_factory=list)
    execution_sink: str | None = None
    matched_canary_token: bool | None = None
    evidence_refs: list[str] = Field(default_factory=list)
    redacted_payload_summary: str | None = None
    verified: bool = False


class XssDetectionCapabilityInput(StrictModel):
    """Input contract for ``XSS_DETECTION`` matching ``docs/CAPABILITY_CONTRACTS.md``."""

    request_artifact_ref: str | None = None
    target_url: str = Field(min_length=1)
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE"] = "GET"
    parameter_name: str = Field(min_length=1)
    parameter_location: InputLocation
    auth_ref: str | None = None
    baseline_artifact_refs: list[str] = Field(min_length=1)
    max_requests: int = Field(default=150, ge=10, le=500)
    timeout_seconds: int = Field(default=120, ge=5, le=300)
    risk_profile: RiskProfile = RiskProfile.LOW

    @field_validator("request_artifact_ref")
    @classmethod
    def validate_request_ref(cls, value: str | None) -> str | None:
        if value is not None:
            _validate_opaque_artifact_ref(value)
        return value

    @field_validator("baseline_artifact_refs")
    @classmethod
    def validate_baseline_refs(cls, value: list[str]) -> list[str]:
        for item in value:
            if not item:
                raise ValueError("baseline_artifact_refs entries must be non-empty")
            _validate_opaque_artifact_ref(item)
        return value


class XssDetectionCapabilityOutput(StrictModel):
    """Output contract for ``XSS_DETECTION`` matching ``capabilities_catalog.json``."""

    execution_status: CapabilityExecutionStatus
    detection_status: DetectionStatus
    reflection_detected: bool = False
    reflection_contexts: list[ReflectionContext] = Field(default_factory=list)
    unencoded_chars: list[str] = Field(default_factory=list)
    csp_observed: bool | None = None
    needs_browser_verification: bool = False
    proofs: list[XSSProof] = Field(default_factory=list)
    artifact_refs: list[str] = Field(default_factory=list)
    error_code: str | None = None


class BrowserInteractionCapabilityInput(StrictModel):
    """Input contract for ``BROWSER_INTERACTION`` matching ``docs/CAPABILITY_CONTRACTS.md``."""

    target_url: str = Field(min_length=1)
    method: Literal["GET", "POST"] = "GET"
    parameter_name: str = Field(min_length=1)
    parameter_location: InputLocation
    auth_ref: str | None = None
    canary_token: str = Field(min_length=1)
    candidate_payload_ref: str | None = None
    timeout_seconds: int = Field(default=30, ge=5, le=120)

    @field_validator("candidate_payload_ref")
    @classmethod
    def validate_candidate_payload_ref(cls, value: str | None) -> str | None:
        if value is not None:
            _validate_opaque_artifact_ref(value)
        return value


class BrowserInteractionCapabilityOutput(StrictModel):
    """Output contract for ``BROWSER_INTERACTION`` matching ``capabilities_catalog.json``."""

    execution_status: CapabilityExecutionStatus
    js_execution_confirmed: bool = False
    matched_canary_token: bool = False
    execution_sink: str | None = None
    csp_blocked: bool | None = None
    proofs: list[XSSProof] = Field(default_factory=list)
    artifact_refs: list[str] = Field(default_factory=list)
    error_code: str | None = None


class TemplateProof(StrictModel):
    """Structured allowlisted Nuclei template match proof."""

    template_id: str = Field(min_length=1)
    verification_method: str = Field(min_length=1)
    cve_id: str | None = None
    matcher_name: str | None = None
    matched_at: str | None = None
    evidence_refs: list[str] = Field(default_factory=list)
    redacted_evidence_summary: str | None = None
    verified: bool = False


class CveSafeCheckCapabilityInput(StrictModel):
    """Input contract for ``CVE_SAFE_CHECK`` matching ``capabilities_catalog.json``."""

    target_url: str = Field(min_length=1)
    cve_id: str | None = None
    technology_name: str | None = None
    technology_version: str | None = None
    template_allowlist_refs: list[str] = Field(min_length=1)
    auth_ref: str | None = None
    max_requests: int = Field(default=50, ge=1, le=200)
    timeout_seconds: int = Field(default=60, ge=5, le=300)
    risk_profile: RiskProfile = RiskProfile.LOW

    @field_validator("cve_id")
    @classmethod
    def validate_cve_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip().upper()
        if not cleaned:
            return None
        if not _CVE_ID_RE.fullmatch(cleaned):
            raise ValueError(f"cve_id {value!r} must match CVE-YYYY-NNNN")
        return cleaned

    @field_validator("template_allowlist_refs")
    @classmethod
    def validate_template_refs(cls, value: list[str]) -> list[str]:
        for item in value:
            if not item:
                raise ValueError("template_allowlist_refs entries must be non-empty")
            _validate_opaque_artifact_ref(item)
        return value


class CveSafeCheckCapabilityOutput(StrictModel):
    """Output contract for ``CVE_SAFE_CHECK`` matching ``capabilities_catalog.json``."""

    execution_status: CapabilityExecutionStatus
    detection_status: DetectionStatus
    matched_template_ids: list[str] = Field(default_factory=list)
    matcher_names: list[str] = Field(default_factory=list)
    proofs: list[TemplateProof] = Field(default_factory=list)
    artifact_refs: list[str] = Field(default_factory=list)
    error_code: str | None = None


class SafeHttpVerifyMode(StrEnum):
    """Supported single-step proof-verified HTTP probe modes."""

    SSTI_ARITHMETIC = "SSTI_ARITHMETIC"
    CRLF_HEADER_INJECTION = "CRLF_HEADER_INJECTION"
    NOSQL_OPERATOR_DIFF = "NOSQL_OPERATOR_DIFF"
    CODE_EVAL_ARITHMETIC = "CODE_EVAL_ARITHMETIC"
    CMD_ECHO_CANARY = "CMD_ECHO_CANARY"


class SafeHttpProof(StrictModel):
    """Verified physical proof produced by ``SAFE_HTTP_VERIFY``."""

    verify_mode: SafeHttpVerifyMode
    matched_payload: str = Field(min_length=1, max_length=256)
    evidence_excerpt: str = Field(min_length=1, max_length=512)
    verified: bool = True


class SafeHttpVerifyCapabilityInput(StrictModel):
    """Input contract for single-step ``SAFE_HTTP_VERIFY`` (SSTI, CRLF, NoSQLi)."""

    target_url: str = Field(min_length=1)
    method: Literal["GET", "POST", "PUT", "PATCH"] = "GET"
    parameter_name: str = Field(min_length=1)
    parameter_location: InputLocation = InputLocation.QUERY
    verify_mode: SafeHttpVerifyMode
    payload_candidates: list[str] = Field(min_length=1, max_length=5)
    expected_marker: str | None = Field(default=None, max_length=128)
    auth_ref: str | None = None
    max_requests: int = Field(default=6, ge=1, le=10)
    timeout_seconds: int = Field(default=15, ge=1, le=60)
    risk_profile: RiskProfile = RiskProfile.LOW

    @field_validator("payload_candidates")
    @classmethod
    def validate_payloads(cls, values: list[str]) -> list[str]:
        cleaned: list[str] = []
        for item in values:
            if not item or len(item) > 256:
                raise ValueError("payload_candidates entries must be 1..256 chars")
            cleaned.append(item)
        return cleaned


class SafeHttpVerifyCapabilityOutput(StrictModel):
    """Output contract for ``SAFE_HTTP_VERIFY``."""

    execution_status: CapabilityExecutionStatus
    detection_status: DetectionStatus
    verify_mode: SafeHttpVerifyMode
    requests_sent: int = Field(default=0, ge=0)
    proofs: list[SafeHttpProof] = Field(default_factory=list)
    artifact_refs: list[str] = Field(default_factory=list)
    last_http_status: int | None = None
    last_response_excerpt: str | None = Field(default=None, max_length=256)
    error_code: str | None = None


class UnauthAccessMode(StrEnum):
    """Non-destructive probe modes for ``UNAUTH_ACCESS_CHECK`` (Plan 2 Contract B)."""

    NO_AUTH_HEADER = "NO_AUTH_HEADER"
    INVALID_BEARER_TOKEN = "INVALID_BEARER_TOKEN"


class UnauthAccessProof(StrictModel):
    """Verified proof that an endpoint exposes protected data without valid auth."""

    check_mode: UnauthAccessMode
    http_status: int = Field(ge=100, le=599)
    similarity_score: float = Field(ge=0.0, le=1.0)
    evidence_excerpt: str = Field(min_length=1, max_length=512)
    verified: bool = True


class UnauthAccessCapabilityInput(StrictModel):
    """Input contract for ``UNAUTH_ACCESS_CHECK`` (GET/HEAD only, bounded)."""

    target_url: str = Field(min_length=1)
    method: str = Field(default="GET", min_length=1)
    auth_ref: str | None = None
    check_modes: list[UnauthAccessMode] = Field(
        default_factory=lambda: [
            UnauthAccessMode.NO_AUTH_HEADER,
            UnauthAccessMode.INVALID_BEARER_TOKEN,
        ],
        min_length=1,
        max_length=2,
    )
    compare_with_authenticated_baseline: bool = True
    max_requests: int = Field(default=4, ge=1, le=4)
    timeout_seconds: int = Field(default=15, ge=1, le=60)
    risk_profile: RiskProfile = RiskProfile.LOW


class UnauthAccessCapabilityOutput(StrictModel):
    """Output contract for ``UNAUTH_ACCESS_CHECK``."""

    execution_status: CapabilityExecutionStatus
    detection_status: DetectionStatus
    requests_sent: int = Field(default=0, ge=0)
    proofs: list[UnauthAccessProof] = Field(default_factory=list)
    artifact_refs: list[str] = Field(default_factory=list)
    last_http_status: int | None = None
    last_response_excerpt: str | None = Field(default=None, max_length=256)
    error_code: str | None = None


class ValidationOutcome(StrEnum):
    """Terminal validation outcome matching ``tactics/sqli/sqli_testing.yaml``."""

    CONFIRMED = "CONFIRMED"
    NOT_CONFIRMED = "NOT_CONFIRMED"
    INCONCLUSIVE = "INCONCLUSIVE"
    ERROR = "ERROR"
    UNSUPPORTED = "UNSUPPORTED"
    POLICY_BLOCKED = "POLICY_BLOCKED"


class SingleStepRefinementFeedback(StrictModel):
    """Bounded, redacted feedback emitted by M3 for at most 1 Stage B refinement pass."""

    plan_id: str = Field(min_length=1)
    outcome: ValidationOutcome
    stop_reason: str | None = None
    requests_consumed: int = Field(default=0, ge=0)
    remaining_budget: int = Field(default=0, ge=0)
    http_status_observed: int | None = None
    signal_class: str | None = Field(default=None, max_length=64)
    redacted_excerpt: str = Field(default="", max_length=256)
    refinement_eligible: bool = False


class TestCaseExecutionRecord(StrictModel):
    """Execution record for a single planned test case."""

    __test__ = False

    test_case_id: str = Field(min_length=1)
    tactic_step_ref: str = Field(min_length=1)
    capability_id: str = Field(min_length=1)
    status: Literal["EXECUTED", "SKIPPED"]
    skip_reason: str | None = None
    http_output: HttpRequestCapabilityOutput | None = None
    sqli_output: SqliDetectionCapabilityOutput | None = None
    xss_output: XssDetectionCapabilityOutput | None = None
    browser_output: BrowserInteractionCapabilityOutput | None = None
    cve_output: CveSafeCheckCapabilityOutput | None = None
    safe_http_output: SafeHttpVerifyCapabilityOutput | None = None
    unauth_access_output: UnauthAccessCapabilityOutput | None = None
    triggered_stop_conditions: list[str] = Field(default_factory=list)


class PlanExecutionResult(StrictModel):
    """Aggregate Module 3 verdict and audit trail for one executed test plan."""

    plan_id: str = Field(min_length=1)
    hypothesis_ref: str = Field(min_length=1)
    outcome: ValidationOutcome
    stop_reason: str | None = None
    dbms_identified: str | None = None
    tested_techniques: list[SQLiTechnique] = Field(default_factory=list)
    confirmed_techniques: list[SQLiTechnique] = Field(default_factory=list)
    matched_template_ids: list[str] = Field(default_factory=list)
    proofs: list[SQLiProof | XSSProof | TemplateProof | SafeHttpProof | UnauthAccessProof] = Field(
        default_factory=list
    )
    artifact_refs: list[str] = Field(default_factory=list)
    case_results: list[TestCaseExecutionRecord] = Field(default_factory=list)
    estimated_requests_budget_used: int = Field(default=0, ge=0)
    refinement_feedback: SingleStepRefinementFeedback | None = None
