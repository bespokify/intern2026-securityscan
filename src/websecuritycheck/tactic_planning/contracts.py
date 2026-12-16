"""Typed MVP contracts for the two capabilities a SQLi plan may use.

`HTTP_REQUEST@1.0` establishes a baseline and `SQLI_DETECTION@1.0` runs the
bounded detection. The planner never sees these full I/O shapes: it only sets
the narrow, safe subset in `HttpRequestArgs` / `SqliDetectionArgs` (techniques,
sample count, budgets below the ceilings). Opaque request/baseline references
are bound by code at the Module 3 handoff, never chosen by a model.

`SQLiSafetyPolicy` is the executable ceiling. Prose inside a tactic cannot
loosen it; the stricter of this policy and the generic `ExecutionPolicy` always
wins (enforced in `planning.validation`). The policy and the capability set each
expose a stable fingerprint so a tactic's compatibility can be re-checked
whenever either changes.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable
from enum import StrEnum
from typing import Protocol, runtime_checkable

from pydantic import Field, field_validator, model_validator

from ..domain.enums import InputLocation
from ..domain.models import StrictModel

#: Injection-hint bounds, kept identical to the Module 3 SQLI_DETECTION input
#: (websecuritycheck.validation.models) so a hint the planner may choose is one
#: the executor will accept.
_MAX_INJECTION_HINT_LENGTH = 64
_CLI_FLAG_LIKE_RE = re.compile(r"^\s*-+[A-Za-z]")


def _validate_injection_affix(value: str | None) -> str | None:
    """Guard a planner-chosen prefix/suffix: no control chars, no CLI-flag shape."""
    if value is None or value == "":
        return None
    if len(value) > _MAX_INJECTION_HINT_LENGTH:
        raise ValueError(
            f"injection prefix/suffix must be at most {_MAX_INJECTION_HINT_LENGTH} characters"
        )
    if any(ord(ch) < 32 or ch == "\x7f" for ch in value):
        raise ValueError("injection prefix/suffix must not contain control characters")
    if _CLI_FLAG_LIKE_RE.match(value):
        raise ValueError("injection prefix/suffix must not look like a CLI flag")
    return value

CONTRACT_VERSION = "1.0"


class SQLiTechnique(StrEnum):
    ERROR = "ERROR"
    BOOLEAN = "BOOLEAN"
    UNION = "UNION"
    TIME = "TIME"


class RiskProfile(StrEnum):
    LOW = "LOW"


class DetectionStatus(StrEnum):
    VERIFIED = "VERIFIED"
    HEURISTIC_ONLY = "HEURISTIC_ONLY"
    NOT_DETECTED = "NOT_DETECTED"
    INTERRUPTED = "INTERRUPTED"
    ERROR = "ERROR"


def _canonical_hash(payload: object) -> str:
    """SHA-256 over canonical JSON, so formatting never changes identity."""
    text = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------- #
# Safety policy
# --------------------------------------------------------------------------- #


@runtime_checkable
class SafetyPolicy(Protocol):
    """The two members Stage A/B rely on across every category's policy.

    `enabled` fails closed (planning is refused until an assessment authorizes
    active testing); `fingerprint()` gives the policy a stable identity for the
    tactic compatibility fingerprint. Each category defines its own concrete
    policy (`SQLiSafetyPolicy`, `XssSafetyPolicy`, ...) with its own ceilings.
    """

    enabled: bool

    def fingerprint(self) -> str: ...


class SQLiSafetyPolicy(StrictModel):
    """Strict ceilings for SQLi testing, defaulting to the reference tactic.

    `enabled` defaults to False so planning fails closed until an assessment
    explicitly authorizes active SQLi testing. Every numeric field is a ceiling
    a plan may come in under, never a grant it may exceed.
    """

    enabled: bool = False
    risk_profile: RiskProfile = RiskProfile.LOW
    allowed_techniques: list[SQLiTechnique] = Field(
        default_factory=lambda: [
            SQLiTechnique.ERROR,
            SQLiTechnique.BOOLEAN,
            SQLiTechnique.UNION,
            SQLiTechnique.TIME,
        ]
    )
    primary_detection_max_requests: int = Field(default=150, ge=1)
    time_detection_max_requests: int = Field(default=100, ge=1)
    aggregate_max_requests: int = Field(default=250, ge=1)
    detection_timeout_seconds: int = Field(default=120, ge=1)
    require_stable_baseline_for_time: bool = True
    allow_enumeration: bool = False
    allow_data_dump: bool = False
    allow_os_shell: bool = False
    allow_file_rw: bool = False
    allow_waf_bypass: bool = False

    @model_validator(mode="after")
    def validate_ceilings(self) -> SQLiSafetyPolicy:
        if not self.allowed_techniques:
            raise ValueError("SQLiSafetyPolicy must allow at least one technique")
        if len(set(self.allowed_techniques)) != len(self.allowed_techniques):
            raise ValueError("SQLiSafetyPolicy.allowed_techniques must be unique")
        if self.primary_detection_max_requests > self.aggregate_max_requests:
            raise ValueError("primary detection budget cannot exceed the aggregate budget")
        if self.time_detection_max_requests > self.aggregate_max_requests:
            raise ValueError("time detection budget cannot exceed the aggregate budget")
        return self

    def fingerprint(self) -> str:
        """Stable identity of the policy, for the compatibility fingerprint."""
        return _canonical_hash(self.model_dump(mode="json"))

    def max_requests_for(self, technique: SQLiTechnique) -> int:
        if technique == SQLiTechnique.TIME:
            return self.time_detection_max_requests
        return self.primary_detection_max_requests


# --------------------------------------------------------------------------- #
# HTTP_REQUEST@1.0
# --------------------------------------------------------------------------- #


class HttpRequestArgs(StrictModel):
    """The only HTTP_REQUEST fields a planner is allowed to choose."""

    sample_count: int = Field(default=2, ge=2, le=5)
    timeout_seconds: int = Field(default=15, ge=1)


class HttpRequestInput(StrictModel):
    """Full HTTP_REQUEST@1.0 input; code adds the opaque references."""

    request_template_ref: str = Field(min_length=1)
    sample_count: int = Field(default=2, ge=2, le=5)
    timeout_seconds: int = Field(default=15, ge=1)
    policy_context_ref: str = Field(min_length=1)


class HttpRequestOutput(StrictModel):
    baseline_ready: bool
    target_stable: bool
    auth_failure_detected: bool = False
    rate_limited: bool = False
    waf_or_filter_detected: bool = False
    control_observation_refs: list[str] = Field(default_factory=list)
    evidence_refs: list[str] = Field(default_factory=list)
    error: str | None = None


# --------------------------------------------------------------------------- #
# SQLI_DETECTION@1.0
# --------------------------------------------------------------------------- #


class SqliDetectionArgs(StrictModel):
    """The only SQLI_DETECTION fields a planner is allowed to choose."""

    techniques: list[SQLiTechnique] = Field(min_length=1)
    risk_profile: RiskProfile = RiskProfile.LOW
    max_requests: int = Field(ge=1)
    timeout_seconds: int = Field(ge=1)
    dbms_hint: str | None = None
    #: White-box injection context the planner reads off the sink code and the
    #: executor forwards to sqlmap: how to break out of the query (prefix),
    #: close it (suffix), and the UNION column count when the sink is a SELECT.
    injection_prefix: str | None = Field(default=None, max_length=_MAX_INJECTION_HINT_LENGTH)
    injection_suffix: str | None = Field(default=None, max_length=_MAX_INJECTION_HINT_LENGTH)
    union_columns: int | None = Field(default=None, ge=1, le=20)

    _check_affix = field_validator("injection_prefix", "injection_suffix")(
        staticmethod(_validate_injection_affix)
    )

    @model_validator(mode="after")
    def techniques_unique(self) -> SqliDetectionArgs:
        if len(set(self.techniques)) != len(self.techniques):
            raise ValueError("SqliDetectionArgs.techniques must be unique")
        return self


class SqliDetectionInput(StrictModel):
    """Full SQLI_DETECTION@1.0 input; code adds the opaque references."""

    request_template_ref: str = Field(min_length=1)
    parameter_name: str = Field(min_length=1)
    parameter_location: InputLocation
    techniques: list[SQLiTechnique] = Field(min_length=1)
    baseline_observation_refs: list[str] = Field(default_factory=list)
    risk_profile: RiskProfile = RiskProfile.LOW
    max_requests: int = Field(ge=1)
    timeout_seconds: int = Field(ge=1)
    dbms_hint: str | None = None
    injection_prefix: str | None = Field(default=None, max_length=_MAX_INJECTION_HINT_LENGTH)
    injection_suffix: str | None = Field(default=None, max_length=_MAX_INJECTION_HINT_LENGTH)
    union_columns: int | None = Field(default=None, ge=1, le=20)


class DetectionProof(StrictModel):
    """Evidence for one technique. A tool's boolean flag alone cannot satisfy it."""

    technique: SQLiTechnique
    verified: bool
    control_observation_refs: list[str] = Field(min_length=1)
    test_observation_refs: list[str] = Field(min_length=1)
    evidence_refs: list[str] = Field(min_length=1)


class SqliDetectionOutput(StrictModel):
    detection_status: DetectionStatus
    tested_techniques: list[SQLiTechnique] = Field(default_factory=list)
    confirmed_techniques: list[SQLiTechnique] = Field(default_factory=list)
    heuristic_signal_detected: bool = False
    target_stable: bool = True
    blocked: bool = False
    proofs: list[DetectionProof] = Field(default_factory=list)
    observation_refs: list[str] = Field(default_factory=list)
    redacted_evidence_refs: list[str] = Field(default_factory=list)
    requests_used: int = Field(default=0, ge=0)
    error: str | None = None


# --------------------------------------------------------------------------- #
# XSS_DETECTION@1.0 + BROWSER_INTERACTION@1.0
# --------------------------------------------------------------------------- #


class XssSafetyPolicy(StrictModel):
    """Strict ceilings for XSS testing, defaulting to the reference tactic.

    Like `SQLiSafetyPolicy` it fails closed (`enabled` is False until an
    assessment authorizes active XSS testing) and every numeric field is a
    ceiling. XSS has no technique axis, so there are no per-technique budgets;
    the browser-verification step and stored/out-of-band payloads are gated by
    explicit flags instead.
    """

    enabled: bool = False
    risk_profile: RiskProfile = RiskProfile.LOW
    detection_max_requests: int = Field(default=150, ge=1)
    aggregate_max_requests: int = Field(default=250, ge=1)
    detection_timeout_seconds: int = Field(default=120, ge=1)
    allow_browser_verification: bool = True
    allow_stored_xss: bool = False
    allow_oob_callbacks: bool = False

    @model_validator(mode="after")
    def validate_ceilings(self) -> XssSafetyPolicy:
        if self.detection_max_requests > self.aggregate_max_requests:
            raise ValueError("detection budget cannot exceed the aggregate budget")
        return self

    def fingerprint(self) -> str:
        """Stable identity of the policy, for the compatibility fingerprint."""
        return _canonical_hash(self.model_dump(mode="json"))


class XssDetectionArgs(StrictModel):
    """The only XSS_DETECTION fields a planner is allowed to choose.

    No techniques, no dbms, no injection affix - XSS detection is tool-managed
    (Dalfox), so the planner only sets the risk profile and the budgets.
    """

    risk_profile: RiskProfile = RiskProfile.LOW
    max_requests: int = Field(ge=1)
    timeout_seconds: int = Field(ge=1)


class XssDetectionInput(StrictModel):
    """Full XSS_DETECTION@1.0 input; code adds the opaque references."""

    request_template_ref: str = Field(min_length=1)
    parameter_name: str = Field(min_length=1)
    parameter_location: InputLocation
    baseline_observation_refs: list[str] = Field(default_factory=list)
    risk_profile: RiskProfile = RiskProfile.LOW
    max_requests: int = Field(ge=1)
    timeout_seconds: int = Field(ge=1)


class BrowserInteractionArgs(StrictModel):
    """The only BROWSER_INTERACTION fields a planner is allowed to choose.

    The canary token and candidate payload reference are resolved by code at
    execution time, so the planner sets only the timeout.
    """

    timeout_seconds: int = Field(default=30, ge=1)


# --------------------------------------------------------------------------- #
# SAFE_HTTP_VERIFY@1.0 (CRLF / CODE / SSTI / NoSQL single-step verification)
# --------------------------------------------------------------------------- #


class SafeHttpVerifyMode(StrEnum):
    """The four location-aware verification modes the SDK adapter supports.

    The string values mirror ``websecuritycheck.validation.models.SafeHttpVerifyMode``
    exactly, because the Module 3 executor rebuilds its own enum from the plan's
    ``verify_mode`` string. Kept local here so Stage A/B never imports the SDK
    execution layer.
    """

    SSTI_ARITHMETIC = "SSTI_ARITHMETIC"
    CRLF_HEADER_INJECTION = "CRLF_HEADER_INJECTION"
    NOSQL_OPERATOR_DIFF = "NOSQL_OPERATOR_DIFF"
    CODE_EVAL_ARITHMETIC = "CODE_EVAL_ARITHMETIC"


#: Deterministic, non-destructive probe candidates per verify mode, with the
#: expected marker the executor looks for (None when the mode proves itself
#: structurally rather than by a reflected marker). Payloads are CODE's to pick,
#: never a model's: the planner only orders the case and sets the budgets.
#:
#: - The two arithmetic modes use the product 191*193 = 36863, a value unlikely
#:   to occur by chance in a baseline response, across common template/eval
#:   syntaxes; a proof needs the marker present in the probe and absent in the
#:   baseline, with the raw payload NOT reflected (i.e. actually evaluated).
#: - CRLF injects a unique canary header via a real CR/LF; the proof is a new
#:   response header matching the injected name, absent from the baseline.
#: - NoSQL uses query-operator overrides ([$ne]/[$gt]/[$regex]) that widen a
#:   result set; the proof is strictly more returned items than the baseline.
_ARITHMETIC_MARKER = "36863"
SAFE_HTTP_PAYLOADS: dict[SafeHttpVerifyMode, tuple[tuple[str, ...], str | None]] = {
    SafeHttpVerifyMode.CRLF_HEADER_INJECTION: (
        ("wsc\r\nX-Wsc-Canary: wsc_marker", "wsc\r\nX-Wsc-Verify: wsc_marker"),
        None,
    ),
    SafeHttpVerifyMode.CODE_EVAL_ARITHMETIC: (
        ("191*193", "(191*193)", "191 * 193"),
        _ARITHMETIC_MARKER,
    ),
    SafeHttpVerifyMode.SSTI_ARITHMETIC: (
        ("${191*193}", "{{191*193}}", "#{191*193}", "<%= 191*193 %>"),
        _ARITHMETIC_MARKER,
    ),
    SafeHttpVerifyMode.NOSQL_OPERATOR_DIFF: (
        ("[$ne]=wsc_nomatch", "[$gt]=", "[$regex]=.*"),
        None,
    ),
}

#: Hard ceilings the SDK adapter enforces on every SAFE_HTTP_VERIFY request.
SAFE_HTTP_MAX_PAYLOAD_CANDIDATES = 5
SAFE_HTTP_MAX_REQUESTS = 10
SAFE_HTTP_MAX_TIMEOUT_SECONDS = 60


class SafeHttpSafetyPolicy(StrictModel):
    """Strict ceilings for single-step SAFE_HTTP_VERIFY testing.

    Like the other category policies it fails closed (``enabled`` is False until
    an assessment authorizes active testing) and every numeric field is a ceiling
    a plan may come in under. The verification is non-destructive by construction
    (one bounded baseline + a few benign probes), so there is no technique axis;
    the per-request bounds mirror the SDK adapter's own hard limits.
    """

    enabled: bool = False
    risk_profile: RiskProfile = RiskProfile.LOW
    detection_max_requests: int = Field(
        default=SAFE_HTTP_MAX_REQUESTS, ge=1, le=SAFE_HTTP_MAX_REQUESTS
    )
    aggregate_max_requests: int = Field(default=20, ge=1)
    detection_timeout_seconds: int = Field(
        default=30, ge=1, le=SAFE_HTTP_MAX_TIMEOUT_SECONDS
    )
    max_payload_candidates: int = Field(
        default=SAFE_HTTP_MAX_PAYLOAD_CANDIDATES, ge=1, le=SAFE_HTTP_MAX_PAYLOAD_CANDIDATES
    )

    @model_validator(mode="after")
    def validate_ceilings(self) -> SafeHttpSafetyPolicy:
        if self.detection_max_requests > self.aggregate_max_requests:
            raise ValueError("detection budget cannot exceed the aggregate budget")
        return self

    def fingerprint(self) -> str:
        """Stable identity of the policy, for the compatibility fingerprint."""
        return _canonical_hash(self.model_dump(mode="json"))


class SafeHttpVerifyArgs(StrictModel):
    """The only SAFE_HTTP_VERIFY fields carried in a plan's capability_arguments.

    ``verify_mode`` and ``payload_candidates`` are chosen by CODE from the
    category (never authored by a model), so this model is the admission contract
    the assembled plan must satisfy, not a surface the planner fills in. The
    executor adds the opaque target/parameter/auth references at Module 3.
    """

    verify_mode: SafeHttpVerifyMode
    payload_candidates: list[str] = Field(
        min_length=1, max_length=SAFE_HTTP_MAX_PAYLOAD_CANDIDATES
    )
    expected_marker: str | None = Field(default=None, max_length=128)
    risk_profile: RiskProfile = RiskProfile.LOW
    max_requests: int = Field(ge=1, le=SAFE_HTTP_MAX_REQUESTS)
    timeout_seconds: int = Field(ge=1, le=SAFE_HTTP_MAX_TIMEOUT_SECONDS)

    @model_validator(mode="after")
    def payloads_non_empty(self) -> SafeHttpVerifyArgs:
        if any(not p for p in self.payload_candidates):
            raise ValueError("SafeHttpVerifyArgs.payload_candidates must not contain empty strings")
        return self


# --------------------------------------------------------------------------- #
# Capability registry
# --------------------------------------------------------------------------- #


class CapabilityContract(StrictModel):
    """One capability's identity and the planner-facing argument model name."""

    capability_id: str
    version: str
    args_model: str
    input_model: str
    output_model: str


CAPABILITY_CONTRACTS: dict[str, CapabilityContract] = {
    "HTTP_REQUEST": CapabilityContract(
        capability_id="HTTP_REQUEST",
        version=CONTRACT_VERSION,
        args_model="HttpRequestArgs",
        input_model="HttpRequestInput",
        output_model="HttpRequestOutput",
    ),
    "SQLI_DETECTION": CapabilityContract(
        capability_id="SQLI_DETECTION",
        version=CONTRACT_VERSION,
        args_model="SqliDetectionArgs",
        input_model="SqliDetectionInput",
        output_model="SqliDetectionOutput",
    ),
    "XSS_DETECTION": CapabilityContract(
        capability_id="XSS_DETECTION",
        version=CONTRACT_VERSION,
        args_model="XssDetectionArgs",
        input_model="XssDetectionInput",
        output_model="XssDetectionOutput",
    ),
    "BROWSER_INTERACTION": CapabilityContract(
        capability_id="BROWSER_INTERACTION",
        version=CONTRACT_VERSION,
        args_model="BrowserInteractionArgs",
        input_model="BrowserInteractionInput",
        output_model="BrowserInteractionOutput",
    ),
    "SAFE_HTTP_VERIFY": CapabilityContract(
        capability_id="SAFE_HTTP_VERIFY",
        version=CONTRACT_VERSION,
        args_model="SafeHttpVerifyArgs",
        input_model="SafeHttpVerifyCapabilityInput",
        output_model="SafeHttpVerifyCapabilityOutput",
    ),
}

_ARGS_MODELS: dict[str, type[StrictModel]] = {
    "HTTP_REQUEST": HttpRequestArgs,
    "SQLI_DETECTION": SqliDetectionArgs,
    "XSS_DETECTION": XssDetectionArgs,
    "BROWSER_INTERACTION": BrowserInteractionArgs,
    "SAFE_HTTP_VERIFY": SafeHttpVerifyArgs,
}


def validate_capability_arguments(capability_id: str, arguments: dict) -> list[str]:
    """Validate a plan's per-case arguments against the capability's arg model.

    Returns one message per problem, empty when the arguments are admissible.
    An unknown capability is itself a violation - the planner may only name
    capabilities the registry declares.
    """
    model = _ARGS_MODELS.get(capability_id)
    if model is None:
        return [f"capability {capability_id} is not in the MVP capability registry"]
    try:
        model.model_validate(arguments)
    except Exception as exc:  # pydantic ValidationError, kept bounded
        return [f"{capability_id} arguments invalid: {exc}"]
    return []


def capability_fingerprint(capability_ids: Iterable[str] | None = None) -> str:
    """Stable identity of a capability contract set, version included.

    Pass a category's own capability subset (``spec.capability_set``) so adding a
    new capability to the global registry never changes another category's
    fingerprint. With no argument it hashes every registered contract - the
    historical behaviour, retained for back-compat.
    """
    cids = sorted(capability_ids) if capability_ids is not None else sorted(CAPABILITY_CONTRACTS)
    payload = {cid: CAPABILITY_CONTRACTS[cid].model_dump(mode="json") for cid in cids}
    return _canonical_hash(payload)
