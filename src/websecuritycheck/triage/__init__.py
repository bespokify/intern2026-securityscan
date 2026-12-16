"""Blackbox Lightweight Canary Triage package (isolated from deterministic static M2)."""

from __future__ import annotations

from .detectors import (
    DBMS_ERROR_SIGNATURES,
    XSS_CANARY_PAYLOAD,
    CMDiCanaryDetector,
    CRLFCanaryDetector,
    NoSQLiCanaryDetector,
    SQLiCanaryDetector,
    SSTICanaryDetector,
    XSSCanaryDetector,
    build_default_a05_canary_detectors,
)
from .models import (
    DEFAULT_DESTRUCTIVE_PATH_TOKENS,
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
from .runner import (
    CanaryBudgetExhaustedError,
    CanaryCircuitOpenError,
    CanaryHttpResponse,
    CanaryProbeClient,
    CanaryScopeViolationError,
    is_safe_canary_target,
    run_blackbox_canary_triage,
)

__all__ = [
    "DBMS_ERROR_SIGNATURES",
    "DEFAULT_DESTRUCTIVE_PATH_TOKENS",
    "XSS_CANARY_PAYLOAD",
    "CMDiCanaryDetector",
    "CRLFCanaryDetector",
    "CanaryBaseline",
    "CanaryBudgetExhaustedError",
    "CanaryCircuitOpenError",
    "CanaryConfig",
    "CanaryDetector",
    "CanaryEvidence",
    "CanaryHttpResponse",
    "CanaryProbeClient",
    "CanaryRunResult",
    "CanaryScopeViolationError",
    "CanarySignalRecord",
    "CanarySkipDiagnostic",
    "CanaryStopReason",
    "NoSQLiCanaryDetector",
    "SQLiCanaryDetector",
    "SSTICanaryDetector",
    "XSSCanaryDetector",
    "build_default_a05_canary_detectors",
    "is_safe_canary_target",
    "redact_headers",
    "redact_text",
    "run_blackbox_canary_triage",
]
