"""Blackbox Lightweight Canary Triage package (isolated from deterministic static M2)."""

from __future__ import annotations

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
    "DEFAULT_DESTRUCTIVE_PATH_TOKENS",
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
    "is_safe_canary_target",
    "redact_headers",
    "redact_text",
    "run_blackbox_canary_triage",
]
