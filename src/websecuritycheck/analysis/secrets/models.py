"""Pydantic contracts for Plan 2 Contract A — Secrets Scanning."""

from __future__ import annotations

from typing import Literal

from pydantic import Field

from websecuritycheck.domain.models import StrictModel


class SecretFindingRecord(StrictModel):
    """Hard-masked secret finding safe for reporting and AI Context Triage."""

    secret_id: str = Field(min_length=1)
    detector_id: str = Field(min_length=1)
    file_path: str = Field(min_length=1)
    line: int = Field(ge=1)
    masked_preview: str = Field(min_length=1)
    entropy: float = Field(ge=0.0)
    is_test_or_example_path: bool = False
    redacted_context_lines: tuple[str, ...] = ()
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"] = "HIGH"


class SecretScanResult(StrictModel):
    """Summary of a deterministic repository secrets scan."""

    findings: tuple[SecretFindingRecord, ...] = ()
    files_scanned: int = Field(default=0, ge=0)
    skipped_files: int = Field(default=0, ge=0)


__all__ = ["SecretFindingRecord", "SecretScanResult"]
