"""Pydantic contracts for Plan 2 Contract C — App & API Misconfiguration Audit."""

from __future__ import annotations

from typing import Literal

from pydantic import Field

from websecuritycheck.domain.models import StrictModel


class MisconfigAuditRecord(StrictModel):
    """Evidence-backed static or dynamic application/API misconfiguration finding."""

    audit_id: str = Field(min_length=1)
    category: str = Field(min_length=1)
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] = "MEDIUM"
    source: Literal["STATIC_CONFIG", "DYNAMIC_PROBE"] = "STATIC_CONFIG"
    title: str = Field(min_length=1)
    detail: str = Field(default="")
    target_or_file: str = Field(min_length=1)
    line: int | None = Field(default=None, ge=1)
    evidence_excerpt: str = Field(default="", max_length=512)
    is_deploy_blocker: bool = False


__all__ = ["MisconfigAuditRecord"]
