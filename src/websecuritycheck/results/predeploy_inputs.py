"""Leaf input finding models shared by pre-deploy reporting and unified mappers."""

from __future__ import annotations

from pydantic import Field

from websecuritycheck.domain.models import StrictModel


class ConfirmedFinding(StrictModel):
    """Proof-verified vulnerability confirmed by Module 3."""

    finding_id: str = Field(min_length=1)
    category: str = Field(min_length=1)
    cwe: str = Field(default="CWE-74")
    severity: str = Field(default="HIGH")
    endpoint: str = Field(min_length=1)
    parameter: str | None = None
    file_path: str | None = None
    line: int | None = Field(default=None, ge=1)
    proof_summary: str = Field(min_length=1)
    source: str = Field(default="M3_VERIFIED")
    rule_id: str | None = None
    refinement_applied: bool = False


class PotentialFinding(StrictModel):
    """Unverified static, CVE, or blackbox canary finding for developer review."""

    finding_id: str = Field(min_length=1)
    category: str = Field(min_length=1)
    source: str = Field(min_length=1)
    endpoint: str = Field(min_length=1)
    parameter: str | None = None
    file_path: str | None = None
    line: int | None = Field(default=None, ge=1)
    confidence: str = Field(default="MEDIUM")
    rationale: str = Field(min_length=1)


class ConfigFinding(StrictModel):
    """Passive web configuration finding (headers, cookies, tls, cors)."""

    check: str = Field(min_length=1)
    severity: str = Field(default="LOW")
    title: str = Field(min_length=1)
    detail: str = Field(default="")


__all__ = [
    "ConfigFinding",
    "ConfirmedFinding",
    "PotentialFinding",
]
