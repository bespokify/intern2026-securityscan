"""Pydantic contracts for Plan 2 Contract B (Static) — Auth-Guard Surface Analysis."""

from __future__ import annotations

from pydantic import Field

from websecuritycheck.domain.models import StrictModel


class AuthGuardSurfaceRecord(StrictModel):
    """Static route middleware/decorator authentication coverage record."""

    route_id: str = Field(min_length=1)
    method: str = Field(min_length=1)
    path: str = Field(min_length=1)
    file_path: str = Field(min_length=1)
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    has_auth_middleware: bool = False
    middleware_names: tuple[str, ...] = ()
    route_group_prefix: str = "/"
    route_group_auth_ratio: float = Field(default=0.0, ge=0.0, le=1.0)
    is_likely_public_path: bool = False
    is_anomalous_unprotected: bool = False


class AuthGuardScanResult(StrictModel):
    """Aggregate result of static auth-guard surface analysis."""

    records: tuple[AuthGuardSurfaceRecord, ...] = ()
    anomalies: tuple[AuthGuardSurfaceRecord, ...] = ()


__all__ = ["AuthGuardScanResult", "AuthGuardSurfaceRecord"]
