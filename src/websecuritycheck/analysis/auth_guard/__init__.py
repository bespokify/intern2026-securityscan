"""Plan 2 Contract B (Static) — Auth-Guard middleware coverage analyzer."""

from .analyzer import analyze_auth_guard_surface
from .models import AuthGuardScanResult, AuthGuardSurfaceRecord

__all__ = ["AuthGuardScanResult", "AuthGuardSurfaceRecord", "analyze_auth_guard_surface"]
