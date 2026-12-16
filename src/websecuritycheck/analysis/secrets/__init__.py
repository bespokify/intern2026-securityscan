"""Plan 2 Contract A — Hard-masked repository secrets scanner."""

from .models import SecretFindingRecord, SecretScanResult
from .scanner import scan_repository_secrets

__all__ = ["SecretFindingRecord", "SecretScanResult", "scan_repository_secrets"]
