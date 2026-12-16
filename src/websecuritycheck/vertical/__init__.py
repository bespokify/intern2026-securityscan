"""The A05 injection vertical — typed public surface.

Parallel to :class:`websecuritycheck.SecurityChecker` (the passive checks),
but for the *active* injection vertical: one typed call, one structured
result, wrapping M1 recon -> M2 opengrep taint -> M3 tactic-plan + validate.

    from websecuritycheck.vertical import InjectionScanner

    scanner = InjectionScanner(model="openai:gpt-4o", scope=["http://localhost:4101"])
    report = scanner.scan(
        target="http://localhost:4101",
        source="test-targets/a05-labs/express-lab",
        auth={"Authorization": "Bearer lab-demo-token"},
        categories=["sqli", "xss"],
    )
    report.status          # confirmed_vulnerable | issues_found | partial | failed
    report.findings        # one per endpoint M3 validated
    report.not_validated   # hypotheses with no wired validator (manual review)
"""

from __future__ import annotations

from .injection import (
    InjectionFinding,
    InjectionReport,
    InjectionScanner,
    NotValidatedItem,
)

__all__ = [
    "InjectionFinding",
    "InjectionReport",
    "InjectionScanner",
    "NotValidatedItem",
]
