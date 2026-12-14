"""WebSecurityCheck SDK - public surface.

Only the entry point and the result types are public. Everything else in
this package is internal and may change without notice.

    from websecuritycheck import SecurityChecker

    checker = SecurityChecker(model="openai:gpt-4o-mini", scope=["https://myapp.com"])
    result = checker.check_headers(target="https://myapp.com")

    result.status     # passed | issues_found | partial | failed
    result.findings   # problems in the target
    result.errors     # failures of the SDK, a tool, or the model
    result.trace      # every step the agent took
"""

#: Reported in every SARIF export, so a report says which SDK produced it.
#: Kept in step with `version` in pyproject.toml.
#:
#: Defined **before** the re-exports below, and that order is load-bearing.
#: `results/export.py` reads this name, and it is imported as part of the
#: chain those lines start - so a version assigned after them is not there
#: yet when the chain asks for it.
__version__ = "0.1.0"

from .checker import SecurityChecker
from .memory import SQLiteTargetStore, TargetStore
from .results.models import (
    CheckResult,
    ErrorInfo,
    Finding,
    RunDiff,
    TraceStep,
)

__all__ = [
    "CheckResult",
    "ErrorInfo",
    "Finding",
    "InjectionScanner",
    "RunDiff",
    "SQLiteTargetStore",
    "SecurityChecker",
    "TargetStore",
    "TraceStep",
    "__version__",
]


def __getattr__(name: str):
    """Lazy export of the injection vertical.

    ``InjectionScanner`` pulls in the full M1->M3 pipeline (and heavy optional
    deps: strands, tree-sitter, opengrep adapters). Importing the package for
    the passive checks must not pay that cost, so it is resolved on first use.
    """
    if name == "InjectionScanner":
        from .vertical import InjectionScanner

        return InjectionScanner
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
