"""Evaluate OWASP A05:2025 detection (Whitebox/Graybox + Blackbox) on OWASP PyGoat."""

from __future__ import annotations

import sys
from collections.abc import Sequence
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts._benchmark_common import run_benchmark_cli  # noqa: E402

GROUND_TRUTH_PATH = (
    REPO_ROOT / "test-targets" / "benchmarks" / "ground_truth_pygoat.json"
)
DEFAULT_REPORT_PATH = REPO_ROOT / ".pytest_cache" / "reports" / "pygoat_a05_eval.json"


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for OWASP PyGoat A05 benchmark evaluation."""
    return run_benchmark_cli(
        target_name="pygoat",
        ground_truth_path=GROUND_TRUTH_PATH,
        default_port=8000,
        default_report_path=DEFAULT_REPORT_PATH,
        include_js_bundles=False,
        include_graphql=False,
        argv=argv,
    )


if __name__ == "__main__":
    raise SystemExit(main())
