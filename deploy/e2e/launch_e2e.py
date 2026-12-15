"""Entry point for the e2e runtime container.

Runs the project's own ``examples/run_lab_e2e.py`` against a target reachable
over the container network, WITHOUT editing any project source. It imports the
demo as a module and overrides only the ``LAB_URL`` constant, then calls its
``_run()``.

This indirection is a stopgap: the demo still hardcodes the target, the source
path and the auth headers, and still pulls its deterministic planner from the
test suite. Collapsing this launcher into a real parametrized entry point
(``InjectionScanner.scan(...)`` / ``python -m websecuritycheck scan ...``) is
the whole point of ``docs/WRAP_SDK_STRATEGY.md`` — once that lands, this file
is deleted.

Environment:
    LAB_URL   target base URL on the container network (default express-lab:4101)
    REPORT    where to write the HTML report (.pdf is written alongside it)
    USE_LLM   "1" to use the LLM planner (needs OPENAI_API_KEY in the mounted
              repo's .env); "0" for the deterministic planner (no SQLi hints).
"""

from __future__ import annotations

import asyncio
import importlib.util
import os
import sys
from pathlib import Path

REPO = Path(os.environ.get("REPO_ROOT", "/work"))
LAB_URL = os.environ.get("LAB_URL", "http://express-lab:4101")
REPORT = Path(os.environ.get("REPORT", str(REPO / "reports" / "lab_a05_report_e2e.html")))
USE_LLM = os.environ.get("USE_LLM", "0") == "1"

# run_lab_e2e.py auto-adds src/, the repo root and tests/ to sys.path at import
# time, but relies on being launched with its own dir on sys.path for
# `import lab_report`. Add examples/ here so the module import succeeds.
sys.path.insert(0, str(REPO / "examples"))

spec = importlib.util.spec_from_file_location(
    "run_lab_e2e", str(REPO / "examples" / "run_lab_e2e.py")
)
assert spec and spec.loader
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

# The only override: where the live target lives (DNS name on the container net).
module.LAB_URL = LAB_URL

REPORT.parent.mkdir(parents=True, exist_ok=True)
print(f"[launch] LAB_URL={LAB_URL}  USE_LLM={USE_LLM}  REPORT={REPORT}", flush=True)
raise SystemExit(asyncio.run(module._run(use_llm=USE_LLM, report_path=REPORT)))
