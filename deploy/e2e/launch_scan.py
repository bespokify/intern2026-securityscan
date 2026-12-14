"""Entry point for the e2e runtime — drives the PUBLIC InjectionScanner API.

Unlike ``launch_e2e.py`` (which monkeypatches the hardcoded demo), this calls
the real parametrized surface:

    from websecuritycheck import InjectionScanner
    scanner = InjectionScanner(model=..., scope=[...])
    report  = scanner.scan(target=..., source=..., auth=..., categories=[...])

It is the live proof that the wrap works end to end. Once the vertical is on
PyPI with its runtime, ``python -m websecuritycheck scan ...`` replaces this.

Environment:
    LAB_URL     target base URL on the container network (default express-lab:4101)
    LAB_SOURCE  source repo to analyze (default the express lab)
    REPORT      HTML report path (.pdf written alongside)
    USE_LLM     "1" LLM planner (needs OPENAI_API_KEY in mounted .env); "0" deterministic
    CATEGORIES  comma list, default "sqli,xss"
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

REPO = Path(os.environ.get("REPO_ROOT", "/work"))
# src/ first so the mounted (edited) package wins; repo root + examples for the
# transitional report renderer and tactic fixtures.
for p in (REPO / "src", REPO, REPO / "examples"):
    sys.path.insert(0, str(p))

from websecuritycheck import InjectionScanner  # noqa: E402

LAB_URL = os.environ.get("LAB_URL", "http://express-lab:4101")
LAB_SOURCE = os.environ.get(
    "LAB_SOURCE", str(REPO / "test-targets" / "a05-labs" / "express-lab")
)
REPORT = Path(os.environ.get("REPORT", str(REPO / "reports" / "scan_api_report.html")))
USE_LLM = os.environ.get("USE_LLM", "0") == "1"
CATEGORIES = [c.strip() for c in os.environ.get("CATEGORIES", "sqli,xss").split(",") if c.strip()]
AUTH = {"Authorization": "Bearer lab-demo-token"}

print(
    f"[launch_scan] target={LAB_URL} source={LAB_SOURCE} use_llm={USE_LLM} "
    f"categories={CATEGORIES}",
    flush=True,
)

scanner = InjectionScanner(
    model=os.environ.get("WEBSEC_MODEL", "openai:gpt-4o"),
    scope=[LAB_URL],
    deterministic=not USE_LLM,
    env_file=str(REPO / ".env"),
)
report = scanner.scan(
    target=LAB_URL,
    source=LAB_SOURCE,
    auth=AUTH,
    categories=CATEGORIES,
    approved_by="deploy/e2e launch_scan",
)

print("\n==== RESULT ====", flush=True)
print("status:", report.status)
for line in report.trace:
    print("  -", line)
print("findings:")
for f in report.findings:
    print(f"  [{f.verdict}] {f.category} {f.method} {f.path} param={f.parameter} ({f.tool})")
    if f.sink_file:
        print(f"      sink {f.sink_file}:{f.sink_line}")
print("not_validated:")
for nv in report.not_validated:
    print(f"  [{nv.status}] {nv.category} {nv.path} param={nv.parameter}")

REPORT.parent.mkdir(parents=True, exist_ok=True)
report.render_html(REPORT, title="A05 Injection — InjectionScanner API verdict")
ok = report.render_pdf(REPORT.with_suffix(".pdf"))
print(f"\n[report] html={REPORT} pdf={'ok' if ok else 'FAILED'}", flush=True)
raise SystemExit(0 if report.findings or report.not_validated else 1)
