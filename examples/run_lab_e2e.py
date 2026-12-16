r"""Full A05 vertical against a running lab, both categories in one run.

    # Windows: .\scripts\labs-up.ps1   (express-lab on :4101)
    # WSL, with opengrep + sqlmap + dalfox on PATH:
    ./.venv-wsl/bin/python examples/run_lab_e2e.py                  # LLM planner (needs key)
    ./.venv-wsl/bin/python examples/run_lab_e2e.py --deterministic  # no LLM (SQLi: no hints)

One command, one combined report for SQL injection AND cross-site scripting. M1
recon and M2 analysis run ONCE (same lab, same scan); the run then plans and
executes each category under its own spec - SQLi via sqlmap with white-box
injection hints, XSS via Dalfox - and writes every endpoint into a single HTML
report. This is the end-to-end proof that the tactic-planning vertical is
multi-category, not SQLi-only.

Needs the lab running (WSL reaches Docker Desktop at localhost) plus opengrep,
sqlmap and dalfox on PATH. The LLM planner (default) needs OPENAI_API_KEY - it is
what lets the SQLi planner read the sink code and derive the hints that confirm.
"""

from __future__ import annotations

import argparse
import asyncio
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "tests"))
sys.path.insert(0, str(REPO_ROOT / "tests" / "test_tactic_planning"))

from test_tactic_planning._factories import (  # noqa: E402
    WSTG_DIR,
    enabled_safe_http_policy,
    enabled_xss_policy,
    reference_tactic_document,
    safe_http_tactic_document,
    valid_plan_draft,
    valid_safe_http_plan_draft,
    xss_tactic_document,
)

from lab_report import render_pdf, write_report  # noqa: E402
from websecuritycheck.analysis import (  # noqa: E402
    DEFAULT_A05_RULESETS_DIR,
    LocalOpengrepAdapter,
    build_reviewed_a05_trust_policy,
)
from websecuritycheck.domain import (  # noqa: E402
    AssessmentConfig,
    Id,
    ScopeApprovalRecord,
    TestingMode,
)
from websecuritycheck.domain.analysis_models import VulnerabilityCategory  # noqa: E402
from websecuritycheck.domain.models import ExecutionPolicy  # noqa: E402
from websecuritycheck.hypothesis import generate_hypotheses  # noqa: E402
from websecuritycheck.pipeline import (  # noqa: E402
    ReconAuthConfig,
    ReconProfile,
    build_multi_source_recon_steps,
    collect_m1_with_diagnostics,
    run_module2,
)
from websecuritycheck.tactic_planning.contracts import SQLiSafetyPolicy  # noqa: E402
from websecuritycheck.tactic_planning.predeploy_bridge import (  # noqa: E402
    CATEGORY_CWE,
    CATEGORY_SEVERITY,
    build_report_from_executed,
)
from websecuritycheck.tactic_planning.stage_a import (  # noqa: E402
    FakeTacticAuthor,
    FileTacticRegistry,
    RecordedWstgAdapter,
)
from websecuritycheck.tactic_planning.stage_b import (  # noqa: E402
    FakePlanner,
    PlanningStatus,
    StopCondition,
    StrandsPlanner,
    TestCaseDraft,
    TestPlanDraft,
    build_m3_handoff,
    prepare_validation_plan,
)
from websecuritycheck.validation import ValidationPlanExecutor  # noqa: E402
from websecuritycheck.validation.resolvers import (  # noqa: E402
    InMemoryRequestMaterializer,
    ResolvedAuthContext,
)

#: Unvalidated categories that still go in the report for manual review. The
#: SAFE_HTTP vertical now executes CODE/SSTI/CRLF/NoSQL, so none remain here;
#: OS command and LDAP injection stay out of scope (no validator wired).
REVIEW_CATEGORIES: frozenset = frozenset()

LAB_URL = "http://localhost:4101"
LAB_SOURCE = REPO_ROOT / "test-targets" / "a05-labs" / "express-lab"
AUTH_HEADERS = {"Authorization": "Bearer lab-demo-token"}


def _deterministic_xss_draft() -> TestPlanDraft:
    """A clean baseline + XSS_DETECTION plan (HTTP-only, no browser step)."""
    return TestPlanDraft(
        test_cases=[
            TestCaseDraft(
                tactic_step_ref="baseline",
                capability_id="HTTP_REQUEST",
                purpose="Establish a reproducible baseline and check CSP/stability.",
                sample_count=2,
                max_requests=2,
                timeout_seconds=15,
                stop_conditions=[StopCondition.BASELINE_NOT_READY, StopCondition.AUTH_FAILURE],
            ),
            TestCaseDraft(
                tactic_step_ref="primary_http_xss_detection",
                capability_id="XSS_DETECTION",
                purpose="Dalfox-backed reflection and context detection.",
                depends_on=[0],
                max_requests=150,
                timeout_seconds=120,
                evidence_requirements=[
                    "unencoded reflection of the canary in an executable HTML context"
                ],
                stop_conditions=[StopCondition.TARGET_UNSTABLE, StopCondition.RATE_LIMITED],
            ),
        ],
        expected_terminal_outcomes=["CONFIRMED", "NOT_CONFIRMED", "INCONCLUSIVE"],
        limitations=["HTTP-only reflected XSS; browser DOM verification omitted here."],
    )


#: Categories confirmed by the code-owned SAFE_HTTP_VERIFY single-step probe
#: (no external tool, no LLM): one arithmetic/operator/CRLF probe per category.
SAFE_HTTP_CATEGORIES: list[tuple[VulnerabilityCategory, str]] = [
    (VulnerabilityCategory.CODE_INJECTION, "Code Injection"),
    (VulnerabilityCategory.SSTI, "SSTI"),
    (VulnerabilityCategory.CRLF_INJECTION, "CRLF Injection"),
    (VulnerabilityCategory.NOSQL_INJECTION, "NoSQL Injection"),
]


def _categories() -> list[dict]:
    """Per-category wiring: author, safety policy, and the deterministic draft."""
    categories = [
        {
            "category": VulnerabilityCategory.SQL_INJECTION,
            "label": "SQL Injection",
            "author": FakeTacticAuthor(reference_tactic_document()),
            "policy": SQLiSafetyPolicy(enabled=True),
            "det_draft": valid_plan_draft(),
            "tool": "sqlmap",
        },
        {
            "category": VulnerabilityCategory.XSS,
            "label": "XSS",
            "author": FakeTacticAuthor(xss_tactic_document()),
            "policy": enabled_xss_policy(),
            "det_draft": _deterministic_xss_draft(),
            "tool": "dalfox",
        },
    ]
    # SAFE_HTTP_VERIFY vertical: code owns the probe payloads, so the
    # deterministic planner is faithful and no LLM/tool is needed.
    for category, label in SAFE_HTTP_CATEGORIES:
        categories.append({
            "category": category,
            "label": label,
            "author": FakeTacticAuthor(safe_http_tactic_document(category)),
            "policy": enabled_safe_http_policy(),
            "det_draft": valid_safe_http_plan_draft(category),
            "tool": "safe-http-verify",
        })
    return categories


def _pending_entry(hypothesis, envelope, request, *, status: str, reason: str) -> dict:
    """A hypothesis M3 did not validate, flattened for the manual-review section."""
    endpoint = next(
        (e for e in request.target_model.endpoints
         if e.endpoint_id == hypothesis.target_endpoint_id),
        None,
    )
    inp = next(
        (i for i in envelope.output.inputs if i.input_id == hypothesis.input_ref), None
    )
    sink = next(
        (s for s in envelope.output.sink_candidates if s.sink_id == hypothesis.sink_ref), None
    )
    return {
        "hypothesis_id": hypothesis.hypothesis_id,
        "category": hypothesis.vulnerability_category.value,
        "method": endpoint.method if endpoint else None,
        "path": endpoint.path if endpoint else hypothesis.target_endpoint_id,
        "parameter": inp.parameter_name if inp else hypothesis.input_ref,
        "location": getattr(inp.location, "value", inp.location) if inp else None,
        "sink_kind": getattr(sink.sink_kind, "value", sink.sink_kind) if sink else None,
        "sink_file": sink.file_path if sink else None,
        "sink_line": sink.start_line if sink else None,
        "rule_id": sink.rule_id if sink else None,
        "sink_code": sink.code_window if sink else None,
        "confidence": hypothesis.confidence.value,
        "relationship": hypothesis.sink_relationship.value,
        "rationale": hypothesis.rationale,
        "missing": list(hypothesis.missing_evidence or []),
        "status": status,
        "reason": reason,
    }


def _load_dotenv() -> None:
    import os

    env_path = REPO_ROOT / ".env"
    if not env_path.exists():
        return
    for line in env_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        os.environ.setdefault(key.strip(), value.strip().strip("\"'"))


async def _run(use_llm: bool, report_path: Path) -> int:
    import os

    # --- 1. Module 1 recon against the live lab (shared) ---------------------- #
    assessment = AssessmentConfig(
        assessment_id=Id("ASM-421"),
        target=LAB_URL,  # type: ignore[arg-type]
        authorized_scope=[LAB_URL],
        scope_approval=ScopeApprovalRecord(
            is_approved=True,
            approved_by="lab a05 e2e",
            approval_timestamp=datetime.now(UTC),
            scope_signature_hash="0" * 64,
        ),
        testing_mode=TestingMode.WHITEBOX,
        source_repository_ref=str(LAB_SOURCE.resolve()),
    )
    steps = build_multi_source_recon_steps(
        LAB_URL,
        profile=ReconProfile.API,
        include_whatweb=False,
        include_openapi=True,
        include_browser=False,
        auth=ReconAuthConfig(headers=AUTH_HEADERS),
    )
    print(f"[1] M1 recon against {LAB_URL} ...", flush=True)
    collected = await collect_m1_with_diagnostics(
        assessment, steps, target_id="TGT-421", source_repo_path=str(LAB_SOURCE.resolve())
    )
    request = collected.request
    print(f"    {len(request.target_model.endpoints)} endpoints discovered")

    # --- 2. Module 2 over the lab source (shared) ----------------------------- #
    print("[2] M2 (Opengrep A05 + taint) ...", flush=True)
    envelope = await run_module2(
        request,
        trust_policy=build_reviewed_a05_trust_policy(),
        analyzer=LocalOpengrepAdapter(ruleset_path=str(DEFAULT_A05_RULESETS_DIR)),
    )
    generation = generate_hypotheses(envelope.output, envelope.correlation.records)
    print(f"    {len(generation.hypotheses)} hypotheses total")

    if use_llm:
        _load_dotenv()
        if not os.environ.get("OPENAI_API_KEY"):
            print("[skip] default LLM path needs OPENAI_API_KEY (or pass --deterministic)")
            return 0
        model_name = os.getenv("WEBSEC_MODEL", "openai:gpt-4o")
        # One StrandsPlanner serves every category - it resolves the right spec
        # (and prompt) from each hypothesis's own vulnerability_category.
        shared_planner: object = StrandsPlanner(model_name)
    else:
        model_name = "fake:deterministic"
        shared_planner = None

    # One executor/materializer for the whole lab (same auth).
    materializer = InMemoryRequestMaterializer()
    materializer.register_auth("lab-auth", ResolvedAuthContext(headers=dict(AUTH_HEADERS)))
    executor = ValidationPlanExecutor(
        authorized_scope=[LAB_URL],
        policy=ExecutionPolicy(),
        materializer=materializer,
    )
    ep_path = {e.endpoint_id: e.path for e in request.target_model.endpoints}

    # --- 3. Plan + execute each category under its own spec ------------------- #
    findings: list[dict] = []
    # Every hypothesis M3 did not validate still goes in the report, for a
    # developer to check by hand - nothing is dropped silently.
    pending: list[dict] = []
    categories = _categories()
    for cat in categories:
        category = cat["category"]
        hyps = [h for h in generation.hypotheses if h.vulnerability_category == category]
        planner = shared_planner if use_llm else FakePlanner(cat["det_draft"])
        print(f"\n=== {cat['label']}: {len(hyps)} hypothesis(es) ({cat['tool']}) ===", flush=True)
        for idx, hypothesis in enumerate(hyps, 1):
            path = ep_path.get(hypothesis.target_endpoint_id or "") or hypothesis.target_endpoint_id
            print(f"[{cat['label']} {idx}/{len(hyps)}] {path}", flush=True)
            with tempfile.TemporaryDirectory() as tmp:
                prep = prepare_validation_plan(
                    generation,
                    hypothesis.hypothesis_id,
                    envelope,
                    request,
                    category=category,
                    registry=FileTacticRegistry(Path(tmp) / "reg"),
                    author=cat["author"],
                    planner=planner,
                    wstg_adapter=RecordedWstgAdapter(WSTG_DIR),
                    safety_policy=cat["policy"],
                    model_name=model_name,
                )
            if prep.status != PlanningStatus.READY or prep.plan is None:
                codes = [getattr(e, "code", str(e)) for e in prep.errors]
                print(f"    planning not READY: {prep.status} {codes}")
                status_value = getattr(prep.status, "value", str(prep.status))
                pending.append(
                    _pending_entry(
                        hypothesis, envelope, request,
                        status=f"PLANNING_{status_value}",
                        reason=(
                            f"The test plan did not reach READY ({status_value}"
                            + (f": {', '.join(map(str, codes))}" if codes else "")
                            + "), so nothing was sent to the target."
                        ),
                    )
                )
                continue
            handoff = build_m3_handoff(
                prep.plan, envelope=envelope, request=request, hypothesis=hypothesis
            )
            handoff["resolved_target"]["auth_ref"] = "lab-auth"
            print(f"    {cat['tool']} ...", flush=True)
            result = await executor.execute_handoff(handoff)
            print(f"    => {result.outcome.value}")
            sink_obj = next(
                (s for s in envelope.output.sink_candidates if s.sink_id == hypothesis.sink_ref),
                None,
            )
            findings.append(
                {
                    "category": cat["label"],
                    "category_enum": category,
                    "handoff": handoff,
                    "result": result,
                    "sink_code": sink_obj.code_window if sink_obj else None,
                    "sink_file": sink_obj.file_path if sink_obj else None,
                    "sink_line": sink_obj.start_line if sink_obj else None,
                    "rationale": hypothesis.rationale,
                }
            )

    handled = {cat["category"] for cat in categories}
    tools = " / ".join(cat["tool"] for cat in categories)
    out_of_scope: dict[str, int] = {}
    for hypothesis in generation.hypotheses:
        if hypothesis.vulnerability_category in handled:
            continue
        if hypothesis.vulnerability_category not in REVIEW_CATEGORIES:
            key = hypothesis.vulnerability_category.value
            out_of_scope[key] = out_of_scope.get(key, 0) + 1
            continue
        pending.append(
            _pending_entry(
                hypothesis, envelope, request,
                status="NOT_VALIDATED",
                reason=(
                    f"No automated validator is wired for "
                    f"{hypothesis.vulnerability_category.value} yet (this run validates "
                    f"with {tools} only), so the hypothesis was not tested."
                ),
            )
        )
    if pending:
        print(f"\n[review] {len(pending)} hypothesis(es) not validated -> manual review section")
    if out_of_scope:
        skipped = ", ".join(f"{n} {cat}" for cat, n in sorted(out_of_scope.items()))
        print(f"[scope] not in this report: {skipped}")

    if not findings and not pending:
        print("no hypothesis to report")
        return 1
    now = datetime.now()
    generated = (
        now.strftime("%b ") + str(now.day) + now.strftime(", %Y · ")
        + now.strftime("%I:%M %p").lstrip("0")
    )
    html_text = write_report(
        report_path,
        findings,
        pending=pending,
        use_llm=use_llm,
        target=LAB_URL,
        title="A05 Injection (SQLi + XSS) — live lab verdict",
        generated=generated,
    )
    confirmed = sum(1 for f in findings if f["result"].outcome.value == "CONFIRMED")
    print(f"\n[report] {len(findings)} endpoint(s), {confirmed} CONFIRMED -> {report_path}")

    _emit_predeploy_report(findings, report_dir=report_path.parent)

    pdf_path = report_path.with_suffix(".pdf")
    print("[pdf] rendering with headless Chromium ...", flush=True)
    if await render_pdf(html_text, pdf_path):
        print(f"[pdf] {pdf_path}")
    return 0


def _emit_predeploy_report(findings: list[dict], *, report_dir: Path) -> None:
    """Aggregate the real M3 results into the SDK pre-deploy gate report.

    The same findings that drive the human-facing HTML/PDF also feed the Task 4
    pre-deploy report (JSON + SARIF + HTML + exit_code) via the Partner-zone
    bridge - one run, both report systems, no re-execution.
    """
    executed = []
    for finding in findings:
        category = finding["category_enum"]
        target = finding["handoff"]["resolved_target"]
        executed.append((
            finding["result"],
            {
                "category": category.value,
                "cwe": CATEGORY_CWE.get(category, "CWE-74"),
                "severity": CATEGORY_SEVERITY.get(category, "HIGH"),
                "endpoint": target["endpoint"]["url"],
                "parameter": target["input"]["parameter"],
                "file_path": finding.get("sink_file"),
                "line": finding.get("sink_line"),
                "refinement_applied": False,
            },
        ))
    run = build_report_from_executed(
        target_url=LAB_URL,
        mode="HYBRID",
        executed=executed,
        output_dir=report_dir,
        stem="predeploy-report-e2e",
    )
    print(
        f"[gate] pre-deploy exit_code {run.report.exit_code} "
        f"({len(run.report.confirmed_vulnerabilities)} confirmed, "
        f"{run.report.requests_budget_used} requests)"
    )
    for kind, path in run.artifacts.items():
        print(f"[gate] {kind}: {path}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--deterministic",
        action="store_true",
        help="skip the LLM planner (SQLi will not derive injection hints)",
    )
    parser.add_argument(
        "--report",
        default=str(REPO_ROOT / "lab_a05_report.html"),
        help="path for the combined HTML report",
    )
    args = parser.parse_args()
    return asyncio.run(_run(use_llm=not args.deterministic, report_path=Path(args.report)))


if __name__ == "__main__":
    raise SystemExit(main())
