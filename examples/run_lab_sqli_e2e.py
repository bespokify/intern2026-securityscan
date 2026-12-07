r"""Full SQLi vertical against a running A05 lab: M1 -> M2 -> Stage B (P0) -> sqlmap.

    # Windows: .\scripts\labs-up.ps1   (express-lab on :4101)
    # WSL, with opengrep + sqlmap + OPENAI_API_KEY in .env:
    ./.venv-wsl/bin/python examples/run_lab_sqli_e2e.py
    ./.venv-wsl/bin/python examples/run_lab_sqli_e2e.py --deterministic  # no LLM (no P0 hints)

This is the end-to-end proof hint derivation was built for. M2 scans express-lab's
real source (`WHERE name LIKE '%${q}%'`), Stage B's planner reads that window and
derives injection_prefix=%', union_columns=3, dbms_hint=SQLite, and the executor
drives a real sqlmap against the live container - so a verdict of CONFIRMED means
the white-box hints actually broke a real database, not a stub.

Needs the lab running and reachable (WSL reaches Docker Desktop at localhost),
opengrep + sqlmap on PATH, and OPENAI_API_KEY for the LLM planner (the only path
that produces the hints).
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from datetime import UTC, datetime
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "tests"))
sys.path.insert(0, str(REPO_ROOT / "tests" / "test_tactic_planning"))

from test_tactic_planning._factories import (  # noqa: E402
    WSTG_DIR,
    enabled_policy,
    reference_tactic_document,
    valid_plan_draft,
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
from websecuritycheck.tactic_planning.stage_a import (  # noqa: E402
    FakeTacticAuthor,
    FileTacticRegistry,
    RecordedWstgAdapter,
)
from websecuritycheck.tactic_planning.stage_b import (  # noqa: E402
    FakePlanner,
    PlanningStatus,
    StrandsPlanner,
    build_m3_handoff,
    prepare_sql_injection_plan,
)
from websecuritycheck.validation import ValidationPlanExecutor  # noqa: E402
from websecuritycheck.validation.resolvers import (  # noqa: E402
    InMemoryRequestMaterializer,
    ResolvedAuthContext,
)

LAB_URL = "http://localhost:4101"
LAB_SOURCE = REPO_ROOT / "test-targets" / "a05-labs" / "express-lab"
AUTH_HEADERS = {"Authorization": "Bearer lab-demo-token"}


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

    # --- 1. Module 1 recon against the live lab ------------------------------- #
    assessment = AssessmentConfig(
        assessment_id=Id("ASM-401"),
        target=LAB_URL,  # type: ignore[arg-type]
        authorized_scope=[LAB_URL],
        scope_approval=ScopeApprovalRecord(
            is_approved=True,
            approved_by="lab e2e",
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
        assessment, steps, target_id="TGT-401", source_repo_path=str(LAB_SOURCE.resolve())
    )
    request = collected.request
    print(f"    {len(request.target_model.endpoints)} endpoints discovered")

    # --- 2. Module 2 over the lab source -------------------------------------- #
    print("[2] M2 (Opengrep A05 + taint) ...", flush=True)
    envelope = await run_module2(
        request,
        trust_policy=build_reviewed_a05_trust_policy(),
        analyzer=LocalOpengrepAdapter(ruleset_path=str(DEFAULT_A05_RULESETS_DIR)),
    )
    generation = generate_hypotheses(envelope.output, envelope.correlation.records)
    sqli = [
        h
        for h in generation.hypotheses
        if h.vulnerability_category == VulnerabilityCategory.SQL_INJECTION
    ]
    print(f"    {len(sqli)} SQL_INJECTION hypotheses")
    if not sqli:
        print("    no SQLi hypothesis; is the lab source scanned?")
        return 1

    # --- 3. Stage A/B: plan one hypothesis (P0 derives hints on the LLM path) -- #
    # Stage A (tactic) is always the deterministic reference tactic - P0 lives in
    # the planner, so only the planner needs the model. This also avoids a live
    # WSTG/authoring dependency the lab run does not need.
    author: object = FakeTacticAuthor(reference_tactic_document())
    if use_llm:
        _load_dotenv()
        if not os.environ.get("OPENAI_API_KEY"):
            print("[skip] --llm path needs OPENAI_API_KEY (or pass --deterministic)")
            return 0
        model_name = os.getenv("WEBSEC_MODEL", "openai:gpt-4o")
        planner: object = StrandsPlanner(model_name)
    else:
        model_name = "fake:deterministic"
        planner = FakePlanner(valid_plan_draft())
    print(f"[3] Stage B planner ({'gpt-4o' if use_llm else 'deterministic'}) ...", flush=True)

    import tempfile

    # One executor/materializer serves every endpoint - same lab, same auth.
    materializer = InMemoryRequestMaterializer()
    materializer.register_auth("lab-auth", ResolvedAuthContext(headers=dict(AUTH_HEADERS)))
    executor = ValidationPlanExecutor(
        authorized_scope=[LAB_URL],
        policy=ExecutionPolicy(),
        materializer=materializer,
    )
    ep_path = {e.endpoint_id: e.path for e in request.target_model.endpoints}

    # Plan + run every SQLi hypothesis the lab source yielded, not just one.
    findings: list[dict] = []
    for idx, hypothesis in enumerate(sqli, 1):
        path = ep_path.get(hypothesis.target_endpoint_id or "") or hypothesis.target_endpoint_id
        print(f"\n[{idx}/{len(sqli)}] {path}", flush=True)
        with tempfile.TemporaryDirectory() as tmp:
            prep = prepare_sql_injection_plan(
                generation,
                hypothesis.hypothesis_id,
                envelope,
                request,
                registry=FileTacticRegistry(Path(tmp) / "reg"),
                author=author,
                planner=planner,
                wstg_adapter=RecordedWstgAdapter(WSTG_DIR),
                safety_policy=enabled_policy(),
                model_name=model_name,
            )
        if prep.status != PlanningStatus.READY or prep.plan is None:
            print(f"    planning not READY: {prep.status} {[e.code for e in prep.errors]}")
            continue
        handoff = build_m3_handoff(
            prep.plan, envelope=envelope, request=request, hypothesis=hypothesis
        )
        handoff["resolved_target"]["auth_ref"] = "lab-auth"
        for case in handoff["plan"]["test_cases"]:
            if case["capability_id"] == "SQLI_DETECTION":
                a = case["capability_arguments"]
                print(
                    f"    hints: dbms={a.get('dbms_hint')} prefix={a.get('injection_prefix')!r} "
                    f"suffix={a.get('injection_suffix')!r} union={a.get('union_columns')}"
                )
                break

        print("    sqlmap ...", flush=True)
        result = await executor.execute_handoff(handoff)
        print(f"    => {result.outcome.value} "
              f"({', '.join(t.value for t in result.confirmed_techniques) or '-'})")

        sink_obj = next(
            (s for s in envelope.output.sink_candidates if s.sink_id == hypothesis.sink_ref), None
        )
        findings.append(
            {
                "category": "SQL Injection",
                "handoff": handoff,
                "result": result,
                "sink_code": sink_obj.code_window if sink_obj else None,
                "rationale": hypothesis.rationale,
            }
        )

    if not findings:
        print("no plan reached execution")
        return 1
    now = datetime.now()
    generated = (
        now.strftime("%b ") + str(now.day) + now.strftime(", %Y · ")
        + now.strftime("%I:%M %p").lstrip("0")
    )
    html_text = write_report(
        report_path,
        findings,
        use_llm=use_llm,
        target=LAB_URL,
        title="SQL Injection — live lab verdict",
        generated=generated,
    )
    confirmed = sum(1 for f in findings if f["result"].outcome.value == "CONFIRMED")
    print(f"\n[report] {len(findings)} endpoint(s), {confirmed} CONFIRMED -> {report_path}")
    if await render_pdf(html_text, report_path.with_suffix(".pdf")):
        print(f"[pdf] {report_path.with_suffix('.pdf')}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--deterministic",
        action="store_true",
        help="skip the LLM planner (no P0 hints) - a baseline to contrast with",
    )
    parser.add_argument(
        "--report",
        default=str(REPO_ROOT / "lab_sqli_report.html"),
        help="path for the HTML report of test cases + the sqlmap verdict",
    )
    args = parser.parse_args()
    return asyncio.run(_run(use_llm=not args.deterministic, report_path=Path(args.report)))


if __name__ == "__main__":
    raise SystemExit(main())
