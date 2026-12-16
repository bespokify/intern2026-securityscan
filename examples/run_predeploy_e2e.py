r"""End-to-end pre-deploy run of the SAFE_HTTP_VERIFY vertical against a lab.

Drives the four single-step verification categories (CODE, SSTI, CRLF, NoSQL)
through the REAL Module 3 executor against a running A05 lab, then aggregates the
results into the unified pre-deploy report via the Partner-zone bridge:

    Stage B plan (deterministic)  ->  ValidationPlanExecutor.execute_handoff
      ->  predeploy_bridge.run_and_report  ->  JSON + SARIF + HTML + exit_code

No LLM and no opengrep are needed: the probe payloads are chosen by code, so the
planner is deterministic. Only the lab must be reachable.

    LAB_URL   base URL of the express lab (default http://express-lab:4101)
    REPORT_DIR  where the predeploy artifacts are written (default ./reports)

Run it on the lab's docker network, e.g.:

    docker run --rm --entrypoint sh --network a05-labs_default \
      -v "D:/intern2026-securityscan:/work" -w /work -e PYTHONPATH=/work/src:/work \
      websec-injection:latest -c "pip install -q httpx >/dev/null; \
      python examples/run_predeploy_e2e.py"
"""

from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "tests"))

from test_tactic_planning._factories import (  # noqa: E402
    ENDPOINT_ID,
    NOW,
    safe_http_planning_context,
    valid_safe_http_plan_draft,
)

from websecuritycheck.domain.analysis_models import (  # noqa: E402
    InputCandidate,
    VulnerabilityCategory,
)
from websecuritycheck.domain.enums import DiscoverySource, InputLocation  # noqa: E402
from websecuritycheck.domain.models import (  # noqa: E402
    EndpointDefinition,
    ExecutionPolicy,
    HttpExecutionPolicy,
    ObservedParameter,
)
from websecuritycheck.tactic_planning.category_spec import spec_for  # noqa: E402
from websecuritycheck.tactic_planning.predeploy_bridge import (  # noqa: E402
    PlanToValidate,
    run_and_report,
)
from websecuritycheck.tactic_planning.stage_b import assemble_plan  # noqa: E402
from websecuritycheck.tactic_planning.stage_b.models import PlanningContext  # noqa: E402
from websecuritycheck.tactic_planning.stage_b.planner import (  # noqa: E402
    DefaultRequestTemplateResolver,
)
from websecuritycheck.validation.executor import ValidationPlanExecutor  # noqa: E402
from websecuritycheck.validation.models import PlanExecutionResult  # noqa: E402

INPUT_ID = "INP-801"

#: (category, path, method, parameter, location) for each lab target.
TARGETS: list[tuple[VulnerabilityCategory, str, str, str, InputLocation]] = [
    (VulnerabilityCategory.CODE_INJECTION, "/api/v1/calc", "POST", "expr", InputLocation.FORM),
    (VulnerabilityCategory.SSTI, "/api/v1/render", "POST", "template", InputLocation.FORM),
    (VulnerabilityCategory.CRLF_INJECTION, "/api/v1/redirect", "GET", "next", InputLocation.QUERY),
    (
        VulnerabilityCategory.NOSQL_INJECTION,
        "/api/v1/users/find",
        "POST",
        "username",
        InputLocation.JSON_BODY,
    ),
]

#: Real source anchor (file, line) of each sink in the lab's api.js.
SOURCE_ANCHOR: dict[VulnerabilityCategory, tuple[str, int]] = {
    VulnerabilityCategory.CODE_INJECTION: ("src/routes/api.js", 66),
    VulnerabilityCategory.SSTI: ("src/routes/api.js", 55),
    VulnerabilityCategory.CRLF_INJECTION: ("src/routes/api.js", 95),
    VulnerabilityCategory.NOSQL_INJECTION: ("src/routes/api.js", 35),
}

#: Source-grounded explanation of each verdict, verified against api.js + db.js.
SOURCE_NOTE: dict[VulnerabilityCategory, str] = {
    VulnerabilityCategory.CODE_INJECTION: (
        "True positive. eval(req.body.expr) at api.js:66 executes attacker input; "
        "the arithmetic probe 191*193 evaluated to 36863."
    ),
    VulnerabilityCategory.SSTI: (
        "True positive. ejs.render(req.body.template) at api.js:55 executes template "
        "code; <%= 191*193 %> rendered to 36863."
    ),
    VulnerabilityCategory.CRLF_INJECTION: (
        "True negative (platform-blocked). res.setHeader('X-Lab-Next', req.query.next) "
        "at api.js:95 is a real sink, but Node rejects CR/LF in header values "
        "(HTTP 400 'Invalid character in header content'), so the header split is not "
        "exploitable as deployed. Whitebox taint analysis still flags the sink."
    ),
    VulnerabilityCategory.NOSQL_INJECTION: (
        "False negative (probe-shape gap). findOne({username}) at api.js:35 IS live "
        "exploitable: a JSON body {\"username\":{\"$ne\":\"x\"}} returns a user while a "
        "literal value returns null. The SAFE_HTTP NOSQL_OPERATOR_DIFF payloads are "
        "bracket-notation strings sent as a literal value, so they never build the "
        "nested operator object and produce no diff. Confirming it needs a nested-JSON "
        "operator payload shape."
    ),
}


def _context(
    category: VulnerabilityCategory,
    *,
    origin: str,
    path: str,
    method: str,
    parameter: str,
    location: InputLocation,
) -> PlanningContext:
    """A valid SAFE_HTTP PlanningContext re-pointed at a real lab endpoint.

    The admission-gate-clean skeleton (hypothesis, tactic, safety policy,
    expected signals) comes from the shared factory; only the endpoint, input
    and request template are rebound so the executor talks to the live lab.
    """
    base = safe_http_planning_context(category)
    endpoint = EndpointDefinition(
        endpoint_id=ENDPOINT_ID,
        origin=origin,
        path=path,
        method=method,
        observed_parameters=[ObservedParameter(name=parameter, location=location)],
        discovery_sources=[DiscoverySource.HTTP_OBSERVATION],
    )
    input_candidate = InputCandidate(
        input_id=INPUT_ID,
        endpoint_id=ENDPOINT_ID,
        location=location,
        parameter_name=parameter,
        data_type="string",
        evidence_refs=list(base.input_candidate.evidence_refs),
        observation_refs=list(base.input_candidate.observation_refs),
    )
    template = DefaultRequestTemplateResolver().resolve(
        endpoint=endpoint, input_candidate=input_candidate, auth_references=[]
    )
    anchor = SOURCE_ANCHOR[category]
    sink = (
        base.sink.model_copy(update={"file_path": anchor[0], "start_line": anchor[1]})
        if base.sink is not None
        else None
    )
    return base.model_copy(
        update={
            "endpoint": endpoint,
            "input_candidate": input_candidate,
            "request_template": template,
            "sink": sink,
            "authorized_scope": [origin],
            "execution_policy": ExecutionPolicy(
                http_policy=HttpExecutionPolicy(timeout_seconds=30, request_budget=50)
            ),
        }
    )


def _handoff(plan, *, context: PlanningContext, max_requests: int) -> dict[str, Any]:
    capped = plan.model_copy(
        update={
            "execution_limits": plan.execution_limits.model_copy(
                update={
                    "aggregate_max_requests": min(
                        plan.execution_limits.aggregate_max_requests, max_requests
                    )
                }
            )
        }
    )
    endpoint = context.endpoint
    inp = context.input_candidate
    return {
        "plan": capped.model_dump(mode="json"),
        "hypothesis": {
            "id": context.hypothesis.hypothesis_id,
            "category": context.hypothesis.vulnerability_category.value,
            "confidence": context.hypothesis.confidence.value,
            "sink_relationship": context.hypothesis.sink_relationship.value,
            "rationale": context.hypothesis.rationale,
        },
        "resolved_target": {
            "endpoint": {
                "ref": endpoint.endpoint_id,
                "method": endpoint.method,
                "url": f"{endpoint.origin}{endpoint.path}",
                "required_auth_role": None,
            },
            "input": {
                "ref": inp.input_id,
                "parameter": inp.parameter_name,
                "location": inp.location.value,
                "data_type": inp.data_type,
            },
            "sink": None,
            "request_template_ref": capped.target_binding.request_template_ref,
            "auth_ref": None,
        },
    }


class LabExecutor:
    """Adapts the real async ValidationPlanExecutor to the sync PlanExecutor port."""

    def __init__(self, *, origin: str, context_by_plan: dict[str, PlanningContext]) -> None:
        self._context_by_plan = context_by_plan
        self._executor = ValidationPlanExecutor(
            authorized_scope=[origin],
            policy=ExecutionPolicy(
                http_policy=HttpExecutionPolicy(timeout_seconds=30, request_budget=50)
            ),
        )

    def execute(self, plan, *, max_requests: int) -> PlanExecutionResult:
        context = self._context_by_plan[plan.plan_id]
        handoff = _handoff(plan, context=context, max_requests=max_requests)
        return asyncio.run(self._executor.execute_handoff(handoff))


class PerCategoryPlanner:
    """Deterministic refinement planner: the valid draft for the plan's category."""

    def plan(self, context: PlanningContext, *, attempt: int = 0, feedback=()):
        return valid_safe_http_plan_draft(context.hypothesis.vulnerability_category)


def _cwe_for(category: VulnerabilityCategory) -> str:
    from websecuritycheck.tactic_planning.predeploy_bridge import CATEGORY_CWE

    return CATEGORY_CWE.get(category.value, "CWE-74")


def _write_pdf(*, report, rows: list[dict[str, Any]], origin: str, pdf_path: Path) -> bool:
    """Render a self-contained A05 pre-deploy PDF. Returns False if reportlab is absent."""
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.platypus import (
            Paragraph,
            SimpleDocTemplate,
            Spacer,
            Table,
            TableStyle,
        )
    except ImportError:
        return False

    styles = getSampleStyleSheet()
    body = styles["BodyText"]
    small = styles["BodyText"].clone("small")
    small.fontSize = 8
    small.leading = 10
    confirmed = report.confirmed_vulnerabilities
    verdict_color = (
        colors.HexColor("#b00020") if report.exit_code == 2 else colors.HexColor("#1b7f3b")
    )

    story = [
        Paragraph("A05 Express Lab — Pre-Deploy Security Scan", styles["Title"]),
        Paragraph(
            f"SAFE_HTTP_VERIFY runtime confirmation · Module 3 · generated "
            f"{report.generated_at}",
            small,
        ),
        Spacer(1, 6 * mm),
        Paragraph(f"<b>Target:</b> {origin}", body),
        Paragraph(f"<b>Mode:</b> {report.mode} &nbsp;&nbsp; <b>HTTP budget used:</b> "
                  f"{report.requests_budget_used} requests", body),
        Paragraph(
            f'<b>Verdict:</b> <font color="{verdict_color.hexval()}">exit_code '
            f"{report.exit_code} — {len(confirmed)} confirmed, "
            f"{len(report.potential_findings)} potential, "
            f"{len(report.operational_errors)} errors</font>",
            body,
        ),
        Spacer(1, 5 * mm),
        Paragraph("Findings by category", styles["Heading2"]),
    ]

    header = ["Category", "Endpoint", "Param", "Loc", "Outcome", "CWE", "Evidence"]
    table_data = [[Paragraph(f"<b>{h}</b>", small) for h in header]]
    style_cmds = [
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f2933")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#c0c6cc")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f3f5f7")]),
    ]
    for i, row in enumerate(rows, start=1):
        is_confirmed = row["outcome"] == "CONFIRMED"
        cell = colors.HexColor("#b00020") if is_confirmed else colors.HexColor("#5a6572")
        table_data.append([
            Paragraph(row["category"], small),
            Paragraph(row["endpoint"], small),
            Paragraph(row["parameter"], small),
            Paragraph(row["location"], small),
            Paragraph(f'<font color="{cell.hexval()}"><b>{row["outcome"]}</b></font>', small),
            Paragraph(row["cwe"], small),
            Paragraph(row["evidence"], small),
        ])
        if is_confirmed:
            style_cmds.append(("BACKGROUND", (0, i), (-1, i), colors.HexColor("#fdecef")))

    table = Table(
        table_data,
        colWidths=[26 * mm, 40 * mm, 16 * mm, 12 * mm, 24 * mm, 18 * mm, 40 * mm],
        repeatRows=1,
    )
    table.setStyle(TableStyle(style_cmds))
    story += [table, Spacer(1, 6 * mm)]

    story.append(Paragraph("Source-grounded analysis", styles["Heading2"]))
    story.append(Paragraph(
        "Each verdict was cross-checked against the lab source "
        "(<i>test-targets/a05-labs/express-lab</i>).",
        small,
    ))
    story.append(Spacer(1, 2 * mm))
    for row in rows:
        story.append(Paragraph(f"<b>{row['category']} — {row['outcome']}</b>", body))
        story.append(Paragraph(row["note"], small))
        story.append(Spacer(1, 3 * mm))

    pdf_path.parent.mkdir(parents=True, exist_ok=True)
    SimpleDocTemplate(
        str(pdf_path), pagesize=A4,
        leftMargin=16 * mm, rightMargin=16 * mm, topMargin=16 * mm, bottomMargin=16 * mm,
        title="A05 Pre-Deploy Security Scan Report",
    ).build(story)
    return True


def main() -> int:
    origin = os.environ.get("LAB_URL", "http://express-lab:4101").rstrip("/")
    report_dir = Path(os.environ.get("REPORT_DIR", str(REPO_ROOT / "reports")))

    plans: list[PlanToValidate] = []
    context_by_plan: dict[str, PlanningContext] = {}
    for index, (category, path, method, parameter, location) in enumerate(TARGETS, start=1):
        context = _context(
            category,
            origin=origin,
            path=path,
            method=method,
            parameter=parameter,
            location=location,
        )
        spec = spec_for(category)
        plan = assemble_plan(
            valid_safe_http_plan_draft(category),
            context,
            plan_index=index,
            model_name="deterministic",
            prompt_version=spec.planner_prompt_version,
            attempts=1,
            now=NOW,
            spec=spec,
        )
        context_by_plan[plan.plan_id] = context
        plans.append(PlanToValidate(plan=plan, context=context))

    executor = LabExecutor(origin=origin, context_by_plan=context_by_plan)
    run = run_and_report(
        target_url=origin,
        mode="HYBRID",
        plans=plans,
        planner=PerCategoryPlanner(),
        executor=executor,
        model_name="deterministic",
        now=NOW,
        output_dir=report_dir,
    )

    report = run.report
    print(f"\n=== Pre-Deploy Report ({origin}) ===")
    print(f"exit_code: {report.exit_code}  budget_used: {report.requests_budget_used}")
    print(f"confirmed: {len(report.confirmed_vulnerabilities)}  "
          f"potential: {len(report.potential_findings)}  "
          f"errors: {len(report.operational_errors)}")
    for finding in report.confirmed_vulnerabilities:
        print(
            f"  [CONFIRMED] {finding.category} ({finding.cwe}) "
            f"{finding.endpoint} param={finding.parameter} "
            f"refined={finding.refinement_applied} :: {finding.proof_summary}"
        )
    proof_by_key = {
        (f.endpoint, f.parameter): f.proof_summary for f in report.confirmed_vulnerabilities
    }
    rows: list[dict[str, Any]] = []
    for plan_to_validate, outcome in zip(plans, run.refinements, strict=True):
        ctx = plan_to_validate.context
        category = ctx.hypothesis.vulnerability_category
        result = outcome.result
        verdict = result.outcome.value
        endpoint = f"{ctx.request_template.origin}{ctx.request_template.path}"
        feedback = result.refinement_feedback
        if verdict == "CONFIRMED":
            evidence = proof_by_key.get((endpoint, ctx.input_candidate.parameter_name), "confirmed")
        elif feedback is not None:
            status = feedback.http_status_observed
            signal = feedback.signal_class
            evidence = "; ".join(
                part for part in (f"HTTP {status}" if status else "", signal or "") if part
            ) or "no verification signal"
        else:
            evidence = "no verification signal"
        rows.append({
            "category": category.value,
            "endpoint": ctx.request_template.path,
            "parameter": ctx.input_candidate.parameter_name,
            "location": ctx.input_candidate.location.value,
            "outcome": verdict,
            "cwe": _cwe_for(category),
            "evidence": evidence,
            "note": SOURCE_NOTE[category],
        })
        print(
            f"  - {category.value}: {verdict} (refined={outcome.refinement_applied})"
        )

    print("\nArtifacts:")
    for kind, artifact_path in run.artifacts.items():
        print(f"  {kind}: {artifact_path}")

    pdf_path = report_dir / "predeploy-report.pdf"
    if _write_pdf(report=report, rows=rows, origin=origin, pdf_path=pdf_path):
        print(f"  pdf: {pdf_path}")
    else:
        print("  pdf: skipped (reportlab not installed)")
    return report.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
