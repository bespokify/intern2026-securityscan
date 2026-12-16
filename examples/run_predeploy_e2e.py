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
    return base.model_copy(
        update={
            "endpoint": endpoint,
            "input_candidate": input_candidate,
            "request_template": template,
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
    for plan_to_validate, outcome in zip(plans, run.refinements, strict=True):
        cat = plan_to_validate.context.hypothesis.vulnerability_category.value
        print(
            f"  - {cat}: {outcome.result.outcome.value} "
            f"(refined={outcome.refinement_applied})"
        )
    print("\nArtifacts:")
    for kind, artifact_path in run.artifacts.items():
        print(f"  {kind}: {artifact_path}")
    return report.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
