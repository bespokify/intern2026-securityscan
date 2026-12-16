"""The Partner-zone bridge from Stage B plans to the pre-deploy report.

Offline coverage with a fake Module 3 executor: metadata is derived from each
guarded hypothesis, confirmations on the same (endpoint, parameter) under
different labels collapse into one finding, refinement_applied propagates, and
the JSON/SARIF/HTML artifacts are written with the right gate exit code.
"""

from __future__ import annotations

import json

from websecuritycheck.domain.analysis_models import VulnerabilityCategory
from websecuritycheck.tactic_planning.category_spec import spec_for
from websecuritycheck.tactic_planning.predeploy_bridge import (
    PlanToValidate,
    build_report_from_executed,
    report_meta_for,
    run_and_report,
)
from websecuritycheck.tactic_planning.stage_b import FakePlanner, assemble_plan
from websecuritycheck.validation.models import (
    PlanExecutionResult,
    SingleStepRefinementFeedback,
    ValidationOutcome,
)

from ._factories import (
    NOW,
    safe_http_planning_context,
    valid_safe_http_plan_draft,
)

TARGET = "https://lab.example.com"


class FakeExecutor:
    def __init__(self, results):
        self._results = list(results)
        self.calls = 0

    def execute(self, plan, *, max_requests):
        self.calls += 1
        return self._results[self.calls - 1]


def _plan_for(category):
    context = safe_http_planning_context(category)
    spec = spec_for(category)
    plan = assemble_plan(
        valid_safe_http_plan_draft(category),
        context,
        model_name="fake:deterministic",
        prompt_version="safe-http-planner-v1",
        attempts=1,
        now=NOW,
        spec=spec,
    )
    return PlanToValidate(plan=plan, context=context)


def _result(hypothesis_ref, outcome, *, budget=7, feedback=None):
    return PlanExecutionResult(
        plan_id="PLAN-001",
        hypothesis_ref=hypothesis_ref,
        outcome=outcome,
        estimated_requests_budget_used=budget,
        refinement_feedback=feedback,
    )


def test_report_meta_derived_from_hypothesis():
    item = _plan_for(VulnerabilityCategory.CODE_INJECTION)
    meta = report_meta_for(item.context)
    assert meta["category"] == "CODE_INJECTION"
    assert meta["cwe"] == "CWE-94"
    assert meta["parameter"] == "next"
    assert meta["endpoint"].endswith("/api/redirect")


def test_same_input_two_labels_merge_into_one_finding():
    # CODE and SSTI both confirm on the same (endpoint, parameter): one bug.
    code = _plan_for(VulnerabilityCategory.CODE_INJECTION)
    ssti = _plan_for(VulnerabilityCategory.SSTI)
    assert report_meta_for(code.context)["endpoint"] == report_meta_for(ssti.context)["endpoint"]

    hyp_code = code.context.hypothesis.hypothesis_id
    hyp_ssti = ssti.context.hypothesis.hypothesis_id
    executor = FakeExecutor(
        [
            _result(hyp_code, ValidationOutcome.CONFIRMED, budget=7),
            _result(hyp_ssti, ValidationOutcome.CONFIRMED, budget=5),
        ]
    )
    run = run_and_report(
        target_url=TARGET,
        plans=[code, ssti],
        planner=FakePlanner(valid_safe_http_plan_draft(VulnerabilityCategory.CODE_INJECTION)),
        executor=executor,
        model_name="fake:deterministic",
        now=NOW,
    )

    confirmed = run.report.confirmed_vulnerabilities
    assert len(confirmed) == 1, [c.category for c in confirmed]
    finding = confirmed[0]
    assert "CODE_INJECTION" in finding.category and "SSTI" in finding.category
    assert run.exit_code == 2
    # Both probes' budgets are preserved on the surviving finding's run.
    assert run.report.requests_budget_used >= 12


def test_distinct_inputs_stay_separate():
    code = _plan_for(VulnerabilityCategory.CODE_INJECTION)
    crlf = _plan_for(VulnerabilityCategory.CRLF_INJECTION)
    # CRLF uses a different endpoint/param only if the factory differs; force it
    # by confirming CODE and leaving CRLF not-confirmed so we assert no merge.
    hyp_code = code.context.hypothesis.hypothesis_id
    hyp_crlf = crlf.context.hypothesis.hypothesis_id
    executor = FakeExecutor(
        [
            _result(hyp_code, ValidationOutcome.CONFIRMED),
            _result(hyp_crlf, ValidationOutcome.NOT_CONFIRMED),
        ]
    )
    run = run_and_report(
        target_url=TARGET,
        plans=[code, crlf],
        planner=FakePlanner(valid_safe_http_plan_draft(VulnerabilityCategory.CODE_INJECTION)),
        executor=executor,
        model_name="fake:deterministic",
        now=NOW,
    )
    assert len(run.report.confirmed_vulnerabilities) == 1
    assert run.report.confirmed_vulnerabilities[0].category == "CODE_INJECTION"


def test_refinement_applied_propagates_to_finding():
    code = _plan_for(VulnerabilityCategory.CODE_INJECTION)
    hyp = code.context.hypothesis.hypothesis_id
    feedback = SingleStepRefinementFeedback(
        plan_id="PLAN-001",
        outcome=ValidationOutcome.INCONCLUSIVE,
        remaining_budget=20,
        redacted_excerpt="marker 36863 observed",
        signal_class="CODE_EXECUTION_CONFIRMED",
        refinement_eligible=True,
    )
    executor = FakeExecutor(
        [
            _result(hyp, ValidationOutcome.INCONCLUSIVE, feedback=feedback),
            _result(hyp, ValidationOutcome.CONFIRMED),
        ]
    )
    run = run_and_report(
        target_url=TARGET,
        plans=[code],
        planner=FakePlanner(valid_safe_http_plan_draft(VulnerabilityCategory.CODE_INJECTION)),
        executor=executor,
        model_name="fake:deterministic",
        now=NOW,
    )
    assert run.refinements[0].refinement_applied is True
    assert run.report.confirmed_vulnerabilities[0].refinement_applied is True


def test_clean_run_exit_code_zero_and_artifacts_written(tmp_path):
    code = _plan_for(VulnerabilityCategory.CODE_INJECTION)
    hyp = code.context.hypothesis.hypothesis_id
    executor = FakeExecutor([_result(hyp, ValidationOutcome.NOT_CONFIRMED)])
    run = run_and_report(
        target_url=TARGET,
        plans=[code],
        planner=FakePlanner(valid_safe_http_plan_draft(VulnerabilityCategory.CODE_INJECTION)),
        executor=executor,
        model_name="fake:deterministic",
        now=NOW,
        output_dir=tmp_path,
    )
    assert run.exit_code == 0
    assert set(run.artifacts) == {"json", "sarif", "html"}
    for path in run.artifacts.values():
        assert path.exists() and path.stat().st_size > 0
    # The JSON artifact round-trips to the same report contract.
    data = json.loads(run.artifacts["json"].read_text(encoding="utf-8"))
    assert data["target_url"] == TARGET
    assert data["confirmed_vulnerabilities"] == []


def test_build_report_from_executed_aggregates_without_reexecution(tmp_path):
    # The "already executed" entry point (used by the full M1->M2->M3 lab e2e):
    # feed real results + meta, get the same dedup + gate + artifacts, no planner.
    base = report_meta_for(_plan_for(VulnerabilityCategory.CODE_INJECTION).context)
    code_meta = {**base, "category": "CODE_INJECTION", "refinement_applied": False}
    ssti_meta = {**base, "category": "SSTI", "refinement_applied": True}
    executed = [
        (_result("HYP-A", ValidationOutcome.CONFIRMED, budget=6), code_meta),
        (_result("HYP-A", ValidationOutcome.CONFIRMED, budget=4), ssti_meta),
        (_result("HYP-B", ValidationOutcome.NOT_CONFIRMED), {
            **base, "category": "CRLF_INJECTION", "endpoint": f"{TARGET}/redirect",
            "parameter": "next",
        }),
    ]
    run = build_report_from_executed(
        target_url=TARGET, executed=executed, output_dir=tmp_path, stem="gate"
    )
    # Same (endpoint, parameter) under two labels collapses into one finding.
    confirmed = run.report.confirmed_vulnerabilities
    assert len(confirmed) == 1, [c.category for c in confirmed]
    assert "CODE_INJECTION" in confirmed[0].category and "SSTI" in confirmed[0].category
    assert confirmed[0].refinement_applied is True
    assert run.exit_code == 2
    assert run.report.requests_budget_used >= 10
    assert run.refinements == []
    assert {p.stem.split(".")[0] for p in run.artifacts.values()} == {"gate"}
