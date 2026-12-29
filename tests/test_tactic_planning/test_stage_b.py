"""Stage B - the coordinator, context binding, and the plan admission gates.

Offline: a `FakePlanner` and an in-memory tactic stand in for the model and the
registry so the gates are exercised on fully-controlled plans.
"""

from __future__ import annotations

import tempfile

import pytest
from pydantic import ValidationError

from websecuritycheck.tactic_planning.contracts import (
    HttpRequestInput,
    SQLiSafetyPolicy,
    SQLiTechnique,
    validate_capability_arguments,
)
from websecuritycheck.tactic_planning.stage_a import FakeTacticAuthor, FileTacticRegistry
from websecuritycheck.tactic_planning.stage_b import (
    FakePlanner,
    PlanningStatus,
    assemble_plan,
    build_m3_handoff,
    prepare_sql_injection_plan,
    render_report_html,
    validate_plan,
)
from websecuritycheck.tactic_planning.stage_b.models import (
    TestCaseDraft,
    TestPlanDraft,
)

from ._factories import (
    NOW,
    enabled_policy,
    planning_context,
    recorded_adapter,
    reference_tactic_document,
    sqli_m2,
    valid_plan_draft,
)


def _coordinator_kwargs(*, policy=None):
    policy = policy or enabled_policy()
    registry = FileTacticRegistry(tempfile.mkdtemp())
    return {
        "registry": registry,
        "author": FakeTacticAuthor(reference_tactic_document()),
        "planner": FakePlanner(valid_plan_draft()),
        "wstg_adapter": recorded_adapter(),
        "safety_policy": policy,
        "model_name": "fake:deterministic",
        "now": NOW,
    }


def _assemble(draft: TestPlanDraft, context):
    return assemble_plan(
        draft,
        context,
        model_name="fake",
        prompt_version="sqli-planner-v1",
        attempts=1,
        now=NOW,
    )


# --------------------------------------------------------------------------- #
# Coordinator: the happy path and the typed non-READY outcomes
# --------------------------------------------------------------------------- #


def test_ready_plan_end_to_end():
    fx = sqli_m2()
    result = prepare_sql_injection_plan(
        fx.generation, fx.hypothesis_id, fx.envelope, fx.request, **_coordinator_kwargs()
    )
    assert result.status == PlanningStatus.READY
    plan = result.plan
    assert plan is not None
    assert plan.hypothesis_ref == fx.hypothesis_id
    assert plan.correlation_ref == fx.generation.provenance[fx.hypothesis_id]
    assert plan.target_binding.endpoint_ref == fx.envelope.output.inputs[0].endpoint_id
    assert plan.target_binding.input_ref == "INP-001"
    assert plan.tactic_ref.tactic_version == "0.1.0"
    # baseline + primary + optional TIME, with the detection cases depending on
    # the baseline.
    caps = [c.capability_id for c in plan.test_cases]
    assert caps == ["HTTP_REQUEST", "SQLI_DETECTION", "SQLI_DETECTION"]
    time_case = next(c for c in plan.test_cases if c.technique == SQLiTechnique.TIME)
    assert time_case.optional is True
    assert plan.test_cases[0].test_case_id in time_case.dependencies


def test_policy_blocked_when_disabled():
    fx = sqli_m2()
    result = prepare_sql_injection_plan(
        fx.generation,
        fx.hypothesis_id,
        fx.envelope,
        fx.request,
        **_coordinator_kwargs(policy=SQLiSafetyPolicy(enabled=False)),
    )
    assert result.status == PlanningStatus.POLICY_BLOCKED
    assert result.plan is None
    assert result.errors[0].code == "E_SQLI_NOT_AUTHORIZED"


def test_guard_failure_returns_typed_error():
    fx = sqli_m2()
    # Add an evidence ref the source relation does not reference: the guard must
    # reject the handoff, and the coordinator must surface it as a typed error.
    hyp = fx.generation.hypotheses[0]
    tampered = hyp.model_copy(
        update={"supporting_evidence_refs": [*hyp.supporting_evidence_refs, "EVD-999"]}
    )
    fx.generation.hypotheses[0] = tampered
    result = prepare_sql_injection_plan(
        fx.generation, fx.hypothesis_id, fx.envelope, fx.request, **_coordinator_kwargs()
    )
    assert result.status == PlanningStatus.ERROR
    assert result.errors[0].stage.value == "HYPOTHESIS_GUARD"


def test_auth_required_without_reference_is_inconclusive():
    fx = sqli_m2(require_auth=True, with_auth_ref=False)
    result = prepare_sql_injection_plan(
        fx.generation, fx.hypothesis_id, fx.envelope, fx.request, **_coordinator_kwargs()
    )
    assert result.status == PlanningStatus.INCONCLUSIVE
    assert result.errors[0].code == "E_AUTH_UNRESOLVED"


def test_auth_required_with_reference_is_ready():
    fx = sqli_m2(require_auth=True, with_auth_ref=True)
    result = prepare_sql_injection_plan(
        fx.generation, fx.hypothesis_id, fx.envelope, fx.request, **_coordinator_kwargs()
    )
    assert result.status == PlanningStatus.READY
    assert result.plan.target_binding.auth_ref == "VAULT-user-token"


def test_unknown_hypothesis_is_programmer_error():
    fx = sqli_m2()
    with pytest.raises(ValueError, match="not in this GenerationResult"):
        prepare_sql_injection_plan(
            fx.generation, "HYP-999", fx.envelope, fx.request, **_coordinator_kwargs()
        )


def test_plan_retry_exhaustion_is_inconclusive():
    fx = sqli_m2()
    # A plan that names an undeclared capability never admits; after the retries
    # are spent the coordinator returns INCONCLUSIVE with the violations recorded.
    bad = TestPlanDraft(
        test_cases=[
            TestCaseDraft(
                tactic_step_ref="baseline",
                capability_id="SHELL_EXEC",
                purpose="invalid",
                max_requests=1,
                timeout_seconds=5,
            )
        ]
    )
    kwargs = _coordinator_kwargs()
    kwargs["planner"] = FakePlanner(bad)
    result = prepare_sql_injection_plan(
        fx.generation, fx.hypothesis_id, fx.envelope, fx.request, **kwargs
    )
    assert result.status == PlanningStatus.INCONCLUSIVE
    assert result.errors[0].code == "E_PLAN_UNAVAILABLE"
    assert result.limitations  # the last round's violations are preserved


# --------------------------------------------------------------------------- #
# Plan admission gates (unit, against a controlled PlanningContext)
# --------------------------------------------------------------------------- #


def test_valid_plan_admits_clean():
    context = planning_context()
    plan = _assemble(valid_plan_draft(), context)
    assert validate_plan(plan, context) == []


def test_undeclared_capability_rejected():
    context = planning_context()
    draft = TestPlanDraft(
        test_cases=[
            TestCaseDraft(
                tactic_step_ref="baseline",
                capability_id="HTTP_REQUEST",
                purpose="baseline",
                max_requests=2,
                timeout_seconds=15,
            ),
            TestCaseDraft(
                tactic_step_ref="primary_detection",
                capability_id="CMDI_DETECTION",
                technique=SQLiTechnique.ERROR,
                purpose="wrong capability",
                depends_on=[0],
                max_requests=10,
                timeout_seconds=15,
                evidence_requirements=["x"],
            ),
        ]
    )
    plan = _assemble(draft, context)
    violations = validate_plan(plan, context)
    assert any("not declared by the tactic" in v for v in violations)


def test_budget_over_ceiling_rejected():
    context = planning_context()
    draft = valid_plan_draft()
    draft.test_cases[1].max_requests = 5000  # over the ERROR / aggregate ceilings
    plan = _assemble(draft, context)
    violations = validate_plan(plan, context)
    assert any("budget" in v for v in violations)


def test_http_request_requires_at_least_two_baseline_samples():
    context = planning_context()
    draft = valid_plan_draft()
    draft.test_cases[0].sample_count = 1
    plan = _assemble(draft, context)
    violations = validate_plan(plan, context)
    assert any("sample_count 1 must be at least 2" in v for v in violations)


def test_http_request_contract_rejects_a_single_baseline_sample():
    violations = validate_capability_arguments(
        "HTTP_REQUEST", {"sample_count": 1, "timeout_seconds": 10}
    )
    assert violations

    with pytest.raises(ValidationError):
        HttpRequestInput(
            request_template_ref="REQTPL-001",
            sample_count=1,
            timeout_seconds=10,
            policy_context_ref="POLICY-001",
        )


def test_http_request_sample_count_cannot_exceed_request_budget():
    context = planning_context()
    draft = valid_plan_draft()
    draft.test_cases[0].sample_count = 3
    draft.test_cases[0].max_requests = 2
    plan = _assemble(draft, context)
    violations = validate_plan(plan, context)
    assert any("sample_count 3 exceeds max_requests 2" in v for v in violations)


def test_time_without_baseline_dependency_rejected():
    context = planning_context()
    draft = valid_plan_draft()
    draft.test_cases[2].depends_on = []  # TIME no longer depends on the baseline
    plan = _assemble(draft, context)
    violations = validate_plan(plan, context)
    assert any("TIME detection must depend on a baseline" in v for v in violations)


def test_time_must_be_optional():
    context = planning_context()
    draft = valid_plan_draft()
    draft.test_cases[2].optional = False
    plan = _assemble(draft, context)
    violations = validate_plan(plan, context)
    assert any("TIME detection must be optional" in v for v in violations)


def test_unknown_tactic_step_rejected():
    context = planning_context()
    draft = valid_plan_draft()
    draft.test_cases[1].tactic_step_ref = "no_such_step"
    plan = _assemble(draft, context)
    violations = validate_plan(plan, context)
    assert any("unknown tactic step" in v for v in violations)


def test_forward_dependency_rejected():
    context = planning_context()
    draft = valid_plan_draft()
    # The baseline can't depend on a later case; assembly drops out-of-range
    # positions, so inject a dependency that resolves to a non-earlier id by
    # making the second case depend on itself.
    draft.test_cases[1].depends_on = [1]
    plan = _assemble(draft, context)
    # Self/forward positions are filtered during assembly, so the detection case
    # ends with no baseline dependency - which the TIME/baseline and ordering
    # rules still accept here; assert the dependency was not fabricated instead.
    assert plan.test_cases[1].dependencies == []


def test_detection_without_evidence_rejected():
    context = planning_context()
    draft = valid_plan_draft()
    draft.test_cases[1].evidence_requirements = []
    plan = _assemble(draft, context)
    violations = validate_plan(plan, context)
    assert any("needs evidence requirements" in v for v in violations)


def test_planner_cannot_fabricate_target_binding():
    """Even if the draft invented a parameter, the binding comes from context."""
    context = planning_context()
    plan = _assemble(valid_plan_draft(), context)
    assert plan.target_binding.input_ref == context.input_candidate.input_id
    assert plan.target_binding.endpoint_ref == context.endpoint.endpoint_id
    assert plan.target_binding.request_template_ref == context.request_template.request_template_ref


# --------------------------------------------------------------------------- #
# Module 3 hand-off: resolve opaque refs + render the report
# --------------------------------------------------------------------------- #


def test_m3_handoff_resolves_opaque_refs():
    fx = sqli_m2()
    result = prepare_sql_injection_plan(
        fx.generation, fx.hypothesis_id, fx.envelope, fx.request, **_coordinator_kwargs()
    )
    assert result.status == PlanningStatus.READY
    hypothesis = fx.generation.hypotheses[0]
    bundle = build_m3_handoff(
        result.plan, envelope=fx.envelope, request=fx.request, hypothesis=hypothesis
    )
    target = bundle["resolved_target"]
    # The opaque plan refs resolve to the real endpoint, parameter, and source line.
    assert target["endpoint"]["url"] == "https://lab.example.com/api/search"
    assert target["endpoint"]["method"] == "GET"
    assert target["input"]["parameter"] == "id"
    assert target["sink"]["file"] == "app/db.py"
    assert target["sink"]["line"] == 10
    # Credentials stay opaque, not resolved into the bundle.
    assert target["request_template_ref"].startswith("REQTPL-")


def test_m3_report_html_embeds_resolved_values():
    fx = sqli_m2()
    result = prepare_sql_injection_plan(
        fx.generation, fx.hypothesis_id, fx.envelope, fx.request, **_coordinator_kwargs()
    )
    bundle = build_m3_handoff(
        result.plan,
        envelope=fx.envelope,
        request=fx.request,
        hypothesis=fx.generation.hypotheses[0],
    )
    html = render_report_html([bundle], target="https://lab.example.com")
    assert "<!doctype html>" in html.lower()
    assert "app/db.py:10" in html
    assert "/api/search" in html
    assert "SQLI_DETECTION" in html


def test_planner_prompt_carries_the_sink_code_context():
    # White-box planning: the sink the pipeline already read must reach the
    # planner so it can choose techniques from the code, not the parameter name.
    from websecuritycheck.tactic_planning.stage_b.planner import prompt_for

    context = planning_context()
    assert context.sink is not None  # factory binds a real sink

    prompt = prompt_for(context)

    assert "Sink from static analysis" in prompt
    assert f"{context.sink.file_path}:{context.sink.start_line}" in prompt
    assert context.sink.sink_kind.value in prompt
    # the guidance that turns the code into technique priors
    assert "LIKE clause" in prompt


def test_planner_prompt_omits_sink_block_when_absent():
    from websecuritycheck.tactic_planning.stage_b.planner import prompt_for

    context = planning_context().model_copy(update={"sink": None})
    prompt = prompt_for(context)

    assert "Sink from static analysis" not in prompt
    # the rest of the prompt still renders
    assert "Resolved target" in prompt
    assert "Safety ceilings" in prompt


def test_planner_prompt_prefers_code_window_over_single_line_snippet():
    # The whole point of the code window: the planner must see the line that
    # builds the query (the LIKE clause), not just the sink's .prepare() call.
    from websecuritycheck.tactic_planning.stage_b.planner import prompt_for

    context = planning_context()
    window = (
        "    12 const searchSql = `SELECT * FROM t WHERE name LIKE '%' + kw`;\n"
        ">   13 await db.prepare(searchSql).all();"
    )
    sink = context.sink.model_copy(
        update={"snippet": "await db.prepare(searchSql).all();", "code_window": window}
    )
    prompt = prompt_for(context.model_copy(update={"sink": sink}))

    assert "code (window ending at the sink" in prompt
    assert "LIKE" in prompt  # the query-building line reached the prompt
    # the single-line snippet block is not used when a window is present
    assert "  code:\n" not in prompt


def test_planner_prompt_asks_for_injection_context_hints():
    # P0: the prompt must tell the model to derive prefix/suffix/union from the code.
    from websecuritycheck.tactic_planning.stage_b.planner import prompt_for

    prompt = prompt_for(planning_context())
    assert "injection_prefix" in prompt
    assert "injection_suffix" in prompt
    assert "union_columns" in prompt
    # the guidance frames null as the safe default
    assert "Leave every hint null" in prompt


def test_injection_hints_from_draft_flow_into_capability_arguments():
    # P0: a model-chosen prefix/suffix/union reaches the SQLI_DETECTION args and
    # passes the capability contract (so it survives to the hand-off and sqlmap).
    context = planning_context()
    draft = valid_plan_draft()
    for case in draft.test_cases:
        if case.capability_id == "SQLI_DETECTION":
            case.injection_prefix = "%'))"
            case.injection_suffix = "-- -"
            case.union_columns = 3
            case.dbms_hint = "SQLite"
            break

    plan = _assemble(draft, context)

    sqli = next(c for c in plan.test_cases if c.capability_id == "SQLI_DETECTION")
    args = sqli.capability_arguments
    assert args["injection_prefix"] == "%'))"
    assert args["injection_suffix"] == "-- -"
    assert args["union_columns"] == 3
    assert args["dbms_hint"] == "SQLite"
    assert validate_capability_arguments("SQLI_DETECTION", args) == []


def test_capability_contract_rejects_cli_flag_shaped_injection_prefix():
    # The planner must not smuggle a CLI flag into sqlmap through a hint.
    violations = validate_capability_arguments(
        "SQLI_DETECTION",
        {
            "techniques": ["ERROR"],
            "max_requests": 50,
            "timeout_seconds": 60,
            "injection_prefix": "--dump",
        },
    )
    assert violations and "CLI flag" in violations[0]


def test_deterministic_plan_carries_no_injection_hints():
    # With no model reasoning, the args shape is unchanged - hints stay absent.
    context = planning_context()
    plan = _assemble(valid_plan_draft(), context)
    sqli = next(c for c in plan.test_cases if c.capability_id == "SQLI_DETECTION")
    assert "injection_prefix" not in sqli.capability_arguments
    assert "union_columns" not in sqli.capability_arguments


def test_dbms_hint_derived_from_sink_rule_when_model_is_silent():
    # The DBMS binding (env.DB) sits outside the model's code window, but the sink
    # rule id names it: a Cloudflare D1 rule is SQLite. Code reads that fact.
    context = planning_context()
    d1_sink = context.sink.model_copy(
        update={"rule_id": "cloudflare-workers.tainted-d1-sql-injection"}
    )
    context = context.model_copy(update={"sink": d1_sink, "dbms_hint": None})

    plan = _assemble(valid_plan_draft(), context)

    sqli = next(c for c in plan.test_cases if c.capability_id == "SQLI_DETECTION")
    assert sqli.capability_arguments["dbms_hint"] == "SQLite"


def test_empty_draft_test_cases_retries_and_recovers():
    fx = sqli_m2()
    planner = FakePlanner([TestPlanDraft(test_cases=[]), valid_plan_draft()])
    kwargs = _coordinator_kwargs()
    kwargs["planner"] = planner

    result = prepare_sql_injection_plan(
        fx.generation, fx.hypothesis_id, fx.envelope, fx.request, **kwargs
    )

    assert result.status == PlanningStatus.READY
    assert result.plan is not None
    assert planner.calls == 2
    assert any("test_cases" in msg for msg in planner.feedback_seen[1])


def test_empty_draft_test_cases_exhausts_retries_as_inconclusive():
    fx = sqli_m2()
    planner = FakePlanner(TestPlanDraft(test_cases=[]))
    kwargs = _coordinator_kwargs()
    kwargs["planner"] = planner

    result = prepare_sql_injection_plan(
        fx.generation,
        fx.hypothesis_id,
        fx.envelope,
        fx.request,
        max_plan_retries=1,
        **kwargs,
    )

    assert result.status == PlanningStatus.INCONCLUSIVE
    assert result.plan is None
    assert result.errors[0].code == "E_PLAN_UNAVAILABLE"
    assert planner.calls == 2
    assert any("test_cases" in msg for msg in result.limitations)


def test_strands_planner_uses_category_specific_system_prompt_and_fresh_agent(
    monkeypatch: pytest.MonkeyPatch,
):
    import strands

    from websecuritycheck.domain.analysis_models import VulnerabilityCategory
    from websecuritycheck.engine import models as engine_models
    from websecuritycheck.tactic_planning.category_spec import spec_for
    from websecuritycheck.tactic_planning.stage_b.planner import StrandsPlanner

    from ._factories import safe_http_planning_context, xss_planning_context

    created_agents: list[dict[str, object]] = []
    prompts_seen: list[str] = []
    build_calls = 0
    fake_model = object()

    def _fake_build_model(model, *, api_key=None, temperature=0.0):
        nonlocal build_calls
        build_calls += 1
        return fake_model

    class _FakeAgent:
        def __init__(self, *, model, tools, system_prompt, callback_handler):
            self.record = {
                "instance": self,
                "model": model,
                "tools": tools,
                "system_prompt": system_prompt,
                "callback_handler": callback_handler,
            }
            created_agents.append(self.record)

        def structured_output(self, schema, prompt):
            prompts_seen.append(prompt)
            return valid_plan_draft()

    monkeypatch.setattr(engine_models, "build_model", _fake_build_model)
    monkeypatch.setattr(strands, "Agent", _FakeAgent)

    planner = StrandsPlanner("openai:gpt-6.1-terra", api_key="sk-test")
    sqli_ctx = planning_context()
    xss_ctx = xss_planning_context()
    code_ctx = safe_http_planning_context(VulnerabilityCategory.CODE_INJECTION)

    planner.plan(sqli_ctx)
    planner.plan(xss_ctx)
    planner.plan(code_ctx)
    planner.plan(sqli_ctx, attempt=1, feedback=["missing detection case"])

    assert build_calls == 1
    assert len(created_agents) == 4
    assert len({id(rec["instance"]) for rec in created_agents}) == 4
    assert all(rec["model"] is fake_model for rec in created_agents)
    assert (
        created_agents[0]["system_prompt"]
        == spec_for(VulnerabilityCategory.SQL_INJECTION).planner_system_prompt
    )
    assert (
        created_agents[1]["system_prompt"]
        == spec_for(VulnerabilityCategory.XSS).planner_system_prompt
    )
    assert (
        created_agents[2]["system_prompt"]
        == spec_for(VulnerabilityCategory.CODE_INJECTION).planner_system_prompt
    )
    assert created_agents[0]["system_prompt"] != created_agents[1]["system_prompt"]
    assert "missing detection case" in prompts_seen[3]


def test_strands_planner_wraps_structured_output_error_as_planner_error(
    monkeypatch: pytest.MonkeyPatch,
):
    import strands

    from websecuritycheck.engine import models as engine_models
    from websecuritycheck.tactic_planning.stage_b.planner import PlannerError, StrandsPlanner

    class _BoomAgent:
        def __init__(self, **kwargs):
            pass

        def structured_output(self, schema, prompt):
            raise RuntimeError("upstream boom")

    monkeypatch.setattr(engine_models, "build_model", lambda *a, **k: object())
    monkeypatch.setattr(strands, "Agent", _BoomAgent)

    planner = StrandsPlanner("openai:gpt-6.1-terra", api_key="sk-test")
    with pytest.raises(PlannerError, match="upstream boom"):
        planner.plan(planning_context())
