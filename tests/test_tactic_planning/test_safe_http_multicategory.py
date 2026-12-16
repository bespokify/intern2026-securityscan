"""Stage A/B coverage for the SAFE_HTTP_VERIFY categories (CRLF, CODE, SSTI, NoSQL).

These assert that each plugs into the same Stage A/B machinery as
SQLi/XSS: the reference tactic admits clean, the planner assembles a
baseline -> SAFE_HTTP_VERIFY plan whose capability arguments carry the
code-chosen verify_mode and benign probes, and the shared coordinator reaches
READY - plus the invariant that keeps SQLi's capability fingerprint fixed when
the SAFE_HTTP capability joins the registry.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from websecuritycheck.domain.analysis_models import VulnerabilityCategory
from websecuritycheck.tactic_planning.category_spec import spec_for, supported_categories
from websecuritycheck.tactic_planning.contracts import (
    SAFE_HTTP_PAYLOADS,
    SafeHttpVerifyMode,
    capability_fingerprint,
)
from websecuritycheck.tactic_planning.stage_a import (
    FakeTacticAuthor,
    FileTacticRegistry,
    RecordedWstgAdapter,
    admit_tactic,
)
from websecuritycheck.tactic_planning.stage_b import (
    FakePlanner,
    PlanningStatus,
    assemble_plan,
    prepare_validation_plan,
    validate_plan,
)

from ._factories import (
    NOW,
    SAFE_HTTP_META,
    WSTG_DIR,
    enabled_safe_http_policy,
    recorded_adapter,
    safe_http_m2,
    safe_http_planning_context,
    safe_http_tactic_document,
    valid_safe_http_plan_draft,
)

SAFE_HTTP_CATEGORIES = [
    VulnerabilityCategory.CRLF_INJECTION,
    VulnerabilityCategory.CODE_INJECTION,
    VulnerabilityCategory.SSTI,
    VulnerabilityCategory.NOSQL_INJECTION,
]


def test_safe_http_categories_are_supported():
    assert supported_categories() >= set(SAFE_HTTP_CATEGORIES)


@pytest.mark.parametrize("category", SAFE_HTTP_CATEGORIES)
def test_spec_declares_safe_http_verify(category):
    spec = spec_for(category)
    assert spec.detection_capability_id == "SAFE_HTTP_VERIFY"
    assert "SAFE_HTTP_VERIFY" in spec.required_capabilities
    assert spec.detection_verify_mode is not None
    # The spec's verify mode is a real SDK-mirrored mode with a payload set.
    mode = SafeHttpVerifyMode(spec.detection_verify_mode)
    payloads, _marker = SAFE_HTTP_PAYLOADS[mode]
    assert 1 <= len(payloads) <= 5


@pytest.mark.parametrize("category", SAFE_HTTP_CATEGORIES)
def test_reference_tactic_admits_clean(category):
    spec = spec_for(category)
    snapshot = recorded_adapter().get_test_case(SAFE_HTTP_META[category].bare_wstg)
    violations = admit_tactic(
        safe_http_tactic_document(category),
        snapshot=snapshot,
        safety_policy=enabled_safe_http_policy(),
        spec=spec,
    )
    assert violations == []


@pytest.mark.parametrize("category", SAFE_HTTP_CATEGORIES)
def test_plan_admits_clean_and_carries_code_chosen_args(category):
    spec = spec_for(category)
    context = safe_http_planning_context(category)
    plan = assemble_plan(
        valid_safe_http_plan_draft(category),
        context,
        model_name="fake:deterministic",
        prompt_version="safe-http-planner-v1",
        attempts=1,
        now=NOW,
        spec=spec,
    )
    assert validate_plan(plan, context, spec) == []
    caps = [c.capability_id for c in plan.test_cases]
    assert caps == ["HTTP_REQUEST", "SAFE_HTTP_VERIFY"]

    verify = next(c for c in plan.test_cases if c.capability_id == "SAFE_HTTP_VERIFY")
    args = verify.capability_arguments
    # Code, not the model, supplies the verify_mode and the benign probes.
    assert args["verify_mode"] == spec.detection_verify_mode
    mode = SafeHttpVerifyMode(spec.detection_verify_mode)
    expected_payloads, expected_marker = SAFE_HTTP_PAYLOADS[mode]
    assert args["payload_candidates"] == list(expected_payloads)
    assert args["expected_marker"] == expected_marker
    assert 1 <= len(args["payload_candidates"]) <= 5
    assert args["max_requests"] <= 10


@pytest.mark.parametrize("category", SAFE_HTTP_CATEGORIES)
def test_prepare_validation_plan_reaches_ready(category):
    fx = safe_http_m2(category)
    with tempfile.TemporaryDirectory() as tmp:
        prep = prepare_validation_plan(
            fx.generation,
            fx.hypothesis_id,
            fx.envelope,
            fx.request,
            category=category,
            registry=FileTacticRegistry(Path(tmp) / "registry"),
            author=FakeTacticAuthor(safe_http_tactic_document(category)),
            planner=FakePlanner(valid_safe_http_plan_draft(category)),
            wstg_adapter=RecordedWstgAdapter(WSTG_DIR),
            safety_policy=enabled_safe_http_policy(),
            model_name="fake:deterministic",
            now=NOW,
        )
    assert prep.status == PlanningStatus.READY, [e.code for e in prep.errors]
    assert prep.plan is not None
    assert [c.capability_id for c in prep.plan.test_cases] == [
        "HTTP_REQUEST",
        "SAFE_HTTP_VERIFY",
    ]


@pytest.mark.parametrize("category", SAFE_HTTP_CATEGORIES)
def test_requires_authorized_policy(category):
    fx = safe_http_m2(category)
    spec = spec_for(category)
    with tempfile.TemporaryDirectory() as tmp:
        prep = prepare_validation_plan(
            fx.generation,
            fx.hypothesis_id,
            fx.envelope,
            fx.request,
            category=category,
            registry=FileTacticRegistry(Path(tmp) / "registry"),
            author=FakeTacticAuthor(safe_http_tactic_document(category)),
            planner=FakePlanner(valid_safe_http_plan_draft(category)),
            wstg_adapter=RecordedWstgAdapter(WSTG_DIR),
            safety_policy=enabled_safe_http_policy().model_copy(update={"enabled": False}),
            model_name="fake:deterministic",
            now=NOW,
        )
    assert prep.status == PlanningStatus.POLICY_BLOCKED
    assert any(e.code == spec.not_authorized_code for e in prep.errors)


def test_safe_http_plan_rejects_over_budget_verify_case():
    # A SAFE_HTTP_VERIFY case over the 10-request hard cap is rejected readably.
    category = VulnerabilityCategory.CRLF_INJECTION
    spec = spec_for(category)
    context = safe_http_planning_context(category)
    draft = valid_safe_http_plan_draft(category)
    draft.test_cases[1].max_requests = 50  # over both the policy and the hard cap
    plan = assemble_plan(
        draft,
        context,
        model_name="fake:deterministic",
        prompt_version="safe-http-planner-v1",
        attempts=1,
        now=NOW,
        spec=spec,
    )
    violations = validate_plan(plan, context, spec)
    assert any("SAFE_HTTP_VERIFY ceiling" in v or "at most 10" in v or "le=10" in v or
               "less than or equal to 10" in v for v in violations), violations


def test_sqli_capability_fingerprint_unchanged_by_safe_http():
    # Per-category subset hashing keeps SQLi's fingerprint fixed even though the
    # global registry now also holds SAFE_HTTP_VERIFY.
    from .test_xss_multicategory import SQLI_CAPABILITY_FINGERPRINT

    sqli = spec_for(VulnerabilityCategory.SQL_INJECTION)
    assert capability_fingerprint(sqli.capability_set) == SQLI_CAPABILITY_FINGERPRINT
