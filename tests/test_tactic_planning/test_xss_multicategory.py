"""Multi-category Stage A/B coverage: XSS plugs into the same machinery as SQLi.

These assert the generalization added alongside the SQLi vertical - the XSS
spec admits the XSS reference tactic, plans a baseline -> XSS_DETECTION ->
optional BROWSER_INTERACTION plan, and reaches READY through the shared
coordinator - plus the invariant that keeps SQLi byte-identical (its capability
fingerprint must not drift when the XSS capabilities join the registry).
"""

from __future__ import annotations

import tempfile
from pathlib import Path

from websecuritycheck.domain.analysis_models import VulnerabilityCategory
from websecuritycheck.tactic_planning.category_spec import spec_for, supported_categories
from websecuritycheck.tactic_planning.contracts import capability_fingerprint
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
    WSTG_DIR,
    enabled_policy,
    enabled_xss_policy,
    recorded_adapter,
    valid_xss_plan_draft,
    xss_m2,
    xss_planning_context,
    xss_tactic_document,
)

#: The SQLi capability fingerprint at the time the registry held only
#: HTTP_REQUEST + SQLI_DETECTION. Adding the XSS capabilities must not move it.
SQLI_CAPABILITY_FINGERPRINT = "dfa70ef85ae1b9990e270140e4cb806c017c41e3748b73b78ece0a1282bd4434"


def test_both_categories_are_supported():
    assert supported_categories() >= {
        VulnerabilityCategory.SQL_INJECTION,
        VulnerabilityCategory.XSS,
    }


def test_sqli_capability_fingerprint_is_stable():
    # Per-category subset hashing keeps SQLi's fingerprint fixed even though the
    # global registry now also holds XSS_DETECTION + BROWSER_INTERACTION.
    sqli = spec_for(VulnerabilityCategory.SQL_INJECTION)
    assert capability_fingerprint(sqli.capability_set) == SQLI_CAPABILITY_FINGERPRINT


def test_xss_capability_fingerprint_differs_from_sqli():
    sqli = spec_for(VulnerabilityCategory.SQL_INJECTION)
    xss = spec_for(VulnerabilityCategory.XSS)
    assert capability_fingerprint(xss.capability_set) != capability_fingerprint(sqli.capability_set)


def test_xss_reference_tactic_admits_clean():
    spec = spec_for(VulnerabilityCategory.XSS)
    snapshot = recorded_adapter().get_test_case("WSTG-INPV-01")
    violations = admit_tactic(
        xss_tactic_document(),
        snapshot=snapshot,
        safety_policy=enabled_xss_policy(),
        spec=spec,
    )
    assert violations == []


def test_xss_plan_admits_clean():
    spec = spec_for(VulnerabilityCategory.XSS)
    context = xss_planning_context()
    plan = assemble_plan(
        valid_xss_plan_draft(),
        context,
        model_name="fake:deterministic",
        prompt_version="xss-planner-v1",
        attempts=1,
        now=NOW,
        spec=spec,
    )
    assert validate_plan(plan, context, spec) == []
    caps = [c.capability_id for c in plan.test_cases]
    assert caps == ["HTTP_REQUEST", "XSS_DETECTION", "BROWSER_INTERACTION"]
    # XSS detection args carry no SQLi hints (no techniques/dbms/affix).
    detection = next(c for c in plan.test_cases if c.capability_id == "XSS_DETECTION")
    assert set(detection.capability_arguments) == {
        "risk_profile",
        "max_requests",
        "timeout_seconds",
    }


def test_xss_prepare_validation_plan_reaches_ready():
    fx = xss_m2()
    with tempfile.TemporaryDirectory() as tmp:
        prep = prepare_validation_plan(
            fx.generation,
            fx.hypothesis_id,
            fx.envelope,
            fx.request,
            category=VulnerabilityCategory.XSS,
            registry=FileTacticRegistry(Path(tmp) / "registry"),
            author=FakeTacticAuthor(xss_tactic_document()),
            planner=FakePlanner(valid_xss_plan_draft()),
            wstg_adapter=RecordedWstgAdapter(WSTG_DIR),
            safety_policy=enabled_xss_policy(),
            model_name="fake:deterministic",
            now=NOW,
        )
    assert prep.status == PlanningStatus.READY, [e.code for e in prep.errors]
    assert prep.plan is not None
    assert [c.capability_id for c in prep.plan.test_cases] == [
        "HTTP_REQUEST",
        "XSS_DETECTION",
        "BROWSER_INTERACTION",
    ]


def test_xss_planner_rejects_a_sqli_hypothesis():
    # The category gate: an XSS planning run must not accept a SQLi hypothesis.
    from ._factories import sqli_m2

    fx = sqli_m2()
    with tempfile.TemporaryDirectory() as tmp:
        prep = prepare_validation_plan(
            fx.generation,
            fx.hypothesis_id,
            fx.envelope,
            fx.request,
            category=VulnerabilityCategory.XSS,
            registry=FileTacticRegistry(Path(tmp) / "registry"),
            author=FakeTacticAuthor(xss_tactic_document()),
            planner=FakePlanner(valid_xss_plan_draft()),
            wstg_adapter=RecordedWstgAdapter(WSTG_DIR),
            safety_policy=enabled_xss_policy(),
            model_name="fake:deterministic",
            now=NOW,
        )
    assert prep.status == PlanningStatus.UNSUPPORTED
    assert any(e.code == "E_CATEGORY_UNSUPPORTED" for e in prep.errors)


def test_xss_requires_authorized_policy():
    fx = xss_m2()
    with tempfile.TemporaryDirectory() as tmp:
        prep = prepare_validation_plan(
            fx.generation,
            fx.hypothesis_id,
            fx.envelope,
            fx.request,
            category=VulnerabilityCategory.XSS,
            registry=FileTacticRegistry(Path(tmp) / "registry"),
            author=FakeTacticAuthor(xss_tactic_document()),
            planner=FakePlanner(valid_xss_plan_draft()),
            wstg_adapter=RecordedWstgAdapter(WSTG_DIR),
            safety_policy=enabled_xss_policy().model_copy(update={"enabled": False}),
            model_name="fake:deterministic",
            now=NOW,
        )
    assert prep.status == PlanningStatus.POLICY_BLOCKED
    assert any(e.code == "E_XSS_NOT_AUTHORIZED" for e in prep.errors)


def test_sqli_still_planned_by_default_wrapper():
    # The retained prepare_sql_injection_plan wrapper still works unchanged.
    from websecuritycheck.tactic_planning.stage_b import prepare_sql_injection_plan

    from ._factories import reference_tactic_document, sqli_m2, valid_plan_draft

    fx = sqli_m2()
    with tempfile.TemporaryDirectory() as tmp:
        prep = prepare_sql_injection_plan(
            fx.generation,
            fx.hypothesis_id,
            fx.envelope,
            fx.request,
            registry=FileTacticRegistry(Path(tmp) / "registry"),
            author=FakeTacticAuthor(reference_tactic_document()),
            planner=FakePlanner(valid_plan_draft()),
            wstg_adapter=RecordedWstgAdapter(WSTG_DIR),
            safety_policy=enabled_policy(),
            model_name="fake:deterministic",
            now=NOW,
        )
    assert prep.status == PlanningStatus.READY
