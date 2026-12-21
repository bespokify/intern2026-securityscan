"""Unit tests for Stage 4 Task 4.1 — 3-Tier Benchmark Scoring & Reproducibility."""

from __future__ import annotations

import json
from pathlib import Path

from scripts._benchmark_common import (
    score_benchmark_blackbox,
    score_benchmark_whitebox,
    score_m3_confirmed,
    score_plan2_checklist,
)
from scripts.generate_a05_milestone_report import build_milestone_summary_markdown

from websecuritycheck.analysis.misconfig.models import MisconfigAuditRecord
from websecuritycheck.analysis.secrets.models import SecretFindingRecord
from websecuritycheck.domain.analysis_models import ConfidenceLevel, VulnerabilityCategory
from websecuritycheck.domain.enums import InputLocation
from websecuritycheck.domain.models import EndpointDefinition, Id
from websecuritycheck.predeploy import build_predeploy_report
from websecuritycheck.triage.models import CanarySignalRecord


def test_whitebox_scoring_returns_none_precision_when_zero_tp_fp_and_splits_fp_tiers() -> None:
    expected = [
        {
            "id": "WB-1",
            "method": "GET",
            "path_contains": "/vuln/sqli",
            "injection_subtype": "SQL_INJECTION",
        }
    ]
    neg_controls = [
        {"method": "GET", "path": "/safe/search", "tier": "hard"},
        {"method": "GET", "path": "/health", "tier": "trivial"},
    ]

    # Zero detections => precision must be None (rendered as N/A), NOT 1.0
    zero_res = score_benchmark_whitebox(expected, neg_controls, observed_records=[])
    assert zero_res["tp"] == 0
    assert zero_res["fp"] == 0
    assert zero_res["precision"] is None
    assert zero_res["hard_negative_fp"] == 0
    assert zero_res["trivial_negative_fp"] == 0
    assert zero_res["unlabeled_extra_findings"] == 0

    # Mix of TP, Hard-Neg FP, Trivial-Neg FP, and Unlabeled Extra Finding
    observed = [
        {
            "kind": "INPUT_SINK",
            "status": "VERIFIED",
            "method": "GET",
            "path": "/vuln/sqli",
            "parameter": "q",
            "injection_subtype": "SQL_INJECTION",
        },
        {
            "kind": "INPUT_SINK",
            "status": "VERIFIED",
            "method": "GET",
            "path": "/safe/search",
            "parameter": "q",
            "injection_subtype": "SQL_INJECTION",
        },
        {
            "kind": "INPUT_SINK",
            "status": "VERIFIED",
            "method": "GET",
            "path": "/unlabeled/other",
            "parameter": "x",
            "injection_subtype": "XSS",
        },
    ]
    res = score_benchmark_whitebox(expected, neg_controls, observed_records=observed)
    assert res["tp"] == 1
    assert res["hard_negative_fp"] == 1
    assert res["trivial_negative_fp"] == 0
    assert res["fp"] == 1
    assert res["unlabeled_extra_findings"] == 1
    assert res["precision"] == 0.5


def test_blackbox_scoring_returns_none_precision_and_tracks_hard_vs_trivial_fp() -> None:
    expected = [
        {
            "id": "BB-1",
            "method": "GET",
            "path_contains": "/search",
            "vulnerability_category": "SQL_INJECTION",
        }
    ]
    neg_controls = [
        {"method": "GET", "path": "/safe/search", "tier": "hard"},
        {"method": "GET", "path": "/login", "tier": "trivial"},
    ]
    ep_safe = EndpointDefinition(
        endpoint_id="a" * 12,
        origin="http://127.0.0.1:3000",
        path="/safe/search",
        method="GET",
    )
    ep_extra = EndpointDefinition(
        endpoint_id="b" * 12,
        origin="http://127.0.0.1:3000",
        path="/extra/route",
        method="GET",
    )

    zero_res = score_benchmark_blackbox(expected, neg_controls, signals=[], ep_by_id={})
    assert zero_res["precision"] is None

    signals = [
        CanarySignalRecord(
            signal_id="CAN-111111111111",
            detector_id="sqli_canary",
            vulnerability_category=VulnerabilityCategory.SQL_INJECTION,
            endpoint_id="a" * 12,
            input_ref=Id("INP-001"),
            parameter_name="q",
            location=InputLocation.QUERY,
            confidence=ConfidenceLevel.MEDIUM,
            rationale="False trigger on hard negative",
        ),
        CanarySignalRecord(
            signal_id="CAN-222222222222",
            detector_id="xss_canary",
            vulnerability_category=VulnerabilityCategory.XSS,
            endpoint_id="b" * 12,
            input_ref=Id("INP-002"),
            parameter_name="k",
            location=InputLocation.QUERY,
            confidence=ConfidenceLevel.MEDIUM,
            rationale="Extra unlabeled signal",
        ),
    ]
    res = score_benchmark_blackbox(
        expected,
        neg_controls,
        signals=signals,
        ep_by_id={"a" * 12: ep_safe, "b" * 12: ep_extra},
    )
    assert res["tp"] == 0
    assert res["hard_negative_fp"] == 1
    assert res["trivial_negative_fp"] == 0
    assert res["unlabeled_extra_findings"] == 1
    assert res["precision"] == 0.0


def test_score_m3_confirmed_and_plan2_checklist() -> None:
    m3_expected = [
        {
            "id": "M3-1",
            "method": "GET",
            "path_contains": "/rest/products/search",
            "category": "SQL_INJECTION",
        },
        {
            "id": "M3-2",
            "method": "GET",
            "path_contains": "/api/admin",
            "category": "BROKEN_ACCESS_CONTROL",
        },
    ]
    m3_observed = [
        {
            "method": "GET",
            "path": "/rest/products/search",
            "category": "SQL_INJECTION",
            "confirmed": True,
        }
    ]
    m3_score = score_m3_confirmed(m3_expected, m3_observed)
    assert m3_score["tp"] == 1
    assert m3_score["fn"] == 1
    assert m3_score["precision"] == 1.0
    assert m3_score["recall"] == 0.5

    report = build_predeploy_report(
        target_url="https://app.test",
        secret_findings=[
            SecretFindingRecord(
                secret_id="SEC-1",
                detector_id="stripe_secret_key",
                file_path="src/pay.py",
                line=5,
                masked_preview="sk_l****1234",
                entropy=4.2,
                severity="CRITICAL",
            )
        ],
        misconfig_findings=[
            MisconfigAuditRecord(
                audit_id="MIS-1",
                category="DEBUG_MODE_ENABLED",
                severity="HIGH",
                source="STATIC_CONFIG",
                title="Debug enabled",
                target_or_file="src/settings.py",
                line=1,
                is_deploy_blocker=True,
            )
        ],
    )
    p2_score = score_plan2_checklist(
        expected_categories=["SECRETS", "DEBUG_MODE_ENABLED", "EXPOSED_ENV_FILE"],
        report=report,
    )
    assert p2_score["tp"] == 2
    assert p2_score["fn"] == 1
    assert p2_score["recall"] == round(2 / 3, 4)


def test_milestone_report_renders_na_for_none_precision_and_separates_fp_columns(
    tmp_path: Path,
) -> None:
    pg_path = tmp_path / "pygoat_a05_eval.json"
    pg_path.write_text(
        json.dumps(
            {
                "display_name": "OWASP PyGoat",
                "modes": {
                    "whitebox": {
                        "tp": 0,
                        "fn": 5,
                        "fp": 0,
                        "hard_negative_fp": 0,
                        "trivial_negative_fp": 0,
                        "unlabeled_extra_findings": 3,
                        "precision": None,
                        "recall": 0.0,
                        "total_a05_findings": 3,
                        "cve_count": 1,
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    md = build_milestone_summary_markdown({"pygoat": pg_path})
    assert "N/A" in md
    assert "Hard-Neg FP" in md
    assert "Extra Findings" in md


def test_docker_compose_has_no_latest_tags() -> None:
    compose_lines = (
        Path(__file__).resolve().parents[1]
        / "test-targets"
        / "benchmarks"
        / "docker-compose.yml"
    ).read_text(encoding="utf-8").splitlines()
    active_lines = [ln for ln in compose_lines if not ln.strip().startswith("#")]
    assert not any(":latest" in ln for ln in active_lines)


def test_eval_m3_benchmarks_builds_valid_handoffs_and_scores_offline(tmp_path: Path) -> None:
    import asyncio

    from scripts.eval_m3_benchmarks import build_m3_target_specs, evaluate_m3_target

    from websecuritycheck.validation.models import PlanExecutionResult, ValidationOutcome

    specs = build_m3_target_specs("127.0.0.1")
    assert {"juiceshop", "pygoat", "dvna"} <= set(specs)

    class FakeExecutor:
        async def execute_handoff(self, handoff: dict) -> PlanExecutionResult:
            return PlanExecutionResult(
                plan_id=handoff["plan"]["plan_id"],
                hypothesis_ref=handoff["plan"]["hypothesis_ref"],
                outcome=ValidationOutcome.CONFIRMED,
                stop_reason="VERIFIED_PROOF_FOUND",
                proofs=[],
            )

    res = asyncio.run(
        evaluate_m3_target(
            "juiceshop",
            specs["juiceshop"],
            executor_factory=lambda origin, auth_ref: FakeExecutor(),
            skip_preflight=True,
        )
    )
    assert res["status"] == "OK"
    assert res["score"]["tp"] == len(specs["juiceshop"]["cases"])
    assert res["score"]["precision"] == 1.0


def test_eval_tier3_clean_repos_passes_on_clean_repo_and_flags_high_fp(tmp_path: Path) -> None:
    from scripts.eval_tier3_clean_repos import evaluate_clean_repository

    clean_repo = tmp_path / "clean-fastapi"
    (clean_repo / "app").mkdir(parents=True)
    (clean_repo / "app" / "main.py").write_text(
        'import os\nDEBUG = os.getenv("DEBUG", "false") == "true"\n',
        encoding="utf-8",
    )
    clean_res = evaluate_clean_repository("clean-fastapi", clean_repo)
    assert clean_res["passed_zero_crit_high_fp"] is True
    assert clean_res["by_severity"]["CRITICAL"] == 0
    assert clean_res["by_severity"]["HIGH"] == 0

    dirty_repo = tmp_path / "dirty-repo"
    (dirty_repo / "app").mkdir(parents=True)
    (dirty_repo / "app" / "settings.py").write_text("DEBUG = True\n", encoding="utf-8")
    dirty_res = evaluate_clean_repository("dirty-repo", dirty_repo)
    assert dirty_res["passed_zero_crit_high_fp"] is False
    assert dirty_res["by_severity"]["HIGH"] >= 1


def test_ground_truth_files_have_pinned_refs_and_hard_negative_controls() -> None:
    bench_dir = Path(__file__).resolve().parents[1] / "test-targets" / "benchmarks"
    for name in (
        "ground_truth_juiceshop.json",
        "ground_truth_pygoat.json",
        "ground_truth_dvna.json",
    ):
        gt = json.loads((bench_dir / name).read_text(encoding="utf-8"))
        assert gt.get("pinned_image_tag")
        assert gt.get("pinned_source_ref")
        assert any(c.get("tier") == "hard" for c in gt.get("negative_controls", []))


def test_stage4_review_critical_1_unauth_handoff_validates_through_real_executor() -> None:
    """Critical 1 & Important 4: JS-M3-02 handoff must parse UnauthAccessMode in real executor."""
    import asyncio

    import httpx
    from scripts.eval_m3_benchmarks import _build_handoff, build_m3_target_specs

    from websecuritycheck.domain.models import ExecutionPolicy
    from websecuritycheck.validation import (
        InMemoryRequestMaterializer,
        UnauthAccessAdapter,
        ValidationOutcome,
        ValidationPlanExecutor,
    )

    specs = build_m3_target_specs("127.0.0.1")
    unauth_case = next(
        c for c in specs["juiceshop"]["cases"] if c["capability_id"] == "UNAUTH_ACCESS_CHECK"
    )
    handoff = _build_handoff("http://127.0.0.1:3000", unauth_case)
    # Important 4: UNAUTH_ACCESS_CHECK runs directly without HTTP_REQUEST baseline prerequisite
    assert [tc["capability_id"] for tc in handoff["plan"]["test_cases"]] == [
        "UNAUTH_ACCESS_CHECK"
    ]

    # SQLI_DETECTION must have max_requests >= 80 for escalation
    sqli_case = next(
        c for c in specs["juiceshop"]["cases"] if c["capability_id"] == "SQLI_DETECTION"
    )
    sqli_handoff = _build_handoff("http://127.0.0.1:3000", sqli_case)
    sqli_tc = next(
        tc for tc in sqli_handoff["plan"]["test_cases"] if tc["capability_id"] == "SQLI_DETECTION"
    )
    assert sqli_tc["max_requests"] >= 80

    # Real ValidationPlanExecutor executes JS-M3-02 without ValueError on UnauthAccessMode!
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"config": {"version": "17.1.1", "secret": "exposed"}})

    materializer = InMemoryRequestMaterializer()
    executor = ValidationPlanExecutor(
        authorized_scope=["http://127.0.0.1:3000"],
        policy=ExecutionPolicy(),
        materializer=materializer,
        unauth_access_adapter=UnauthAccessAdapter(
            authorized_scope=["http://127.0.0.1:3000"],
            policy=ExecutionPolicy(),
            materializer=materializer,
            transport=httpx.MockTransport(handler),
        ),
    )
    res = asyncio.run(executor.execute_handoff(handoff))
    assert res.outcome in {ValidationOutcome.CONFIRMED, ValidationOutcome.NOT_CONFIRMED}


def test_stage4_review_critical_2_cli_summary_handles_none_precision_and_recall() -> None:
    """Critical 2: Formatting precision=None / recall=None must not raise TypeError."""
    from scripts._benchmark_common import format_benchmark_cli_summary

    line = format_benchmark_cli_summary(
        "pygoat",
        "whitebox",
        {
            "url": "http://127.0.0.1:8000",
            "tp": 0,
            "fn": 5,
            "fp": 0,
            "hard_negative_fp": 0,
            "trivial_negative_fp": 0,
            "unlabeled_extra_findings": 2,
            "precision": None,
            "recall": 0.0,
            "cve_count": 1,
            "elapsed_seconds": 1.2,
        },
    )
    assert "Precision=N/A" in line
    assert "Recall=0.00%" in line


def test_stage4_review_important_3_and_5_per_case_error_isolation_and_negative_controls() -> None:
    import asyncio

    from scripts.eval_m3_benchmarks import build_m3_target_specs, evaluate_m3_target

    from websecuritycheck.validation.models import PlanExecutionResult, ValidationOutcome

    specs = build_m3_target_specs("127.0.0.1")
    assert specs["juiceshop"].get("negative_controls")

    call_idx = 0

    class PartiallyFailingExecutor:
        async def execute_handoff(self, handoff: dict) -> PlanExecutionResult:
            nonlocal call_idx
            call_idx += 1
            if call_idx == 1:
                raise RuntimeError("transient tool error")
            return PlanExecutionResult(
                plan_id=handoff["plan"]["plan_id"],
                hypothesis_ref=handoff["plan"]["hypothesis_ref"],
                outcome=ValidationOutcome.CONFIRMED,
                stop_reason="VERIFIED_PROOF_FOUND",
                proofs=[],
            )

    res = asyncio.run(
        evaluate_m3_target(
            "juiceshop",
            specs["juiceshop"],
            executor_factory=lambda origin, auth_ref: PartiallyFailingExecutor(),
            skip_preflight=True,
        )
    )
    # Case 1 errored cleanly without aborting remaining cases!
    expected_remaining = len(specs["juiceshop"]["cases"]) - 1
    assert len(res["cases"]) == len(specs["juiceshop"]["cases"])
    assert res["cases"][0]["outcome"] == "ERROR"
    assert res["cases"][1]["outcome"] == "CONFIRMED"
    assert res["score"]["tp"] == expected_remaining
