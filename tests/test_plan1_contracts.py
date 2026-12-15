"""Contract tests for Plan 1: Canary->Hypothesis, SAFE_HTTP_VERIFY, Refinement, PreDeployReport."""

from __future__ import annotations

import json

import pytest
from pydantic import ValidationError

from websecuritycheck.domain.analysis_models import (
    ValidationCapability,
)
from websecuritycheck.domain.enums import InputLocation
from websecuritycheck.results.predeploy import (
    ConfigFinding,
    ConfirmedFinding,
    PotentialFinding,
    PreDeployScanReport,
)
from websecuritycheck.validation.models import (
    CapabilityExecutionStatus,
    DetectionStatus,
    PlanExecutionResult,
    RiskProfile,
    SafeHttpProof,
    SafeHttpVerifyCapabilityInput,
    SafeHttpVerifyCapabilityOutput,
    SafeHttpVerifyMode,
    SingleStepRefinementFeedback,
    ValidationOutcome,
)


def test_contract2_safe_http_verify_models_and_guardrails() -> None:
    assert ValidationCapability.SAFE_HTTP_VERIFY == "SAFE_HTTP_VERIFY"

    valid = SafeHttpVerifyCapabilityInput(
        target_url="https://app.test/render",
        method="GET",
        parameter_name="tpl",
        parameter_location=InputLocation.QUERY,
        verify_mode=SafeHttpVerifyMode.SSTI_ARITHMETIC,
        payload_candidates=["{{137*73}}", "${137*73}"],
        expected_marker="10001",
        max_requests=6,
        timeout_seconds=15,
        risk_profile=RiskProfile.LOW,
    )
    assert valid.verify_mode == SafeHttpVerifyMode.SSTI_ARITHMETIC

    with pytest.raises(ValidationError):
        SafeHttpVerifyCapabilityInput(
            target_url="https://app.test/render",
            method="DELETE",  # type: ignore[arg-type]
            parameter_name="tpl",
            parameter_location=InputLocation.QUERY,
            verify_mode=SafeHttpVerifyMode.SSTI_ARITHMETIC,
            payload_candidates=["{{137*73}}"],
        )

    with pytest.raises(ValidationError):
        SafeHttpVerifyCapabilityInput(
            target_url="https://app.test/render",
            method="GET",
            parameter_name="tpl",
            parameter_location=InputLocation.QUERY,
            verify_mode=SafeHttpVerifyMode.SSTI_ARITHMETIC,
            payload_candidates=["p1", "p2", "p3", "p4", "p5", "p6"],
        )

    proof = SafeHttpProof(
        verify_mode=SafeHttpVerifyMode.SSTI_ARITHMETIC,
        matched_payload="{{137*73}}",
        evidence_excerpt="10001",
        verified=True,
    )
    out = SafeHttpVerifyCapabilityOutput(
        execution_status=CapabilityExecutionStatus.COMPLETED,
        detection_status=DetectionStatus.CONFIRMED,
        verify_mode=SafeHttpVerifyMode.SSTI_ARITHMETIC,
        proofs=[proof],
    )
    assert out.proofs[0].verified is True


def test_contract3_single_step_refinement_feedback_on_plan_result() -> None:
    fb = SingleStepRefinementFeedback(
        plan_id="PLAN-001",
        outcome=ValidationOutcome.INCONCLUSIVE,
        stop_reason="WAF_OR_FILTER_DETECTED",
        requests_consumed=20,
        remaining_budget=80,
        http_status_observed=500,
        signal_class="SQL_SYNTAX_ERROR",
        redacted_excerpt="SQLITE_ERROR: near quote",
        refinement_eligible=True,
    )
    res = PlanExecutionResult(
        plan_id="PLAN-001",
        hypothesis_ref="HYP-001",
        outcome=ValidationOutcome.INCONCLUSIVE,
        stop_reason="WAF_OR_FILTER_DETECTED",
        refinement_feedback=fb,
    )
    assert res.refinement_feedback is not None
    assert res.refinement_feedback.refinement_eligible is True
    assert res.refinement_feedback.remaining_budget == 80


def test_contract4_predeploy_scan_report_exit_codes_and_exports() -> None:
    clean_report = PreDeployScanReport(
        target_url="https://staging.app.test",
        potential_findings=[
            PotentialFinding(
                finding_id="POT-001",
                category="SQL_INJECTION",
                source="M2_STATIC",
                endpoint="GET /search",
                parameter="q",
                confidence="MEDIUM",
                rationale="Static sink candidate",
            )
        ],
        config_findings=[
            ConfigFinding(
                check="headers",
                severity="LOW",
                title="Missing X-Frame-Options",
                detail="Header not set",
            )
        ],
    )
    assert clean_report.exit_code == 0

    confirmed_report = PreDeployScanReport(
        target_url="https://staging.app.test",
        confirmed_vulnerabilities=[
            ConfirmedFinding(
                finding_id="CNF-001",
                category="SQL_INJECTION",
                cwe="CWE-89",
                endpoint="GET /rest/products/search",
                parameter="q",
                file_path="routes/search.ts",
                line=23,
                proof_summary="UNION SQLi confirmed on SQLite",
                refinement_applied=True,
            )
        ],
    )
    assert confirmed_report.exit_code == 2

    sarif = json.loads(confirmed_report.to_sarif_json())
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 1
    assert sarif["runs"][0]["results"][0]["ruleId"] == "CWE-89"

    html_out = confirmed_report.to_html()
    assert "CONFIRMED" in html_out
    assert "routes/search.ts" in html_out

    err_report = PreDeployScanReport(
        target_url="https://staging.app.test",
        operational_errors=["Target unreachable"],
    )
    assert err_report.exit_code == 1
