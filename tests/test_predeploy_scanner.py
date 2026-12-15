"""Unit tests for the unified Pre-Deploy Scanner report builder and writer."""

from __future__ import annotations

import json
from pathlib import Path

from websecuritycheck.domain.analysis_models import ConfidenceLevel, VulnerabilityCategory
from websecuritycheck.domain.enums import InputLocation
from websecuritycheck.predeploy import build_predeploy_report, write_predeploy_artifacts
from websecuritycheck.triage.models import (
    CanaryRunResult,
    CanarySignalRecord,
    CanaryStopReason,
)
from websecuritycheck.validation.models import (
    PlanExecutionResult,
    SQLiProof,
    SQLiTechnique,
    ValidationOutcome,
)


def test_build_predeploy_report_aggregates_m3_confirmed_canary_and_config(tmp_path: Path) -> None:
    m3_res = PlanExecutionResult(
        plan_id="PLAN-001",
        hypothesis_ref="HYP-001",
        outcome=ValidationOutcome.CONFIRMED,
        stop_reason="VERIFIED_PROOF_FOUND",
        dbms_identified="SQLite",
        confirmed_techniques=[SQLiTechnique.UNION],
        proofs=[
            SQLiProof(
                technique=SQLiTechnique.UNION,
                parameter_name="q",
                verification_method="union-query",
                redacted_payload_summary="UNION SQLi confirmed on /rest/products/search",
                verified=True,
            )
        ],
        estimated_requests_budget_used=24,
    )
    canary = CanaryRunResult(
        signals=(
            CanarySignalRecord(
                signal_id="CAN-111111111111",
                detector_id="ssti_canary",
                vulnerability_category=VulnerabilityCategory.SSTI,
                endpoint_id="a" * 12,
                input_ref="INP-002",
                parameter_name="tpl",
                location=InputLocation.QUERY,
                confidence=ConfidenceLevel.MEDIUM,
                rationale="Template arithmetic evaluated",
            ),
        ),
        stop_reason=CanaryStopReason.COMPLETED,
        total_requests_sent=3,
        inputs_tested=1,
    )

    report = build_predeploy_report(
        target_url="https://staging.app.test",
        m3_results=[
            (
                m3_res,
                {
                    "endpoint": "GET /rest/products/search",
                    "category": "SQL_INJECTION",
                    "cwe": "CWE-89",
                    "file_path": "routes/search.ts",
                    "line": 23,
                },
            )
        ],
        canary_result=canary,
        config_findings=[
            {
                "check": "headers",
                "severity": "LOW",
                "title": "Missing HSTS",
                "detail": "Strict-Transport-Security not set",
            }
        ],
    )

    assert report.exit_code == 2
    assert len(report.confirmed_vulnerabilities) == 1
    assert report.confirmed_vulnerabilities[0].file_path == "routes/search.ts"
    assert len(report.potential_findings) == 1
    assert report.potential_findings[0].source == "BLACKBOX_CANARY"
    assert len(report.config_findings) == 1
    assert report.requests_budget_used == 27

    paths = write_predeploy_artifacts(report, output_dir=tmp_path)
    assert paths["json"].exists()
    assert paths["sarif"].exists()
    assert paths["html"].exists()
    sarif_data = json.loads(paths["sarif"].read_text(encoding="utf-8"))
    assert sarif_data["version"] == "2.1.0"
    assert len(sarif_data["runs"][0]["results"]) == 1


def test_predeploy_report_exit_codes_for_clean_and_error_states() -> None:
    from websecuritycheck.results.predeploy import (
        ConfigFinding,
        PotentialFinding,
        PreDeployScanReport,
    )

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

    err_report = PreDeployScanReport(
        target_url="https://staging.app.test",
        operational_errors=["Target unreachable"],
    )
    assert err_report.exit_code == 1
