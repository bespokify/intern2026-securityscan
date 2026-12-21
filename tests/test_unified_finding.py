"""Unit tests for UnifiedFinding model, mappers, and report exports (Stage 1 Task 1.2)."""

from __future__ import annotations

import json

import pytest

from websecuritycheck.analysis.auth_guard.models import AuthGuardSurfaceRecord
from websecuritycheck.analysis.misconfig.models import MisconfigAuditRecord
from websecuritycheck.analysis.secrets.models import SecretFindingRecord
from websecuritycheck.domain.analysis_models import ConfidenceLevel, VulnerabilityCategory
from websecuritycheck.domain.enums import InputLocation
from websecuritycheck.predeploy import build_predeploy_report
from websecuritycheck.results.predeploy import (
    ConfigFinding,
    ConfirmedFinding,
    PotentialFinding,
    PreDeployScanReport,
)
from websecuritycheck.results.unified import (
    UnifiedFinding,
    map_auth_guard_to_unified,
    map_config_to_unified,
    map_confirmed_to_unified,
    map_misconfig_to_unified,
    map_potential_to_unified,
    map_secret_to_unified,
)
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


@pytest.mark.parametrize(
    ("category", "expected_cwe"),
    [
        ("SQL_INJECTION", "CWE-89"),
        ("XSS", "CWE-79"),
        ("OS_COMMAND_INJECTION", "CWE-78"),
        ("CODE_INJECTION", "CWE-94"),
        ("CRLF_INJECTION", "CWE-93"),
        ("SSTI", "CWE-1336"),
        ("NOSQL_INJECTION", "CWE-943"),
    ],
)
def test_map_confirmed_a05_categories_to_unified_finding(
    category: str, expected_cwe: str
) -> None:
    confirmed = ConfirmedFinding(
        finding_id="CNF-001",
        category=category,
        cwe="CWE-74",
        severity="HIGH",
        endpoint="GET /api/items",
        parameter="q",
        file_path="src/routes/items.py",
        line=42,
        proof_summary="Verified injection payload response",
    )

    uf = map_confirmed_to_unified(confirmed)
    assert isinstance(uf, UnifiedFinding)
    assert uf.finding_id.startswith("UF-")
    assert uf.source_layers == ("M3_CONFIRMED",)
    assert "A05:2025" in uf.owasp_category
    assert uf.cwe_id == expected_cwe
    assert uf.severity == "HIGH"
    assert uf.confidence == "CONFIRMED"
    assert "src/routes/items.py:42" in uf.location
    assert "GET /api/items" in uf.location
    assert uf.remediation
    # Deterministic fingerprint across identical inputs
    assert uf.finding_id == map_confirmed_to_unified(confirmed).finding_id


def test_map_confirmed_unauth_access_to_a01_cwe_306() -> None:
    confirmed = ConfirmedFinding(
        finding_id="CNF-002",
        category="BROKEN_ACCESS_CONTROL",
        cwe="CWE-306",
        severity="HIGH",
        endpoint="GET /api/admin/users",
        proof_summary="Unauthenticated request returned 200 matching auth baseline",
        source="UNAUTH_ACCESS_CHECK",
    )
    uf = map_confirmed_to_unified(confirmed)
    assert uf.source_layers == ("AUTH_M3_UNAUTH",)
    assert "A01:2025" in uf.owasp_category
    assert uf.cwe_id == "CWE-306"
    assert uf.confidence == "CONFIRMED"


def test_map_canary_potential_to_unified_finding() -> None:
    pot = PotentialFinding(
        finding_id="POT-CAN-001",
        category="SSTI",
        source="BLACKBOX_CANARY",
        endpoint="GET /render",
        parameter="tpl",
        confidence="MEDIUM",
        rationale="Template expression 7*7 evaluated to 49",
    )
    uf = map_potential_to_unified(pot)
    assert uf.source_layers == ("CANARY",)
    assert "A05:2025" in uf.owasp_category
    assert uf.cwe_id == "CWE-1336"
    assert uf.confidence == "MEDIUM"
    assert uf.parameter == "tpl"


def test_map_secret_preserves_hard_masking_and_downgrades_test_paths() -> None:
    prod_secret = SecretFindingRecord(
        secret_id="SEC-001",
        detector_id="stripe_secret_key",
        file_path="src/payments.py",
        line=12,
        masked_preview="sk_l****ccdd",
        entropy=4.3,
        is_test_or_example_path=False,
        severity="CRITICAL",
    )
    test_secret = SecretFindingRecord(
        secret_id="SEC-002",
        detector_id="stripe_secret_key",
        file_path="tests/fixtures/payments.py",
        line=8,
        masked_preview="sk_t****1122",
        entropy=4.1,
        is_test_or_example_path=True,
        severity="HIGH",
    )

    uf_prod = map_secret_to_unified(prod_secret)
    uf_test = map_secret_to_unified(test_secret)

    assert uf_prod.source_layers == ("SECRETS",)
    assert "A02:2025" in uf_prod.owasp_category
    assert uf_prod.cwe_id == "CWE-798"
    assert uf_prod.severity == "CRITICAL"
    assert uf_prod.confidence == "HIGH"
    assert "sk_l****ccdd" in uf_prod.evidence_excerpt
    assert uf_prod.is_deploy_blocker is True

    assert uf_test.severity in {"LOW", "INFO"}
    assert uf_test.confidence == "LOW"
    assert uf_test.is_deploy_blocker is False


def test_map_auth_guard_static_to_a01_cwe_306() -> None:
    rec = AuthGuardSurfaceRecord(
        route_id="RT-001",
        method="GET",
        path="/api/admin/export",
        file_path="src/routes/admin.ts",
        start_line=15,
        end_line=22,
        has_auth_middleware=False,
        route_group_prefix="/api/admin",
        route_group_auth_ratio=0.8,
        is_anomalous_unprotected=True,
    )
    uf = map_auth_guard_to_unified(rec)
    assert uf.source_layers == ("AUTH_STATIC",)
    assert "A01:2025" in uf.owasp_category
    assert uf.cwe_id == "CWE-306"
    assert uf.location == "src/routes/admin.ts:15 (GET /api/admin/export)"


@pytest.mark.parametrize(
    ("category", "source", "expected_cwe", "expected_layer"),
    [
        ("DEBUG_MODE_ENABLED", "STATIC_CONFIG", "CWE-489", "MISCONFIG_STATIC"),
        ("JWT_WEAK_CONFIG", "STATIC_CONFIG", "CWE-347", "MISCONFIG_STATIC"),
        ("STACKTRACE_EXPOSED", "STATIC_CONFIG", "CWE-209", "MISCONFIG_STATIC"),
        ("INSECURE_SESSION_COOKIE", "STATIC_CONFIG", "CWE-614", "MISCONFIG_STATIC"),
        ("CORS_WILDCARD_CREDENTIALS", "DYNAMIC_PROBE", "CWE-942", "MISCONFIG_DYNAMIC"),
        ("EXPOSED_ENV_FILE", "DYNAMIC_PROBE", "CWE-538", "MISCONFIG_DYNAMIC"),
    ],
)
def test_map_misconfig_categories_and_cwes(
    category: str, source: str, expected_cwe: str, expected_layer: str
) -> None:
    rec = MisconfigAuditRecord(
        audit_id="MIS-001",
        category=category,
        severity="HIGH",
        source=source,  # type: ignore[arg-type]
        title=f"Issue {category}",
        target_or_file="src/app.py" if source == "STATIC_CONFIG" else "https://app.test/.env",
        line=10 if source == "STATIC_CONFIG" else None,
        evidence_excerpt="sample redacted evidence",
        is_deploy_blocker=True,
    )
    uf = map_misconfig_to_unified(rec)
    assert uf.source_layers == (expected_layer,)
    assert "A02:2025" in uf.owasp_category
    assert uf.cwe_id == expected_cwe


def test_map_config_finding_to_unified() -> None:
    cfg = ConfigFinding(
        check="headers",
        severity="LOW",
        title="Missing HSTS",
        detail="Strict-Transport-Security not set",
    )
    uf = map_config_to_unified(cfg, target_url="https://app.test")
    assert uf.source_layers == ("CONFIG_PASSIVE",)
    assert uf.severity == "LOW"
    assert uf.cwe_id == "CWE-16"


def test_predeploy_report_exports_sorted_unified_findings_json_sarif_html() -> None:
    m3_res = PlanExecutionResult(
        plan_id="PLAN-001",
        hypothesis_ref="HYP-001",
        outcome=ValidationOutcome.CONFIRMED,
        stop_reason="VERIFIED_PROOF_FOUND",
        confirmed_techniques=[SQLiTechnique.UNION],
        proofs=[
            SQLiProof(
                technique=SQLiTechnique.UNION,
                parameter_name="q",
                verification_method="union-query",
                redacted_payload_summary="UNION SQLi confirmed",
                verified=True,
            )
        ],
        estimated_requests_budget_used=10,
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
    env_misconfig = MisconfigAuditRecord(
        audit_id="MIS-DYN-001",
        category="EXPOSED_ENV_FILE",
        severity="CRITICAL",
        source="DYNAMIC_PROBE",
        title="Environment file /.env is publicly accessible",
        target_or_file="https://staging.app.test/.env",
        evidence_excerpt="Exposed .env keys (values redacted): APP_SECRET",
        is_deploy_blocker=True,
    )

    report = build_predeploy_report(
        target_url="https://staging.app.test",
        m3_results=[
            (
                m3_res,
                {
                    "endpoint": "GET /search",
                    "category": "SQL_INJECTION",
                    "severity": "HIGH",
                    "file_path": "routes/search.ts",
                    "line": 23,
                },
            )
        ],
        canary_result=canary,
        misconfig_findings=[env_misconfig],
        config_findings=[
            {
                "check": "headers",
                "severity": "LOW",
                "title": "Missing HSTS",
                "detail": "Header not set",
            }
        ],
    )

    # Sorted CRITICAL -> HIGH -> MEDIUM -> LOW
    assert [f.severity for f in report.findings] == ["CRITICAL", "HIGH", "MEDIUM", "LOW"]

    # JSON contains unified findings and legacy arrays
    parsed_json = json.loads(report.to_json())
    assert len(parsed_json["findings"]) == 4
    assert len(parsed_json["confirmed_vulnerabilities"]) == 1

    # SARIF 2.1.0 exported directly from report.findings
    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    results = sarif["runs"][0]["results"]
    assert len(results) == 4
    assert [r["level"] for r in results] == ["error", "error", "warning", "note"]
    assert results[0]["ruleId"] == "EXPOSED_ENV_FILE"
    assert results[0]["properties"]["cwe_id"] == "CWE-538"
    assert results[1]["ruleId"] == "SQL_INJECTION"
    assert results[1]["properties"]["cwe_id"] == "CWE-89"
    assert results[0]["partialFingerprints"]["websec/v1"] == report.findings[0].finding_id

    # HTML renders Unified Findings sorted CRITICAL -> LOW
    html_out = report.to_html()
    assert "Unified Security Findings" in html_out
    assert html_out.index("CRITICAL") < html_out.index("CWE-89") < html_out.index("CWE-1336")

    # Direct PreDeployScanReport construction also auto-populates findings
    direct = PreDeployScanReport(
        target_url="https://staging.app.test",
        misconfig_findings=[env_misconfig],
    )
    assert len(direct.findings) == 1
    assert direct.findings[0].cwe_id == "CWE-538"
