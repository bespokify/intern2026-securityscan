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
    sarif_results = sarif_data["runs"][0]["results"]
    assert len(sarif_results) == 3
    assert [r["level"] for r in sarif_results] == ["error", "warning", "note"]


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


def test_deploy_gate_policy_checklist_runner_and_cli_predeploy(tmp_path: Path) -> None:
    import asyncio

    import httpx

    from websecuritycheck.__main__ import build_parser
    from websecuritycheck.predeploy import run_predeploy_sdk_checklist
    from websecuritycheck.results.predeploy import DeployGatePolicy

    repo = tmp_path / "app"
    (repo / "src").mkdir(parents=True)
    raw_secret = "sk_live_99887766554433221100aabbccdd"
    (repo / "src" / "config.py").write_text(
        f'STRIPE_KEY = "{raw_secret}"\nDEBUG = True\n',
        encoding="utf-8",
    )
    (repo / "src" / "routes.js").write_text(
        'const r = require("express").Router();\n'
        'r.get("/api/admin/users", requireAuth, (req, res) => res.json({}));\n'
        'r.get("/api/admin/export", (req, res) => res.json({}));\n',
        encoding="utf-8",
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.env":
            return httpx.Response(
                200,
                text="APP_SECRET=exposed_val_999\nDATABASE_URL=postgres://localhost/app\n",
            )
        return httpx.Response(404)

    report = asyncio.run(
        run_predeploy_sdk_checklist(
            "https://staging.app.test",
            source_dir=repo,
            authorized_scope=["https://staging.app.test"],
            gate_policy=DeployGatePolicy(),
            transport=httpx.MockTransport(handler),
        )
    )
    assert report.gate_decision == "BLOCK"
    assert report.exit_code == 2
    assert len(report.secret_findings) == 1
    assert len(report.auth_guard_anomalies) == 1
    assert any(m.category == "EXPOSED_ENV_FILE" for m in report.misconfig_findings)
    assert any(m.category == "DEBUG_MODE_ENABLED" for m in report.misconfig_findings)

    sarif_text = report.to_sarif_json()
    html_text = report.to_html()
    assert raw_secret not in sarif_text
    assert raw_secret not in html_text
    assert "exposed_val_999" not in sarif_text
    assert "Blocker" in html_text

    # Test-only secret + non-blocker policy => WARN (exit_code=0)
    warn_policy = DeployGatePolicy(
        fail_on_real_secrets=False,
        fail_on_blocker_misconfig=False,
    )
    warn_report = report.model_copy(update={"gate_policy": warn_policy})
    assert warn_report.gate_decision == "WARN"
    assert warn_report.exit_code == 0

    parser = build_parser()
    parsed = parser.parse_args(
        ["predeploy", "--target", "https://staging.app.test", "--source", str(repo)]
    )
    assert parsed.command == "predeploy"
    assert parsed.target == "https://staging.app.test"


def test_run_predeploy_sdk_checklist_includes_offline_dependency_cves(tmp_path: Path) -> None:
    import asyncio

    import httpx

    from websecuritycheck.predeploy import run_predeploy_sdk_checklist

    repo = tmp_path / "repo-cve"
    repo.mkdir()
    (repo / "requirements.txt").write_text("PyYAML==5.1\n", encoding="utf-8")

    def clean_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404)

    report = asyncio.run(
        run_predeploy_sdk_checklist(
            "https://staging.app.test",
            source_dir=repo,
            authorized_scope=["https://staging.app.test"],
            transport=httpx.MockTransport(clean_handler),
        )
    )
    assert any(c.cve_id == "CVE-2020-14343" for c in report.cve_findings)
    assert any("CVE_DEPENDENCY" in f.source_layers for f in report.findings)
    assert report.gate_decision == "BLOCK"
    assert report.exit_code == 2

    # Without source_dir, static CVE check is skipped cleanly
    blackbox_report = asyncio.run(
        run_predeploy_sdk_checklist(
            "https://staging.app.test",
            source_dir=None,
            authorized_scope=["https://staging.app.test"],
            transport=httpx.MockTransport(clean_handler),
        )
    )
    assert blackbox_report.cve_findings == []
