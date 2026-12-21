"""Unit tests for .websecignore, inline ignore, --baseline, and --with-canary (Stage 1 Task 1.4)."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx

from websecuritycheck.__main__ import build_parser
from websecuritycheck.domain.analysis_models import ConfidenceLevel, VulnerabilityCategory
from websecuritycheck.domain.enums import InputLocation
from websecuritycheck.predeploy import run_predeploy_sdk_checklist
from websecuritycheck.results.filtering import (
    apply_ignore_rules,
    filter_baseline_findings,
    load_baseline_finding_ids,
    load_websecignore,
)
from websecuritycheck.results.unified import UnifiedFinding
from websecuritycheck.triage.models import (
    CanaryRunResult,
    CanarySignalRecord,
    CanaryStopReason,
)


def _sample_finding(
    *,
    finding_id: str = "UF-111111111111",
    file_path: str | None = "src/app.py",
    line: int | None = 2,
    rule_id: str = "DEBUG_MODE_ENABLED",
    cwe_id: str = "CWE-489",
    is_deploy_blocker: bool = False,
) -> UnifiedFinding:
    return UnifiedFinding(
        finding_id=finding_id,
        source_layers=("MISCONFIG_STATIC",),
        owasp_category="OWASP A02:2025 Security Misconfiguration",
        cwe_id=cwe_id,
        severity="MEDIUM" if not is_deploy_blocker else "HIGH",
        confidence="MEDIUM" if not is_deploy_blocker else "HIGH",
        title="Debug mode enabled",
        location=f"{file_path}:{line}" if file_path else "https://app.test",
        evidence_excerpt="DEBUG = True",
        remediation="Set DEBUG = False",
        rule_id=rule_id,
        category=rule_id,
        file_path=file_path,
        line=line,
        is_deploy_blocker=is_deploy_blocker,
    )


def test_websecignore_glob_patterns_filter_matching_paths(tmp_path: Path) -> None:
    (tmp_path / ".websecignore").write_text(
        "# Ignore generated and vendor files\nmigrations/\n*.generated.py\nvendor/**\n",
        encoding="utf-8",
    )
    patterns = load_websecignore(tmp_path)
    assert patterns == ("migrations/", "*.generated.py", "vendor/**")

    f_mig = _sample_finding(finding_id="UF-1", file_path="migrations/0001_init.py")
    f_gen = _sample_finding(finding_id="UF-2", file_path="src/schema.generated.py")
    f_vnd = _sample_finding(finding_id="UF-3", file_path="vendor/lib/debug.py")
    f_app = _sample_finding(finding_id="UF-4", file_path="src/settings.py")

    kept, suppressed = apply_ignore_rules(
        [f_mig, f_gen, f_vnd, f_app],
        source_dir=tmp_path,
    )
    assert [f.finding_id for f in kept] == ["UF-4"]
    assert suppressed == 3


def test_inline_websec_ignore_comment_suppresses_matching_rule_only(tmp_path: Path) -> None:
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    (src_dir / "settings.py").write_text(
        "APP_NAME = 'demo'\n"
        "DEBUG = True  # websec: ignore[DEBUG_MODE_ENABLED]\n"
        "JWT_SECRET = 'hardcoded'  # websec: ignore[OTHER_RULE]\n",
        encoding="utf-8",
    )

    f_ignored = _sample_finding(
        finding_id="UF-IGN",
        file_path="src/settings.py",
        line=2,
        rule_id="DEBUG_MODE_ENABLED",
    )
    f_not_ignored = _sample_finding(
        finding_id="UF-KEEP",
        file_path="src/settings.py",
        line=3,
        rule_id="JWT_HARDCODED_SECRET",
    )

    kept, suppressed = apply_ignore_rules([f_ignored, f_not_ignored], source_dir=tmp_path)
    assert [f.finding_id for f in kept] == ["UF-KEEP"]
    assert suppressed == 1


def test_baseline_filters_existing_finding_ids_and_reports_only_new(tmp_path: Path) -> None:
    baseline_file = tmp_path / "baseline.json"
    baseline_file.write_text(
        json.dumps({"findings": [{"finding_id": "UF-OLD-001"}]}),
        encoding="utf-8",
    )
    ids = load_baseline_finding_ids(baseline_file)
    assert ids == frozenset({"UF-OLD-001"})

    f_old = _sample_finding(finding_id="UF-OLD-001")
    f_new = _sample_finding(finding_id="UF-NEW-002", file_path="src/new.py")
    kept, filtered = filter_baseline_findings([f_old, f_new], ids)
    assert [f.finding_id for f in kept] == ["UF-NEW-002"]
    assert filtered == 1


def test_run_predeploy_checklist_with_canary_websecignore_and_baseline(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "migrations").mkdir(parents=True)
    (repo / ".websecignore").write_text("migrations/\n", encoding="utf-8")
    (repo / "migrations" / "001.py").write_text(
        'import os\nDEBUG = os.getenv("DEBUG", "true")\n',
        encoding="utf-8",
    )
    (repo / "src" / "app.py").write_text(
        'import os\nDEBUG = os.getenv("DEBUG", "true")  # websec: ignore[DEBUG_MODE_ENABLED]\n',
        encoding="utf-8",
    )

    async def fake_canary_runner(
        target_url: str,
        *,
        authorized_scope: list[str],
        auth_headers: dict[str, str] | None = None,
        timeout_seconds: float = 10.0,
    ) -> tuple[CanaryRunResult, dict[str, str]]:
        ep_id = "b" * 12
        return (
            CanaryRunResult(
                signals=(
                    CanarySignalRecord(
                        signal_id="CAN-222222222222",
                        detector_id="sqli_canary",
                        vulnerability_category=VulnerabilityCategory.SQL_INJECTION,
                        endpoint_id=ep_id,
                        input_ref="INP-001",
                        parameter_name="q",
                        location=InputLocation.QUERY,
                        confidence=ConfidenceLevel.MEDIUM,
                        rationale="SQLite syntax error on quote probe",
                    ),
                ),
                stop_reason=CanaryStopReason.COMPLETED,
                total_requests_sent=4,
                inputs_tested=1,
            ),
            {ep_id: "GET /v1/vuln/sqli"},
        )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404)

    report = asyncio.run(
        run_predeploy_sdk_checklist(
            "https://staging.app.test",
            source_dir=repo,
            authorized_scope=["https://staging.app.test"],
            with_canary=True,
            canary_runner=fake_canary_runner,
            transport=httpx.MockTransport(handler),
        )
    )

    # Both static DEBUG = True findings were suppressed (.websecignore + inline comment)
    assert report.suppressed_count == 2
    assert len(report.findings) == 1
    assert report.findings[0].source_layers == ("CANARY",)
    assert report.findings[0].cwe_id == "CWE-89"
    assert "GET /v1/vuln/sqli" in report.findings[0].location
    assert report.exit_code == 0
    assert report.gate_decision == "WARN"

    # Re-run with previous report as --baseline => 0 new findings, gate=PASS
    baseline_path = tmp_path / "prev-report.json"
    baseline_path.write_text(report.to_json(), encoding="utf-8")

    report_after_baseline = asyncio.run(
        run_predeploy_sdk_checklist(
            "https://staging.app.test",
            source_dir=repo,
            authorized_scope=["https://staging.app.test"],
            with_canary=True,
            baseline_path=baseline_path,
            canary_runner=fake_canary_runner,
            transport=httpx.MockTransport(handler),
        )
    )
    assert report_after_baseline.baseline_filtered_count == 1
    assert len(report_after_baseline.findings) == 0
    assert report_after_baseline.gate_decision == "PASS"
    assert report_after_baseline.exit_code == 0


def test_cli_predeploy_parses_baseline_and_with_canary_flags() -> None:
    parser = build_parser()
    parsed = parser.parse_args(
        [
            "predeploy",
            "--target",
            "http://127.0.0.1:4101",
            "--source",
            "test-targets/a05-labs/express-lab",
            "--with-canary",
            "--baseline",
            "baseline.json",
        ]
    )
    assert parsed.command == "predeploy"
    assert parsed.with_canary is True
    assert parsed.baseline == "baseline.json"
