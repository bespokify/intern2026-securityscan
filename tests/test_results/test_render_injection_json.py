"""Tests for redacted structured JSON export of InjectionReport and `scan --json`."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from websecuritycheck.__main__ import build_parser, main
from websecuritycheck.validation.models import SQLiProof, SQLiTechnique, ValidationOutcome
from websecuritycheck.vertical.injection import InjectionFinding, InjectionReport, NotValidatedItem


def _sample_injection_report() -> InjectionReport:
    proof = SQLiProof(
        technique=SQLiTechnique.UNION,
        parameter_name="q",
        verification_method="union_marker",
        redacted_payload_summary="q=1' UNION SELECT 1-- Bearer proofsecret77",
        repeatable=True,
        verified=True,
    )
    raw_finding = {
        "category": "SQL Injection",
        "handoff": {
            "hypothesis": {"category": "SQL_INJECTION", "rationale": "Bearer ratsecret11"},
            "resolved_target": {
                "endpoint": {
                    "method": "GET",
                    "url": "https://admin:pw99@app.local/api/items?api_key=urltok88",
                },
                "input": {"parameter": "q", "location": "QUERY"},
                "sink": {
                    "ref": "SNK-1",
                    "kind": "SQL_QUERY",
                    "file": "src/items.js",
                    "line": 22,
                    "rule_id": "websec.js.sqli",
                },
            },
            "plan": {
                "test_cases": [
                    {
                        "test_case_id": "TC-1",
                        "capability_id": "SQLI_DETECTION",
                        "purpose": "Check UNION",
                        "max_requests": 20,
                    }
                ]
            },
        },
        "result": SimpleNamespace(
            outcome=ValidationOutcome.CONFIRMED,
            stop_reason="VERIFIED_PROOF_FOUND",
            proofs=[proof],
            case_results=[SimpleNamespace(test_case_id="TC-1", status="EXECUTED")],
            confirmed_techniques=[SQLiTechnique.UNION],
            dbms_identified="SQLite",
            estimated_requests_budget_used=12,
        ),
        "sink_code": (
            "21 const k = `-----BEGIN PRIVATE KEY-----\n"
            "> 22 MIIEvAIBADANBgkqhkiG9w0PEMSECRET\n"
            "23 -----END PRIVATE KEY-----`;"
        ),
        "rationale": "Tainted input with Bearer ratsecret11",
    }
    return InjectionReport(
        status="confirmed_vulnerable",
        target="https://admin:pw99@app.local/?token=targettok55",
        findings=[
            InjectionFinding(
                category="SQL Injection",
                verdict="CONFIRMED",
                method="GET",
                path="/api/items?api_key=urltok88",
                parameter="q",
                tool="sqlmap",
                sink_file="src/items.js",
                sink_line=22,
                sink_code=raw_finding["sink_code"],
                rationale=raw_finding["rationale"],
            )
        ],
        not_validated=[
            NotValidatedItem(
                category="OS_COMMAND_INJECTION",
                method="GET",
                path="/api/ping?token=nvtok33",
                parameter="host",
                sink_file="src/ping.js",
                sink_line=9,
                sink_code="> 9 exec(host)",
                status="NOT_VALIDATED",
                reason="No validator Bearer nvsecret44",
            )
        ],
        out_of_scope={"PATH_TRAVERSAL": 1},
        trace=["M1: 2 endpoints at https://admin:pw99@app.local/?token=targettok55"],
        use_llm=False,
        _raw_findings=[raw_finding],
        _raw_pending=[],
    )


def test_injection_report_to_json_schema_and_redaction(tmp_path: Path) -> None:
    report = _sample_injection_report()
    out_path = tmp_path / "scan-report.json"
    report.write_json(out_path)
    raw = out_path.read_text(encoding="utf-8")
    for secret in (
        "pw99",
        "targettok55",
        "urltok88",
        "proofsecret77",
        "ratsecret11",
        "MIIEvAIBADANBgkqhkiG9w0PEMSECRET",
        "nvtok33",
        "nvsecret44",
    ):
        assert secret not in raw
    assert "[REDACTED_PEM]" in raw

    data = json.loads(raw)
    assert data["schema_version"] == "1.0.0"
    assert data["report_type"] == "injection_scan"
    assert data["status"] == "confirmed_vulnerable"
    assert data["summary"]["confirmed_count"] == 1
    assert data["summary"]["not_validated_count"] == 1
    assert len(data["findings"]) == 1
    f0 = data["findings"][0]
    assert f0["finding_id"].startswith("INJ-")
    assert f0["verdict"] == "CONFIRMED"
    assert f0["cwe_id"] == "CWE-89"
    assert len(f0["proofs"]) == 1
    assert len(f0["test_plan"]) == 1


def test_injection_report_write_json_refuses_symlinks(tmp_path: Path) -> None:
    report = _sample_injection_report()
    dest = tmp_path / "out.json"
    with (
        patch.object(Path, "is_symlink", return_value=True),
        pytest.raises(ValueError, match="symlink"),
    ):
        report.write_json(dest)


def test_cli_scan_parses_and_writes_json_without_breaking_report(tmp_path: Path) -> None:
    parser = build_parser()
    parsed = parser.parse_args(
        ["scan", "--target", "http://127.0.0.1:4101", "--source", ".", "--json", "out.json"]
    )
    assert parsed.json_out == "out.json"

    fake_report = _sample_injection_report()
    json_path = tmp_path / "cli-scan.json"
    html_path = tmp_path / "cli-scan.html"
    with patch("websecuritycheck.InjectionScanner.scan", return_value=fake_report):
        rc = main(
            [
                "scan",
                "--target",
                "http://127.0.0.1:4101",
                "--source",
                ".",
                "--json",
                str(json_path),
                "--report",
                str(html_path),
                "--no-pdf",
            ]
        )
    assert rc == 0
    assert json_path.exists() and html_path.exists()
    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert data["report_type"] == "injection_scan"
