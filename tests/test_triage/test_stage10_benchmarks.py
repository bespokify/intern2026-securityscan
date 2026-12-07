"""Offline unit tests for Stage 10 real-world A05 benchmarks and milestone report."""

from __future__ import annotations

import json
from pathlib import Path

from test_analysis.fixtures import make_endpoint

from websecuritycheck.analysis.cve.models import InjectionSubtype
from websecuritycheck.domain.analysis_models import (
    ConfidenceLevel,
    VulnerabilityCategory,
)
from websecuritycheck.domain.enums import InputLocation
from websecuritycheck.triage import CanarySignalRecord

REPO_ROOT = Path(__file__).resolve().parents[2]
BENCHMARKS_DIR = REPO_ROOT / "test-targets" / "benchmarks"


def test_all_stage10_ground_truth_files_valid_schema_and_disjoint_controls() -> None:
    expected_targets = ("juiceshop", "pygoat", "dvna")
    valid_subtypes = {s.value for s in InjectionSubtype}
    valid_categories = {c.value for c in VulnerabilityCategory}

    for target in expected_targets:
        gt_path = BENCHMARKS_DIR / f"ground_truth_{target}.json"
        assert gt_path.is_file(), f"Missing ground truth file: {gt_path}"
        data = json.loads(gt_path.read_text(encoding="utf-8"))
        assert data["schema"] == "websecuritycheck.a05_benchmark_ground_truth.v1"
        assert data["target"] == target
        assert isinstance(data["default_port"], int) and data["default_port"] > 0
        assert len(data["whitebox_expected"]) >= 4
        assert len(data["blackbox_expected"]) >= 2
        assert len(data["negative_controls"]) >= 3

        neg_pairs = {(n["method"].upper(), n["path"]) for n in data["negative_controls"]}
        for item in data["whitebox_expected"]:
            assert item["injection_subtype"] in valid_subtypes
            assert (item["method"].upper(), item["path_contains"]) not in neg_pairs
        for item in data["blackbox_expected"]:
            assert item["vulnerability_category"] in valid_categories
            assert (item["method"].upper(), item["path_contains"]) not in neg_pairs


def test_score_benchmark_whitebox_counts_verified_partial_cve_and_deduplicates() -> None:
    from scripts._benchmark_common import score_benchmark_whitebox

    expected_pos = [
        {
            "id": "JS-WB-01",
            "method": "GET",
            "path_contains": "/rest/products/search",
            "injection_subtype": "SQL_INJECTION",
        },
        {
            "id": "JS-WB-04",
            "method": "POST",
            "path_contains": "/rest/track-order",
            "injection_subtype": "NOSQL_INJECTION",
        },
    ]
    neg_controls = [{"method": "GET", "path": "/rest/admin/application-version"}]

    observed = [
        # Duplicate verified record on same endpoint/param/subtype should deduplicate
        {
            "kind": "INPUT_SINK",
            "status": "VERIFIED",
            "method": "GET",
            "path": "/rest/products/search",
            "parameter": "q",
            "injection_subtype": "SQL_INJECTION",
        },
        {
            "kind": "INPUT_SINK",
            "status": "VERIFIED",
            "method": "GET",
            "path": "/rest/products/search",
            "parameter": "q",
            "injection_subtype": "SQL_INJECTION",
        },
        # Partial record from SRS
        {
            "kind": "INPUT_SINK",
            "status": "PARTIAL",
            "method": "POST",
            "path": "/rest/track-order",
            "parameter": "id",
            "injection_subtype": "NOSQL_INJECTION",
        },
        # CVE record
        {
            "kind": "CVE_TECHNOLOGY",
            "status": "VERIFIED",
            "method": "",
            "path": "",
            "parameter": "",
            "injection_subtype": "SQL_INJECTION",
            "cve_id": "CVE-2019-10748",
        },
        # False positive on negative control
        {
            "kind": "INPUT_SINK",
            "status": "VERIFIED",
            "method": "GET",
            "path": "/rest/admin/application-version",
            "parameter": "v",
            "injection_subtype": "XSS",
        },
    ]

    metrics = score_benchmark_whitebox(expected_pos, neg_controls, observed_records=observed)
    assert metrics["tp"] == 2
    assert metrics["fn"] == 0
    assert metrics["fp"] == 1
    assert metrics["precision"] == round(2 / 3, 4)
    assert metrics["recall"] == 1.0
    assert metrics["matched_ids"] == ["JS-WB-01", "JS-WB-04"]
    assert metrics["missed_ids"] == []
    assert metrics["false_positives"] == [("GET", "/rest/admin/application-version")]
    assert metrics["verified_count"] == 2
    assert metrics["partial_count"] == 1
    assert metrics["cve_count"] == 1
    assert metrics["total_a05_findings"] == 4


def test_score_benchmark_blackbox_deduplicates_signals_and_catches_negative_fp() -> None:
    from scripts._benchmark_common import score_benchmark_blackbox

    ep_sqli = make_endpoint(method="GET", path="/rest/products/search")
    ep_safe = make_endpoint(method="GET", path="/rest/admin/application-version")
    ep_by_id = {ep_sqli.endpoint_id: ep_sqli, ep_safe.endpoint_id: ep_safe}

    sig1 = CanarySignalRecord(
        signal_id="CAN-001",
        detector_id="sqli_canary",
        vulnerability_category=VulnerabilityCategory.SQL_INJECTION,
        endpoint_id=ep_sqli.endpoint_id,
        input_ref="INP-001",
        parameter_name="q",
        location=InputLocation.QUERY,
        confidence=ConfidenceLevel.MEDIUM,
        rationale="SQLite syntax error",
        evidence_refs=("CAN-EVD-001",),
    )
    sig_dup = CanarySignalRecord(
        signal_id="CAN-002",
        detector_id="sqli_canary",
        vulnerability_category=VulnerabilityCategory.SQL_INJECTION,
        endpoint_id=ep_sqli.endpoint_id,
        input_ref="INP-002",
        parameter_name="query",
        location=InputLocation.QUERY,
        confidence=ConfidenceLevel.MEDIUM,
        rationale="Duplicate category on same endpoint",
        evidence_refs=("CAN-EVD-002",),
    )
    sig_fp = CanarySignalRecord(
        signal_id="CAN-003",
        detector_id="xss_canary",
        vulnerability_category=VulnerabilityCategory.XSS,
        endpoint_id=ep_safe.endpoint_id,
        input_ref="INP-003",
        parameter_name="v",
        location=InputLocation.QUERY,
        confidence=ConfidenceLevel.MEDIUM,
        rationale="Spurious FP",
        evidence_refs=("CAN-EVD-003",),
    )

    expected_pos = [
        {
            "id": "JS-BB-01",
            "method": "GET",
            "path_contains": "/rest/products/search",
            "vulnerability_category": "SQL_INJECTION",
        },
    ]
    neg_controls = [{"method": "GET", "path": "/rest/admin/application-version"}]
    cves = [
        {"cve_id": "CVE-2019-10748", "injection_subtype": "SQL_INJECTION"},
        {"cve_id": "CVE-2019-10748", "injection_subtype": "SQL_INJECTION"},
    ]

    metrics = score_benchmark_blackbox(
        expected_pos,
        neg_controls,
        signals=(sig1, sig_dup, sig_fp),
        ep_by_id=ep_by_id,
        cve_records=cves,
    )
    assert metrics["tp"] == 1
    assert metrics["fn"] == 0
    assert metrics["fp"] == 1
    assert metrics["precision"] == 0.5
    assert metrics["recall"] == 1.0
    assert metrics["unique_signal_count"] == 2
    assert metrics["cve_count"] == 1
    assert metrics["false_positives"] == [("GET", "/rest/admin/application-version")]


def test_run_benchmark_cli_requires_existing_source_dir_for_whitebox(capsys) -> None:
    from scripts._benchmark_common import run_benchmark_cli

    rc = run_benchmark_cli(
        target_name="juiceshop",
        ground_truth_path=BENCHMARKS_DIR / "ground_truth_juiceshop.json",
        default_port=3000,
        default_report_path=REPO_ROOT / ".pytest_cache" / "reports" / "juiceshop_a05_eval.json",
        argv=["--mode", "whitebox"],
    )
    assert rc == 2
    err = capsys.readouterr().err
    assert "--source-dir" in err
    assert "--mode blackbox" in err


def test_target_eval_scripts_expose_cli_and_validate_missing_source_dir(capsys) -> None:
    import importlib.util

    for script_name in ("eval_juiceshop_a05.py", "eval_pygoat_a05.py", "eval_dvna_a05.py"):
        script_path = REPO_ROOT / "scripts" / script_name
        assert script_path.is_file(), f"Missing script: {script_path}"
        spec = importlib.util.spec_from_file_location(script_name.removesuffix(".py"), script_path)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        assert mod.GROUND_TRUTH_PATH.is_file()
        assert mod.main(["--mode", "whitebox"]) == 2
        assert "--source-dir" in capsys.readouterr().err


def test_build_milestone_summary_markdown_handles_present_and_missing_reports(
    tmp_path: Path,
) -> None:
    from scripts.generate_a05_milestone_report import build_milestone_summary_markdown

    labs_report = tmp_path / "a05_labs_eval.json"
    labs_report.write_text(
        json.dumps(
            {
                "mode": "both",
                "modes": {
                    "whitebox": [
                        {
                            "target": "express-lab",
                            "tp": 10,
                            "fn": 0,
                            "fp": 0,
                            "precision": 1.0,
                            "recall": 1.0,
                        },
                        {
                            "target": "python-lab",
                            "tp": 10,
                            "fn": 0,
                            "fp": 0,
                            "precision": 1.0,
                            "recall": 1.0,
                        },
                    ],
                    "blackbox": [
                        {
                            "target": "express-lab",
                            "tp": 4,
                            "fn": 0,
                            "fp": 0,
                            "precision": 1.0,
                            "recall": 1.0,
                        },
                        {
                            "target": "python-lab",
                            "tp": 4,
                            "fn": 0,
                            "fp": 0,
                            "precision": 1.0,
                            "recall": 1.0,
                        },
                    ],
                },
            }
        ),
        encoding="utf-8",
    )

    js_report = tmp_path / "juiceshop_a05_eval.json"
    js_report.write_text(
        json.dumps(
            {
                "target": "juiceshop",
                "display_name": "OWASP Juice Shop",
                "modes": {
                    "whitebox": {
                        "tp": 5,
                        "fn": 1,
                        "fp": 0,
                        "precision": 1.0,
                        "recall": 0.8333,
                        "cve_count": 3,
                        "total_a05_findings": 12,
                    },
                    "blackbox": {
                        "tp": 2,
                        "fn": 0,
                        "fp": 0,
                        "precision": 1.0,
                        "recall": 1.0,
                        "cve_count": 2,
                        "unique_signal_count": 4,
                    },
                },
            }
        ),
        encoding="utf-8",
    )

    md = build_milestone_summary_markdown(
        {
            "a05_labs": labs_report,
            "juiceshop": js_report,
            "pygoat": tmp_path / "pygoat_a05_eval.json",
            "dvna": tmp_path / "dvna_a05_eval.json",
        }
    )
    assert "express-lab" in md
    assert "OWASP Juice Shop" in md
    assert "100.00%" in md
    assert "MISSING" in md
