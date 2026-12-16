"""Offline unit tests for Stage 9 Tier 1 Labs ground truth and 2-mode eval harness."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

from test_analysis.fixtures import make_endpoint

from websecuritycheck.domain.analysis_models import (
    ConfidenceLevel,
    VulnerabilityCategory,
)
from websecuritycheck.domain.enums import InputLocation
from websecuritycheck.triage import CanarySignalRecord

REPO_ROOT = Path(__file__).resolve().parents[2]
GROUND_TRUTH_PATH = REPO_ROOT / "test-targets" / "a05-labs" / "ground_truth.json"
EVAL_SCRIPT_PATH = REPO_ROOT / "scripts" / "eval_a05_labs.py"


def _load_eval_module():
    spec = importlib.util.spec_from_file_location("eval_a05_labs", EVAL_SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_ground_truth_json_schema_has_whitebox_blackbox_and_safe_controls() -> None:
    gt = json.loads(GROUND_TRUTH_PATH.read_text(encoding="utf-8"))
    assert gt["schema"] == "websecuritycheck.a05_lab_ground_truth.v2"
    targets = gt["targets"]
    assert set(targets.keys()) >= {"express-lab", "python-lab"}

    for name, cfg in targets.items():
        wb = cfg["whitebox_must_detect"]
        bb = cfg["blackbox_must_detect"]
        neg = cfg["must_not_detect"]
        assert len(wb) >= 10, f"{name} should cover expanded A05 whitebox endpoints"
        assert len(bb) >= 4, f"{name} should cover blackbox canary endpoints"
        assert len(neg) >= 7, f"{name} should cover expanded /safe/* negative controls"

        neg_pairs = {(n["method"].upper(), n["path"]) for n in neg}
        for item in wb:
            assert (item["method"].upper(), item["path"]) not in neg_pairs
            assert item["injection_subtype"]
        for item in bb:
            assert (item["method"].upper(), item["path"]) not in neg_pairs
            assert item["vulnerability_category"]


def test_score_whitebox_records_computes_precision_recall_and_fp() -> None:
    mod = _load_eval_module()
    expected_pos = [
        ("GET", "/api/v1/products", "q", "SQL_INJECTION"),
        ("GET", "/api/v1/redirect", "next", "CRLF_INJECTION"),
    ]
    expected_neg = [("GET", "/api/v1/safe/products"), ("GET", "/api/v1/safe/redirect")]

    perfect = mod.score_whitebox_records(
        expected_pos,
        expected_neg,
        verified_input_sinks=set(expected_pos),
        verified_endpoints={("GET", "/api/v1/products"), ("GET", "/api/v1/redirect")},
    )
    assert perfect["tp"] == 2
    assert perfect["fn"] == 0
    assert perfect["fp"] == 0
    assert perfect["precision"] == 1.0
    assert perfect["recall"] == 1.0

    imperfect = mod.score_whitebox_records(
        expected_pos,
        expected_neg,
        verified_input_sinks={expected_pos[0]},
        verified_endpoints={("GET", "/api/v1/products"), ("GET", "/api/v1/safe/redirect")},
    )
    assert imperfect["tp"] == 1
    assert imperfect["fn"] == 1
    assert imperfect["fp"] == 1
    assert imperfect["precision"] == 0.5
    assert imperfect["recall"] == 0.5


def test_score_blackbox_signals_computes_precision_recall_and_fp() -> None:
    mod = _load_eval_module()
    ep_sqli = make_endpoint(method="GET", path="/v1/vuln/sqli")
    ep_safe = make_endpoint(method="GET", path="/v1/safe/sqli")
    ep_by_id = {ep_sqli.endpoint_id: ep_sqli, ep_safe.endpoint_id: ep_safe}

    sig_tp = CanarySignalRecord(
        signal_id="CAN-001",
        detector_id="sqli_canary",
        vulnerability_category=VulnerabilityCategory.SQL_INJECTION,
        endpoint_id=ep_sqli.endpoint_id,
        input_ref="INP-001",
        parameter_name="q",
        location=InputLocation.QUERY,
        confidence=ConfidenceLevel.MEDIUM,
        rationale="SQLite syntax error observed",
        evidence_refs=("CAN-EVD-001",),
    )
    sig_fp = CanarySignalRecord(
        signal_id="CAN-002",
        detector_id="nosqli_canary",
        vulnerability_category=VulnerabilityCategory.NOSQL_INJECTION,
        endpoint_id=ep_safe.endpoint_id,
        input_ref="INP-002",
        parameter_name="q",
        location=InputLocation.QUERY,
        confidence=ConfidenceLevel.MEDIUM,
        rationale="Spurious signal on safe endpoint",
        evidence_refs=("CAN-EVD-002",),
    )

    expected_pos = [("GET", "/v1/vuln/sqli", "q", "SQL_INJECTION")]
    expected_neg = [("GET", "/v1/safe/sqli")]

    clean = mod.score_blackbox_signals(expected_pos, expected_neg, (sig_tp,), ep_by_id)
    assert clean["tp"] == 1
    assert clean["fn"] == 0
    assert clean["fp"] == 0
    assert clean["precision"] == 1.0
    assert clean["recall"] == 1.0

    with_fp = mod.score_blackbox_signals(expected_pos, expected_neg, (sig_tp, sig_fp), ep_by_id)
    assert with_fp["tp"] == 1
    assert with_fp["fp"] == 1
    assert with_fp["precision"] == 0.5
    assert with_fp["false_positives"] == [("GET", "/v1/safe/sqli")]
