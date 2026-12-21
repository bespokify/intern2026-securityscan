"""Offline tests for the CVE Intelligence & Nuclei safe-check benchmark suite."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from scripts.eval_cve_nuclei_benchmarks import evaluate_cve_nuclei_suite
from scripts.generate_a05_milestone_report import build_milestone_summary_markdown


def test_cve_nuclei_suite_offline_manifest_and_milestone_markdown(tmp_path: Path) -> None:
    report = asyncio.run(
        evaluate_cve_nuclei_suite(
            host="127.0.0.1",
            live_osv=False,
            run_live_nuclei=False,
        )
    )
    assert report["schema"] == "websecuritycheck.cve_nuclei_benchmark.v1"
    score = report["offline_manifest_score"]
    assert score["fp"] == 0
    assert score["recall"] == 1.0
    assert score["tp"] == 8

    out_path = tmp_path / "cve_nuclei_eval.json"
    out_path.write_text(json.dumps(report), encoding="utf-8")
    md = build_milestone_summary_markdown({"cve_nuclei": out_path})
    assert "## Tier 2B — CVE Intelligence & Nuclei Safe-Check Benchmark" in md
    assert "8/8" in md


def test_credential_submission_endpoint_segment_boundaries() -> None:
    from websecuritycheck.triage.runner import _is_credential_submission_endpoint

    assert _is_credential_submission_endpoint("http://lab.local/rest/user/login") is True
    assert _is_credential_submission_endpoint("http://lab.local/login/") is True
    assert _is_credential_submission_endpoint("http://lab.local/token") is True
    assert _is_credential_submission_endpoint("http://lab.local/api/oauth/token") is True
    assert _is_credential_submission_endpoint("http://lab.local/login-history") is False
    assert _is_credential_submission_endpoint("http://lab.local/api/login-sessions") is False
    assert _is_credential_submission_endpoint("http://lab.local/oauth/token/revoke") is False
