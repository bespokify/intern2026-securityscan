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
    assert score["tp"] == 9

    out_path = tmp_path / "cve_nuclei_eval.json"
    out_path.write_text(json.dumps(report), encoding="utf-8")
    md = build_milestone_summary_markdown({"cve_nuclei": out_path})
    assert "## Tier 2B — CVE Intelligence & Nuclei Safe-Check Benchmark" in md
    assert "9/9" in md
