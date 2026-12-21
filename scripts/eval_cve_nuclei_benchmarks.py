"""Offline manifest CVE + optional live Nuclei CVE_SAFE_CHECK benchmark evaluator."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import tempfile
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts._benchmark_common import _preflight_target  # noqa: E402

from websecuritycheck.analysis.cve import (  # noqa: E402
    CachedOSVCVEProvider,
    LiveOSVCVEProvider,
    aextract_cve_candidates,
    seed_manifest_technologies,
)
from websecuritycheck.domain import (  # noqa: E402
    ArtifactType,
    AssessmentConfig,
    EvidenceArtifactRecord,
    Id,
    ScopeApprovalRecord,
    TargetModel,
    TestingMode,
)
from websecuritycheck.domain.analysis_models import Module2AnalysisRequest  # noqa: E402
from websecuritycheck.domain.models import ExecutionPolicy  # noqa: E402
from websecuritycheck.validation import (  # noqa: E402
    CapabilityExecutionStatus,
    CveSafeCheckCapabilityInput,
    DetectionStatus,
    InMemoryRequestMaterializer,
    NucleiCveAdapter,
)

DEFAULT_GROUND_TRUTH = REPO_ROOT / "test-targets" / "benchmarks" / "ground_truth_cve_bench.json"
DEFAULT_REPORT_PATH = REPO_ROOT / ".pytest_cache" / "reports" / "cve_nuclei_eval.json"


def _make_fixture_request(repo_dir: Path) -> Module2AnalysisRequest:
    now = datetime.now(UTC)
    evd = EvidenceArtifactRecord(
        evidence_id=Id("EVD-001"),
        assessment_id=Id("ASM-901"),
        artifact_type=ArtifactType.SOURCE_ARTIFACT,
        artifact_ref="cve-fixture-root",
        sha256_hash="0" * 64,
        size_bytes=0,
        captured_at=now,
    )
    cfg = AssessmentConfig(
        assessment_id=Id("ASM-901"),
        target="http://127.0.0.1:8000",  # type: ignore[arg-type]
        authorized_scope=["http://127.0.0.1:8000"],
        scope_approval=ScopeApprovalRecord(
            is_approved=True,
            approved_by="CVE Benchmark Evaluator",
            approval_timestamp=now,
            scope_signature_hash="0" * 64,
        ),
        testing_mode=TestingMode.WHITEBOX,
        source_repository_ref=str(repo_dir.resolve()),
    )
    return Module2AnalysisRequest(
        target_model=TargetModel(
            target_id=Id("TGT-901"),
            assessment_id=Id("ASM-901"),
            last_updated=now,
            scope_rules=cfg,
        ),
        observations=[],
        evidence_records=[evd],
        source_repo_path=str(repo_dir.resolve()),
    )


async def evaluate_cve_nuclei_suite(
    *,
    host: str,
    live_osv: bool = False,
    run_live_nuclei: bool = False,
    ground_truth_path: Path = DEFAULT_GROUND_TRUTH,
) -> dict[str, Any]:
    """Evaluate offline manifest CVE fixtures and optional live Nuclei safe checks."""
    gt = json.loads(ground_truth_path.read_text(encoding="utf-8"))
    provider = LiveOSVCVEProvider(enable_live_osv=True) if live_osv else CachedOSVCVEProvider()

    tp = 0
    fn = 0
    fp = 0
    fixture_results: list[dict[str, Any]] = []
    for fx in gt.get("manifest_fixtures", []):
        with tempfile.TemporaryDirectory(prefix="wsc-cve-bench-") as td:
            root = Path(td).resolve()
            for rel_name, content in (fx.get("files") or {}).items():
                p = root / rel_name
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(str(content), encoding="utf-8")
            req = _make_fixture_request(root)
            seeded = seed_manifest_technologies(req, include_bounded_ranges=True)
            extracted = await aextract_cve_candidates(seeded.seeded_request, provider=provider)
            found = {str(c.cve_id) for c in extracted.cve_candidates}
            expected = set(fx.get("expected_cves") or ())
            forbidden = set(fx.get("forbidden_cves") or ())
            matched = sorted(expected & found)
            missed = sorted(expected - found)
            bad_fp = sorted((forbidden & found) | (found - expected if not expected else set()))
            tp += len(matched)
            fn += len(missed)
            fp += len(bad_fp)
            fixture_results.append(
                {
                    "id": fx["id"],
                    "matched": matched,
                    "missed": missed,
                    "false_positives": bad_fp,
                }
            )

    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else None
    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else None

    nuclei_results: list[dict[str, Any]] = []
    if run_live_nuclei:
        for item in gt.get("live_nuclei_targets", []):
            origin = f"http://{host}:{item['port']}"
            try:
                _preflight_target(item["id"], origin, str(item.get("health_path") or "/"))
            except RuntimeError as exc:
                nuclei_results.append(
                    {"id": item["id"], "status": "UNREACHABLE", "detail": str(exc)[:200]}
                )
                continue
            adapter = NucleiCveAdapter(
                authorized_scope=[origin],
                policy=ExecutionPolicy(),
                materializer=InMemoryRequestMaterializer(),
            )
            out = await adapter.execute(
                CveSafeCheckCapabilityInput(
                    target_url=origin,
                    cve_id=item.get("cve_id"),
                    template_allowlist_refs=[item["template_ref"]],
                    max_requests=10,
                    timeout_seconds=30,
                )
            )
            expected_match = bool(item.get("expect_match"))
            matched_flag = out.detection_status == DetectionStatus.CONFIRMED
            expected_status = (
                DetectionStatus.CONFIRMED if expected_match else DetectionStatus.NOT_DETECTED
            )
            passed = (
                out.execution_status == CapabilityExecutionStatus.COMPLETED
                and out.error_code is None
                and out.detection_status == expected_status
            )
            nuclei_results.append(
                {
                    "id": item["id"],
                    "status": "PASS" if passed else "FAIL",
                    "execution_status": out.execution_status.value,
                    "detection_status": out.detection_status.value,
                    "matched": matched_flag,
                    "expected": expected_match,
                    "error_code": out.error_code,
                }
            )

    return {
        "schema": "websecuritycheck.cve_nuclei_benchmark.v1",
        "generated_at": datetime.now(UTC).isoformat(),
        "live_osv": live_osv,
        "offline_manifest_score": {
            "tp": tp,
            "fn": fn,
            "fp": fp,
            "precision": precision,
            "recall": recall,
        },
        "fixtures": fixture_results,
        "live_nuclei": nuclei_results,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run CVE & Nuclei safe-check benchmark suite")
    parser.add_argument("--host", default=os.getenv("WEBSEC_LAB_HOST", "192.168.137.1"))
    parser.add_argument("--live-osv", action="store_true")
    parser.add_argument("--live-nuclei", action="store_true")
    parser.add_argument(
        "--allow-unreachable",
        action="store_true",
        help="Do not fail exit code when a live Nuclei benchmark container is unreachable.",
    )
    parser.add_argument("--output", type=Path, default=DEFAULT_REPORT_PATH)
    args = parser.parse_args(list(argv) if argv is not None else None)

    report = asyncio.run(
        evaluate_cve_nuclei_suite(
            host=args.host,
            live_osv=args.live_osv,
            run_live_nuclei=args.live_nuclei,
        )
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2), encoding="utf-8")
    sc = report["offline_manifest_score"]
    print(
        f"CVE manifest suite: TP={sc['tp']}/{sc['tp'] + sc['fn']} FP={sc['fp']} "
        f"Recall={sc['recall']} -> {args.output}"
    )
    failing_statuses = {"FAIL"} if args.allow_unreachable else {"FAIL", "UNREACHABLE"}
    has_nuclei_fail = any(
        r.get("status") in failing_statuses for r in report.get("live_nuclei", ())
    )
    return 0 if (sc["fp"] == 0 and sc["fn"] == 0 and not has_nuclei_fail) else 1


if __name__ == "__main__":
    raise SystemExit(main())
