"""Evaluate M1 -> M2 accuracy (Precision / Recall / FP) against Tier 1 A05 Lab Victims."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from websecuritycheck.analysis import (  # noqa: E402
    DEFAULT_A05_RULESETS_DIR,
    CorrelationKind,
    CorrelationStatus,
    LocalOpengrepAdapter,
    build_reviewed_a05_trust_policy,
)
from websecuritycheck.domain import (  # noqa: E402
    AssessmentConfig,
    Id,
    ScopeApprovalRecord,
    TestingMode,
)
from websecuritycheck.pipeline import (  # noqa: E402
    ReconAuthConfig,
    ReconProfile,
    build_multi_source_recon_steps,
    collect_m1_with_diagnostics,
    run_module2,
)

GROUND_TRUTH_PATH = REPO_ROOT / "test-targets" / "a05-labs" / "ground_truth.json"
DEFAULT_REPORT_PATH = REPO_ROOT / ".pytest_cache" / "reports" / "a05_labs_eval.json"


def _build_assessment(target_url: str, source_dir: Path, assessment_id: str) -> AssessmentConfig:
    return AssessmentConfig(
        assessment_id=Id(assessment_id),
        target=target_url,  # type: ignore[arg-type]
        authorized_scope=[target_url],
        scope_approval=ScopeApprovalRecord(
            is_approved=True,
            approved_by="A05 Lab Evaluator",
            approval_timestamp=datetime.now(UTC),
            scope_signature_hash="0" * 64,
        ),
        testing_mode=TestingMode.WHITEBOX,
        source_repository_ref=str(source_dir.resolve()),
    )


def _preflight_health(name: str, url: str) -> None:
    health_url = f"{url.rstrip('/')}/health"
    try:
        with urllib.request.urlopen(health_url, timeout=3.0) as resp:
            if resp.status >= 400:
                raise RuntimeError(f"HTTP {resp.status}")
    except (urllib.error.URLError, TimeoutError, OSError, RuntimeError) as exc:
        raise RuntimeError(
            f"[{name}] Cannot reach {health_url} ({exc}). "
            "Make sure Tier 1 labs are running (Windows: .\\scripts\\labs-up.ps1) "
            "and firewall allows ports 4101/4102."
        ) from exc


async def _evaluate_target(
    name: str,
    cfg: dict[str, Any],
    *,
    host: str,
    profile: ReconProfile,
    include_browser: bool,
) -> dict[str, Any]:
    url = f"http://{host}:{cfg['port']}"
    source_dir = (REPO_ROOT / cfg["source_subdir"]).resolve()
    auth_headers = cfg.get("auth_headers") or {}
    auth = ReconAuthConfig(headers=auth_headers) if auth_headers else None

    print(f"[{name}] Preflight {url}/health ...", flush=True)
    _preflight_health(name, url)

    t0 = time.monotonic()
    print(
        f"[{name}] Stage 1/2: M1 recon (browser={'on' if include_browser else 'off'}) ...",
        flush=True,
    )
    assessment = _build_assessment(url, source_dir, f"ASM-{abs(hash(name)) % 900 + 100}")
    steps = build_multi_source_recon_steps(
        url,
        profile=profile,
        include_whatweb=True,
        include_openapi=True,
        include_browser=include_browser,
        auth=auth,
    )
    collected = await collect_m1_with_diagnostics(
        assessment,
        steps,
        target_id="TGT-001",
        source_repo_path=str(source_dir),
    )
    t1 = time.monotonic()
    print(
        f"[{name}] M1 done in {t1 - t0:.1f}s "
        f"({len(collected.request.target_model.endpoints)} endpoints, "
        f"{len(collected.request.target_model.technologies)} technologies)",
        flush=True,
    )

    print(f"[{name}] Stage 2/2: M2 analysis (Opengrep + Route Binding + AST Taint) ...", flush=True)
    ruleset_path = os.getenv("WEBSEC_OPENGREP_RULESET") or str(DEFAULT_A05_RULESETS_DIR)
    adapter = LocalOpengrepAdapter(ruleset_path=ruleset_path)
    policy = build_reviewed_a05_trust_policy()
    envelope = await run_module2(
        collected.request,
        trust_policy=policy,
        analyzer=adapter,
    )
    t2 = time.monotonic()
    print(
        f"[{name}] M2 done in {t2 - t1:.1f}s "
        f"({len(envelope.output.sink_candidates)} sinks, "
        f"{len(envelope.correlation.records)} correlation records)",
        flush=True,
    )

    ep_by_id = {ep.endpoint_id: ep for ep in collected.request.target_model.endpoints}
    inp_by_id = {inp.input_id: inp for inp in envelope.output.inputs}

    verified_input_sinks: set[tuple[str, str, str, str]] = set()
    verified_endpoints: set[tuple[str, str]] = set()
    record_summaries: list[dict[str, Any]] = []

    for rec in envelope.correlation.records:
        ep = ep_by_id.get(rec.endpoint_id) if rec.endpoint_id else None
        inp = inp_by_id.get(rec.input_ref) if rec.input_ref else None
        ep_method = ep.method.upper() if ep else ""
        ep_path = ep.path if ep else ""
        param_name = inp.parameter_name if inp else ""
        subtype = rec.injection_subtype.value if rec.injection_subtype else ""

        record_summaries.append(
            {
                "kind": rec.kind.value,
                "status": rec.status.value,
                "method": ep_method,
                "path": ep_path,
                "parameter": param_name,
                "injection_subtype": subtype,
                "category": (
                    rec.vulnerability_category.value if rec.vulnerability_category else None
                ),
            }
        )
        if rec.status == CorrelationStatus.VERIFIED:
            if ep:
                verified_endpoints.add((ep_method, ep_path))
            if rec.kind == CorrelationKind.INPUT_SINK and ep and inp and subtype:
                verified_input_sinks.add((ep_method, ep_path, param_name, subtype))

    expected_pos = [
        (
            item["method"].upper(),
            item["path"],
            item["parameter"],
            item["injection_subtype"],
        )
        for item in cfg.get("must_detect", [])
    ]
    expected_neg = [
        (item["method"].upper(), item["path"]) for item in cfg.get("must_not_detect", [])
    ]

    true_positives = [item for item in expected_pos if item in verified_input_sinks]
    false_negatives = [item for item in expected_pos if item not in verified_input_sinks]
    false_positives = [item for item in expected_neg if item in verified_endpoints]

    tp = len(true_positives)
    fn = len(false_negatives)
    fp = len(false_positives)
    precision = tp / (tp + fp) if (tp + fp) > 0 else 1.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0

    return {
        "target": name,
        "url": url,
        "endpoint_count": len(collected.request.target_model.endpoints),
        "technology_names": [t.name for t in collected.request.target_model.technologies],
        "sink_count": len(envelope.output.sink_candidates),
        "tp": tp,
        "fn": fn,
        "fp": fp,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "false_negatives": false_negatives,
        "false_positives": false_positives,
        "step_diagnostics": [
            {"tool_id": d.tool_id, "status": d.status, "reason": d.reason}
            for d in collected.step_diagnostics
        ],
        "records": record_summaries,
    }


async def _main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate M1 -> M2 against Tier 1 A05 Labs")
    parser.add_argument(
        "--host",
        default=os.getenv("WEBSEC_LAB_HOST", "192.168.137.1"),
        help="Host where A05 Docker labs listen (default: $WEBSEC_LAB_HOST or 192.168.137.1)",
    )
    parser.add_argument(
        "--target",
        action="append",
        help="Specific target name(s) to evaluate (default: all in ground_truth.json)",
    )
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="Skip Playwright browser recon (faster OpenAPI + WhatWeb + HTTP evaluation)",
    )
    parser.add_argument(
        "--report",
        default=str(DEFAULT_REPORT_PATH),
        help="Path to write JSON evaluation report",
    )
    args = parser.parse_args()

    gt = json.loads(GROUND_TRUTH_PATH.read_text(encoding="utf-8"))
    all_targets: dict[str, Any] = gt["targets"]
    selected = args.target or list(all_targets.keys())

    results: list[dict[str, Any]] = []
    for name in selected:
        if name not in all_targets:
            print(f"[ERROR] Unknown lab target: {name}", file=sys.stderr)
            return 2
        res = await _evaluate_target(
            name,
            all_targets[name],
            host=args.host,
            profile=ReconProfile.STANDARD,
            include_browser=not args.no_browser,
        )
        results.append(res)

    report_path = Path(args.report)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps({"results": results}, indent=2), encoding="utf-8")

    total_fn = 0
    total_fp = 0
    print("\n=== Tier 1 A05 Lab Evaluation Summary ===")
    for r in results:
        total_fn += r["fn"]
        total_fp += r["fp"]
        print(
            f"  {r['target']:12s} | URL={r['url']} | "
            f"TP={r['tp']} FN={r['fn']} FP={r['fp']} | "
            f"Precision={r['precision']:.2%} Recall={r['recall']:.2%} | "
            f"Tech={r['technology_names']}"
        )
        if r["false_negatives"]:
            print(f"    Missed (FN): {r['false_negatives']}")
        if r["false_positives"]:
            print(f"    False Positives (FP): {r['false_positives']}")
    print(f"Report written to: {report_path}\n")

    return 0 if (total_fn == 0 and total_fp == 0) else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(_main()))
