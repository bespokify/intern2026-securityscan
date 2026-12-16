"""Evaluate M1 -> M2 (Whitebox) and M1 -> Canary Triage (Blackbox) on Tier 1 A05 Labs."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Mapping, Sequence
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
    extract_input_candidates,
)
from websecuritycheck.domain import (  # noqa: E402
    AssessmentConfig,
    EndpointDefinition,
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
from websecuritycheck.triage import (  # noqa: E402
    CanaryConfig,
    CanarySignalRecord,
    build_default_a05_canary_detectors,
    run_blackbox_canary_triage,
)

GROUND_TRUTH_PATH = REPO_ROOT / "test-targets" / "a05-labs" / "ground_truth.json"
DEFAULT_REPORT_PATH = REPO_ROOT / ".pytest_cache" / "reports" / "a05_labs_eval.json"


def _build_assessment(
    target_url: str,
    *,
    testing_mode: TestingMode,
    source_dir: Path | None,
    assessment_id: str,
) -> AssessmentConfig:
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
        testing_mode=testing_mode,
        source_repository_ref=str(source_dir.resolve()) if source_dir is not None else None,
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


def score_whitebox_records(
    expected_pos: Sequence[tuple[str, str, str, str]],
    expected_neg: Sequence[tuple[str, str]],
    *,
    verified_input_sinks: set[tuple[str, str, str, str]],
    verified_endpoints: set[tuple[str, str]],
) -> dict[str, Any]:
    """Compute Precision / Recall / FP for Whitebox M2 verified INPUT_SINK records."""
    true_positives = [item for item in expected_pos if item in verified_input_sinks]
    false_negatives = [item for item in expected_pos if item not in verified_input_sinks]
    false_positives = [item for item in expected_neg if item in verified_endpoints]

    tp = len(true_positives)
    fn = len(false_negatives)
    fp = len(false_positives)
    precision = tp / (tp + fp) if (tp + fp) > 0 else 1.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0
    return {
        "tp": tp,
        "fn": fn,
        "fp": fp,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "false_negatives": false_negatives,
        "false_positives": false_positives,
    }


def score_blackbox_signals(
    expected_pos: Sequence[tuple[str, str, str, str]],
    expected_neg: Sequence[tuple[str, str]],
    signals: Sequence[CanarySignalRecord],
    ep_by_id: Mapping[str, EndpointDefinition],
) -> dict[str, Any]:
    """Compute Precision / Recall / FP for Blackbox CanarySignalRecord outputs."""
    detected_tuples: set[tuple[str, str, str, str]] = set()
    detected_endpoints: set[tuple[str, str]] = set()

    for sig in signals:
        ep = ep_by_id.get(sig.endpoint_id)
        if ep is None:
            continue
        method = ep.method.upper()
        path = ep.path
        detected_endpoints.add((method, path))
        detected_tuples.add((method, path, sig.parameter_name, sig.vulnerability_category.value))

    true_positives = [item for item in expected_pos if item in detected_tuples]
    false_negatives = [item for item in expected_pos if item not in detected_tuples]
    false_positives = [item for item in expected_neg if item in detected_endpoints]

    tp = len(true_positives)
    fn = len(false_negatives)
    fp = len(false_positives)
    precision = tp / (tp + fp) if (tp + fp) > 0 else 1.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0
    return {
        "tp": tp,
        "fn": fn,
        "fp": fp,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "false_negatives": false_negatives,
        "false_positives": false_positives,
    }


async def _evaluate_target_whitebox(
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

    print(f"[{name}][WHITEBOX] Preflight {url}/health ...", flush=True)
    _preflight_health(name, url)

    t0 = time.monotonic()
    browser_state = "on" if include_browser else "off"
    print(
        f"[{name}][WHITEBOX] Stage 1/2: M1 recon (browser={browser_state}) ...",
        flush=True,
    )
    assessment = _build_assessment(
        url,
        testing_mode=TestingMode.WHITEBOX,
        source_dir=source_dir,
        assessment_id=f"ASM-{abs(hash((name, 'wb'))) % 900 + 100}",
    )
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
        f"[{name}][WHITEBOX] M1 done in {t1 - t0:.1f}s "
        f"({len(collected.request.target_model.endpoints)} endpoints, "
        f"{len(collected.request.target_model.technologies)} technologies)",
        flush=True,
    )

    print(
        f"[{name}][WHITEBOX] Stage 2/2: M2 analysis (Opengrep + Route Binding + AST Taint) ...",
        flush=True,
    )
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
        f"[{name}][WHITEBOX] M2 done in {t2 - t1:.1f}s "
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

    raw_pos = cfg.get("whitebox_must_detect", cfg.get("must_detect", []))
    expected_pos = [
        (
            item["method"].upper(),
            item["path"],
            item["parameter"],
            item["injection_subtype"],
        )
        for item in raw_pos
    ]
    expected_neg = [
        (item["method"].upper(), item["path"]) for item in cfg.get("must_not_detect", [])
    ]

    metrics = score_whitebox_records(
        expected_pos,
        expected_neg,
        verified_input_sinks=verified_input_sinks,
        verified_endpoints=verified_endpoints,
    )
    return {
        "mode": "whitebox",
        "target": name,
        "url": url,
        "endpoint_count": len(collected.request.target_model.endpoints),
        "technology_names": [t.name for t in collected.request.target_model.technologies],
        "sink_count": len(envelope.output.sink_candidates),
        **metrics,
        "step_diagnostics": [
            {"tool_id": d.tool_id, "status": d.status, "reason": d.reason}
            for d in collected.step_diagnostics
        ],
        "records": record_summaries,
    }


async def _evaluate_target_blackbox(
    name: str,
    cfg: dict[str, Any],
    *,
    host: str,
    profile: ReconProfile,
    include_browser: bool,
) -> dict[str, Any]:
    url = f"http://{host}:{cfg['port']}"
    auth_headers = dict(cfg.get("auth_headers") or {})
    auth = ReconAuthConfig(headers=auth_headers) if auth_headers else None

    print(f"[{name}][BLACKBOX] Preflight {url}/health ...", flush=True)
    _preflight_health(name, url)

    t0 = time.monotonic()
    browser_state = "on" if include_browser else "off"
    print(
        f"[{name}][BLACKBOX] Stage 1/2: M1 recon (browser={browser_state}) ...",
        flush=True,
    )
    assessment = _build_assessment(
        url,
        testing_mode=TestingMode.BLACKBOX,
        source_dir=None,
        assessment_id=f"ASM-{abs(hash((name, 'bb'))) % 900 + 100}",
    )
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
        source_repo_path=None,
    )
    extracted = extract_input_candidates(collected.request)
    t1 = time.monotonic()
    print(
        f"[{name}][BLACKBOX] M1 done in {t1 - t0:.1f}s "
        f"({len(collected.request.target_model.endpoints)} endpoints, "
        f"{len(extracted.inputs)} inputs)",
        flush=True,
    )

    print(f"[{name}][BLACKBOX] Stage 2/2: Lightweight Canary Triage ...", flush=True)
    canary_cfg = CanaryConfig(
        enable_blackbox_canary=True,
        max_requests_per_input=15,
        max_total_requests=260,
        extra_headers=auth_headers,
    )
    canary_res = await run_blackbox_canary_triage(
        collected.request.target_model,
        extracted.inputs,
        config=canary_cfg,
        detectors=build_default_a05_canary_detectors(),
    )
    t2 = time.monotonic()
    print(
        f"[{name}][BLACKBOX] Canary done in {t2 - t1:.1f}s "
        f"(signals={len(canary_res.signals)}, requests={canary_res.total_requests_sent}, "
        f"stop={canary_res.stop_reason.value})",
        flush=True,
    )

    ep_by_id = {ep.endpoint_id: ep for ep in collected.request.target_model.endpoints}
    expected_pos = [
        (
            item["method"].upper(),
            item["path"],
            item["parameter"],
            item["vulnerability_category"],
        )
        for item in cfg.get("blackbox_must_detect", [])
    ]
    expected_neg = [
        (item["method"].upper(), item["path"]) for item in cfg.get("must_not_detect", [])
    ]
    metrics = score_blackbox_signals(expected_pos, expected_neg, canary_res.signals, ep_by_id)

    signal_summaries = [
        {
            "signal_id": s.signal_id,
            "detector_id": s.detector_id,
            "category": s.vulnerability_category.value,
            "confidence": s.confidence.value,
            "method": ep_by_id[s.endpoint_id].method.upper() if s.endpoint_id in ep_by_id else "",
            "path": ep_by_id[s.endpoint_id].path if s.endpoint_id in ep_by_id else "",
            "parameter": s.parameter_name,
            "rationale": s.rationale,
        }
        for s in canary_res.signals
    ]
    return {
        "mode": "blackbox",
        "target": name,
        "url": url,
        "endpoint_count": len(collected.request.target_model.endpoints),
        "input_count": len(extracted.inputs),
        "total_requests_sent": canary_res.total_requests_sent,
        "stop_reason": canary_res.stop_reason.value,
        "technology_names": [t.name for t in collected.request.target_model.technologies],
        **metrics,
        "signals": signal_summaries,
    }


async def _main() -> int:
    parser = argparse.ArgumentParser(
        description="Evaluate Whitebox (M1->M2) and Blackbox (M1->Canary) on Tier 1 A05 Labs"
    )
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
        "--mode",
        choices=("whitebox", "blackbox", "both"),
        default="both",
        help="Evaluation mode: whitebox, blackbox, or both (default: both)",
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
    modes_to_run = ("whitebox", "blackbox") if args.mode == "both" else (args.mode,)

    mode_results: dict[str, list[dict[str, Any]]] = {}
    flat_results: list[dict[str, Any]] = []

    for mode in modes_to_run:
        entries: list[dict[str, Any]] = []
        for name in selected:
            if name not in all_targets:
                print(f"[ERROR] Unknown lab target: {name}", file=sys.stderr)
                return 2
            if mode == "whitebox":
                res = await _evaluate_target_whitebox(
                    name,
                    all_targets[name],
                    host=args.host,
                    profile=ReconProfile.STANDARD,
                    include_browser=not args.no_browser,
                )
            else:
                res = await _evaluate_target_blackbox(
                    name,
                    all_targets[name],
                    host=args.host,
                    profile=ReconProfile.STANDARD,
                    include_browser=not args.no_browser,
                )
            entries.append(res)
            flat_results.append(res)
        mode_results[mode] = entries

    report_path = Path(args.report)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(
        json.dumps(
            {"mode": args.mode, "modes": mode_results, "results": flat_results},
            indent=2,
        ),
        encoding="utf-8",
    )

    total_fn = 0
    total_fp = 0
    for mode, entries in mode_results.items():
        print(f"\n=== Tier 1 A05 Lab Evaluation Summary ({mode.upper()}) ===")
        for r in entries:
            total_fn += r["fn"]
            total_fp += r["fp"]
            extra = (
                f"Reqs={r['total_requests_sent']} Stop={r['stop_reason']}"
                if mode == "blackbox"
                else f"Tech={r['technology_names']}"
            )
            print(
                f"  {r['target']:12s} | URL={r['url']} | "
                f"TP={r['tp']} FN={r['fn']} FP={r['fp']} | "
                f"Precision={r['precision']:.2%} Recall={r['recall']:.2%} | {extra}"
            )
            if r["false_negatives"]:
                print(f"    Missed (FN): {r['false_negatives']}")
            if r["false_positives"]:
                print(f"    False Positives (FP): {r['false_positives']}")
    print(f"Report written to: {report_path}\n")

    return 0 if (total_fn == 0 and total_fp == 0) else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(_main()))
