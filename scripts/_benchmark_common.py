"""Shared 2-mode (Whitebox/Graybox + Blackbox) benchmark harness for Stage 10 targets."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import time
import urllib.error
import urllib.request
from collections import Counter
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
    CachedOSVCVEProvider,
    CorrelationKind,
    CorrelationStatus,
    LiveOSVCVEProvider,
    LocalOpengrepAdapter,
    aextract_cve_candidates,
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
from websecuritycheck.recon.auth_bootstrap import (  # noqa: E402
    AuthSessionManager,
    load_auth_config,
)
from websecuritycheck.triage import (  # noqa: E402
    CanaryConfig,
    CanarySignalRecord,
    build_default_a05_canary_detectors,
    run_blackbox_canary_triage,
)


def load_ground_truth(path: Path) -> dict[str, Any]:
    """Load and validate a Stage 10 benchmark ground truth JSON file."""
    return json.loads(path.read_text(encoding="utf-8"))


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
            approved_by="A05 Benchmark Evaluator",
            approval_timestamp=datetime.now(UTC),
            scope_signature_hash="0" * 64,
        ),
        testing_mode=testing_mode,
        source_repository_ref=str(source_dir.resolve()) if source_dir is not None else None,
    )


def _preflight_target(name: str, url: str, health_path: str = "/") -> None:
    probe_url = f"{url.rstrip('/')}/{health_path.lstrip('/')}" if health_path else url
    try:
        with urllib.request.urlopen(probe_url, timeout=5.0) as resp:
            if resp.status >= 500:
                raise RuntimeError(f"HTTP {resp.status}")
    except (urllib.error.URLError, TimeoutError, OSError, RuntimeError) as exc:
        raise RuntimeError(
            f"[{name}] Cannot reach {probe_url} ({exc}). "
            "Start the target container via test-targets/benchmarks/docker-compose.yml "
            "and verify firewall/WEBSEC_LAB_HOST."
        ) from exc


def _parse_auth_headers(raw_headers: Sequence[str]) -> dict[str, str]:
    headers: dict[str, str] = {}
    for item in raw_headers:
        if ":" not in item:
            raise ValueError(f"Invalid --auth-header {item!r}; expected 'Name: Value'")
        key, val = item.split(":", 1)
        headers[key.strip()] = val.strip()
    return headers


def score_benchmark_whitebox(
    expected_pos: Sequence[Mapping[str, Any]],
    negative_controls: Sequence[Mapping[str, str]],
    *,
    observed_records: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Score deduplicated Whitebox/Graybox findings against Stage 10 ground truth."""
    dedup_sink_keys: set[tuple[str, str, str, str]] = set()
    dedup_cve_ids: set[str] = set()
    verified_keys: set[tuple[str, str, str, str]] = set()
    partial_keys: set[tuple[str, str, str, str]] = set()
    detected_endpoints: set[tuple[str, str]] = set()
    subtype_counter: Counter[str] = Counter()

    for rec in observed_records:
        kind = str(rec.get("kind") or "")
        status = str(rec.get("status") or "")
        subtype = str(rec.get("injection_subtype") or "")
        if (
            kind in {CorrelationKind.CVE_TECHNOLOGY.value, CorrelationKind.SINK_CVE.value}
            or rec.get("cve_id")
        ):
            cve_id = str(rec.get("cve_id") or f"CVE-{len(dedup_cve_ids) + 1}")
            if cve_id not in dedup_cve_ids:
                dedup_cve_ids.add(cve_id)
                if subtype:
                    subtype_counter[subtype] += 1
            continue

        if status not in {CorrelationStatus.VERIFIED.value, CorrelationStatus.PARTIAL.value}:
            continue
        method = str(rec.get("method") or "").upper()
        path = str(rec.get("path") or "")
        param = str(rec.get("parameter") or "")
        key = (method, path, param, subtype)
        if key not in dedup_sink_keys:
            dedup_sink_keys.add(key)
            if subtype:
                subtype_counter[subtype] += 1
        if status == CorrelationStatus.VERIFIED.value:
            verified_keys.add(key)
        else:
            partial_keys.add(key)
        if method and path:
            detected_endpoints.add((method, path))

    neg_endpoints: set[tuple[str, str]] = {
        (str(ctrl["method"]).upper(), str(ctrl["path"])) for ctrl in negative_controls
    }

    matched_ids: list[str] = []
    missed_ids: list[str] = []
    matched_sink_keys: set[tuple[str, str, str, str]] = set()
    for item in expected_pos:
        exp_method = str(item["method"]).upper()
        exp_sub = str(item["path_contains"])
        exp_type = str(item["injection_subtype"])
        accepted_types = (
            {"SQL_INJECTION", "ORM_QUERY_INJECTION"}
            if exp_type == "SQL_INJECTION"
            else {exp_type}
        )
        hits = [
            key
            for key in dedup_sink_keys
            if (key[0], key[1]) not in neg_endpoints
            and (exp_method == "ANY" or key[0] == exp_method)
            and exp_sub in key[1]
            and key[3] in accepted_types
        ]
        if hits:
            matched_ids.append(str(item["id"]))
            matched_sink_keys.update(hits)
        else:
            missed_ids.append(str(item["id"]))

    hard_neg_fps: list[tuple[str, str]] = []
    trivial_neg_fps: list[tuple[str, str]] = []
    for ctrl in negative_controls:
        ep_pair = (str(ctrl["method"]).upper(), str(ctrl["path"]))
        if ep_pair in detected_endpoints:
            tier = str(ctrl.get("tier") or "trivial").strip().casefold()
            if tier == "hard":
                hard_neg_fps.append(ep_pair)
            else:
                trivial_neg_fps.append(ep_pair)

    false_positives = hard_neg_fps + trivial_neg_fps
    unlabeled_extra = sum(
        1
        for key in dedup_sink_keys
        if key not in matched_sink_keys and (key[0], key[1]) not in neg_endpoints
    )

    tp = len(matched_ids)
    fn = len(missed_ids)
    fp = len(false_positives)
    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else None
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else None
    return {
        "tp": tp,
        "fn": fn,
        "fp": fp,
        "hard_negative_fp": len(hard_neg_fps),
        "trivial_negative_fp": len(trivial_neg_fps),
        "unlabeled_extra_findings": unlabeled_extra,
        "precision": precision,
        "recall": recall,
        "matched_ids": matched_ids,
        "missed_ids": missed_ids,
        "false_positives": false_positives,
        "hard_negative_false_positives": hard_neg_fps,
        "trivial_negative_false_positives": trivial_neg_fps,
        "verified_count": len(verified_keys),
        "partial_count": len(partial_keys),
        "cve_count": len(dedup_cve_ids),
        "total_a05_findings": len(dedup_sink_keys) + len(dedup_cve_ids),
        "by_subtype": dict(sorted(subtype_counter.items())),
    }


def score_benchmark_blackbox(
    expected_pos: Sequence[Mapping[str, Any]],
    negative_controls: Sequence[Mapping[str, str]],
    *,
    signals: Sequence[CanarySignalRecord],
    ep_by_id: Mapping[str, EndpointDefinition],
    cve_records: Sequence[Mapping[str, Any]] = (),
) -> dict[str, Any]:
    """Score deduplicated Blackbox Canary signals and passive tech CVEs."""
    unique_triples: set[tuple[str, str, str]] = set()
    detected_endpoints: set[tuple[str, str]] = set()
    category_counter: Counter[str] = Counter()

    for sig in signals:
        ep = ep_by_id.get(sig.endpoint_id)
        if ep is None:
            continue
        method = ep.method.upper()
        path = ep.path
        category = sig.vulnerability_category.value
        detected_endpoints.add((method, path))
        triple = (method, path, category)
        if triple not in unique_triples:
            unique_triples.add(triple)
            category_counter[category] += 1

    dedup_cve_ids: set[str] = set()
    for cve in cve_records:
        cve_id = str(cve.get("cve_id") or "")
        if cve_id and cve_id not in dedup_cve_ids:
            dedup_cve_ids.add(cve_id)

    neg_endpoints: set[tuple[str, str]] = {
        (str(ctrl["method"]).upper(), str(ctrl["path"])) for ctrl in negative_controls
    }

    matched_ids: list[str] = []
    missed_ids: list[str] = []
    matched_triples: set[tuple[str, str, str]] = set()
    for item in expected_pos:
        exp_method = str(item["method"]).upper()
        exp_sub = str(item["path_contains"])
        exp_cat = str(item["vulnerability_category"])
        hits = [
            triple
            for triple in unique_triples
            if (triple[0], triple[1]) not in neg_endpoints
            and (exp_method == "ANY" or triple[0] == exp_method)
            and exp_sub in triple[1]
            and triple[2] == exp_cat
        ]
        if hits:
            matched_ids.append(str(item["id"]))
            matched_triples.update(hits)
        else:
            missed_ids.append(str(item["id"]))

    hard_neg_fps: list[tuple[str, str]] = []
    trivial_neg_fps: list[tuple[str, str]] = []
    for ctrl in negative_controls:
        ep_pair = (str(ctrl["method"]).upper(), str(ctrl["path"]))
        if ep_pair in detected_endpoints:
            tier = str(ctrl.get("tier") or "trivial").strip().casefold()
            if tier == "hard":
                hard_neg_fps.append(ep_pair)
            else:
                trivial_neg_fps.append(ep_pair)

    false_positives = hard_neg_fps + trivial_neg_fps
    unlabeled_extra = sum(
        1
        for triple in unique_triples
        if triple not in matched_triples and (triple[0], triple[1]) not in neg_endpoints
    )

    tp = len(matched_ids)
    fn = len(missed_ids)
    fp = len(false_positives)
    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else None
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else None
    return {
        "tp": tp,
        "fn": fn,
        "fp": fp,
        "hard_negative_fp": len(hard_neg_fps),
        "trivial_negative_fp": len(trivial_neg_fps),
        "unlabeled_extra_findings": unlabeled_extra,
        "precision": precision,
        "recall": recall,
        "matched_ids": matched_ids,
        "missed_ids": missed_ids,
        "false_positives": false_positives,
        "hard_negative_false_positives": hard_neg_fps,
        "trivial_negative_false_positives": trivial_neg_fps,
        "unique_signal_count": len(unique_triples),
        "cve_count": len(dedup_cve_ids),
        "by_category": dict(sorted(category_counter.items())),
    }


def score_m3_confirmed(
    expected_m3: Sequence[Mapping[str, Any]],
    observed_m3: Sequence[Mapping[str, Any]],
    negative_controls: Sequence[Mapping[str, str]] = (),
) -> dict[str, Any]:
    """Score live Module 3 proof-verified verdicts against benchmark ground truth."""
    confirmed_triples: set[tuple[str, str, str]] = set()
    confirmed_endpoints: set[tuple[str, str]] = set()
    for rec in observed_m3:
        if not rec.get("confirmed"):
            continue
        method = str(rec.get("method") or "GET").upper()
        path = str(rec.get("path") or "")
        cat = str(rec.get("category") or "").upper()
        confirmed_triples.add((method, path, cat))
        if path:
            confirmed_endpoints.add((method, path))

    neg_endpoints: set[tuple[str, str]] = {
        (str(ctrl["method"]).upper(), str(ctrl["path"])) for ctrl in negative_controls
    }

    matched_ids: list[str] = []
    missed_ids: list[str] = []
    for item in expected_m3:
        exp_method = str(item.get("method") or "ANY").upper()
        exp_sub = str(item["path_contains"])
        exp_cat = str(item["category"]).upper()
        hit = any(
            (m, p) not in neg_endpoints
            and (exp_method == "ANY" or m == exp_method)
            and exp_sub in p
            and c == exp_cat
            for (m, p, c) in confirmed_triples
        )
        if hit:
            matched_ids.append(str(item["id"]))
        else:
            missed_ids.append(str(item["id"]))

    false_positives = [
        (str(ctrl["method"]).upper(), str(ctrl["path"]))
        for ctrl in negative_controls
        if (str(ctrl["method"]).upper(), str(ctrl["path"])) in confirmed_endpoints
    ]
    tp = len(matched_ids)
    fn = len(missed_ids)
    fp = len(false_positives)
    return {
        "tp": tp,
        "fn": fn,
        "fp": fp,
        "precision": round(tp / (tp + fp), 4) if (tp + fp) > 0 else None,
        "recall": round(tp / (tp + fn), 4) if (tp + fn) > 0 else None,
        "matched_ids": matched_ids,
        "missed_ids": missed_ids,
        "false_positives": false_positives,
        "confirmed_count": len(confirmed_triples),
    }


def score_plan2_checklist(
    expected_categories: Sequence[str],
    report: Any,
) -> dict[str, Any]:
    """Score Plan 2 (Secrets/AuthGuard/Misconfig) findings against expected categories."""
    observed_cats: set[str] = set()
    by_layer: Counter[str] = Counter()
    for uf in getattr(report, "findings", ()):
        cat = str(getattr(uf, "category", "") or "").upper()
        if cat:
            observed_cats.add(cat)
        for layer in getattr(uf, "source_layers", ()):
            by_layer[str(layer)] += 1

    exp_norm = [c.strip().upper() for c in expected_categories if c.strip()]
    matched = [c for c in exp_norm if c in observed_cats]
    missed = [c for c in exp_norm if c not in observed_cats]
    tp = len(matched)
    fn = len(missed)
    return {
        "tp": tp,
        "fn": fn,
        "fp": 0,
        "precision": 1.0 if tp > 0 else None,
        "recall": round(tp / (tp + fn), 4) if (tp + fn) > 0 else None,
        "matched_categories": matched,
        "missed_categories": missed,
        "by_layer": dict(sorted(by_layer.items())),
    }


def _fmt_metric_pct(value: Any) -> str:
    if value is None:
        return "N/A"
    if isinstance(value, (int, float)):
        return f"{value:.2%}"
    return "N/A"


def format_benchmark_cli_summary(
    target_name: str, mode: str, res: Mapping[str, Any]
) -> str:
    """Format a terminal summary line safely handling None precision/recall as N/A."""
    return (
        f"\n=== {target_name} ({mode.upper()}) ===\n"
        f"  URL={res.get('url', '-')} | TP={res.get('tp', 0)} FN={res.get('fn', 0)} "
        f"FP={res.get('fp', 0)} (Hard={res.get('hard_negative_fp', 0)}, "
        f"Trivial={res.get('trivial_negative_fp', 0)}, "
        f"Extra={res.get('unlabeled_extra_findings', 0)}) | "
        f"Precision={_fmt_metric_pct(res.get('precision'))} "
        f"Recall={_fmt_metric_pct(res.get('recall'))} | "
        f"CVEs={res.get('cve_count', 0)} | Elapsed={res.get('elapsed_seconds', 0)}s"
    )
def _build_cve_provider(*, live_osv: bool) -> CachedOSVCVEProvider | LiveOSVCVEProvider:
    if live_osv:
        return LiveOSVCVEProvider(enable_live_osv=True)
    return CachedOSVCVEProvider()


async def _run_whitebox_benchmark(
    target_name: str,
    gt: Mapping[str, Any],
    *,
    url: str,
    source_dir: Path,
    auth_headers: dict[str, str],
    include_browser: bool,
    include_js_bundles: bool,
    include_graphql: bool,
    live_osv: bool,
) -> dict[str, Any]:
    _preflight_target(target_name, url, str(gt.get("health_path") or "/"))
    auth = ReconAuthConfig(headers=auth_headers) if auth_headers else None
    t0 = time.monotonic()
    print(f"[{target_name}][WHITEBOX] Stage 1/2: M1 recon (SRS=on) ...", flush=True)
    assessment = _build_assessment(
        url,
        testing_mode=TestingMode.WHITEBOX,
        source_dir=source_dir,
        assessment_id=f"ASM-{abs(hash((target_name, 'wb'))) % 900 + 100}",
    )
    steps = build_multi_source_recon_steps(
        url,
        profile=ReconProfile.STANDARD,
        include_whatweb=True,
        include_openapi=True,
        include_browser=include_browser,
        include_js_bundles=include_js_bundles,
        include_html_spider=True,
        html_spider_max_pages=60,
        html_spider_max_depth=3,
        include_graphql=include_graphql,
        auth=auth,
    )
    collected = await collect_m1_with_diagnostics(
        assessment,
        steps,
        target_id="TGT-001",
        source_repo_path=str(source_dir.resolve()),
        include_source_routes=True,
    )

    print(
        f"[{target_name}][WHITEBOX] Stage 2/2: M2 analysis (Opengrep + SRS + Manifest CVE) ...",
        flush=True,
    )
    ruleset_path = os.getenv("WEBSEC_OPENGREP_RULESET") or str(DEFAULT_A05_RULESETS_DIR)
    adapter = LocalOpengrepAdapter(ruleset_path=ruleset_path)
    cve_provider = _build_cve_provider(live_osv=live_osv)
    envelope = await run_module2(
        collected.request,
        trust_policy=build_reviewed_a05_trust_policy(),
        analyzer=adapter,
        include_source_routes=True,
        cve_provider=cve_provider,
        include_dependency_manifests=True,
        include_bounded_manifest_ranges=True,
    )
    elapsed = round(time.monotonic() - t0, 2)

    ep_by_id = {ep.endpoint_id: ep for ep in collected.request.target_model.endpoints}
    inp_by_id = {inp.input_id: inp for inp in envelope.output.inputs}
    cve_by_id = {c.cve_candidate_id: c for c in envelope.output.cve_candidates}

    observed_records: list[dict[str, Any]] = []
    for rec in envelope.correlation.records:
        ep = ep_by_id.get(rec.endpoint_id) if rec.endpoint_id else None
        inp = inp_by_id.get(rec.input_ref) if rec.input_ref else None
        cve_obj = cve_by_id.get(rec.cve_candidate_ref) if rec.cve_candidate_ref else None
        observed_records.append(
            {
                "kind": rec.kind.value,
                "status": rec.status.value,
                "method": ep.method.upper() if ep else "",
                "path": ep.path if ep else "",
                "parameter": inp.parameter_name if inp else "",
                "injection_subtype": rec.injection_subtype.value if rec.injection_subtype else "",
                "cve_id": cve_obj.cve_id if cve_obj else "",
            }
        )

    metrics = score_benchmark_whitebox(
        gt.get("whitebox_expected", []),
        gt.get("negative_controls", []),
        observed_records=observed_records,
    )
    return {
        "mode": "whitebox",
        "target": target_name,
        "url": url,
        "elapsed_seconds": elapsed,
        "endpoint_count": len(collected.request.target_model.endpoints),
        "sink_count": len(envelope.output.sink_candidates),
        "technology_names": [t.name for t in collected.request.target_model.technologies],
        **metrics,
        "observed_records": observed_records,
    }


async def _run_blackbox_benchmark(
    target_name: str,
    gt: Mapping[str, Any],
    *,
    url: str,
    auth_headers: dict[str, str],
    include_browser: bool,
    include_js_bundles: bool,
    include_graphql: bool,
    live_osv: bool,
    max_requests: int,
) -> dict[str, Any]:
    _preflight_target(target_name, url, str(gt.get("health_path") or "/"))
    auth = ReconAuthConfig(headers=auth_headers) if auth_headers else None
    t0 = time.monotonic()
    print(f"[{target_name}][BLACKBOX] Stage 1/2: M1 recon (JS bundles + passive) ...", flush=True)
    assessment = _build_assessment(
        url,
        testing_mode=TestingMode.BLACKBOX,
        source_dir=None,
        assessment_id=f"ASM-{abs(hash((target_name, 'bb'))) % 900 + 100}",
    )
    steps = build_multi_source_recon_steps(
        url,
        profile=ReconProfile.STANDARD,
        include_whatweb=True,
        include_openapi=True,
        include_browser=include_browser,
        include_js_bundles=include_js_bundles,
        include_html_spider=True,
        html_spider_max_pages=60,
        html_spider_max_depth=3,
        include_graphql=include_graphql,
        auth=auth,
    )
    collected = await collect_m1_with_diagnostics(
        assessment,
        steps,
        target_id="TGT-001",
        source_repo_path=None,
    )
    extracted = extract_input_candidates(collected.request)
    cve_res = await aextract_cve_candidates(
        collected.request,
        provider=_build_cve_provider(live_osv=live_osv),
    )

    print(
        f"[{target_name}][BLACKBOX] Stage 2/2: Canary Triage "
        f"(inputs={len(extracted.inputs)}, max_total={max_requests}) ...",
        flush=True,
    )
    canary_cfg = CanaryConfig(
        enable_blackbox_canary=True,
        max_requests_per_input=15,
        max_total_requests=max_requests,
        max_consecutive_auth_failures=200,
        timeout_seconds=15.0,
        extra_headers=auth_headers,
        follow_same_origin_post_redirect=True,
    )
    canary_res = await run_blackbox_canary_triage(
        collected.request.target_model,
        extracted.inputs,
        config=canary_cfg,
        detectors=build_default_a05_canary_detectors(),
    )
    elapsed = round(time.monotonic() - t0, 2)

    ep_by_id = {ep.endpoint_id: ep for ep in collected.request.target_model.endpoints}
    cve_records = [
        {
            "cve_id": c.cve_id,
            "affected_product": c.target_technology.name,
            "version": c.target_technology.version,
        }
        for c in cve_res.cve_candidates
    ]
    metrics = score_benchmark_blackbox(
        gt.get("blackbox_expected", []),
        gt.get("negative_controls", []),
        signals=canary_res.signals,
        ep_by_id=ep_by_id,
        cve_records=cve_records,
    )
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
        "target": target_name,
        "url": url,
        "elapsed_seconds": elapsed,
        "endpoint_count": len(collected.request.target_model.endpoints),
        "input_count": len(extracted.inputs),
        "total_requests_sent": canary_res.total_requests_sent,
        "stop_reason": canary_res.stop_reason.value,
        "warnings": list(canary_res.warnings),
        "technology_names": [t.name for t in collected.request.target_model.technologies],
        **metrics,
        "signals": signal_summaries,
        "cves": cve_records,
    }


def run_benchmark_cli(
    *,
    target_name: str,
    ground_truth_path: Path,
    default_port: int,
    default_report_path: Path,
    include_js_bundles: bool = True,
    include_graphql: bool = False,
    argv: Sequence[str] | None = None,
) -> int:
    """Parse CLI args, validate source dir for whitebox, run benchmark, and write JSON report."""
    parser = argparse.ArgumentParser(
        description=f"Evaluate A05:2025 detection (Whitebox + Blackbox) on {target_name}"
    )
    parser.add_argument(
        "--url",
        default=None,
        help=f"Full target base URL (overrides --host and default port {default_port})",
    )
    parser.add_argument(
        "--host",
        default=os.getenv("WEBSEC_LAB_HOST", "192.168.137.1"),
        help="Host where benchmark container listens (default: $WEBSEC_LAB_HOST or 192.168.137.1)",
    )
    parser.add_argument(
        "--source-dir",
        type=Path,
        default=None,
        help="Path to cloned target source repository (required for --mode whitebox or both)",
    )
    parser.add_argument(
        "--mode",
        choices=("whitebox", "blackbox", "both"),
        default="both",
        help="Evaluation mode (default: both)",
    )
    parser.add_argument(
        "--live-osv",
        action="store_true",
        help="Enable LiveOSVCVEProvider queries (default: offline CachedOSVCVEProvider)",
    )
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="Skip Playwright browser recon",
    )
    parser.add_argument(
        "--max-requests",
        type=int,
        default=450,
        help="Total Blackbox Canary request budget (default: 450)",
    )
    parser.add_argument(
        "--auth-header",
        action="append",
        default=[],
        help="Optional header 'Name: Value' (repeatable)",
    )
    parser.add_argument(
        "--auth-config",
        type=Path,
        default=None,
        help="Optional auth.yaml (json_api, html_form, or storage_state) for authenticated scans",
    )
    parser.add_argument(
        "--report",
        default=str(default_report_path),
        help="Path to write JSON benchmark report",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.mode in ("whitebox", "both") and (
        args.source_dir is None or not args.source_dir.is_dir()
    ):
            print(
                f"[ERROR] --mode {args.mode} requires an existing --source-dir pointing to "
                f"the cloned {target_name} repository. Pass --source-dir <path> or use "
                "--mode blackbox to evaluate without source code.",
                file=sys.stderr,
            )
            return 2

    url = args.url or f"http://{args.host}:{default_port}"
    auth_headers = _parse_auth_headers(args.auth_header)
    gt = load_ground_truth(ground_truth_path)
    modes_to_run = ("whitebox", "blackbox") if args.mode == "both" else (args.mode,)

    async def _runner() -> dict[str, dict[str, Any]]:
        effective_headers = dict(auth_headers)
        if args.auth_config is not None:
            cfg = load_auth_config(args.auth_config)
            mgr = AuthSessionManager(cfg, target_url=url, authorized_scope=[url])
            boot = await mgr.bootstrap()
            # Explicit --auth-header overrides bootstrapped headers if both provided.
            merged = dict(boot.headers)
            merged.update(effective_headers)
            effective_headers = merged

        results: dict[str, dict[str, Any]] = {}
        for mode in modes_to_run:
            if mode == "whitebox":
                assert args.source_dir is not None
                results["whitebox"] = await _run_whitebox_benchmark(
                    target_name,
                    gt,
                    url=url,
                    source_dir=args.source_dir,
                    auth_headers=effective_headers,
                    include_browser=not args.no_browser,
                    include_js_bundles=include_js_bundles,
                    include_graphql=include_graphql,
                    live_osv=args.live_osv,
                )
            else:
                results["blackbox"] = await _run_blackbox_benchmark(
                    target_name,
                    gt,
                    url=url,
                    auth_headers=effective_headers,
                    include_browser=not args.no_browser,
                    include_js_bundles=include_js_bundles,
                    include_graphql=include_graphql,
                    live_osv=args.live_osv,
                    max_requests=args.max_requests,
                )
        return results

    mode_results = asyncio.run(_runner())
    report_path = Path(args.report)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    merged_modes: dict[str, Any] = {}
    if report_path.is_file():
        try:
            existing = json.loads(report_path.read_text(encoding="utf-8"))
            if isinstance(existing.get("modes"), dict):
                merged_modes.update(existing["modes"])
        except Exception:
            pass
    merged_modes.update(mode_results)
    report_payload = {
        "schema": "websecuritycheck.a05_benchmark_report.v1",
        "target": target_name,
        "display_name": gt.get("display_name", target_name),
        "mode": args.mode,
        "generated_at": datetime.now(UTC).isoformat(),
        "modes": merged_modes,
    }
    report_path.write_text(json.dumps(report_payload, indent=2), encoding="utf-8")

    total_fp = 0
    for mode, res in mode_results.items():
        total_fp += res["fp"]
        print(format_benchmark_cli_summary(target_name, mode, res))
        if res.get("missed_ids"):
            print(f"  Missed IDs: {res['missed_ids']}")
        if res.get("false_positives"):
            print(f"  False Positives: {res['false_positives']}")
    print(f"Report written to: {report_path}\n")
    return 0 if total_fp == 0 else 1
