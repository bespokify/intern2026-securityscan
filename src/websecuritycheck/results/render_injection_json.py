"""Structured, redacted JSON export for InjectionReport.

Mirrors the safety invariants of ``PreDeployScanReport.to_json()``:
- Every URL, endpoint, parameter, rationale, proof payload, code snippet,
  trace line, and not-validated item is redacted before serialization.
- Multiline PEM blocks inside ``sink_code`` are scrubbed via ``redact_text``.
- Writes go through ``safe_write_text`` (atomic + symlink/junction safe).
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from websecuritycheck.policy.redaction import redact_text
from websecuritycheck.results.export import safe_write_text
from websecuritycheck.results.taxonomy import lookup_category_taxonomy, normalize_category
from websecuritycheck.results.unified_mappers import (
    _safe_redact_url,
    redact_endpoint,
    redact_inline_text,
)

SCHEMA_VERSION = "1.0.0"


def _compute_finding_id(
    method: str,
    path: str,
    parameter: str,
    category: str,
    sink_file: str,
    sink_line: object,
) -> str:
    raw = f"{method}|{path}|{parameter}|{category}|{sink_file}|{sink_line}"
    return "INJ-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]


def _extract_path(redacted_url: str) -> str:
    if not redacted_url:
        return ""
    try:
        parsed = urlsplit(redacted_url)
    except ValueError:
        return redacted_url
    if parsed.scheme and parsed.netloc:
        return parsed.path or "/"
    return redacted_url


def _redact_code(code: object) -> str | None:
    if code is None:
        return None
    text = str(code)
    if not text:
        return None
    return redact_text(text, max_chars=max(16_000, len(text) + 64))


def _serialize_proof(proof: object) -> dict[str, Any]:
    technique = getattr(proof, "technique", None)
    verify_mode = getattr(proof, "verify_mode", None)
    check_mode = getattr(proof, "check_mode", None)
    payload_raw = None
    for attr in (
        "redacted_payload_summary",
        "matched_payload",
        "redacted_evidence_summary",
        "evidence_excerpt",
    ):
        val = getattr(proof, attr, None)
        if val is not None and str(val).strip():
            payload_raw = str(val)
            break

    return {
        "verified": bool(getattr(proof, "verified", False)),
        "repeatable": getattr(proof, "repeatable", None),
        "technique": str(getattr(technique, "value", technique)) if technique is not None else None,
        "verify_mode": (
            str(getattr(verify_mode, "value", verify_mode)) if verify_mode is not None else None
        ),
        "check_mode": (
            str(getattr(check_mode, "value", check_mode)) if check_mode is not None else None
        ),
        "verification_method": (
            redact_inline_text(str(proof.verification_method), max_chars=240)
            if getattr(proof, "verification_method", None)
            else None
        ),
        "payload_summary": (
            redact_inline_text(payload_raw, max_chars=512) if payload_raw else None
        ),
        "control_observation_count": len(getattr(proof, "control_observation_refs", None) or []),
        "test_observation_count": len(getattr(proof, "test_observation_refs", None) or []),
        "evidence_count": len(getattr(proof, "evidence_refs", None) or []),
    }


def _serialize_test_plan(plan: dict[str, Any], result: object) -> list[dict[str, Any]]:
    case_results = list(getattr(result, "case_results", None) or [])
    status_by_id = {
        str(getattr(c, "test_case_id", "")): str(getattr(c, "status", "UNKNOWN"))
        for c in case_results
        if getattr(c, "test_case_id", None)
    }
    serialized: list[dict[str, Any]] = []
    for case in plan.get("test_cases") or []:
        tc_id = str(case.get("test_case_id") or "")
        serialized.append(
            {
                "test_case_id": tc_id,
                "capability_id": str(case.get("capability_id") or ""),
                "technique": (
                    str(case["technique"]) if case.get("technique") is not None else None
                ),
                "purpose": redact_inline_text(str(case.get("purpose") or ""), max_chars=240),
                "max_requests": int(case.get("max_requests") or 0),
                "status": status_by_id.get(tc_id, "NOT_RUN"),
            }
        )
    return serialized


def _serialize_raw_finding(raw: dict[str, Any]) -> dict[str, Any]:
    handoff = raw.get("handoff") or {}
    result = raw.get("result")
    rt = handoff.get("resolved_target") or {}
    plan = handoff.get("plan") or {}
    hyp = handoff.get("hypothesis") or {}
    endpoint = rt.get("endpoint") or {}
    inp = rt.get("input") or {}
    sink = rt.get("sink") or {}

    raw_cat = str(hyp.get("category") or raw.get("category") or "")
    cat_token = normalize_category(raw_cat) if raw_cat else "UNKNOWN"
    tax = lookup_category_taxonomy(cat_token)
    raw_outcome = getattr(result, "outcome", "")
    verdict = str(getattr(raw_outcome, "value", raw_outcome) or "UNKNOWN")

    method = str(endpoint.get("method") or "").upper()
    raw_url = str(endpoint.get("url") or "")
    safe_url = redact_endpoint(raw_url) if raw_url else ""
    safe_path = _extract_path(safe_url)
    safe_param = (
        redact_inline_text(str(inp.get("parameter")), max_chars=240)
        if inp.get("parameter") is not None
        else ""
    )
    sink_file = (
        redact_inline_text(str(sink.get("file")), max_chars=490)
        if sink.get("file") is not None
        else ""
    )
    sink_line = sink.get("line")
    stop_reason_raw = getattr(result, "stop_reason", None)
    proofs = [_serialize_proof(p) for p in (getattr(result, "proofs", None) or [])]
    test_plan = _serialize_test_plan(plan, result)

    return {
        "finding_id": _compute_finding_id(
            method, safe_path, safe_param, cat_token, sink_file, sink_line
        ),
        "category": cat_token,
        "category_label": str(raw.get("category") or cat_token),
        "owasp_category": tax.owasp_category,
        "cwe_id": tax.cwe_id,
        "verdict": verdict,
        "stop_reason": (
            redact_inline_text(str(stop_reason_raw), max_chars=240)
            if stop_reason_raw
            else None
        ),
        "method": method or None,
        "url": safe_url or None,
        "path": safe_path or None,
        "parameter": safe_param or None,
        "input_location": str(inp.get("location")) if inp.get("location") else None,
        "sink": {
            "ref": str(sink.get("ref")) if sink.get("ref") else None,
            "kind": str(sink.get("kind")) if sink.get("kind") else None,
            "file": sink_file or None,
            "line": sink_line,
            "rule_id": str(sink.get("rule_id")) if sink.get("rule_id") else None,
        },
        "sink_code": _redact_code(raw.get("sink_code")),
        "rationale": (
            redact_inline_text(
                str(raw.get("rationale") or hyp.get("rationale") or ""), max_chars=490
            )
            if (raw.get("rationale") or hyp.get("rationale"))
            else None
        ),
        "dbms_identified": getattr(result, "dbms_identified", None),
        "confirmed_techniques": [
            str(getattr(t, "value", t))
            for t in (getattr(result, "confirmed_techniques", None) or [])
        ],
        "requests_budget_used": int(getattr(result, "estimated_requests_budget_used", 0) or 0),
        "proofs": proofs,
        "test_plan": test_plan,
    }


def _serialize_typed_finding(item: Any) -> dict[str, Any]:
    cat_token = normalize_category(str(getattr(item, "category", "") or ""))
    tax = lookup_category_taxonomy(cat_token)
    method = str(getattr(item, "method", "") or "").upper()
    raw_path = str(getattr(item, "path", "") or "")
    safe_path = redact_endpoint(raw_path) if raw_path else ""
    safe_param = (
        redact_inline_text(str(item.parameter), max_chars=240)
        if getattr(item, "parameter", None) is not None
        else ""
    )
    sink_file = (
        redact_inline_text(str(item.sink_file), max_chars=490)
        if getattr(item, "sink_file", None) is not None
        else ""
    )
    sink_line = getattr(item, "sink_line", None)
    return {
        "finding_id": _compute_finding_id(
            method, safe_path, safe_param, cat_token, sink_file, sink_line
        ),
        "category": cat_token,
        "category_label": str(getattr(item, "category", "") or cat_token),
        "owasp_category": tax.owasp_category,
        "cwe_id": tax.cwe_id,
        "verdict": str(getattr(item, "verdict", "UNKNOWN")),
        "stop_reason": None,
        "method": method or None,
        "url": None,
        "path": safe_path or None,
        "parameter": safe_param or None,
        "tool": getattr(item, "tool", None),
        "sink": {
            "ref": None,
            "kind": None,
            "file": sink_file or None,
            "line": sink_line,
            "rule_id": None,
        },
        "sink_code": _redact_code(getattr(item, "sink_code", None)),
        "rationale": (
            redact_inline_text(str(item.rationale), max_chars=490)
            if getattr(item, "rationale", None)
            else None
        ),
        "proofs": [],
        "test_plan": [],
    }


def _serialize_not_validated(item: Any) -> dict[str, Any]:
    raw_path = str(getattr(item, "path", "") or "")
    safe_path = redact_endpoint(raw_path) if raw_path else ""
    safe_param = (
        redact_inline_text(str(item.parameter), max_chars=240)
        if getattr(item, "parameter", None) is not None
        else None
    )
    sink_file = (
        redact_inline_text(str(item.sink_file), max_chars=490)
        if getattr(item, "sink_file", None) is not None
        else None
    )
    return {
        "category": str(getattr(item, "category", "") or ""),
        "method": getattr(item, "method", None),
        "path": safe_path or None,
        "parameter": safe_param,
        "sink_file": sink_file,
        "sink_line": getattr(item, "sink_line", None),
        "sink_code": _redact_code(getattr(item, "sink_code", None)),
        "status": str(getattr(item, "status", "NOT_VALIDATED")),
        "reason": redact_inline_text(str(getattr(item, "reason", "") or ""), max_chars=490),
    }


def build_injection_json_payload(report: Any) -> dict[str, Any]:
    """Build a fully redacted JSON-serializable dict for ``InjectionReport``."""
    raw_findings = list(getattr(report, "_raw_findings", None) or [])
    if raw_findings:
        findings = [_serialize_raw_finding(rf) for rf in raw_findings]
    else:
        findings = [_serialize_typed_finding(f) for f in (getattr(report, "findings", None) or [])]

    not_validated = [
        _serialize_not_validated(nv) for nv in (getattr(report, "not_validated", None) or [])
    ]
    verdict_counts: dict[str, int] = {}
    for f in findings:
        v = str(f["verdict"])
        verdict_counts[v] = verdict_counts.get(v, 0) + 1

    confirmed_count = sum(1 for f in findings if f["verdict"] == "CONFIRMED")
    verified_proofs_count = sum(
        1 for f in findings for p in f.get("proofs", []) if p.get("verified")
    )
    requests_used = sum(int(f.get("requests_budget_used") or 0) for f in findings)

    raw_usage = getattr(report, "llm_usage", None)
    if raw_usage is not None and hasattr(raw_usage, "to_dict"):
        llm_usage_dict = raw_usage.to_dict()
    elif isinstance(raw_usage, dict):
        llm_usage_dict = dict(raw_usage)
    else:
        llm_usage_dict = {
            "model": "fake:deterministic",
            "calls": 0,
            "input_tokens": 0,
            "output_tokens": 0,
            "cached_input_tokens": 0,
            "total_tokens": 0,
            "estimated_cost_usd": 0.0,
            "pricing_basis": "deterministic ($0.00)",
        }

    return {
        "schema_version": SCHEMA_VERSION,
        "report_type": "injection_scan",
        "generated_at": datetime.now(UTC).isoformat(),
        "status": str(getattr(report, "status", "unknown")),
        "target_url": _safe_redact_url(str(getattr(report, "target", "") or "")),
        "mode": "LLM_ASSISTED" if getattr(report, "use_llm", False) else "DETERMINISTIC",
        "llm_usage": llm_usage_dict,
        "summary": {
            "total_findings": len(findings),
            "confirmed_count": confirmed_count,
            "verified_proofs_count": verified_proofs_count,
            "not_validated_count": len(not_validated),
            "requests_budget_used": requests_used,
            "verdict_counts": verdict_counts,
        },
        "findings": findings,
        "not_validated": not_validated,
        "out_of_scope": dict(getattr(report, "out_of_scope", None) or {}),
        "trace": [
            redact_inline_text(str(line), max_chars=490)
            for line in (getattr(report, "trace", None) or [])
        ],
    }


def render_injection_json(report: Any, *, indent: int = 2) -> str:
    """Serialize a redacted ``InjectionReport`` as formatted JSON."""
    return json.dumps(build_injection_json_payload(report), indent=indent, ensure_ascii=False)


def write_injection_json(report: Any, path: str | Path, *, indent: int = 2) -> Path:
    """Atomically write a redacted JSON report using ``safe_write_text``."""
    return safe_write_text(
        Path(path),
        render_injection_json(report, indent=indent),
        encoding="utf-8",
    )


__all__ = [
    "SCHEMA_VERSION",
    "build_injection_json_payload",
    "render_injection_json",
    "write_injection_json",
]
