"""Unified Security Scanner finding sorting, deduplication, grouping, and re-exports."""

from __future__ import annotations

from collections.abc import Iterable

from websecuritycheck.policy.redaction import redact_text
from websecuritycheck.results.predeploy_inputs import (
    ConfigFinding as ConfigFinding,
)
from websecuritycheck.results.predeploy_inputs import (
    ConfirmedFinding as ConfirmedFinding,
)
from websecuritycheck.results.predeploy_inputs import (
    PotentialFinding as PotentialFinding,
)
from websecuritycheck.results.taxonomy import normalize_category
from websecuritycheck.results.unified_mappers import (
    CONFIDENCE_RANK,
    SEVERITY_RANK,
    ConfidenceRank,
    SeverityLevel,
    UnifiedFinding,
    _format_location,
    _safe_redact_url,
    compute_finding_id,
    is_sensitive_auth_path,
    map_auth_guard_to_unified,
    map_config_to_unified,
    map_confirmed_to_unified,
    map_cve_to_unified,
    map_misconfig_to_unified,
    map_potential_to_unified,
    map_secret_to_unified,
    normalize_confidence,
    normalize_endpoint_parts,
    normalize_severity,
    redact_endpoint,
    redact_inline_text,
)


def sort_unified_findings(findings: Iterable[UnifiedFinding]) -> tuple[UnifiedFinding, ...]:
    """Sort UnifiedFindings deterministically from CRITICAL -> INFO, then highest confidence."""
    return tuple(
        sorted(
            findings,
            key=lambda f: (
                SEVERITY_RANK.get(f.severity, 99),
                CONFIDENCE_RANK.get(f.confidence, 99),
                f.cwe_id,
                f.location,
                f.finding_id,
            ),
        )
    )


_LAYER_PRIORITY: dict[str, int] = {
    "M3_CONFIRMED": 0,
    "CVE_NUCLEI_CONFIRMED": 1,
    "AUTH_M3_UNAUTH": 2,
    "CANARY": 3,
    "M2_SAST": 4,
    "SECRETS": 5,
    "CVE_DEPENDENCY": 6,
    "AUTH_STATIC": 7,
    "MISCONFIG_DYNAMIC": 8,
    "MISCONFIG_STATIC": 9,
    "CONFIG_PASSIVE": 10,
}

_DEDUP_ENDPOINT_LAYERS = frozenset(
    {
        "M3_CONFIRMED",
        "CVE_NUCLEI_CONFIRMED",
        "CANARY",
        "M2_SAST",
        "AUTH_M3_UNAUTH",
        "AUTH_STATIC",
    }
)


def _dedup_key(f: UnifiedFinding) -> tuple[str, ...]:
    if f.endpoint and any(layer in _DEDUP_ENDPOINT_LAYERS for layer in f.source_layers):
        method, norm_path = normalize_endpoint_parts(f.endpoint)
        if norm_path:
            cat = normalize_category(f.category)
            if cat in {"MISSING_AUTH_GUARD", "BROKEN_ACCESS_CONTROL"}:
                cat = "AUTH_ACCESS_CONTROL"
            return ("EP", method, norm_path, (f.parameter or "").strip().casefold(), cat)
    return ("ID", f.finding_id)


def deduplicate_unified_findings(
    findings: Iterable[UnifiedFinding],
) -> tuple[UnifiedFinding, ...]:
    """Merge cross-layer findings on the same (method, path, parameter, category)."""
    groups: dict[tuple[str, ...], list[UnifiedFinding]] = {}
    for item in findings:
        groups.setdefault(_dedup_key(item), []).append(item)

    # Merge methodless endpoint groups ("EP", "", path, param, cat) into matching
    # method-bearing groups when a single concrete HTTP method exists for that tuple.
    methodless_keys = [k for k in list(groups) if k[0] == "EP" and k[1] == ""]
    for m_key in methodless_keys:
        _, _, norm_path, param, cat = m_key
        candidates = [
            k
            for k in groups
            if k[0] == "EP"
            and k[1] != ""
            and k[2] == norm_path
            and k[3] == param
            and k[4] == cat
        ]
        if len(candidates) == 1:
            groups[candidates[0]].extend(groups.pop(m_key))

    merged_list: list[UnifiedFinding] = []
    for group in groups.values():
        if len(group) == 1:
            merged_list.append(group[0])
            continue

        ordered = sorted(
            group,
            key=lambda f: (
                CONFIDENCE_RANK.get(f.confidence, 99),
                SEVERITY_RANK.get(f.severity, 99),
                min((_LAYER_PRIORITY.get(ly, 99) for ly in f.source_layers), default=99),
            ),
        )
        primary = ordered[0]
        layers_set = {ly for f in ordered for ly in f.source_layers}
        merged_layers = tuple(
            sorted(layers_set, key=lambda ly: (_LAYER_PRIORITY.get(ly, 99), ly))
        )

        best_severity = min(
            (f.severity for f in ordered),
            key=lambda s: SEVERITY_RANK.get(s, 99),
        )
        best_confidence = min(
            (f.confidence for f in ordered),
            key=lambda c: CONFIDENCE_RANK.get(c, 99),
        )
        if (
            best_confidence != "CONFIRMED"
            and "M2_SAST" in layers_set
            and "CANARY" in layers_set
        ):
            best_confidence = "HIGH"

        # Keep (file_path, line) paired from the same finding; prefer one with both set.
        src_with_line = next(
            (f for f in ordered if f.file_path and f.line is not None),
            None,
        )
        src_with_file = src_with_line or next((f for f in ordered if f.file_path), None)
        file_path = src_with_file.file_path if src_with_file else None
        line = src_with_file.line if src_with_file else None

        # Prefer an endpoint with an explicit HTTP method when available.
        ep_with_method = next(
            (f.endpoint for f in ordered if f.endpoint and normalize_endpoint_parts(f.endpoint)[0]),
            None,
        )
        endpoint = ep_with_method or next((f.endpoint for f in ordered if f.endpoint), None)
        location = _format_location(file_path=file_path, line=line, endpoint=endpoint)

        excerpts: list[str] = []
        for f in ordered:
            snippet = f.evidence_excerpt.strip()
            if snippet and snippet not in excerpts:
                excerpts.append(snippet)
        combined_evidence = redact_text(" | ".join(excerpts), max_chars=490)

        merged_list.append(
            primary.model_copy(
                update={
                    "source_layers": merged_layers,
                    "severity": best_severity,
                    "confidence": best_confidence,
                    "location": location,
                    "file_path": file_path,
                    "line": line,
                    "endpoint": endpoint,
                    "evidence_excerpt": combined_evidence,
                    "is_deploy_blocker": any(f.is_deploy_blocker for f in ordered),
                }
            )
        )

    return sort_unified_findings(merged_list)


def group_static_auth_guard_findings(
    findings: Iterable[UnifiedFinding],
) -> tuple[UnifiedFinding, ...]:
    """Group non-sensitive unverified static AuthGuard findings by route_group_prefix."""
    kept: list[UnifiedFinding] = []
    by_prefix: dict[str, list[UnifiedFinding]] = {}

    for item in findings:
        if (
            item.source_layers == ("AUTH_STATIC",)
            and item.confidence == "LOW"
            and item.route_group_prefix
        ):
            by_prefix.setdefault(item.route_group_prefix, []).append(item)
        else:
            kept.append(item)

    for prefix, group in by_prefix.items():
        if len(group) < 2:
            kept.extend(group)
            continue
        first = group[0]
        sample_routes = [f.endpoint or f.location for f in group[:5]]
        extra = f" (+{len(group) - 5} more)" if len(group) > 5 else ""
        file_hint = first.file_path or prefix
        kept.append(
            UnifiedFinding(
                finding_id=compute_finding_id(
                    category="MISSING_AUTH_GUARD_GROUP",
                    location_key=prefix,
                    rule_id="AUTH_GUARD_MISSING",
                ),
                source_layers=("AUTH_STATIC",),
                owasp_category="OWASP A01:2025 Broken Access Control",
                cwe_id="CWE-306",
                severity="LOW",
                confidence="LOW",
                title=f"Missing Auth Middleware on {len(group)} routes under {prefix}",
                location=f"{prefix}/* ({file_hint})",
                evidence_excerpt=redact_text(
                    f"Grouped static routes without auth middleware: "
                    f"{', '.join(sample_routes)}{extra}",
                    max_chars=490,
                ),
                remediation=first.remediation,
                rule_id="AUTH_GUARD_MISSING",
                category="MISSING_AUTH_GUARD",
                file_path=first.file_path,
                line=first.line,
                route_group_prefix=prefix,
                is_deploy_blocker=False,
            )
        )

    return sort_unified_findings(kept)


def finalize_unified_findings(
    findings: Iterable[UnifiedFinding],
) -> tuple[UnifiedFinding, ...]:
    """Run cross-layer deduplication, AuthGuard grouping, and severity sorting."""
    deduped = deduplicate_unified_findings(findings)
    return group_static_auth_guard_findings(deduped)


__all__ = [
    "CONFIDENCE_RANK",
    "SEVERITY_RANK",
    "ConfidenceRank",
    "ConfigFinding",
    "ConfirmedFinding",
    "PotentialFinding",
    "SeverityLevel",
    "UnifiedFinding",
    "_safe_redact_url",
    "compute_finding_id",
    "deduplicate_unified_findings",
    "finalize_unified_findings",
    "group_static_auth_guard_findings",
    "is_sensitive_auth_path",
    "map_auth_guard_to_unified",
    "map_config_to_unified",
    "map_confirmed_to_unified",
    "map_cve_to_unified",
    "map_misconfig_to_unified",
    "map_potential_to_unified",
    "map_secret_to_unified",
    "normalize_category",
    "normalize_confidence",
    "normalize_endpoint_parts",
    "normalize_severity",
    "redact_endpoint",
    "redact_inline_text",
    "sort_unified_findings",
]
