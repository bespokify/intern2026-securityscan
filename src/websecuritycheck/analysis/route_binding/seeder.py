"""Opt-in Source Route Seeding (SRS) for WHITEBOX/GRAYBOX Module 2 analysis."""

from __future__ import annotations

import ast
import hashlib
import json
import re
from collections.abc import Set
from datetime import UTC, datetime
from pathlib import Path

from websecuritycheck.domain import (
    ArtifactType,
    DiscoverySource,
    EndpointDefinition,
    EvidenceArtifactRecord,
    Id,
    InputLocation,
    ObservedParameter,
    TestingMode,
)
from websecuritycheck.domain.analysis_models import Module2AnalysisRequest, StrictModel
from websecuritycheck.identity import stable_hash
from websecuritycheck.recon.endpoints import normalize_method, normalize_origin, normalize_path
from websecuritycheck.recon.evidence import RecordIdAllocator

from ..ast_taint.js_ts_ast_utils import (
    _js_collect_active_defs_and_guards,
    _js_lines,
    _js_parse,
    _js_text,
    _js_unwrap_parens,
)
from ..ast_taint.js_ts_tracer import _js_is_json_body_expr, _js_latest_def, _js_match_direct_source
from ..ast_taint.models import _JS_SUFFIXES, _TS_SUFFIXES, _route_path_params
from ..ast_taint.python_tracer import (
    _py_collect_active_defs_and_guards,
    _py_extract_handler_param_sources,
    _py_find_enclosing_fn,
    _py_match_direct_source,
)
from ..opengrep_adapter import resolve_source_snapshot, validate_source_analysis_scope
from ..repo_fs import read_repo_bytes_safe, read_repo_text_safe, resolve_repo_file
from .binder import _scan_repository_routes
from .models import (
    STATIC_ROUTE_PRODUCER_ID,
    ExtractedRawRoute,
    _normalize_path_segments,
)

_ALLOWED_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"})
_EXPRESS_PARAM_RE = re.compile(r"^:([A-Za-z_][A-Za-z0-9_.-]*)$")
_ANGLE_PARAM_RE = re.compile(r"^<(?:[A-Za-z0-9_-]+:)?([A-Za-z_][A-Za-z0-9_.-]*)>$")
_POST_HINT_RE = re.compile(
    r"\b(?:req\.body|request\.body|request\.POST|request\.form|request\.get_json|request\.json)\b"
)


class SourceRouteSeedingResult(StrictModel):
    """Deterministic result of opt-in Source Route Seeding (SRS)."""

    seeded_request: Module2AnalysisRequest
    seeded_endpoints: tuple[EndpointDefinition, ...] = ()
    analysis_evidence_records: tuple[EvidenceArtifactRecord, ...] = ()
    limitations: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()


def _normalize_seeded_path(raw_path: str) -> str:
    """Convert Express `:id` and Flask/Django `<type:id>` segments into `{id}` syntax."""
    clean = raw_path.strip().split("?")[0]
    if not clean:
        return "/"
    out_parts: list[str] = []
    for part in clean.split("/"):
        if not part:
            continue
        m_exp = _EXPRESS_PARAM_RE.fullmatch(part)
        if m_exp:
            out_parts.append(f"{{{m_exp.group(1)}}}")
            continue
        m_ang = _ANGLE_PARAM_RE.fullmatch(part)
        if m_ang:
            out_parts.append(f"{{{m_ang.group(1)}}}")
            continue
        out_parts.append(part)
    return normalize_path("/" + "/".join(out_parts))


def _resolve_origin(request: Module2AnalysisRequest) -> str | None:
    if request.target_model.endpoints:
        return normalize_origin(request.target_model.endpoints[0].origin)
    rules = request.target_model.scope_rules
    if rules is not None and rules.target:
        return normalize_origin(str(rules.target))
    if request.target_model.assets:
        return normalize_origin(request.target_model.assets[0])
    return None


def _resolve_route_methods(
    repo_root: Path,
    route: ExtractedRawRoute,
) -> tuple[str, ...]:
    if route.methods:
        valid = sorted(
            {
                normalize_method(m)
                for m in route.methods
                if normalize_method(m) in _ALLOWED_HTTP_METHODS
            }
        )
        if valid:
            return tuple(valid)

    text = read_repo_text_safe(repo_root, route.file_path, check_exposure=False)
    if text is not None:
        lines = text.splitlines()
        snippet = "\n".join(lines[max(0, route.start_line - 1) : route.end_line])
        if _POST_HINT_RE.search(snippet):
            return ("POST",)
    return ("GET",)


def _extract_js_ts_handler_params(
    content_bytes: bytes,
    *,
    is_ts: bool,
    start_line: int,
    end_line: int,
    route_path: str,
) -> list[tuple[InputLocation, str]]:
    tree = _js_parse(content_bytes, is_ts=is_ts)
    if tree is None:
        return []
    route_params = _route_path_params(route_path)
    defs, _guards = _js_collect_active_defs_and_guards(tree.root_node, content_bytes, end_line)
    found: set[tuple[InputLocation, str]] = set()

    for d in defs:
        if start_line <= d.line <= end_line and d.prop_path:
            base = _js_unwrap_parens(d.expr_node)
            if base and base.type == "identifier":
                b_def = _js_latest_def(_js_text(base, content_bytes), defs, d.line)
                if b_def and _js_is_json_body_expr(b_def.expr_node, content_bytes) is not None:
                    found.add((InputLocation.JSON_BODY, ".".join([*b_def.prop_path, *d.prop_path])))
            elif d.expr_node and _js_is_json_body_expr(d.expr_node, content_bytes) is not None:
                found.add((InputLocation.JSON_BODY, ".".join(d.prop_path)))
            elif d.expr_node is not None:
                expr_txt = _js_text(d.expr_node, content_bytes).strip()
                bucket_map = {
                    "req.query": InputLocation.QUERY,
                    "request.query": InputLocation.QUERY,
                    "req.body": InputLocation.JSON_BODY,
                    "request.body": InputLocation.JSON_BODY,
                    "req.params": InputLocation.PATH,
                    "request.params": InputLocation.PATH,
                    "req.headers": InputLocation.HEADER,
                    "request.headers": InputLocation.HEADER,
                    "req.cookies": InputLocation.COOKIE,
                    "request.cookies": InputLocation.COOKIE,
                }
                if expr_txt in bucket_map:
                    found.add((bucket_map[expr_txt], ".".join(d.prop_path)))

    stack = [tree.root_node]
    while stack:
        node = stack.pop()
        s_line, e_line = _js_lines(node, content_bytes)
        if e_line < start_line or s_line > end_line:
            continue
        if start_line <= s_line <= end_line and node.type in {
            "call_expression",
            "member_expression",
            "subscript_expression",
        }:
            matched = _js_match_direct_source(
                node, content_bytes, defs, s_line, route_params, frozenset()
            )
            if matched is not None and matched.location != InputLocation.DOM:
                if not (
                    matched.location == InputLocation.HEADER
                    and matched.parameter_name.casefold() == "content-type"
                ):
                    found.add((matched.location, matched.parameter_name))
                continue
        for ch in node.named_children:
            stack.append(ch)

    return sorted(found, key=lambda pair: (pair[0].value, pair[1]))


def _extract_python_handler_params(
    content_str: str,
    *,
    file_path: str,
    start_line: int,
    end_line: int,
    route_path: str,
) -> list[tuple[InputLocation, str]]:
    try:
        mod = ast.parse(content_str, filename=file_path)
    except SyntaxError:
        return []

    enclosing_fn = _py_find_enclosing_fn(mod, start_line)
    if enclosing_fn is mod and end_line > start_line:
        enclosing_fn = _py_find_enclosing_fn(mod, (start_line + end_line) // 2)

    defs, _guards = _py_collect_active_defs_and_guards(enclosing_fn, end_line)
    found: set[tuple[InputLocation, str]] = set()

    for src in _py_extract_handler_param_sources(enclosing_fn, route_path).values():
        found.add((src.location, src.parameter_name))

    for node in ast.walk(enclosing_fn):
        nl = getattr(node, "lineno", 0)
        if start_line <= nl <= end_line and isinstance(node, (ast.Call, ast.Subscript)):
            matched = _py_match_direct_source(node, defs, nl, frozenset())
            if matched is not None:
                found.add((matched.location, matched.parameter_name))

    return sorted(found, key=lambda pair: (pair[0].value, pair[1]))


def _extract_handler_parameters(
    repo_root: Path,
    route: ExtractedRawRoute,
    normalized_path: str,
) -> list[tuple[InputLocation, str]]:
    found: set[tuple[InputLocation, str]] = {
        (InputLocation.PATH, p) for p in _route_path_params(normalized_path)
    }
    resolved = resolve_repo_file(repo_root, route.file_path, check_exposure=False)
    if resolved is None:
        return sorted(found, key=lambda pair: (pair[0].value, pair[1]))

    suffix = resolved.suffix.lower()
    if suffix in _JS_SUFFIXES or suffix in _TS_SUFFIXES:
        content_bytes = read_repo_bytes_safe(repo_root, route.file_path, check_exposure=False)
        if content_bytes is None:
            return sorted(found, key=lambda pair: (pair[0].value, pair[1]))
        found.update(
            _extract_js_ts_handler_params(
                content_bytes,
                is_ts=suffix in _TS_SUFFIXES,
                start_line=route.start_line,
                end_line=route.end_line,
                route_path=normalized_path,
            )
        )
    elif suffix == ".py":
        content_str = read_repo_text_safe(repo_root, route.file_path, check_exposure=False)
        if content_str is None:
            return sorted(found, key=lambda pair: (pair[0].value, pair[1]))
        found.update(
            _extract_python_handler_params(
                content_str,
                file_path=route.file_path,
                start_line=route.start_line,
                end_line=route.end_line,
                route_path=normalized_path,
            )
        )

    return sorted(found, key=lambda pair: (pair[0].value, pair[1]))


def seed_source_routes(
    request: Module2AnalysisRequest,
    *,
    evidence_allocator: RecordIdAllocator | None = None,
    captured_at: datetime | None = None,
    existing_evidence_ids: Set[str] | None = None,
) -> SourceRouteSeedingResult:
    """Deterministically seed uncrawled source-code routes into `TargetModel.endpoints`.

    Opt-in only (WHITEBOX/GRAYBOX with an authorized `source_repo_path`). Never mutates
    `request` in place, never duplicates endpoints already observed by Module 1, and tags
    every seeded endpoint with `DiscoverySource.SOURCE_CODE`.
    """
    authorized_path, refusal = validate_source_analysis_scope(
        request, require_existing_filesystem=True
    )
    if refusal is not None or not authorized_path:
        return SourceRouteSeedingResult(
            seeded_request=request,
            limitations=(refusal or "MISSING_AUTHORIZED_PATH",),
        )

    rules = request.target_model.scope_rules
    if rules is None or rules.testing_mode == TestingMode.BLACKBOX or not request.source_repo_path:
        return SourceRouteSeedingResult(
            seeded_request=request,
            limitations=("BLACKBOX_OR_MISSING_SOURCE_REPO",),
        )

    origin = _resolve_origin(request)
    if not origin:
        return SourceRouteSeedingResult(
            seeded_request=request,
            limitations=("SOURCE_ROUTE_SEEDING_NO_ORIGIN",),
        )

    repo_root = Path(authorized_path)
    snapshot = resolve_source_snapshot(repo_root)
    if snapshot.error:
        return SourceRouteSeedingResult(
            seeded_request=request,
            limitations=(f"Snapshot error: {snapshot.error}",),
        )

    extracted_routes, limitations, warnings = _scan_repository_routes(repo_root)

    existing_keys: set[tuple[str, tuple[str, ...], str]] = {
        (
            normalize_origin(ep.origin),
            _normalize_path_segments(ep.path),
            normalize_method(ep.method),
        )
        for ep in request.target_model.endpoints
    }
    existing_ep_ids: set[str] = {str(ep.endpoint_id) for ep in request.target_model.endpoints}

    all_known_evidence: set[str] = {str(evd.evidence_id) for evd in request.evidence_records}
    for ep in request.target_model.endpoints:
        all_known_evidence.update(str(r) for r in ep.evidence_refs)
    if existing_evidence_ids:
        all_known_evidence.update(str(x) for x in existing_evidence_ids)

    allocator = evidence_allocator or RecordIdAllocator(all_known_evidence)
    capture_time = captured_at or request.target_model.last_updated or datetime.now(UTC)

    # Deterministic order before deduplication
    sorted_routes = sorted(
        extracted_routes,
        key=lambda r: (r.path_template, r.methods, r.file_path, r.start_line, r.end_line),
    )

    seeded_endpoints: list[EndpointDefinition] = []
    evidence_records: list[EvidenceArtifactRecord] = []

    for r in sorted_routes:
        norm_path = _normalize_seeded_path(r.path_template)
        norm_segs = _normalize_path_segments(norm_path)
        methods = _resolve_route_methods(repo_root, r)
        extracted_params = _extract_handler_parameters(repo_root, r, norm_path)

        for method in methods:
            dedup_key = (origin, norm_segs, method)
            if dedup_key in existing_keys:
                continue

            ep_id = stable_hash(origin, norm_path, method)
            if str(ep_id) in existing_ep_ids:
                existing_keys.add(dedup_key)
                continue

            evd_id = Id(allocator.new("EVD"))
            art_ref = f"source-route-seed-{str(ep_id).lower()}"
            payload = {
                "schema": "websecuritycheck.source_route_seed.v1",
                "assessment_id": request.target_model.assessment_id,
                "endpoint_id": ep_id,
                "origin": origin,
                "method": method,
                "path": norm_path,
                "file_path": r.file_path,
                "start_line": r.start_line,
                "end_line": r.end_line,
                "discovery_source": DiscoverySource.SOURCE_CODE.value,
            }
            content_str = json.dumps(
                payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
            )
            content_bytes = content_str.encode("utf-8")
            sha256_hash = hashlib.sha256(content_bytes).hexdigest()

            evd_record = EvidenceArtifactRecord(
                evidence_id=evd_id,
                assessment_id=request.target_model.assessment_id,
                artifact_type=ArtifactType.SOURCE_ARTIFACT,
                artifact_ref=art_ref,
                sha256_hash=sha256_hash,
                size_bytes=len(content_bytes),
                media_type="application/json",
                captured_at=capture_time,
                source_tool_id=STATIC_ROUTE_PRODUCER_ID,
                provenance={
                    "extraction_method": r.extraction_method,
                    "extraction_method_digest": r.extraction_method_digest,
                    "source_repository_ref": rules.source_repository_ref,
                    "source_repo_path": str(repo_root),
                    "source_revision": snapshot.source_revision,
                    "source_tree_sha256": snapshot.tree_sha256,
                    "derivation_modality": "static_source_route_seeding",
                },
                metadata={
                    "endpoint_id": ep_id,
                    "file_path": r.file_path,
                    "start_line": r.start_line,
                    "end_line": r.end_line,
                },
            )

            observed_params = [
                ObservedParameter(
                    name=p_name,
                    location=p_loc,
                    required=True if p_loc == InputLocation.PATH else None,
                    evidence_refs=[evd_id],
                )
                for p_loc, p_name in extracted_params
            ]

            seeded_ep = EndpointDefinition(
                endpoint_id=ep_id,
                origin=origin,
                path=norm_path,
                method=method,
                observed_parameters=observed_params,
                discovery_sources=[DiscoverySource.SOURCE_CODE],
                evidence_refs=[evd_id],
            )

            existing_keys.add(dedup_key)
            existing_ep_ids.add(str(ep_id))
            seeded_endpoints.append(seeded_ep)
            evidence_records.append(evd_record)

    if not seeded_endpoints:
        return SourceRouteSeedingResult(
            seeded_request=request,
            seeded_endpoints=(),
            analysis_evidence_records=(),
            limitations=tuple(sorted(set(limitations))),
            warnings=tuple(sorted(set(warnings))),
        )

    updated_target_model = request.target_model.model_copy(
        update={
            "endpoints": [*request.target_model.endpoints, *seeded_endpoints],
            "revision": request.target_model.revision + 1,
        }
    )
    seeded_request = request.model_copy(
        update={
            "target_model": updated_target_model,
            "evidence_records": [*request.evidence_records, *evidence_records],
        }
    )

    return SourceRouteSeedingResult(
        seeded_request=seeded_request,
        seeded_endpoints=tuple(seeded_endpoints),
        analysis_evidence_records=tuple(evidence_records),
        limitations=tuple(sorted(set(limitations))),
        warnings=tuple(sorted(set(warnings))),
    )


__all__ = ["SourceRouteSeedingResult", "seed_source_routes"]
