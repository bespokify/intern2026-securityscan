"""Deterministic 2-pass route-to-endpoint binder and evidence artifact packager."""

from __future__ import annotations

import hashlib
import json
import posixpath
import uuid
from collections.abc import Set
from datetime import UTC, datetime
from pathlib import Path

from websecuritycheck.domain import (
    ArtifactManifest,
    ArtifactType,
    EndpointDefinition,
    EvidenceArtifactRecord,
    Id,
    TestingMode,
)
from websecuritycheck.domain.analysis_models import EvidenceId, Module2AnalysisRequest
from websecuritycheck.recon.evidence import RecordIdAllocator

from ..opengrep_adapter import (
    resolve_source_snapshot,
    validate_source_analysis_scope,
)
from ..repo_fs import IGNORED_DIRS, iter_repo_files, read_repo_bytes_safe
from ..sinks import is_safe_sink_path, normalize_sink_file_path
from .js_ts_extractor import _extract_js_ts_module
from .models import (
    METHOD_PY_DJANGO_URL,
    STATIC_ROUTE_PRODUCER_ID,
    ExtractedRawRoute,
    FileRouteExtraction,
    RouteBindingArtifactRef,
    RouteBindingExtractionResult,
    _normalize_path_segments,
    apply_local_router_mounts,
    join_route_prefix,
)
from .python_extractor import _extract_python_module, infer_django_view_methods

_JS_EXTENSIONS = (".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx")
_MAX_MOUNT_DEPTH = 4


def _resolve_js_import(source_file: str, specifier: str, known_files: Set[str]) -> str | None:
    if not specifier.startswith("."):
        return None
    base_dir = posixpath.dirname(source_file)
    joined = posixpath.normpath(posixpath.join(base_dir, specifier))
    if joined.startswith(".."):
        return None
    if joined in known_files:
        return joined
    for ext in _JS_EXTENSIONS:
        if f"{joined}{ext}" in known_files:
            return f"{joined}{ext}"
    for ext in _JS_EXTENSIONS:
        idx = f"{joined}/index{ext}"
        if idx in known_files:
            return idx
    return None


def _resolve_python_import(source_file: str, specifier: str, known_files: Set[str]) -> str | None:
    if not specifier:
        return None
    candidates: list[str] = []
    if specifier.startswith("."):
        dots = len(specifier) - len(specifier.lstrip("."))
        rel_mod = specifier.lstrip(".")
        cur_dir = posixpath.dirname(source_file)
        for _ in range(dots - 1):
            cur_dir = posixpath.dirname(cur_dir)
        rel_path = rel_mod.replace(".", "/")
        joined = posixpath.normpath(posixpath.join(cur_dir, rel_path)) if rel_path else cur_dir
        if not joined.startswith(".."):
            candidates.extend([f"{joined}.py", f"{joined}/__init__.py"])
    else:
        rel_path = specifier.replace(".", "/")
        candidates.extend([f"{rel_path}.py", f"{rel_path}/__init__.py"])
        # Also allow src-rooted or nested package layouts matching suffix.
        suffix_py = f"/{rel_path}.py"
        suffix_init = f"/{rel_path}/__init__.py"
        for kf in sorted(known_files):
            if kf.endswith(suffix_py) or kf.endswith(suffix_init):
                candidates.append(kf)

    for cand in candidates:
        norm = cand.lstrip("./")
        if norm in known_files:
            return norm
    return None


def _resolve_target_file(
    source_file: str, specifier: str, language: str, known_files: Set[str]
) -> str | None:
    if language == "js":
        return _resolve_js_import(source_file, specifier, known_files)
    return _resolve_python_import(source_file, specifier, known_files)


def _resolve_cross_file_views_and_mounts(
    extractions: dict[str, FileRouteExtraction],
    file_contents: dict[str, str] | None = None,
) -> list[ExtractedRawRoute]:
    """Pass 2: resolve cross-file view spans and mounted router prefixes deterministically."""
    known_files = set(extractions.keys())
    fn_spans_by_file: dict[str, dict[str, tuple[int, int]]] = {
        fpath: {name: (sl, el) for name, sl, el in ext.function_spans}
        for fpath, ext in extractions.items()
    }

    # Pass 2A: Resolve cross-file controller/view spans (Django views.py & Express controllers).
    routes_by_file: dict[str, list[ExtractedRawRoute]] = {}
    for fpath, ext in extractions.items():
        lang = "python" if fpath.endswith(".py") else "js"
        resolved_list: list[ExtractedRawRoute] = []
        for r in ext.routes:
            if r.view_module_spec and r.view_symbol:
                target_file = _resolve_target_file(fpath, r.view_module_spec, lang, known_files)
                if target_file:
                    file_fns = fn_spans_by_file.get(target_file, {})
                    span = file_fns.get(r.view_symbol)
                    if span is None and len(file_fns) == 1:
                        span = next(iter(file_fns.values()))
                    if span is not None:
                        sl, el = span
                        inferred_methods = r.methods
                        if (
                            not inferred_methods
                            and r.extraction_method == METHOD_PY_DJANGO_URL
                            and file_contents
                            and target_file in file_contents
                        ):
                            lines = file_contents[target_file].splitlines()
                            view_snippet = "\n".join(lines[max(0, sl - 1) : el])
                            inferred_methods = infer_django_view_methods(view_snippet)
                        resolved_list.append(
                            ExtractedRawRoute(
                                path_template=r.path_template,
                                file_path=target_file,
                                start_line=sl,
                                end_line=el,
                                extraction_method=r.extraction_method,
                                extraction_method_digest=r.extraction_method_digest,
                                methods=inferred_methods,
                                router_var=r.router_var,
                            )
                        )
                        continue
            resolved_list.append(r)
        routes_by_file[fpath] = resolved_list

    # Pass 2B: Apply same-file target_var mounts first.
    for fpath, ext in extractions.items():
        routes_by_file[fpath] = apply_local_router_mounts(routes_by_file[fpath], ext.mounts)

    # Track distinct router variables per file to handle aliased single-router exports safely.
    file_router_vars: dict[str, set[str]] = {
        fpath: {r.router_var for r in r_list if r.router_var}
        for fpath, r_list in routes_by_file.items()
    }

    # Pass 2C: Build cross-file mount graph: parent_file -> list[(target_file, prefix, symbol)].
    # Incoming mounts per target_file determine full prefixes with cycle protection.
    incoming_mounts: dict[str, list[tuple[str, str, str | None]]] = {}
    for fpath, ext in extractions.items():
        for mount in ext.mounts:
            if not mount.import_specifier:
                continue
            target_file = _resolve_target_file(
                fpath, mount.import_specifier, mount.language, known_files
            )
            if target_file is not None and target_file != fpath:
                incoming_mounts.setdefault(target_file, []).append(
                    (fpath, mount.prefix, mount.imported_symbol)
                )

    def _mount_matches_router(
        target_file: str, router_var: str | None, imported_symbol: str | None
    ) -> bool:
        if imported_symbol is None or router_var is None or imported_symbol == router_var:
            return True
        known_vars = file_router_vars.get(target_file, set())
        # If the imported symbol matches a specific router var in a multi-router file, respect it;
        # otherwise fall back when the target module defines at most one router (aliased export).
        return imported_symbol not in known_vars and len(known_vars) <= 1

    def _collect_effective_prefixes(
        target_file: str, router_var: str | None, visited: frozenset[str], depth: int
    ) -> list[str]:
        if depth >= _MAX_MOUNT_DEPTH:
            return [""]
        parents = incoming_mounts.get(target_file, [])
        matching = [
            (parent_file, prefix)
            for parent_file, prefix, sym in parents
            if _mount_matches_router(target_file, router_var, sym)
        ]
        if not matching:
            return [""]
        prefixes: list[str] = []
        for parent_file, prefix in matching:
            if parent_file in visited:
                prefixes.append(prefix)
                continue
            ancestor_prefixes = _collect_effective_prefixes(
                parent_file, None, visited | {parent_file}, depth + 1
            )
            for anc in ancestor_prefixes:
                prefixes.append(join_route_prefix(anc, prefix) if anc else prefix)
        return prefixes

    # Emit final deduplicated routes.
    dedup: dict[tuple[str, tuple[str, ...], str, int, int], ExtractedRawRoute] = {}
    for fpath in sorted(routes_by_file):
        for r in routes_by_file[fpath]:
            effective_prefixes = _collect_effective_prefixes(
                fpath, r.router_var, frozenset({fpath}), 0
            )
            for prefix in effective_prefixes:
                final_path = (
                    join_route_prefix(prefix, r.path_template) if prefix else r.path_template
                )
                candidate = ExtractedRawRoute(
                    path_template=final_path,
                    file_path=r.file_path,
                    start_line=r.start_line,
                    end_line=r.end_line,
                    extraction_method=r.extraction_method,
                    extraction_method_digest=r.extraction_method_digest,
                    methods=r.methods,
                    router_var=r.router_var,
                )
                key = (
                    candidate.path_template,
                    candidate.methods,
                    candidate.file_path,
                    candidate.start_line,
                    candidate.end_line,
                )
                dedup.setdefault(key, candidate)

    return list(dedup.values())


def _scan_repository_routes(
    repo_root: Path,
) -> tuple[list[ExtractedRawRoute], list[str], list[str]]:
    """Run Pass 1 (AST per-file extraction) and Pass 2 (cross-file views & mounts)."""
    limitations: list[str] = []
    warnings: list[str] = []

    all_files = list(iter_repo_files(repo_root, skip_dirs=IGNORED_DIRS))

    extractions: dict[str, FileRouteExtraction] = {}
    py_file_contents: dict[str, str] = {}
    for file_path in all_files:
        rel_posix = normalize_sink_file_path(file_path.relative_to(repo_root).as_posix())
        if not is_safe_sink_path(rel_posix):
            continue

        suffix = file_path.suffix.lower()
        if suffix in {".js", ".mjs", ".cjs", ".jsx"}:
            c_bytes = read_repo_bytes_safe(repo_root, rel_posix, check_exposure=False)
            if c_bytes is None:
                warnings.append(f"FAILED_READ_SOURCE_FILE:{rel_posix}")
                continue
            ext = _extract_js_ts_module(file_path, rel_posix, c_bytes, is_ts=False)
            extractions[rel_posix] = ext
            limitations.extend(ext.limitations)
            warnings.extend(ext.warnings)

        elif suffix in {".ts", ".tsx"}:
            c_bytes = read_repo_bytes_safe(repo_root, rel_posix, check_exposure=False)
            if c_bytes is None:
                warnings.append(f"FAILED_READ_SOURCE_FILE:{rel_posix}")
                continue
            ext = _extract_js_ts_module(file_path, rel_posix, c_bytes, is_ts=True)
            extractions[rel_posix] = ext
            limitations.extend(ext.limitations)
            warnings.extend(ext.warnings)

        elif suffix == ".py":
            c_str_bytes = read_repo_bytes_safe(repo_root, rel_posix, check_exposure=False)
            if c_str_bytes is None:
                warnings.append(f"FAILED_READ_SOURCE_FILE:{rel_posix}")
                continue
            try:
                c_str = c_str_bytes.decode("utf-8")
            except UnicodeDecodeError as exc:
                warnings.append(f"FAILED_READ_SOURCE_FILE:{rel_posix}:{exc}")
                continue
            ext = _extract_python_module(file_path, rel_posix, c_str)
            extractions[rel_posix] = ext
            py_file_contents[rel_posix] = c_str
            limitations.extend(ext.limitations)
            warnings.extend(ext.warnings)

    extracted_routes = _resolve_cross_file_views_and_mounts(
        extractions, file_contents=py_file_contents
    )
    return extracted_routes, limitations, warnings


def extract_route_bindings(
    request: Module2AnalysisRequest,
    *,
    evidence_allocator: RecordIdAllocator | None = None,
    execution_ref: str | None = None,
    captured_at: datetime | None = None,
    existing_evidence_ids: Set[str] | None = None,
) -> RouteBindingExtractionResult:
    """Deterministically extract RouteBindingArtifactRef items from repository source code."""
    # Step 1: Validate scope and authorization
    authorized_path, refusal = validate_source_analysis_scope(
        request, require_existing_filesystem=True
    )
    if refusal is not None or not authorized_path:
        return RouteBindingExtractionResult(limitations=(refusal or "MISSING_AUTHORIZED_PATH",))

    rules = request.target_model.scope_rules
    if rules is None or rules.testing_mode == TestingMode.BLACKBOX or not request.source_repo_path:
        return RouteBindingExtractionResult(limitations=("BLACKBOX_OR_MISSING_SOURCE_REPO",))

    repo_root = Path(authorized_path)
    if not repo_root.exists() or not repo_root.is_dir():
        return RouteBindingExtractionResult(
            limitations=(f"Source repository path does not exist on disk: {repo_root}",)
        )

    # Step 2: Resolve snapshot identity
    snapshot = resolve_source_snapshot(repo_root)
    if snapshot.error:
        return RouteBindingExtractionResult(limitations=(f"Snapshot error: {snapshot.error}",))
    if not snapshot.source_revision:
        return RouteBindingExtractionResult(limitations=("MISSING_SOURCE_REVISION",))

    # Step 3 (Pass 1 & 2): Scan source files and resolve cross-file views/mounts.
    extracted_routes, limitations, warnings = _scan_repository_routes(repo_root)

    # Step 4: Deterministically match against TargetModel.endpoints
    known_endpoints = request.target_model.endpoints
    matched_bindings: list[tuple[EndpointDefinition, ExtractedRawRoute]] = []

    for ep in known_endpoints:
        ep_segments = _normalize_path_segments(ep.path)
        ep_method = ep.method.upper().strip()

        candidate_routes = []
        for r in extracted_routes:
            r_segments = _normalize_path_segments(r.path_template)
            if r_segments == ep_segments and (not r.methods or ep_method in r.methods):
                candidate_routes.append(r)

        if len(candidate_routes) == 1:
            matched_bindings.append((ep, candidate_routes[0]))
        elif len(candidate_routes) > 1:
            warnings.append(
                f"AMBIGUOUS_ROUTE_BINDING:{ep.endpoint_id} matches {len(candidate_routes)} handlers"
            )

    matched_bindings.sort(
        key=lambda pair: (pair[0].endpoint_id, pair[1].file_path, pair[1].start_line)
    )

    # Seed allocator
    all_known_evidence: set[str] = set()
    for evd in request.evidence_records:
        all_known_evidence.add(str(evd.evidence_id))
    for ep in request.target_model.endpoints:
        all_known_evidence.update(str(r) for r in ep.evidence_refs)
    if existing_evidence_ids:
        all_known_evidence.update(str(x) for x in existing_evidence_ids)

    allocator = evidence_allocator or RecordIdAllocator(all_known_evidence)
    capture_time = captured_at or request.target_model.last_updated or datetime.now(UTC)
    exec_ref = execution_ref or f"EXEC-{uuid.uuid4().int}"

    route_artifacts: list[RouteBindingArtifactRef] = []
    evidence_records: list[EvidenceArtifactRecord] = []
    manifests: list[ArtifactManifest] = []

    for ep, r in matched_bindings:
        evd_id = Id(allocator.new("EVD"))
        art_ref = f"route-binding-{ep.endpoint_id.lower()}"

        payload = {
            "schema": "websecuritycheck.route_binding_artifact.v1",
            "assessment_id": request.target_model.assessment_id,
            "endpoint_id": ep.endpoint_id,
            "method": ep.method.upper().strip(),
            "path": ep.path.strip(),
            "file_path": r.file_path,
            "start_line": r.start_line,
            "end_line": r.end_line,
        }
        content_str = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        content_bytes = content_str.encode("utf-8")
        sha256_hash = hashlib.sha256(content_bytes).hexdigest()
        size_bytes = len(content_bytes)

        manifest = ArtifactManifest(
            artifact_ref=art_ref,
            artifact_type=ArtifactType.SOURCE_ARTIFACT,
            content=content_str,
            sha256_hash=sha256_hash,
            size_bytes=size_bytes,
            media_type="application/json",
            metadata={
                "endpoint_id": ep.endpoint_id,
                "file_path": r.file_path,
                "start_line": r.start_line,
                "end_line": r.end_line,
            },
        )
        manifests.append(manifest)

        evd_record = EvidenceArtifactRecord(
            evidence_id=evd_id,
            assessment_id=request.target_model.assessment_id,
            artifact_type=ArtifactType.SOURCE_ARTIFACT,
            artifact_ref=art_ref,
            sha256_hash=sha256_hash,
            size_bytes=size_bytes,
            media_type="application/json",
            captured_at=capture_time,
            execution_ref=Id(exec_ref),
            source_tool_id=STATIC_ROUTE_PRODUCER_ID,
            provenance={
                "extraction_method": r.extraction_method,
                "extraction_method_digest": r.extraction_method_digest,
                "source_repository_ref": rules.source_repository_ref,
                "source_repo_path": str(repo_root),
                "source_revision": snapshot.source_revision,
                "source_tree_sha256": snapshot.tree_sha256,
                "worktree_dirty": snapshot.is_dirty,
                "execution_ref": exec_ref,
                "derivation_modality": "static_source_snapshot",
            },
            metadata={
                "endpoint_id": ep.endpoint_id,
                "file_path": r.file_path,
                "start_line": r.start_line,
                "end_line": r.end_line,
            },
        )
        evidence_records.append(evd_record)

        rb_ref = RouteBindingArtifactRef(
            evidence_ref=EvidenceId(str(evd_id)),
            manifest=manifest,
        )
        route_artifacts.append(rb_ref)

    return RouteBindingExtractionResult(
        route_binding_artifacts=tuple(route_artifacts),
        analysis_evidence_records=tuple(evidence_records),
        artifact_manifests=tuple(manifests),
        source_revision=snapshot.source_revision,
        source_tree_sha256=snapshot.tree_sha256,
        execution_ref=exec_ref,
        limitations=tuple(sorted(set(limitations))),
        warnings=tuple(sorted(set(warnings))),
    )


__all__ = ["extract_route_bindings"]
