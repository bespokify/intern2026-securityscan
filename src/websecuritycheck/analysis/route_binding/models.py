"""Route binding models, producer registration constants, and path helpers."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Sequence
from dataclasses import dataclass, replace

from pydantic import BaseModel, ConfigDict, Field

from websecuritycheck.domain import ArtifactManifest, EvidenceArtifactRecord
from websecuritycheck.domain.analysis_models import EvidenceId, StrictModel


class RouteBindingArtifactRef(BaseModel):
    """Data-plane reference to a RouteHandlerBinding artifact and manifest."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    evidence_ref: EvidenceId
    manifest: ArtifactManifest


class TrustedRouteProducer(BaseModel):
    """Registered trusted producer capable of emitting verified RouteHandlerBinding artifacts."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    producer_id: str = Field(min_length=1)
    approved_methods: frozenset[str]
    approved_method_digests: frozenset[str]
    review_ref: str = Field(min_length=1)


STATIC_ROUTE_PRODUCER_ID = "static_route_extractor"

METHOD_CLOUDFLARE_WORKER = "cloudflare_worker_ast_v1"
METHOD_JS_ROUTER = "js_router_call_ast_v1"
METHOD_PY_DECORATOR = "python_decorator_ast_v1"
METHOD_PY_DJANGO_URL = "python_django_url_ast_v1"

METHOD_DIGEST_CLOUDFLARE_WORKER = hashlib.sha256(
    b"websecuritycheck.route_binding.cloudflare_worker_ast_v1"
).hexdigest()
METHOD_DIGEST_JS_ROUTER = hashlib.sha256(
    b"websecuritycheck.route_binding.js_router_call_ast_v1"
).hexdigest()
METHOD_DIGEST_PY_DECORATOR = hashlib.sha256(
    b"websecuritycheck.route_binding.python_decorator_ast_v1"
).hexdigest()
METHOD_DIGEST_PY_DJANGO_URL = hashlib.sha256(
    b"websecuritycheck.route_binding.python_django_url_ast_v1"
).hexdigest()

REVIEWED_STATIC_ROUTE_PRODUCER = TrustedRouteProducer(
    producer_id=STATIC_ROUTE_PRODUCER_ID,
    approved_methods=frozenset(
        {
            METHOD_CLOUDFLARE_WORKER,
            METHOD_JS_ROUTER,
            METHOD_PY_DECORATOR,
            METHOD_PY_DJANGO_URL,
        }
    ),
    approved_method_digests=frozenset(
        {
            METHOD_DIGEST_CLOUDFLARE_WORKER,
            METHOD_DIGEST_JS_ROUTER,
            METHOD_DIGEST_PY_DECORATOR,
            METHOD_DIGEST_PY_DJANGO_URL,
        }
    ),
    review_ref="SEC-REV-M2-T03B-001",
)

_PATH_PARAM_RE = re.compile(r"\{[^}]+\}|:[a-zA-Z0-9_-]+|<(?:[a-zA-Z0-9_-]+:)?[a-zA-Z0-9_-]+>")


def join_route_prefix(prefix: str, path: str) -> str:
    """Deterministically join a router mount prefix and a sub-route path."""
    p_clean = prefix.strip().strip("/")
    r_clean = path.strip().strip("/")
    if p_clean and r_clean:
        return f"/{p_clean}/{r_clean}"
    if p_clean:
        return f"/{p_clean}"
    if r_clean:
        return f"/{r_clean}"
    return "/"


@dataclass(frozen=True, slots=True)
class ExtractedRawRoute:
    """Raw route handler candidate extracted directly from an AST."""

    path_template: str
    file_path: str
    start_line: int
    end_line: int
    extraction_method: str
    extraction_method_digest: str
    methods: tuple[str, ...] = ()
    router_var: str | None = None
    view_module_spec: str | None = None
    view_symbol: str | None = None


@dataclass(frozen=True, slots=True)
class RouterMount:
    """Mount prefix binding either an in-file router var or an imported module."""

    prefix: str
    source_file: str
    target_var: str | None = None
    import_specifier: str | None = None
    imported_symbol: str | None = None
    language: str = "js"


@dataclass(frozen=True, slots=True)
class FileRouteExtraction:
    """Pass-1 extraction output for one source file."""

    routes: tuple[ExtractedRawRoute, ...] = ()
    mounts: tuple[RouterMount, ...] = ()
    function_spans: tuple[tuple[str, int, int], ...] = ()
    limitations: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()


class RouteBindingExtractionResult(StrictModel):
    """Deterministic output of Module 2 route binding extraction."""

    route_binding_artifacts: tuple[RouteBindingArtifactRef, ...] = ()
    analysis_evidence_records: tuple[EvidenceArtifactRecord, ...] = ()
    artifact_manifests: tuple[ArtifactManifest, ...] = ()
    source_revision: str | None = None
    source_tree_sha256: str | None = None
    execution_ref: str | None = None
    limitations: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()


def _normalize_path_segments(path_str: str) -> tuple[str, ...]:
    """Split path into normalized segments with dynamic parameters replaced by '{}'."""
    clean = path_str.strip().split("?")[0].strip("/")
    if not clean:
        return ("",)
    segments = []
    for part in clean.split("/"):
        if _PATH_PARAM_RE.fullmatch(part) or part == "{param}":
            segments.append("{}")
        else:
            segments.append(part)
    return tuple(segments)


def apply_local_router_mounts(
    routes: Sequence[ExtractedRawRoute],
    mounts: Sequence[RouterMount],
) -> list[ExtractedRawRoute]:
    """Apply same-file `target_var` router mount prefixes to matching routes."""
    local_mounts_by_var: dict[str, list[str]] = {}
    for mount in mounts:
        if mount.target_var and mount.prefix:
            local_mounts_by_var.setdefault(mount.target_var, []).append(mount.prefix)
    if not local_mounts_by_var:
        return list(routes)

    resolved: list[ExtractedRawRoute] = []
    for route in routes:
        if route.router_var and route.router_var in local_mounts_by_var:
            for prefix in local_mounts_by_var[route.router_var]:
                resolved.append(
                    replace(route, path_template=join_route_prefix(prefix, route.path_template))
                )
        else:
            resolved.append(route)
    return resolved


__all__ = [
    "METHOD_CLOUDFLARE_WORKER",
    "METHOD_DIGEST_CLOUDFLARE_WORKER",
    "METHOD_DIGEST_JS_ROUTER",
    "METHOD_DIGEST_PY_DECORATOR",
    "METHOD_DIGEST_PY_DJANGO_URL",
    "METHOD_JS_ROUTER",
    "METHOD_PY_DECORATOR",
    "METHOD_PY_DJANGO_URL",
    "REVIEWED_STATIC_ROUTE_PRODUCER",
    "STATIC_ROUTE_PRODUCER_ID",
    "ExtractedRawRoute",
    "FileRouteExtraction",
    "RouteBindingArtifactRef",
    "RouteBindingExtractionResult",
    "RouterMount",
    "TrustedRouteProducer",
    "_normalize_path_segments",
    "apply_local_router_mounts",
    "join_route_prefix",
]
