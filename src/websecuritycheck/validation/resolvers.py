"""Request template and auth materialization resolvers for Module 3 adapters."""

from __future__ import annotations

import json
import os
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from websecuritycheck.domain.models import ArtifactManifest

_DEFAULT_TEMPLATES_DIR = Path(__file__).resolve().parents[3] / "config" / "nuclei_templates"


@dataclass(frozen=True)
class ResolvedAuthContext:
    """Resolved secret headers/cookies held strictly in adapter memory."""

    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class MaterializedRequest:
    """Reconstructed HTTP request template inputs ready for L6 execution."""

    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)
    body: str | None = None
    raw_request: str | None = None


@runtime_checkable
class RequestMaterializerProtocol(Protocol):
    """Resolves opaque artifact/auth references without exposing secrets to prompts."""

    def resolve_request(
        self,
        *,
        request_artifact_ref: str | None = None,
        headers_ref: str | None = None,
        body_ref: str | None = None,
        auth_ref: str | None = None,
    ) -> MaterializedRequest: ...

    def record_artifact(self, manifest_dict: dict[str, Any]) -> str: ...

    def get_artifact(self, artifact_ref: str) -> ArtifactManifest | None: ...


class InMemoryRequestMaterializer:
    """Thread-local / run-scoped in-memory resolver and artifact recorder."""

    def __init__(
        self,
        *,
        raw_requests: dict[str, str] | None = None,
        headers_map: dict[str, dict[str, str]] | None = None,
        bodies_map: dict[str, str] | None = None,
        auth_contexts: dict[str, ResolvedAuthContext] | None = None,
    ) -> None:
        self._raw_requests = dict(raw_requests or {})
        self._headers_map = {k: dict(v) for k, v in (headers_map or {}).items()}
        self._bodies_map = dict(bodies_map or {})
        self._auth_contexts = dict(auth_contexts or {})
        self._candidate_payloads: dict[str, str] = {}
        self._latest_payload_refs: dict[tuple[str, str], str] = {}
        self._template_allowlist: dict[str, tuple[Path, Path | None]] = {}
        self.artifacts: dict[str, ArtifactManifest] = {}

    def register_raw_request(self, artifact_ref: str, raw_http: str) -> None:
        self._raw_requests[artifact_ref] = raw_http

    def register_headers(self, headers_ref: str, headers: dict[str, str]) -> None:
        self._headers_map[headers_ref] = dict(headers)

    def register_body(self, body_ref: str, body: str) -> None:
        self._bodies_map[body_ref] = body

    def register_auth(self, auth_ref: str, context: ResolvedAuthContext) -> None:
        self._auth_contexts[auth_ref] = context

    def resolve_request(
        self,
        *,
        request_artifact_ref: str | None = None,
        headers_ref: str | None = None,
        body_ref: str | None = None,
        auth_ref: str | None = None,
    ) -> MaterializedRequest:
        headers: dict[str, str] = {}
        cookies: dict[str, str] = {}
        body: str | None = None
        raw_request: str | None = None

        if request_artifact_ref is not None:
            raw_request = self._raw_requests.get(request_artifact_ref)
            if raw_request is None and request_artifact_ref in self.artifacts:
                raw_request = _extract_raw_from_artifact(self.artifacts[request_artifact_ref])

        if headers_ref is not None and headers_ref in self._headers_map:
            headers.update(self._headers_map[headers_ref])

        if body_ref is not None and body_ref in self._bodies_map:
            body = self._bodies_map[body_ref]

        if auth_ref is not None:
            auth = self._auth_contexts.get(auth_ref)
            if auth is not None:
                headers.update(auth.headers)
                cookies.update(auth.cookies)

        return MaterializedRequest(
            headers=headers,
            cookies=cookies,
            body=body,
            raw_request=raw_request,
        )

    def record_artifact(self, manifest_dict: dict[str, Any]) -> str:
        manifest = ArtifactManifest.model_validate(manifest_dict)
        self.artifacts[manifest.artifact_ref] = manifest
        return manifest.artifact_ref

    def get_artifact(self, artifact_ref: str) -> ArtifactManifest | None:
        return self.artifacts.get(artifact_ref)

    def record_candidate_payload(
        self,
        payload_ref: str,
        payload: str,
        *,
        target_url: str | None = None,
        parameter_name: str | None = None,
    ) -> str:
        """Store an executable candidate payload under an opaque artifact ref."""

        self._candidate_payloads[payload_ref] = payload
        if target_url and parameter_name:
            self._latest_payload_refs[(target_url, parameter_name)] = payload_ref
        return payload_ref

    def resolve_candidate_payload(self, payload_ref: str | None) -> str | None:
        """Resolve an opaque candidate payload reference strictly in adapter memory."""

        if payload_ref is None:
            return None
        if payload_ref in self._candidate_payloads:
            return self._candidate_payloads[payload_ref]
        manifest = self.artifacts.get(payload_ref)
        if manifest is None or not manifest.content:
            return None
        if manifest.media_type == "application/json":
            try:
                parsed = json.loads(manifest.content)
            except json.JSONDecodeError:
                return None
            if isinstance(parsed, dict):
                for key in ("candidate_payload", "executable_poc", "payload"):
                    val = parsed.get(key)
                    if isinstance(val, str) and val:
                        return val
        return None

    def latest_candidate_payload_ref(self, target_url: str, parameter_name: str) -> str | None:
        """Return the most recently recorded candidate payload ref for a target/parameter."""

        return self._latest_payload_refs.get((target_url, parameter_name))

    def register_template_allowlist(
        self,
        template_ref: str,
        template_path: str | Path,
        *,
        allowlist_root: str | Path | None = None,
    ) -> None:
        """Register an opaque template_allowlist_ref to a local offline YAML template."""

        path = Path(template_path)
        root = Path(allowlist_root) if allowlist_root is not None else path.parent
        self._template_allowlist[template_ref] = (path, root)

    def resolve_template_allowlist(
        self,
        template_refs: Sequence[str],
    ) -> tuple[list[Path], Path | None]:
        """Resolve opaque template_allowlist_refs strictly against registered or allowlist.json."""

        paths: list[Path] = []
        chosen_root: Path | None = None
        disk_index, disk_root = _load_disk_template_allowlist()

        for ref in template_refs:
            if ref in self._template_allowlist:
                tpl_path, tpl_root = self._template_allowlist[ref]
                if chosen_root is None and tpl_root is not None:
                    chosen_root = tpl_root
                paths.append(tpl_path)
                continue
            if ref in disk_index and disk_root is not None:
                if chosen_root is None:
                    chosen_root = disk_root
                paths.append(disk_index[ref])
                continue
            return [], None

        return paths, chosen_root


def _load_disk_template_allowlist() -> tuple[dict[str, Path], Path | None]:
    raw_dir = os.getenv("WEBSEC_NUCLEI_TEMPLATES_DIR")
    root = Path(raw_dir).expanduser().resolve() if raw_dir else _DEFAULT_TEMPLATES_DIR.resolve()
    index_file = root / "allowlist.json"
    if not index_file.is_file():
        return {}, None
    try:
        payload = json.loads(index_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}, None
    entries = payload.get("templates") if isinstance(payload, dict) else None
    if not isinstance(entries, dict):
        return {}, None
    resolved: dict[str, Path] = {}
    for ref, meta in entries.items():
        if isinstance(meta, dict) and isinstance(meta.get("file"), str) and meta["file"].strip():
            resolved[str(ref)] = (root / meta["file"]).resolve()
    return resolved, root


def resolve_template_allowlist_from_materializer(
    materializer: Any,
    template_refs: Sequence[str],
) -> tuple[list[Path], Path | None]:
    """Resolve opaque template_allowlist_refs via materializer or default disk allowlist."""

    resolver = getattr(materializer, "resolve_template_allowlist", None)
    if callable(resolver):
        return resolver(template_refs)
    disk_index, disk_root = _load_disk_template_allowlist()
    paths: list[Path] = []
    for ref in template_refs:
        if ref not in disk_index:
            return [], None
        paths.append(disk_index[ref])
    return paths, disk_root


def resolve_candidate_payload_from_materializer(
    materializer: Any, payload_ref: str | None
) -> str | None:
    """Resolve candidate payload via materializer if supported, else return None."""

    if payload_ref is None:
        return None
    resolver = getattr(materializer, "resolve_candidate_payload", None)
    if callable(resolver):
        result = resolver(payload_ref)
        return result if isinstance(result, str) else None
    return None


def latest_candidate_payload_ref_from_materializer(
    materializer: Any, target_url: str, parameter_name: str
) -> str | None:
    """Look up latest opaque candidate payload ref if supported by materializer."""

    lookup = getattr(materializer, "latest_candidate_payload_ref", None)
    if callable(lookup):
        result = lookup(target_url, parameter_name)
        return result if isinstance(result, str) else None
    return None


def _extract_raw_from_artifact(manifest: ArtifactManifest) -> str | None:
    if not manifest.content:
        return None
    if manifest.media_type == "message/http":
        return manifest.content
    if manifest.media_type == "application/json":
        try:
            payload = json.loads(manifest.content)
        except json.JSONDecodeError:
            return None
        if isinstance(payload, dict) and isinstance(payload.get("raw_request"), str):
            return payload["raw_request"]
    return None
