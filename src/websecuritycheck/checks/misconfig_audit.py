"""Safe, scope-guarded dynamic misconfiguration probes (Plan 2 Contract C + Stage 2)."""

from __future__ import annotations

import json
import re
import ssl
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx

from websecuritycheck.analysis.misconfig import MisconfigAuditRecord
from websecuritycheck.policy.redaction import (
    SENSITIVE_HEADER_NAMES,
    is_sensitive_key,
    redact_text,
    redact_url,
)
from websecuritycheck.policy.scope_guard import in_scope, normalize_scope

_ENV_LINE_RE = re.compile(r"^([A-Z_][A-Z0-9_]{2,})=\S+")
_DETACHED_HEAD_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_HTML_TAG_RE = re.compile(r"<\s*(?:!doctype|html|head|body)\b", re.IGNORECASE)
_UNTRUSTED_PROBE_ORIGIN = "https://untrusted-websec-check.invalid"
_MAX_PROBE_BODY_BYTES = 256 * 1024

_KNOWN_ENV_SECRET_KEYS: frozenset[str] = frozenset(
    {
        "DATABASE_URL",
        "SECRET_KEY",
        "API_KEY",
        "JWT_SECRET",
        "AWS_SECRET_ACCESS_KEY",
        "PRIVATE_KEY",
        "DB_PASSWORD",
    }
)

_ENV_PATHS: tuple[str, ...] = (
    "/.env",
    "/.env.local",
    "/.env.production",
    "/.env.backup",
)
_API_DOC_PATHS: tuple[str, ...] = (
    "/openapi.json",
    "/swagger-ui.html",
    "/docs",
    "/redoc",
    "/v3/api-docs",
    "/swagger/index.html",
)
_GRAPHQL_PATHS: tuple[str, ...] = (
    "/graphql",
    "/api/graphql",
    "/v1/graphql",
)
_API_DOC_HTML_SIGNATURES: tuple[str, ...] = (
    "swagger-ui",
    "swaggeruibundle",
    "redoc",
    "openapi.json",
    "swagger-initializer",
)


@dataclass(frozen=True)
class MisconfigProbeResult:
    """Structured outcome of dynamic misconfiguration probes."""

    findings: tuple[MisconfigAuditRecord, ...]
    errors: tuple[str, ...]
    probes_attempted: int
    probes_succeeded: int


@dataclass(frozen=True)
class _ProbeResponse:
    status_code: int
    headers: httpx.Headers
    text: str


def _build_probe_url(target_url: str, suffix: str) -> str:
    parts = urlsplit(target_url)
    netloc = parts.netloc.rsplit("@", 1)[-1]
    base_path = parts.path.rstrip("/")
    rel_suffix = suffix if suffix.startswith("/") else f"/{suffix}"
    probe_path = f"{base_path}{rel_suffix}"
    return urlunsplit((parts.scheme, netloc, probe_path, "", ""))


def _has_ssl_error_in_chain(exc: BaseException) -> bool:
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if isinstance(current, ssl.SSLError):
            return True
        current = current.__cause__ or current.__context__
    return False


def _format_probe_error(label: str, exc: BaseException) -> str:
    ssl_tag = " (SSLError)" if _has_ssl_error_in_chain(exc) else ""
    return redact_text(f"{label}: {type(exc).__name__}{ssl_tag}: {exc}", max_chars=240)


async def _bounded_probe_request(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    headers: Mapping[str, str] | None = None,
    json_body: Any = None,
    max_bytes: int = _MAX_PROBE_BODY_BYTES,
) -> _ProbeResponse:
    client.cookies.clear()
    req_kwargs: dict[str, Any] = {}
    if headers is not None:
        req_kwargs["headers"] = headers
    if json_body is not None:
        req_kwargs["json"] = json_body
    async with client.stream(method, url, **req_kwargs) as resp:
        chunks: list[bytes] = []
        total = 0
        async for chunk in resp.aiter_bytes():
            remaining = max_bytes - total
            if remaining <= 0:
                break
            if len(chunk) >= remaining:
                chunks.append(chunk[:remaining])
                total += remaining
                break
            chunks.append(chunk)
            total += len(chunk)
        raw = b"".join(chunks)
        try:
            text = raw.decode(resp.encoding or "utf-8", errors="replace")
        except LookupError:
            text = raw.decode("utf-8", errors="replace")
        return _ProbeResponse(
            status_code=resp.status_code,
            headers=resp.headers,
            text=text,
        )


def _is_html_response(resp: _ProbeResponse) -> bool:
    ctype = (resp.headers.get("content-type") or "").casefold()
    if "html" in ctype:
        return True
    return bool(_HTML_TAG_RE.search((resp.text or "")[:512]))


def _extract_env_keys(body: str) -> list[str]:
    """Return valid KEY=value keys after stripping blanks and '#' comment lines."""
    keys: list[str] = []
    for raw_line in body.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = _ENV_LINE_RE.match(line)
        if match:
            keys.append(match.group(1))
    return keys


def _redact_env_preview(keys: Sequence[str]) -> str:
    preview = ", ".join(keys[:10])
    return f"Exposed .env keys (values redacted): {preview}"


def _is_exposed_api_docs(doc_path: str, resp: _ProbeResponse) -> bool:
    body = resp.text or ""
    if doc_path in {"/openapi.json", "/v3/api-docs"}:
        if _is_html_response(resp):
            return False
        return ('"openapi"' in body or '"swagger"' in body) and '"paths"' in body
    lowered = body.casefold()
    return any(sig in lowered for sig in _API_DOC_HTML_SIGNATURES)


def _has_graphql_schema_data(payload: Any) -> bool:
    return (
        isinstance(payload, dict)
        and isinstance(payload.get("data"), dict)
        and isinstance(payload["data"].get("__schema"), dict)
    )


def _has_graphql_type_data(payload: Any) -> bool:
    if not isinstance(payload, dict) or not isinstance(payload.get("data"), dict):
        return False
    type_obj = payload["data"].get("__type")
    return isinstance(type_obj, dict) and bool(type_obj.get("fields"))


async def run_misconfig_probes_detailed(
    target_url: str,
    *,
    authorized_scope: Sequence[str],
    headers: Mapping[str, str] | None = None,
    timeout_seconds: float = 10.0,
    transport: httpx.AsyncBaseTransport | None = None,
) -> MisconfigProbeResult:
    """Run bounded, non-destructive dynamic misconfiguration checks with full error telemetry."""
    scope_entries = normalize_scope(list(authorized_scope))
    if not in_scope(target_url, scope_entries).allowed:
        raise ValueError(f"target_url {redact_url(target_url)!r} is outside authorized_scope")

    findings: list[MisconfigAuditRecord] = []
    errors: list[str] = []
    probes_attempted = 0
    probes_succeeded = 0
    seq = 0

    unauth_headers = {
        k: v
        for k, v in (headers or {}).items()
        if k.casefold().strip() not in SENSITIVE_HEADER_NAMES and not is_sensitive_key(k)
    }
    client_kwargs: dict[str, Any] = {
        "timeout": float(timeout_seconds),
        "follow_redirects": False,
        "headers": unauth_headers,
    }
    if transport is not None:
        client_kwargs["transport"] = transport

    async with httpx.AsyncClient(**client_kwargs) as client:
        # 1. Exposed /.env variants (stop early on first match)
        for env_path in _ENV_PATHS:
            probe_url = _build_probe_url(target_url, env_path)
            probes_attempted += 1
            try:
                env_resp = await _bounded_probe_request(client, "GET", probe_url)
                probes_succeeded += 1
                if env_resp.status_code != 200 or _is_html_response(env_resp):
                    continue
                keys = _extract_env_keys(env_resp.text or "")
                if len(keys) >= 2 or any(k in _KNOWN_ENV_SECRET_KEYS for k in keys):
                    seq += 1
                    findings.append(
                        MisconfigAuditRecord(
                            audit_id=f"MIS-DYN-{seq:03d}",
                            category="EXPOSED_ENV_FILE",
                            severity="CRITICAL",
                            source="DYNAMIC_PROBE",
                            title=f"Environment file {env_path} is publicly accessible",
                            detail="Public .env exposure leaks credentials and runtime secrets.",
                            target_or_file=redact_url(probe_url),
                            evidence_excerpt=_redact_env_preview(keys),
                            is_deploy_blocker=True,
                        )
                    )
                    break
            except (httpx.HTTPError, OSError) as exc:
                errors.append(_format_probe_error(env_path, exc))
                continue

        # 2. Exposed /.git/HEAD (symbolic ref or detached 40-hex commit SHA)
        git_url = _build_probe_url(target_url, "/.git/HEAD")
        probes_attempted += 1
        try:
            git_resp = await _bounded_probe_request(client, "GET", git_url)
            probes_succeeded += 1
            git_text = (git_resp.text or "").strip()
            if (
                git_resp.status_code == 200
                and not _is_html_response(git_resp)
                and (
                    git_text.startswith("ref: refs/")
                    or bool(_DETACHED_HEAD_RE.fullmatch(git_text))
                )
            ):
                seq += 1
                findings.append(
                    MisconfigAuditRecord(
                        audit_id=f"MIS-DYN-{seq:03d}",
                        category="EXPOSED_GIT_HEAD",
                        severity="HIGH",
                        source="DYNAMIC_PROBE",
                        title="Git metadata /.git/HEAD is publicly accessible",
                        detail="Public .git exposure allows full source code disclosure.",
                        target_or_file=redact_url(git_url),
                        evidence_excerpt=redact_text(git_text, max_chars=240),
                        is_deploy_blocker=True,
                    )
                )
        except (httpx.HTTPError, OSError) as exc:
            errors.append(_format_probe_error("/.git/HEAD", exc))

        # 3. Exposed OpenAPI / Swagger / ReDoc docs without auth (bounded, stop early)
        for doc_path in _API_DOC_PATHS:
            doc_url = _build_probe_url(target_url, doc_path)
            probes_attempted += 1
            try:
                doc_resp = await _bounded_probe_request(client, "GET", doc_url)
                probes_succeeded += 1
                if doc_resp.status_code != 200:
                    continue
                if _is_exposed_api_docs(doc_path, doc_resp):
                    seq += 1
                    findings.append(
                        MisconfigAuditRecord(
                            audit_id=f"MIS-DYN-{seq:03d}",
                            category="EXPOSED_API_DOCS",
                            severity="LOW",
                            source="DYNAMIC_PROBE",
                            title=f"API documentation exposed at {doc_path}",
                            detail="Verify whether public API docs are intended in production.",
                            target_or_file=redact_url(doc_url),
                            evidence_excerpt=redact_text(
                                (doc_resp.text or "")[:200], max_chars=200
                            ),
                            is_deploy_blocker=False,
                        )
                    )
                    break
            except (httpx.HTTPError, OSError) as exc:
                errors.append(_format_probe_error(doc_path, exc))
                continue

        # 4. CORS arbitrary Origin reflection WITH Access-Control-Allow-Credentials: true
        cors_url = _build_probe_url(target_url, "/")
        probes_attempted += 1
        try:
            cors_resp = await _bounded_probe_request(
                client,
                "GET",
                cors_url,
                headers={"Origin": _UNTRUSTED_PROBE_ORIGIN},
            )
            probes_succeeded += 1
            acao = (cors_resp.headers.get("access-control-allow-origin") or "").strip()
            acac = (cors_resp.headers.get("access-control-allow-credentials") or "").strip().lower()
            if acao == _UNTRUSTED_PROBE_ORIGIN and acac == "true":
                seq += 1
                findings.append(
                    MisconfigAuditRecord(
                        audit_id=f"MIS-DYN-{seq:03d}",
                        category="CORS_CREDENTIAL_REFLECTION",
                        severity="HIGH",
                        source="DYNAMIC_PROBE",
                        title="CORS reflects arbitrary Origin with Allow-Credentials: true",
                        detail=(
                            "Any malicious site can read authenticated cross-origin responses "
                            "using the victim's cookies/credentials."
                        ),
                        target_or_file=redact_url(cors_url),
                        evidence_excerpt=(
                            f"Origin: {_UNTRUSTED_PROBE_ORIGIN} -> "
                            f"ACAO: {acao}, ACAC: {acac}"
                        ),
                        is_deploy_blocker=True,
                    )
                )
        except (httpx.HTTPError, OSError) as exc:
            errors.append(_format_probe_error("/", exc))

        # 5. Unauthenticated GraphQL introspection (bounded variants + __type fallback)
        gql_headers = {"Content-Type": "application/json"}
        for gql_path in _GRAPHQL_PATHS:
            gql_url = _build_probe_url(target_url, gql_path)
            probes_attempted += 1
            try:
                gql_resp = await _bounded_probe_request(
                    client,
                    "POST",
                    gql_url,
                    headers=gql_headers,
                    json_body={"query": "{ __schema { queryType { name } } }"},
                )
                probes_succeeded += 1
                if gql_resp.status_code in {404, 405}:
                    continue

                gql_json: Any = None
                if gql_resp.status_code == 200:
                    try:
                        gql_json = json.loads(gql_resp.text)
                    except (ValueError, TypeError):
                        gql_json = None

                if _has_graphql_schema_data(gql_json):
                    seq += 1
                    findings.append(
                        MisconfigAuditRecord(
                            audit_id=f"MIS-DYN-{seq:03d}",
                            category="GRAPHQL_INTROSPECTION_ENABLED",
                            severity="MEDIUM",
                            source="DYNAMIC_PROBE",
                            title=f"GraphQL introspection enabled at {gql_path}",
                            detail="Exposes the full GraphQL schema to unauthenticated clients.",
                            target_or_file=redact_url(gql_url),
                            evidence_excerpt=redact_text(gql_resp.text[:200], max_chars=200),
                            is_deploy_blocker=False,
                        )
                    )
                    break

                # Fallback probe when __schema is blocked/rejected
                if gql_resp.status_code in {200, 400, 403}:
                    probes_attempted += 1
                    try:
                        fb_resp = await _bounded_probe_request(
                            client,
                            "POST",
                            gql_url,
                            headers=gql_headers,
                            json_body={"query": '{ __type(name: "Query") { fields { name } } }'},
                        )
                        probes_succeeded += 1
                    except (httpx.HTTPError, OSError) as exc:
                        errors.append(_format_probe_error(f"{gql_path} (__type)", exc))
                        continue
                    if fb_resp.status_code == 200:
                        try:
                            fb_json = json.loads(fb_resp.text)
                        except (ValueError, TypeError):
                            fb_json = None
                        if _has_graphql_type_data(fb_json):
                            seq += 1
                            findings.append(
                                MisconfigAuditRecord(
                                    audit_id=f"MIS-DYN-{seq:03d}",
                                    category="GRAPHQL_INTROSPECTION_ENABLED",
                                    severity="MEDIUM",
                                    source="DYNAMIC_PROBE",
                                    title=(
                                        f"GraphQL __type introspection enabled at {gql_path}"
                                    ),
                                    detail=(
                                        "Although __schema was blocked, __type(name: 'Query') "
                                        "still exposes GraphQL fields without authentication."
                                    ),
                                    target_or_file=redact_url(gql_url),
                                    evidence_excerpt=redact_text(
                                        fb_resp.text[:200], max_chars=200
                                    ),
                                    is_deploy_blocker=False,
                                )
                            )
                            break
            except (httpx.HTTPError, OSError) as exc:
                errors.append(_format_probe_error(gql_path, exc))
                continue

    return MisconfigProbeResult(
        findings=tuple(findings),
        errors=tuple(errors),
        probes_attempted=probes_attempted,
        probes_succeeded=probes_succeeded,
    )


async def run_misconfig_probes(
    target_url: str,
    *,
    authorized_scope: Sequence[str],
    headers: Mapping[str, str] | None = None,
    timeout_seconds: float = 10.0,
    transport: httpx.AsyncBaseTransport | None = None,
) -> tuple[MisconfigAuditRecord, ...]:
    """Run bounded, non-destructive dynamic misconfiguration checks inside authorized_scope."""
    result = await run_misconfig_probes_detailed(
        target_url,
        authorized_scope=authorized_scope,
        headers=headers,
        timeout_seconds=timeout_seconds,
        transport=transport,
    )
    return result.findings


__all__ = [
    "MisconfigProbeResult",
    "run_misconfig_probes",
    "run_misconfig_probes_detailed",
]
