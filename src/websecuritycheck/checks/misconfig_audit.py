"""Safe, scope-guarded dynamic misconfiguration probes (Plan 2 Contract C)."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

import httpx

from websecuritycheck.analysis.misconfig import MisconfigAuditRecord
from websecuritycheck.policy.redaction import redact_text, redact_url
from websecuritycheck.policy.scope_guard import in_scope, normalize_scope

_ENV_LINE_RE = re.compile(r"^\s*([A-Z][A-Z0-9_]{2,})\s*=\s*\S+", re.MULTILINE)
_HTML_TAG_RE = re.compile(r"<\s*(?:!doctype|html|head|body)\b", re.IGNORECASE)
_UNTRUSTED_PROBE_ORIGIN = "https://untrusted-websec-check.invalid"


def _is_html_response(resp: httpx.Response) -> bool:
    ctype = (resp.headers.get("content-type") or "").casefold()
    if "html" in ctype:
        return True
    return bool(_HTML_TAG_RE.search((resp.text or "")[:512]))


def _redact_env_preview(body: str) -> str:
    keys = [m.group(1) for m in _ENV_LINE_RE.finditer(body)]
    preview = ", ".join(keys[:10])
    return f"Exposed .env keys (values redacted): {preview}"


async def run_misconfig_probes(
    target_url: str,
    *,
    authorized_scope: Sequence[str],
    headers: Mapping[str, str] | None = None,
    timeout_seconds: float = 10.0,
    transport: httpx.AsyncBaseTransport | None = None,
) -> tuple[MisconfigAuditRecord, ...]:
    """Run bounded, non-destructive dynamic misconfiguration checks inside authorized_scope."""
    scope_entries = normalize_scope(list(authorized_scope))
    if not in_scope(target_url, scope_entries).allowed:
        raise ValueError(f"target_url {redact_url(target_url)!r} is outside authorized_scope")

    base = target_url.rstrip("/")
    findings: list[MisconfigAuditRecord] = []
    seq = 0

    unauth_headers = {
        k: v
        for k, v in (headers or {}).items()
        if k.casefold() not in {"authorization", "proxy-authorization", "cookie"}
    }
    client_kwargs: dict[str, Any] = {
        "timeout": float(timeout_seconds),
        "follow_redirects": False,
        "headers": unauth_headers,
    }
    if transport is not None:
        client_kwargs["transport"] = transport

    async with httpx.AsyncClient(**client_kwargs) as client:
        # 1. Exposed /.env (strictly rejects SPA HTML 200 fallbacks and redacts values)
        try:
            client.cookies.clear()
            env_resp = await client.get(f"{base}/.env")
            if (
                env_resp.status_code == 200
                and not _is_html_response(env_resp)
                and _ENV_LINE_RE.search(env_resp.text or "")
            ):
                seq += 1
                findings.append(
                    MisconfigAuditRecord(
                        audit_id=f"MIS-DYN-{seq:03d}",
                        category="EXPOSED_ENV_FILE",
                        severity="CRITICAL",
                        source="DYNAMIC_PROBE",
                        title="Environment file /.env is publicly accessible",
                        detail="Public /.env exposure leaks credentials and runtime secrets.",
                        target_or_file=redact_url(f"{base}/.env"),
                        evidence_excerpt=_redact_env_preview(env_resp.text or ""),
                        is_deploy_blocker=True,
                    )
                )
        except httpx.HTTPError:
            pass

        # 2. Exposed /.git/HEAD
        try:
            git_resp = await client.get(f"{base}/.git/HEAD")
            git_text = (git_resp.text or "").strip()
            if (
                git_resp.status_code == 200
                and not _is_html_response(git_resp)
                and git_text.startswith("ref: refs/")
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
                        target_or_file=redact_url(f"{base}/.git/HEAD"),
                        evidence_excerpt=redact_text(git_text, max_chars=240),
                        is_deploy_blocker=True,
                    )
                )
        except httpx.HTTPError:
            pass

        # 3. Exposed OpenAPI / Swagger docs without auth
        for doc_path in ("/openapi.json", "/swagger-ui.html"):
            try:
                doc_resp = await client.get(f"{base}{doc_path}")
                if doc_resp.status_code != 200:
                    continue
                body = doc_resp.text or ""
                is_openapi = (
                    doc_path.endswith(".json") and '"openapi"' in body and '"paths"' in body
                )
                is_swagger = doc_path.endswith(".html") and "swagger-ui" in body.casefold()
                if is_openapi or is_swagger:
                    seq += 1
                    findings.append(
                        MisconfigAuditRecord(
                            audit_id=f"MIS-DYN-{seq:03d}",
                            category="EXPOSED_API_DOCS",
                            severity="LOW",
                            source="DYNAMIC_PROBE",
                            title=f"API documentation exposed at {doc_path}",
                            detail="Verify whether public API docs are intended in production.",
                            target_or_file=redact_url(f"{base}{doc_path}"),
                            evidence_excerpt=redact_text(body[:200], max_chars=200),
                            is_deploy_blocker=False,
                        )
                    )
                    break
            except httpx.HTTPError:
                continue

        # 4. CORS arbitrary Origin reflection WITH Access-Control-Allow-Credentials: true
        try:
            cors_resp = await client.get(
                f"{base}/",
                headers={"Origin": _UNTRUSTED_PROBE_ORIGIN},
            )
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
                        target_or_file=redact_url(f"{base}/"),
                        evidence_excerpt=(
                            f"Origin: {_UNTRUSTED_PROBE_ORIGIN} -> "
                            f"ACAO: {acao}, ACAC: {acac}"
                        ),
                        is_deploy_blocker=True,
                    )
                )
        except httpx.HTTPError:
            pass

        # 5. Unauthenticated GraphQL introspection
        try:
            client.cookies.clear()
            gql_resp = await client.post(
                f"{base}/graphql",
                headers={"Content-Type": "application/json"},
                json={"query": "{ __schema { queryType { name } } }"},
            )
            if gql_resp.status_code == 200:
                try:
                    gql_json = gql_resp.json()
                except Exception:
                    gql_json = None
                if (
                    isinstance(gql_json, dict)
                    and isinstance(gql_json.get("data"), dict)
                    and "__schema" in gql_json["data"]
                ):
                    seq += 1
                    findings.append(
                        MisconfigAuditRecord(
                            audit_id=f"MIS-DYN-{seq:03d}",
                            category="GRAPHQL_INTROSPECTION_ENABLED",
                            severity="MEDIUM",
                            source="DYNAMIC_PROBE",
                            title="GraphQL introspection enabled without authentication",
                            detail="Exposes the full GraphQL schema to unauthenticated clients.",
                            target_or_file=redact_url(f"{base}/graphql"),
                            evidence_excerpt=redact_text(gql_resp.text[:200], max_chars=200),
                            is_deploy_blocker=False,
                        )
                    )
        except httpx.HTTPError:
            pass

    return tuple(findings)


__all__ = ["run_misconfig_probes"]
