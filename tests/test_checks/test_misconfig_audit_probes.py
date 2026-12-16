"""Unit tests for Plan 2 Contract C (Dynamic) — Safe misconfiguration probes."""

from __future__ import annotations

import asyncio

import httpx
import pytest

from websecuritycheck.checks.misconfig_audit import run_misconfig_probes


def test_misconfig_probes_detect_exposed_env_git_cors_credentials_and_graphql() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.env":
            return httpx.Response(
                200,
                headers={"Content-Type": "text/plain"},
                text="DB_PASSWORD=SuperSecretValue99\nAPP_ENV=staging\n",
            )
        if request.url.path == "/.git/HEAD":
            return httpx.Response(
                200,
                headers={"Content-Type": "text/plain"},
                text="ref: refs/heads/main\n",
            )
        if request.url.path == "/openapi.json":
            return httpx.Response(200, json={"openapi": "3.0.0", "paths": {}})
        if request.url.path == "/" and request.headers.get("origin"):
            return httpx.Response(
                200,
                headers={
                    "Access-Control-Allow-Origin": request.headers["origin"],
                    "Access-Control-Allow-Credentials": "true",
                },
                text="ok",
            )
        if request.url.path == "/graphql" and request.method == "POST":
            return httpx.Response(
                200,
                json={"data": {"__schema": {"queryType": {"name": "Query"}}}},
            )
        return httpx.Response(404)

    findings = asyncio.run(
        run_misconfig_probes(
            "https://app.test",
            authorized_scope=["https://app.test"],
            transport=httpx.MockTransport(handler),
        )
    )
    by_cat = {f.category: f for f in findings}
    assert "EXPOSED_ENV_FILE" in by_cat
    assert by_cat["EXPOSED_ENV_FILE"].is_deploy_blocker is True
    assert "SuperSecretValue99" not in by_cat["EXPOSED_ENV_FILE"].evidence_excerpt

    assert "EXPOSED_GIT_HEAD" in by_cat
    assert by_cat["EXPOSED_GIT_HEAD"].is_deploy_blocker is True

    assert "CORS_CREDENTIAL_REFLECTION" in by_cat
    assert by_cat["CORS_CREDENTIAL_REFLECTION"].is_deploy_blocker is True

    assert "GRAPHQL_INTROSPECTION_ENABLED" in by_cat
    assert "EXPOSED_API_DOCS" in by_cat


def test_misconfig_probes_suppress_spa_html_fallback_and_wildcard_cors_fp() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path in {"/.env", "/.git/HEAD", "/openapi.json", "/swagger-ui.html"}:
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html; charset=utf-8"},
                text="<!DOCTYPE html><html><body><div id='app'>SPA</div></body></html>",
            )
        if request.url.path == "/":
            return httpx.Response(
                200,
                headers={"Access-Control-Allow-Origin": "*"},
                text="ok",
            )
        return httpx.Response(404)

    findings = asyncio.run(
        run_misconfig_probes(
            "https://spa.test",
            authorized_scope=["https://spa.test"],
            transport=httpx.MockTransport(handler),
        )
    )
    assert findings == ()


def test_misconfig_probes_enforce_authorized_scope() -> None:
    with pytest.raises(ValueError, match="outside authorized_scope"):
        asyncio.run(
            run_misconfig_probes(
                "https://evil.other",
                authorized_scope=["https://app.test"],
            )
        )


def test_misconfig_probes_never_forward_auth_headers_to_unauth_graphql_probe() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/graphql" and request.headers.get("authorization"):
            return httpx.Response(
                200,
                json={"data": {"__schema": {"queryType": {"name": "Query"}}}},
            )
        return httpx.Response(401, json={"error": "unauthorized"})

    findings = asyncio.run(
        run_misconfig_probes(
            "https://app.test",
            authorized_scope=["https://app.test"],
            headers={"Authorization": "Bearer admin-token", "Cookie": "sid=secret"},
            transport=httpx.MockTransport(handler),
        )
    )
    assert findings == ()
