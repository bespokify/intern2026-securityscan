"""TDD unit tests for M1 Auth/Session Bootstrap helper."""

from __future__ import annotations

import asyncio

import httpx
import pytest

from websecuritycheck.pipeline import bootstrap_recon_auth


def test_bootstrap_recon_auth_json_bearer_and_cookie_login() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/rest/user/login":
            return httpx.Response(
                200,
                json={"authentication": {"token": "jwt-token-abc123"}},
            )
        if request.url.path == "/login":
            return httpx.Response(
                302,
                headers={"Set-Cookie": "sessionid=sess_xyz; Path=/; HttpOnly"},
            )
        return httpx.Response(404)

    auth_jwt = asyncio.run(
        bootstrap_recon_auth(
            login_url="https://app.test/rest/user/login",
            authorized_scope=["https://app.test"],
            json_body={"email": "dev@app.test", "password": "secret"},
            token_json_path="authentication.token",
            transport=httpx.MockTransport(handler),
        )
    )
    assert auth_jwt.headers["Authorization"] == "Bearer jwt-token-abc123"

    auth_cookie = asyncio.run(
        bootstrap_recon_auth(
            login_url="https://app.test/login",
            authorized_scope=["https://app.test"],
            form_body={"username": "dev", "password": "secret"},
            transport=httpx.MockTransport(handler),
        )
    )
    assert auth_cookie.cookies["sessionid"] == "sess_xyz"


def test_bootstrap_recon_auth_blocks_out_of_scope_login_url() -> None:
    with pytest.raises(ValueError, match="outside authorized_scope"):
        asyncio.run(
            bootstrap_recon_auth(
                login_url="https://other.test/login",
                authorized_scope=["https://app.test"],
                json_body={"email": "a", "password": "b"},
            )
        )
