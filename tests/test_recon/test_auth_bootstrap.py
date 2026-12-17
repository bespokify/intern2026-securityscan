"""Unit tests for Stage 3 Task 3.3 — --auth-config bootstrap & session lifecycle."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx
import pytest

from websecuritycheck.__main__ import build_parser
from websecuritycheck.predeploy import run_predeploy_sdk_checklist
from websecuritycheck.recon.auth_bootstrap import (
    AuthBootstrapError,
    AuthSessionManager,
    load_auth_config,
)


def test_json_api_login_extracts_nested_jwt_and_verifies_health(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("JUICE_PASS", "admin123")
    cfg_path = tmp_path / "juice-auth.yaml"
    cfg_path.write_text(
        "mode: json_api\n"
        "login_url: /rest/user/login\n"
        "payload:\n"
        "  email: admin@juice-sh.op\n"
        "  password: ${JUICE_PASS}\n"
        "token_path: authentication.token\n"
        "verify_url: /rest/user/whoami\n",
        encoding="utf-8",
    )

    cfg = load_auth_config(cfg_path)
    assert cfg.mode == "json_api"
    assert cfg.payload["password"] == "admin123"

    login_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal login_calls
        if request.url.path == "/rest/user/login" and request.method == "POST":
            login_calls += 1
            body = json.loads(request.content.decode("utf-8"))
            assert body["password"] == "admin123"
            return httpx.Response(
                200,
                json={"authentication": {"token": f"jwt-token-{login_calls}"}},
            )
        if request.url.path == "/rest/user/whoami":
            if request.headers.get("authorization", "").startswith("Bearer jwt-token-"):
                return httpx.Response(200, json={"user": {"email": "admin@juice-sh.op"}})
            return httpx.Response(401)
        return httpx.Response(404)

    mgr = AuthSessionManager(
        cfg,
        target_url="http://127.0.0.1:3000",
        authorized_scope=["http://127.0.0.1:3000"],
        transport=httpx.MockTransport(handler),
    )
    res = asyncio.run(mgr.bootstrap())
    assert res.headers["Authorization"] == "Bearer jwt-token-1"
    assert res.healthy is True

    # Mid-scan 401/403 triggers at most 1 automatic re-login
    assert asyncio.run(mgr.handle_auth_failure()) is True
    assert mgr.current_headers["Authorization"] == "Bearer jwt-token-2"
    assert asyncio.run(mgr.handle_auth_failure()) is False
    assert login_calls == 2


def test_html_form_login_extracts_csrf_token_and_captures_session_cookie(tmp_path: Path) -> None:
    cfg_path = tmp_path / "pygoat-auth.yaml"
    cfg_path.write_text(
        "mode: html_form\n"
        "login_url: /login/\n"
        "form_fields:\n"
        "  username: testuser\n"
        "  password: secret\n"
        "verify_url: /app/products\n",
        encoding="utf-8",
    )
    cfg = load_auth_config(cfg_path)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/login/" and request.method == "GET":
            return httpx.Response(
                200,
                headers={"Set-Cookie": "csrftoken=tok_cookie_1; Path=/"},
                text=(
                    "<form method='post'>"
                    '<input type="hidden" value="csrf_val_99" name="csrfmiddlewaretoken">'
                    "</form>"
                ),
            )
        if request.url.path == "/login/" and request.method == "POST":
            body = request.content.decode("utf-8")
            assert "csrfmiddlewaretoken=csrf_val_99" in body
            assert "username=testuser" in body
            return httpx.Response(
                302,
                headers={
                    "Location": "/app/products",
                    "Set-Cookie": "sessionid=sess_abc123; Path=/; HttpOnly",
                },
            )
        if request.url.path == "/app/products":
            if "sessionid=sess_abc123" in request.headers.get("cookie", ""):
                return httpx.Response(200, text="Products")
            return httpx.Response(302, headers={"Location": "/login/"})
        return httpx.Response(404)

    mgr = AuthSessionManager(
        cfg,
        target_url="http://127.0.0.1:8000",
        authorized_scope=["http://127.0.0.1:8000"],
        transport=httpx.MockTransport(handler),
    )
    res = asyncio.run(mgr.bootstrap())
    assert "sessionid=sess_abc123" in res.headers["Cookie"]
    assert res.healthy is True


def test_storage_state_loads_only_matching_host_cookies(tmp_path: Path) -> None:
    state_file = tmp_path / "storage_state.json"
    state_file.write_text(
        json.dumps(
            {
                "cookies": [
                    {"name": "sid", "value": "spa_sess_1", "domain": "app.test", "path": "/"},
                    {"name": "other", "value": "leak", "domain": "other.test", "path": "/"},
                ],
                "origins": [],
            }
        ),
        encoding="utf-8",
    )
    cfg_path = tmp_path / "spa-auth.yaml"
    cfg_path.write_text(
        f"mode: storage_state\nstorage_state_path: {state_file.as_posix()}\n",
        encoding="utf-8",
    )
    cfg = load_auth_config(cfg_path)
    mgr = AuthSessionManager(
        cfg,
        target_url="https://app.test",
        authorized_scope=["https://app.test"],
    )
    res = asyncio.run(mgr.bootstrap())
    assert res.headers["Cookie"] == "sid=spa_sess_1"
    assert "leak" not in res.headers["Cookie"]
    assert res.storage_state_path == str(state_file)


def test_auth_bootstrap_enforces_scope_and_fails_cleanly_on_dead_session(tmp_path: Path) -> None:
    cfg_path = tmp_path / "bad-scope.yaml"
    cfg_path.write_text(
        "mode: json_api\n"
        "login_url: https://evil.other/login\n"
        "payload:\n"
        "  email: a@b.c\n"
        "  password: secret\n",
        encoding="utf-8",
    )
    cfg = load_auth_config(cfg_path)
    mgr = AuthSessionManager(
        cfg,
        target_url="https://app.test",
        authorized_scope=["https://app.test"],
    )
    with pytest.raises(AuthBootstrapError, match="outside authorized_scope"):
        asyncio.run(mgr.bootstrap())

    # Failing health check returns operational error in predeploy without crashing
    dead_cfg = tmp_path / "dead.yaml"
    dead_cfg.write_text(
        "mode: json_api\n"
        "login_url: /login\n"
        "payload:\n"
        "  email: a@b.c\n"
        "  password: wrong\n"
        "verify_url: /whoami\n",
        encoding="utf-8",
    )

    def fail_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"error": "invalid credentials"})

    report = asyncio.run(
        run_predeploy_sdk_checklist(
            "https://app.test",
            authorized_scope=["https://app.test"],
            auth_config_path=dead_cfg,
            transport=httpx.MockTransport(fail_handler),
        )
    )
    assert report.exit_code == 1
    assert any("Auth bootstrap failed" in err for err in report.operational_errors)


def test_cli_predeploy_parses_auth_config_flag() -> None:
    parser = build_parser()
    parsed = parser.parse_args(
        ["predeploy", "--target", "http://127.0.0.1:3000", "--auth-config", "auth.yaml"]
    )
    assert parsed.auth_config == "auth.yaml"


def test_critical_2_validation_error_never_leaks_expanded_env_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SUPER_SECRET_PW", "MyUltraSecretPassword9876")
    # Invalid config (missing login_url for json_api)
    bad_cfg = tmp_path / "missing-url.yaml"
    bad_cfg.write_text(
        "mode: json_api\n"
        "payload:\n"
        "  email: admin@app.test\n"
        "  password: ${SUPER_SECRET_PW}\n",
        encoding="utf-8",
    )
    with pytest.raises(AuthBootstrapError) as exc_info:
        load_auth_config(bad_cfg)
    assert "MyUltraSecretPassword9876" not in str(exc_info.value)


def test_important_4_storage_state_enforces_exact_origin_secure_and_expiry(
    tmp_path: Path,
) -> None:
    state_file = tmp_path / "state.json"
    state_file.write_text(
        json.dumps(
            {
                "cookies": [
                    {
                        "name": "ok_cookie",
                        "value": "valid",
                        "domain": "sub.app.test",
                        "path": "/",
                        "secure": False,
                        "expires": -1,
                    },
                    {
                        "name": "secure_only",
                        "value": "https_only",
                        "domain": "sub.app.test",
                        "path": "/",
                        "secure": True,
                        "expires": -1,
                    },
                    {
                        "name": "expired_cookie",
                        "value": "old",
                        "domain": "sub.app.test",
                        "path": "/",
                        "secure": False,
                        "expires": 1000,
                    },
                ],
                "origins": [
                    {
                        "origin": "https://app.test:8443",
                        "localStorage": [{"name": "token", "value": "wrong_origin_tok"}],
                    },
                    {
                        "origin": "http://sub.app.test:3000",
                        "localStorage": [{"name": "token", "value": "exact_origin_tok"}],
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    cfg_path = tmp_path / "spa.yaml"
    cfg_path.write_text(
        f"mode: storage_state\n"
        f"storage_state_path: {state_file.as_posix()}\n"
        f"local_storage_token_key: token\n",
        encoding="utf-8",
    )
    cfg = load_auth_config(cfg_path)
    mgr = AuthSessionManager(
        cfg,
        target_url="http://sub.app.test:3000",
        authorized_scope=["http://sub.app.test:3000"],
    )
    res = asyncio.run(mgr.bootstrap())
    assert res.headers["Cookie"] == "ok_cookie=valid"
    assert "https_only" not in res.headers["Cookie"]
    assert "old" not in res.headers["Cookie"]
    assert res.headers["Authorization"] == "Bearer exact_origin_tok"


def test_important_6_predeploy_canary_auto_relogins_once_on_auth_failure(tmp_path: Path) -> None:
    from websecuritycheck.triage.models import CanaryRunResult, CanaryStopReason

    cfg_path = tmp_path / "relogin.yaml"
    cfg_path.write_text(
        "mode: json_api\n"
        "login_url: /login\n"
        "payload:\n"
        "  email: a@b.c\n"
        "  password: pass\n",
        encoding="utf-8",
    )
    login_count = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal login_count
        if request.url.path == "/login" and request.method == "POST":
            login_count += 1
            return httpx.Response(200, json={"token": f"tok-{login_count}"})
        return httpx.Response(404)

    canary_calls: list[str] = []

    async def flaky_canary_runner(target_url, *, authorized_scope, auth_headers=None, **kwargs):  # type: ignore[no-untyped-def]
        auth = (auth_headers or {}).get("Authorization", "")
        canary_calls.append(auth)
        if len(canary_calls) == 1:
            return CanaryRunResult(stop_reason=CanaryStopReason.AUTH_FAILURE), {}
        return CanaryRunResult(stop_reason=CanaryStopReason.COMPLETED), {}

    report = asyncio.run(
        run_predeploy_sdk_checklist(
            "https://app.test",
            authorized_scope=["https://app.test"],
            auth_config_path=cfg_path,
            with_canary=True,
            canary_runner=flaky_canary_runner,
            transport=httpx.MockTransport(handler),
        )
    )
    assert login_count == 2
    assert canary_calls == ["Bearer tok-1", "Bearer tok-2"]
    assert report.operational_errors == []
    assert report.exit_code == 0
