"""Characterization tests for Task 7 taxonomy, lazy import, delegation, TS cache, and retry."""

from __future__ import annotations

import asyncio
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from websecuritycheck.domain.analysis_models import VulnerabilityCategory


def test_predeploy_imports_without_strands_and_security_checker_loads_lazily() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    src_dir = repo_root / "src"
    code = (
        "import sys; "
        "sys.modules['strands'] = None; "
        "import websecuritycheck.results.predeploy as p; "
        "assert hasattr(p, 'PreDeployScanReport'); "
        "import websecuritycheck as w; "
        "assert 'SecurityChecker' in w.__all__; "
        "assert 'strands' not in {k for k, v in sys.modules.items() if v is not None}"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(repo_root),
        env={**os.environ, "PYTHONPATH": str(src_dir)},
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"

    from websecuritycheck import SecurityChecker

    assert SecurityChecker.__name__ == "SecurityChecker"


def test_taxonomy_resolves_every_vulnerability_category_and_unified_preserves_cwe() -> None:
    from websecuritycheck.results.predeploy import ConfirmedFinding
    from websecuritycheck.results.taxonomy import (
        CATEGORY_TAXONOMY,
        TaxonomyEntry,
        lookup_category_taxonomy,
    )
    from websecuritycheck.results.unified import map_confirmed_to_unified

    for cat in VulnerabilityCategory:
        entry = lookup_category_taxonomy(cat.value)
        assert isinstance(entry, TaxonomyEntry)
        assert entry.cwe_id.startswith("CWE-")
        assert entry.owasp_category
        assert entry.default_severity
        assert entry.remediation
        assert cat.value in CATEGORY_TAXONOMY

    assert lookup_category_taxonomy("SQLI").cwe_id == "CWE-89"
    assert lookup_category_taxonomy("CRLF_INJECTION").cwe_id == "CWE-93"
    assert lookup_category_taxonomy("LDAP_XPATH_ORM_INJECTION").cwe_id == "CWE-90"
    assert lookup_category_taxonomy("PATH_TRAVERSAL").cwe_id == "CWE-22"
    assert lookup_category_taxonomy("KNOWN_CVE").cwe_id == "CWE-1395"

    # Explicit valid CWE override (e.g. CWE-113 from predeploy_bridge) is preserved.
    cnf = ConfirmedFinding(
        finding_id="CNF-CRLF-113",
        category="CRLF_INJECTION",
        cwe="CWE-113",
        severity="MEDIUM",
        endpoint="GET /redirect",
        parameter="next",
        proof_summary="Injected header observed",
    )
    assert map_confirmed_to_unified(cnf).cwe_id == "CWE-113"


def test_pipeline_bootstrap_and_default_steps_delegate(monkeypatch: pytest.MonkeyPatch) -> None:
    from websecuritycheck import pipeline
    from websecuritycheck.recon.auth_bootstrap import AuthSessionManager

    called_exchange: list[dict[str, object]] = []

    async def fake_exchange(
        self: AuthSessionManager,
        *,
        login_url: str,
        json_body=None,
        form_body=None,
        token_json_path=None,
        token_header: str = "Authorization",
        token_prefix: str = "Bearer ",
        extra_headers=None,
    ) -> tuple[dict[str, str], dict[str, str]]:
        called_exchange.append(
            {
                "mode": self._config.mode,
                "login_url": login_url,
                "json_body": json_body,
                "form_body": form_body,
                "token_json_path": token_json_path,
                "token_header": token_header,
                "token_prefix": token_prefix,
                "extra_headers": extra_headers,
            }
        )
        return ({"Authorization": "Bearer delegated-tok"}, {"sid": "delegated-cookie"})

    monkeypatch.setattr(AuthSessionManager, "exchange_credentials", fake_exchange)

    auth = asyncio.run(
        pipeline.bootstrap_recon_auth(
            login_url="https://app.test/login",
            authorized_scope=["https://app.test"],
            json_body={"email": "u@app.test", "password": "pw"},
            token_json_path="token",
        )
    )
    assert auth.headers["Authorization"] == "Bearer delegated-tok"
    assert auth.cookies["sid"] == "delegated-cookie"
    assert len(called_exchange) == 1
    assert called_exchange[0]["mode"] == "json_api"
    assert called_exchange[0]["token_json_path"] == "token"

    calls: list[dict[str, object]] = []
    orig_multi = pipeline.build_multi_source_recon_steps

    def spy_multi(url: str, **kwargs):
        calls.append({"url": url, **kwargs})
        return orig_multi(url, **kwargs)

    monkeypatch.setattr(pipeline, "build_multi_source_recon_steps", spy_multi)
    crawl = pipeline.build_default_recon_steps("https://x.lab.local", specialized_tool="crawl_web")
    assert [s.tool_id for s in crawl] == ["probe_http", "crawl_web"]
    assert crawl[1].optional is False
    assert len(calls) == 1
    assert calls[0]["include_zap_crawl"] is True


def test_ts_parser_is_cached_and_helpers_work() -> None:
    from websecuritycheck.analysis.ast_taint.js_ts_ast_utils import (
        get_ts_parser,
        iter_ts_nodes,
        ts_string_literal,
    )

    js_parser_1 = get_ts_parser(False)
    js_parser_2 = get_ts_parser(False)
    ts_parser_1 = get_ts_parser(True)
    ts_parser_2 = get_ts_parser(True)

    assert js_parser_1 is js_parser_2
    assert ts_parser_1 is ts_parser_2
    assert js_parser_1 is not ts_parser_1

    src = b'const a = "hello"; const b = `world`; const c = `hi ${a}`;'
    tree = js_parser_1.parse(src)
    nodes = list(iter_ts_nodes(tree.root_node))
    literals = [ts_string_literal(n, src) for n in nodes if n.type in {"string", "template_string"}]
    assert literals == ["hello", "world", None]


def test_retry_guard_extracts_error_code_from_json_block() -> None:
    from websecuritycheck.policy.retry import RetryGuard

    guard = RetryGuard(max_attempts=3)
    event = SimpleNamespace(
        tool_use={"name": "probe_http", "toolUseId": "tu-1"},
        result={
            "status": "error",
            "content": [{"json": {"code": "E_TIMEOUT", "message": "request timed out"}}],
        },
        retry=False,
    )
    guard._after_tool(event)  # type: ignore[arg-type]
    assert event.retry is True
    assert guard.errors == []

    # Unretryable JSON error code records ErrorInfo with E_SCOPE
    event2 = SimpleNamespace(
        tool_use={"name": "probe_http", "toolUseId": "tu-2"},
        result={
            "status": "error",
            "content": [{"json": {"code": "E_SCOPE", "message": "out of scope"}}],
        },
        retry=False,
    )
    guard._after_tool(event2)  # type: ignore[arg-type]
    assert event2.retry is False
    assert len(guard.errors) == 1
    assert guard.errors[0].code == "E_SCOPE"


def test_bootstrap_recon_auth_json_with_token_preserves_cookies() -> None:
    import httpx

    from websecuritycheck.pipeline import bootstrap_recon_auth

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path == "/api/login":
            return httpx.Response(
                200,
                headers={"Set-Cookie": "sid=sess_dual_123; Path=/; HttpOnly"},
                json={"auth": {"token": "jwt-dual-456"}},
            )
        return httpx.Response(405)

    auth = asyncio.run(
        bootstrap_recon_auth(
            login_url="https://app.test/api/login",
            authorized_scope=["https://app.test"],
            json_body={"email": "u@app.test", "password": "pw"},
            token_json_path="auth.token",
            transport=httpx.MockTransport(handler),
        )
    )
    assert auth.headers["Authorization"] == "Bearer jwt-dual-456"
    assert auth.cookies["sid"] == "sess_dual_123"


def test_bootstrap_recon_auth_form_post_only_with_and_without_cookies() -> None:
    import httpx

    from websecuritycheck.pipeline import bootstrap_recon_auth

    def handler_with_cookie(request: httpx.Request) -> httpx.Response:
        if request.method != "POST":
            return httpx.Response(405)
        return httpx.Response(
            200,
            headers={"Set-Cookie": "sessionid=post_only_789; Path=/; HttpOnly"},
            text="ok",
        )

    def handler_without_cookie(request: httpx.Request) -> httpx.Response:
        if request.method != "POST":
            return httpx.Response(405)
        return httpx.Response(200, text="ok")

    auth_cookie = asyncio.run(
        bootstrap_recon_auth(
            login_url="https://app.test/post-login",
            authorized_scope=["https://app.test"],
            form_body={"username": "dev", "password": "secret"},
            transport=httpx.MockTransport(handler_with_cookie),
        )
    )
    assert auth_cookie.cookies["sessionid"] == "post_only_789"

    auth_empty = asyncio.run(
        bootstrap_recon_auth(
            login_url="https://app.test/post-login",
            authorized_scope=["https://app.test"],
            form_body={"username": "dev", "password": "secret"},
            transport=httpx.MockTransport(handler_without_cookie),
        )
    )
    assert auth_empty.headers == {}
    assert auth_empty.cookies == {}


@pytest.mark.parametrize("bad_path", ["a..b", ".token", "token."])
def test_bootstrap_recon_auth_rejects_malformed_dot_path(bad_path: str) -> None:
    import httpx

    from websecuritycheck.pipeline import bootstrap_recon_auth

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"a": {"b": "tok"}, "token": "tok"})

    with pytest.raises(ValueError, match="token_json_path"):
        asyncio.run(
            bootstrap_recon_auth(
                login_url="https://app.test/api/login",
                authorized_scope=["https://app.test"],
                json_body={"email": "u@app.test", "password": "pw"},
                token_json_path=bad_path,
                transport=httpx.MockTransport(handler),
            )
        )
