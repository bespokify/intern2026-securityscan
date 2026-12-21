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
    from websecuritycheck.recon.auth_bootstrap import AuthBootstrapResult, AuthSessionManager

    called_bootstrap: list[str] = []

    async def fake_bootstrap(self: AuthSessionManager) -> AuthBootstrapResult:
        called_bootstrap.append(self._config.mode)
        return AuthBootstrapResult(
            headers={"Authorization": "Bearer delegated-tok"},
            healthy=True,
        )

    monkeypatch.setattr(AuthSessionManager, "bootstrap", fake_bootstrap)

    auth = asyncio.run(
        pipeline.bootstrap_recon_auth(
            login_url="https://app.test/login",
            authorized_scope=["https://app.test"],
            json_body={"email": "u@app.test", "password": "pw"},
            token_json_path="token",
        )
    )
    assert auth.headers["Authorization"] == "Bearer delegated-tok"
    assert called_bootstrap == ["json_api"]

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
