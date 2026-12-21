"""Deterministic tests for the M1 -> M2 driver (no network, no Opengrep).

`run_module2` is exercised with a pre-captured Opengrep payload so the whole
Module 2 pipeline runs offline; `collect_m1` is exercised with fake recon
steps so the orchestration (folding, optional-skip, failure) is tested without
touching a target.
"""

from __future__ import annotations

import asyncio
from functools import wraps

import pytest
from test_analysis.fixtures import (
    make_opengrep_envelope,
    make_scope_rules,
    make_shop_analysis_request_with_scope,
    make_taint_opengrep_finding,
    make_test_trust_policy,
)

from websecuritycheck.analysis.correlation import Module2CorrelationEnvelope
from websecuritycheck.domain.analysis_models import Module2AnalysisRequest
from websecuritycheck.pipeline import (
    M1CollectionResult,
    ReconAuthConfig,
    ReconProfile,
    ReconStep,
    build_default_recon_steps,
    build_multi_source_recon_steps,
    collect_m1,
    collect_m1_with_diagnostics,
    run_module2,
    run_pipeline,
)


def async_test(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        return asyncio.run(function(*args, **kwargs))

    return wrapper


def _probe_envelope(url: str) -> dict:
    """A minimal Layer 6 HTTP probe envelope process_tool_result can canonicalize."""
    return {
        "summary": "probe ok",
        "data": {
            "url": url,
            "method": "GET",
            "status": 200,
            "response_content_type": "application/json",
        },
        "truncated": False,
    }


async def _probe(url: str) -> dict:
    return _probe_envelope(url)


async def _boom() -> dict:
    raise RuntimeError("boom")


# --------------------------------------------------------------------------- #
# run_module2
# --------------------------------------------------------------------------- #


@async_test
async def test_run_module2_seals_envelope_with_empty_hypotheses():
    request = make_shop_analysis_request_with_scope(source_repo_path="/repo/shop")
    payload = make_opengrep_envelope([make_taint_opengrep_finding()])

    envelope = await run_module2(
        request,
        trust_policy=make_test_trust_policy(),
        opengrep_payload=payload,
    )

    assert isinstance(envelope, Module2CorrelationEnvelope)
    # The AI agent's slot is handed over empty - it fills this in.
    assert envelope.output.hypotheses == []
    # Inputs were discovered from the shop endpoints' parameters.
    assert envelope.output.inputs, "expected inputs extracted from endpoint parameters"
    # The correlation half is present for the agent to read.
    assert envelope.correlation is not None
    # IDs round-trip: the request assessment is preserved for downstream validation.
    assert envelope.output.assessment_id == request.target_model.assessment_id


@async_test
async def test_run_module2_without_source_yields_no_sinks():
    request = make_shop_analysis_request_with_scope(source_repo_path="/repo/shop")

    envelope = await run_module2(request, trust_policy=make_test_trust_policy())

    assert isinstance(envelope, Module2CorrelationEnvelope)
    assert envelope.output.sink_candidates == []
    # Inputs are still mapped even with no static analysis.
    assert envelope.output.inputs


# --------------------------------------------------------------------------- #
# collect_m1
# --------------------------------------------------------------------------- #


@async_test
async def test_collect_m1_folds_steps_into_one_request():
    assessment = make_scope_rules(assessment_id="ASM-001")
    url = "https://shop.lab.local/api/users?id=1"
    steps = [ReconStep("probe_http", "HTTPProbeResult", url, lambda: _probe(url))]

    request = await collect_m1(assessment, steps, target_id="TGT-001")

    assert isinstance(request, Module2AnalysisRequest)
    assert request.target_model.target_id == "TGT-001"
    assert request.target_model.endpoints, "probe should have produced an endpoint"
    assert request.target_model.endpoints[0].path == "/api/users"


@async_test
async def test_collect_m1_skips_optional_failures_but_keeps_good_steps():
    assessment = make_scope_rules(assessment_id="ASM-001")
    good = "https://shop.lab.local/api/users?id=1"
    steps = [
        ReconStep("probe_http", "HTTPProbeResult", good, lambda: _probe(good)),
        ReconStep("parse_api_spec", "OPENAPI_SPEC", good + "/openapi.json", _boom, optional=True),
    ]

    request = await collect_m1(assessment, steps)

    # The optional failure was swallowed; the good step still shaped the model.
    assert request.target_model.endpoints


@async_test
async def test_collect_m1_propagates_required_step_failure():
    assessment = make_scope_rules(assessment_id="ASM-001")
    steps = [ReconStep("probe_http", "HTTPProbeResult", "https://x.lab.local", _boom)]

    with pytest.raises(RuntimeError, match="boom"):
        await collect_m1(assessment, steps)


@async_test
async def test_collect_m1_raises_when_no_step_produced_a_model():
    assessment = make_scope_rules(assessment_id="ASM-001")

    with pytest.raises(RuntimeError, match="no recon step"):
        await collect_m1(assessment, [])


# --------------------------------------------------------------------------- #
# run_pipeline + default steps
# --------------------------------------------------------------------------- #


@async_test
async def test_run_pipeline_collects_then_analyzes():
    assessment = make_scope_rules(assessment_id="ASM-001")
    url = "https://shop.lab.local/api/users?id=1"
    steps = [ReconStep("probe_http", "HTTPProbeResult", url, lambda: _probe(url))]

    envelope = await run_pipeline(assessment, steps, trust_policy=make_test_trust_policy())

    assert isinstance(envelope, Module2CorrelationEnvelope)
    assert envelope.output.hypotheses == []


def test_build_default_recon_steps_shapes():
    crawl = build_default_recon_steps("https://x.lab.local", specialized_tool="crawl_web")
    assert [s.tool_id for s in crawl] == ["probe_http", "crawl_web"]

    api = build_default_recon_steps("https://x.lab.local", specialized_tool="parse_api_spec")
    assert api[0].tool_id == "probe_http"
    assert all(s.optional for s in api[1:])
    assert all(s.tool_id == "parse_api_spec" for s in api[1:])

    with pytest.raises(ValueError, match="unknown specialized tool"):
        build_default_recon_steps("https://x.lab.local", specialized_tool="nope")


# --------------------------------------------------------------------------- #
# Phase 1: Multi-source recon profiles, diagnostics, and auth config
# --------------------------------------------------------------------------- #


def test_recon_auth_config_merges_headers_and_cookies_and_rejects_injection():
    auth = ReconAuthConfig(
        headers={"Authorization": "Bearer tok123", "Cookie": "a=1"},
        cookies={"session": "xyz"},
    )
    merged = auth.to_http_headers()
    assert merged["Authorization"] == "Bearer tok123"
    assert merged["Cookie"] == "a=1; session=xyz"

    with pytest.raises(ValueError, match="invalid auth header value"):
        ReconAuthConfig(headers={"X-Test": "ok\r\nInjected: 1"})
    with pytest.raises(ValueError, match="invalid auth header name"):
        ReconAuthConfig(headers={"Bad Name": "1"})
    with pytest.raises(ValueError, match="invalid auth cookie value"):
        ReconAuthConfig(cookies={"sid": "1; admin=true"})


def test_build_multi_source_recon_steps_profiles():
    standard = build_multi_source_recon_steps(
        "https://x.lab.local",
        profile=ReconProfile.STANDARD,
        auth=ReconAuthConfig(headers={"Authorization": "Bearer abc"}),
    )
    tool_ids = [s.tool_id for s in standard]
    assert tool_ids[0] == "probe_http"
    assert standard[0].optional is False
    assert "fingerprint_web" in tool_ids
    assert "parse_api_spec" in tool_ids
    assert "explore_browser" in tool_ids
    assert "crawl_web" not in tool_ids

    spa = build_multi_source_recon_steps("https://x.lab.local", profile=ReconProfile.SPA)
    assert [s.tool_id for s in spa] == ["probe_http", "fingerprint_web", "explore_browser"]
    assert spa[-1].optional is False

    api = build_multi_source_recon_steps("https://x.lab.local", profile=ReconProfile.API)
    assert api[0].tool_id == "probe_http"
    assert api[1].tool_id == "fingerprint_web"
    assert all(s.tool_id == "parse_api_spec" for s in api[2:])

    full = build_multi_source_recon_steps("https://x.lab.local", profile=ReconProfile.FULL)
    assert "crawl_web" in [s.tool_id for s in full]


@async_test
async def test_collect_m1_with_diagnostics_merges_whatweb_technologies_and_records_skips():
    assessment = make_scope_rules(assessment_id="ASM-001")
    url = "https://shop.lab.local/api/users?id=1"

    async def _whatweb() -> dict:
        return {
            "summary": "WhatWeb identified 1 technology",
            "data": {
                "target": url,
                "technologies": [
                    {
                        "name": "Express",
                        "versions": ["4.18.2"],
                        "categories": ["Web frameworks"],
                        "certainty": 100,
                        "confidence": "HIGH",
                        "attributes": [],
                    }
                ],
            },
            "truncated": False,
        }

    steps = [
        ReconStep("probe_http", "HTTPProbeResult", url, lambda: _probe(url)),
        ReconStep("fingerprint_web", "WHATWEB_FINGERPRINT", url, _whatweb, optional=True),
        ReconStep("parse_api_spec", "OPENAPI_SPEC", url + "/openapi.json", _boom, optional=True),
    ]

    result = await collect_m1_with_diagnostics(assessment, steps)
    assert isinstance(result, M1CollectionResult)
    assert any(t.name == "Express" for t in result.request.target_model.technologies)
    assert [d.status for d in result.step_diagnostics] == [
        "completed",
        "completed",
        "skipped_optional",
    ]
    assert any("SKIPPED_OPTIONAL_RECON:parse_api_spec" in w for w in result.warnings)


@async_test
async def test_layer6_openapi_and_browser_reject_crlf_headers():
    from mcp_servers.websec_tools.errors import ToolError
    from mcp_servers.websec_tools.recon import browser, openapi

    with pytest.raises(ToolError) as exc_oa:
        await openapi.parse_api_spec(
            "https://shop.lab.local/openapi.json",
            headers={"Authorization": "Bearer x\r\nX-Evil: 1"},
        )
    assert exc_oa.value.code == "E_INVALID_ARGUMENT"

    with pytest.raises(ToolError) as exc_br:
        await browser.explore_browser(
            "https://shop.lab.local",
            extra_headers={"Authorization": "Bearer x\nInjected: 1"},
        )
    assert exc_br.value.code == "E_INVALID_ARGUMENT"


def _init_git_repo(repo_dir) -> str:
    import subprocess

    subprocess.run(["git", "init", "-q"], cwd=repo_dir, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo_dir, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo_dir, check=True)
    subprocess.run(["git", "add", "."], cwd=repo_dir, check=True)
    subprocess.run(["git", "commit", "-m", "init", "-q"], cwd=repo_dir, check=True)
    rev = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo_dir, check=True, capture_output=True, text=True
    )
    return rev.stdout.strip()


@async_test
async def test_run_module2_include_source_routes_false_vs_true():
    import tempfile
    from pathlib import Path

    from test_analysis.fixtures import make_endpoint, make_evidence_record

    from websecuritycheck.analysis import REVIEWED_STATIC_ROUTE_PRODUCER
    from websecuritycheck.domain.analysis_models import (
        ConfidenceLevel,
        validate_module2_handoff,
    )
    from websecuritycheck.domain.enums import DiscoverySource, InputLocation, TestingMode
    from websecuritycheck.domain.models import Id, ObservedParameter, TargetModel

    with tempfile.TemporaryDirectory(prefix="m2_pipe_srs_") as td:
        repo = Path(td).resolve()
        (repo / "app.js").write_text(
            """const express = require("express");
const app = express();
app.get("/crawled", (req, res) => {
  const q = req.query.q;
  db.query("SELECT * FROM a WHERE x = '" + q + "'");
});
app.get("/hidden-admin", (req, res) => {
  const q = req.query.q;
  db.query("SELECT * FROM b WHERE x = '" + q + "'");
});
""",
            encoding="utf-8",
        )
        rev = _init_git_repo(repo)
        ruleset_sha = "d" * 64
        rule_id = "websec.js.a05.sqli"

        evd = make_evidence_record("EVD-001")
        ep_crawled = make_endpoint(
            origin="https://shop.lab.local",
            path="/crawled",
            method="GET",
            discovery_sources=[DiscoverySource.HTTP_OBSERVATION],
            observed_parameters=[
                ObservedParameter(
                    name="q", location=InputLocation.QUERY, evidence_refs=[Id("EVD-001")]
                )
            ],
            evidence_refs=["EVD-001"],
        )
        req = Module2AnalysisRequest(
            target_model=TargetModel(
                target_id="TGT-001",
                assessment_id="ASM-001",
                last_updated=evd.captured_at,
                scope_rules=make_scope_rules(
                    testing_mode=TestingMode.WHITEBOX,
                    source_repository_ref=str(repo),
                ),
                endpoints=[ep_crawled],
            ),
            evidence_records=[evd],
            source_repo_path=str(repo),
        )

        findings = [
            make_taint_opengrep_finding(
                rule_id=rule_id,
                file="app.js",
                start_line=5,
                source_file="app.js",
                source_line=4,
                source_snippet="req.query.q",
                sink_snippet='db.query("SELECT * FROM a")',
            ),
            make_taint_opengrep_finding(
                rule_id=rule_id,
                file="app.js",
                start_line=9,
                source_file="app.js",
                source_line=8,
                source_snippet="req.query.q",
                sink_snippet='db.query("SELECT * FROM b")',
            ),
        ]
        payload = make_opengrep_envelope(findings, path=str(repo))
        payload["data"].update(
            {
                "ruleset_sha256": ruleset_sha,
                "source_revision": rev,
                "source_repository_ref": str(repo),
                "execution_ref": "EXEC-001",
            }
        )
        policy = make_test_trust_policy(
            rule_ids=[rule_id], ruleset_sha256=ruleset_sha
        ).model_copy(update={"trusted_route_producers": (REVIEWED_STATIC_ROUTE_PRODUCER,)})

        # Default include_source_routes=False: only /crawled correlates
        env_off = await run_module2(req, trust_policy=policy, opengrep_payload=payload)
        assert len(env_off.correlation.records) == 1
        assert env_off.correlation.records[0].endpoint_id == ep_crawled.endpoint_id

        # Opt-in include_source_routes=True: both /crawled and /hidden-admin correlate
        env_on = await run_module2(
            req,
            trust_policy=policy,
            opengrep_payload=payload,
            include_source_routes=True,
        )
        assert len(env_on.correlation.records) == 2
        by_ep = {rec.endpoint_id: rec for rec in env_on.correlation.records}
        crawled_rec = by_ep[ep_crawled.endpoint_id]
        hidden_rec = next(r for eid, r in by_ep.items() if eid != ep_crawled.endpoint_id)

        assert "SOURCE_CODE_SEEDED_CAP" not in crawled_rec.confidence_caps_applied
        assert hidden_rec.confidence in {ConfidenceLevel.LOW, ConfidenceLevel.MEDIUM}
        assert "SOURCE_CODE_SEEDED_CAP" in hidden_rec.confidence_caps_applied
        assert "SOURCE_CODE_SEEDED_CAP" in hidden_rec.rationale

        # Idempotent double-seeding across collect_m1_with_diagnostics + run_module2
        steps = [
            ReconStep(
                "probe_http",
                "HTTPProbeResult",
                "https://shop.lab.local/crawled?q=1",
                lambda: _probe("https://shop.lab.local/crawled?q=1"),
            )
        ]
        collected = await collect_m1_with_diagnostics(
            make_scope_rules(
                assessment_id="ASM-001",
                testing_mode=TestingMode.WHITEBOX,
                source_repository_ref=str(repo),
            ),
            steps,
            source_repo_path=str(repo),
            include_source_routes=True,
        )
        seeded_paths = {ep.path for ep in collected.request.target_model.endpoints}
        assert "/hidden-admin" in seeded_paths
        ep_count_before = len(collected.request.target_model.endpoints)
        env_double = await run_module2(
            collected.request,
            trust_policy=policy,
            opengrep_payload=payload,
            include_source_routes=True,
        )
        validate_module2_handoff(env_double.output, collected.request)
        assert len(collected.request.target_model.endpoints) == ep_count_before
        assert len(env_double.correlation.records) == 2


def test_build_multi_source_recon_steps_optional_js_bundle_and_graphql() -> None:
    steps = build_multi_source_recon_steps(
        "https://x.lab.local",
        profile=ReconProfile.SPA,
        include_js_bundles=True,
        include_graphql=True,
    )
    by_id = {s.tool_id: s for s in steps}
    assert "extract_js_bundle_surface" in by_id
    assert by_id["extract_js_bundle_surface"].optional is True
    assert by_id["extract_js_bundle_surface"].result_type == "JS_BUNDLE_SURFACE"
    assert "introspect_graphql" in by_id
    assert by_id["introspect_graphql"].optional is True
    assert by_id["introspect_graphql"].result_type == "GRAPHQL_INTROSPECTION"
    assert by_id["introspect_graphql"].target == "https://x.lab.local/graphql"


@async_test
async def test_run_module2_dependency_manifests_and_cached_osv_cve_correlation():
    import tempfile
    from pathlib import Path

    from test_analysis.fixtures import make_endpoint, make_evidence_record

    from websecuritycheck.analysis import CachedOSVCVEProvider, CorrelationKind
    from websecuritycheck.domain.enums import DiscoverySource, TestingMode
    from websecuritycheck.domain.models import TargetModel

    with tempfile.TemporaryDirectory(prefix="m2_pipe_cve_") as td:
        repo = Path(td).resolve()
        (repo / "requirements.txt").write_text("Django==3.2.12\n", encoding="utf-8")
        (repo / "package.json").write_text(
            '{"dependencies": {"vm2": "3.9.17"}}', encoding="utf-8"
        )
        _init_git_repo(repo)

        evd = make_evidence_record("EVD-001")
        ep = make_endpoint(
            origin="https://shop.lab.local",
            path="/health",
            method="GET",
            discovery_sources=[DiscoverySource.HTTP_OBSERVATION],
            evidence_refs=["EVD-001"],
        )
        req = Module2AnalysisRequest(
            target_model=TargetModel(
                target_id="TGT-001",
                assessment_id="ASM-001",
                last_updated=evd.captured_at,
                scope_rules=make_scope_rules(
                    testing_mode=TestingMode.WHITEBOX,
                    source_repository_ref=str(repo),
                ),
                endpoints=[ep],
            ),
            evidence_records=[evd],
            source_repo_path=str(repo),
        )
        policy = make_test_trust_policy()

        # Default (include_dependency_manifests=False): no manifest CVE candidates
        env_default = await run_module2(req, trust_policy=policy)
        assert env_default.output.cve_candidates == []

        # Opt-in manifest seeding + CachedOSVCVEProvider: detects A05 CVEs and seals cleanly
        env_cve = await run_module2(
            req,
            trust_policy=policy,
            cve_provider=CachedOSVCVEProvider(),
            include_dependency_manifests=True,
        )
        assert len(env_cve.output.cve_candidates) >= 1
        assert any(
            rec.kind == CorrelationKind.CVE_TECHNOLOGY for rec in env_cve.correlation.records
        )


def test_bootstrap_recon_auth_json_cookie_and_scope_guard() -> None:
    import httpx

    from websecuritycheck.pipeline import bootstrap_recon_auth

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/rest/user/login":
            return httpx.Response(200, json={"authentication": {"token": "jwt-token-abc123"}})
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

    with pytest.raises(ValueError, match="outside authorized_scope"):
        asyncio.run(
            bootstrap_recon_auth(
                login_url="https://other.test/login",
                authorized_scope=["https://app.test"],
                json_body={"email": "a", "password": "b"},
            )
        )


def test_run_module2_include_bounded_manifest_ranges_zero_fp(tmp_path) -> None:
    from datetime import UTC, datetime

    from websecuritycheck.analysis import (
        CachedOSVCVEProvider,
        build_reviewed_a05_trust_policy,
    )
    from websecuritycheck.domain import TestingMode
    from websecuritycheck.domain.analysis_models import Module2AnalysisRequest
    from websecuritycheck.domain.models import TargetModel

    (tmp_path / "package.json").write_text(
        '{"dependencies": {"ejs": "^2.5.7", "express": "^4.16.2"}}',
        encoding="utf-8",
    )
    req = Module2AnalysisRequest(
        target_model=TargetModel(
            target_id="TGT-001",
            assessment_id="ASM-001",
            last_updated=datetime.now(UTC),
            scope_rules=make_scope_rules(
                testing_mode=TestingMode.WHITEBOX,
                source_repository_ref=str(tmp_path.resolve()),
            ),
        ),
        observations=[],
        evidence_records=[],
        source_repo_path=str(tmp_path.resolve()),
    )
    env = asyncio.run(
        run_module2(
            req,
            trust_policy=build_reviewed_a05_trust_policy(),
            opengrep_payload={"data": {"findings": []}},
            cve_provider=CachedOSVCVEProvider(),
            include_dependency_manifests=True,
            include_bounded_manifest_ranges=True,
        )
    )
    cve_ids = {c.cve_id for c in env.output.cve_candidates}
    assert "CVE-2022-29078" in cve_ids
    assert "CVE-2024-29041" not in cve_ids

