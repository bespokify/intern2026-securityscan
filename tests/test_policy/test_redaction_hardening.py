"""Hardening regression tests for policy.redaction, bounded HTTP, and L6 recon hygiene."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime

import httpx
import pytest
from test_analysis.fixtures import FIXED_TIME, make_endpoint, make_scope_rules

from mcp_servers.websec_tools import probes
from mcp_servers.websec_tools.errors import ToolError
from mcp_servers.websec_tools.recon import html_spider, openapi, zap
from websecuritycheck.domain import (
    ArtifactManifest,
    ArtifactType,
    DiscoverySource,
    InputLocation,
    TargetModel,
    TestingMode,
    ToolExecutionResult,
    ToolExecutionStatus,
)
from websecuritycheck.domain.analysis_models import InputCandidate
from websecuritycheck.policy.redaction import redact_json, redact_text, redact_url
from websecuritycheck.recon.evidence import create_evidence_records
from websecuritycheck.recon.observations import _url_parts, extract_observations
from websecuritycheck.triage.models import CanaryConfig
from websecuritycheck.triage.runner import run_blackbox_canary_triage


class TestRedactionHardening:
    def test_multi_at_userinfo_scrubbed(self) -> None:
        cleaned = redact_text("https://user@pass@example.com/")
        assert "pass" not in cleaned
        assert "user" not in cleaned
        assert "[REDACTED]@example.com" in cleaned

    def test_json_quoted_secret_keys_scrubbed(self) -> None:
        raw = (
            '{"password": "s3cr3t", "access_token": "tok123", '
            '"refresh_token": "ref456", "api-key": "key789", '
            '"client_secret": "csec000", "authorization": "customval"}'
        )
        cleaned = redact_text(raw, max_chars=500)
        for leaked in ("s3cr3t", "tok123", "ref456", "key789", "csec000", "customval"):
            assert leaked not in cleaned

    def test_cookie_and_api_key_kv_scrubbed(self) -> None:
        cleaned = redact_text("Cookie: connect.sid=s%3A12345&api-key=abc999")
        assert "12345" not in cleaned
        assert "abc999" not in cleaned

    def test_header_lines_scrubbed(self) -> None:
        raw = (
            "Authorization: CustomScheme topsecret1\n"
            "Cookie: mycookie=val999; other=val888\n"
            "Set-Cookie: sess=resp777; HttpOnly\n"
            "X-Api-Key: apikey666"
        )
        cleaned = redact_text(raw, max_chars=500)
        for leaked in ("topsecret1", "val999", "val888", "resp777", "apikey666"):
            assert leaked not in cleaned

    def test_authorization_header_trailing_secret_scrubbed(self) -> None:
        cleaned = redact_text("Authorization: Bearer foo bar_secret")
        assert "foo" not in cleaned
        assert "bar_secret" not in cleaned
        assert cleaned == "Authorization: [REDACTED]"

    def test_pem_block_scrubbed(self) -> None:
        raw = (
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBK\n"
            "-----END RSA PRIVATE KEY-----"
        )
        cleaned = redact_text(raw)
        assert "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBK" not in cleaned
        assert "REDACTED" in cleaned

    def test_redact_url_handles_malformed_url_without_raising(self) -> None:
        cleaned = redact_url("http://[invalid")
        assert isinstance(cleaned, str)
        assert cleaned != ""

    def test_redact_url_multi_at_and_hyphen_query(self) -> None:
        cleaned = redact_url("https://user@pass@example.com/a?api-key=k123&connect.sid=s456&ok=1")
        assert "pass" not in cleaned
        assert "k123" not in cleaned
        assert "s456" not in cleaned
        assert "ok=1" in cleaned

    def test_redact_json_handles_deep_nesting_safely(self) -> None:
        payload: dict = {
            "leaf_secret": "s_leaf_999",
            "api-key": "secret1",
            "connect.sid": "secret2",
            "items": [{"password": "pw_nested", "msg": "Bearer tok999"}],
        }
        for level in range(25):
            payload = {f"level_{level}": payload if level % 2 == 0 else [payload]}
        cleaned = redact_json(payload)
        serialized = json.dumps(cleaned)
        for leaked in ("secret1", "secret2", "pw_nested", "tok999"):
            assert leaked not in serialized
        assert "[REDACTED]" in serialized

    def test_extra_json_headers_hash_cookie_and_url_fragment_scrubbed(self) -> None:
        raw_json = (
            '{"x-api-key": "xk1", "connect.sid": "cs2", "id_token": "it3", '
            '"auth_token": "at4", "api_secret": "as5"}'
        )
        cleaned_json = redact_text(raw_json, max_chars=500)
        for leaked in ("xk1", "cs2", "it3", "at4", "as5"):
            assert leaked not in cleaned_json

        cleaned_hdr = redact_text(
            "X-CSRF-Token: csrf123\nX-XSRF-Token: xsrf456",
            max_chars=500,
        )
        assert "csrf123" not in cleaned_hdr
        assert "xsrf456" not in cleaned_hdr

        cleaned_hash = redact_text("https://example.com/cb#access_token=hash_tok_789")
        assert "hash_tok_789" not in cleaned_hash

        url_oauth = redact_url(
            "https://example.com/cb?ok=1#access_token=oa_tok&id_token=oa_id&state=s1"
        )
        assert "oa_tok" not in url_oauth
        assert "oa_id" not in url_oauth
        assert "ok=1" in url_oauth
        assert "state=s1" in url_oauth

        url_spa = redact_url("https://example.com/#/cb?id_token=spa_tok&tab=1")
        assert "spa_tok" not in url_spa
        assert "tab=1" in url_spa

        assert redact_url("https://example.com/docs#section-1") == (
            "https://example.com/docs#section-1"
        )


class TestBoundedHttpAndYamlHardening:
    def test_read_bounded_stream_caps_bytes(self) -> None:
        from mcp_servers.websec_tools._http import read_bounded_stream

        class ChunkStream(httpx.AsyncByteStream):
            async def __aiter__(self):
                for _ in range(10):
                    yield b"0123456789"

        async def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, stream=ChunkStream(), request=request)

        async def run() -> tuple[bytes, bool]:
            async with (
                httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client,
                client.stream("GET", "https://example.com/big") as resp,
            ):
                return await read_bounded_stream(resp, 25)

        data, truncated = asyncio.run(run())
        assert data == b"0123456789012345678901234"
        assert truncated is True

    def test_safe_yaml_load_no_aliases_rejects_anchors_and_aliases(self) -> None:
        from mcp_servers.websec_tools._http import safe_yaml_load_no_aliases

        bomb = "a: &a ['x', 'x']\nb: *a\n"
        with pytest.raises(ToolError) as exc_info:
            safe_yaml_load_no_aliases(bomb)
        assert exc_info.value.code == "E_PARSE"

        with pytest.raises(ToolError) as api_exc:
            openapi.parse_api_document(
                "openapi: 3.0.0\nx-a: &a ['x']\nx-b: *a\npaths: {}\n",
                source_url="https://example.com/openapi.yaml",
            )
        assert api_exc.value.code == "E_PARSE"

    def test_safe_yaml_load_no_aliases_enforces_max_depth_and_recursion_guard(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        import yaml

        from mcp_servers.websec_tools._http import safe_yaml_load_no_aliases

        nested = "[" * 40 + "1" + "]" * 40
        with pytest.raises(ToolError) as depth_exc:
            safe_yaml_load_no_aliases(nested)
        assert depth_exc.value.code == "E_PARSE"
        assert isinstance(depth_exc.value.__cause__, yaml.YAMLError)

        def raise_rec(*_args, **_kwargs):
            raise RecursionError("simulated stack overflow")

        monkeypatch.setattr(yaml, "load", raise_rec)
        with pytest.raises(ToolError) as rec_exc:
            safe_yaml_load_no_aliases("a: 1\n")
        assert rec_exc.value.code == "E_PARSE"
        assert isinstance(rec_exc.value.__cause__, yaml.YAMLError)

    def test_openapi_rejects_oversized_streaming_response(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(openapi, "MAX_DOCUMENT_BYTES", 32)

        async def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, text="x" * 128, request=request)

        async def run() -> None:
            async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
                await openapi.parse_api_spec("https://example.com/openapi.yaml", client=client)

        with pytest.raises(ToolError) as exc_info:
            asyncio.run(run())
        assert exc_info.value.code == "E_PARSE"


class TestProbesAndReconHygiene:
    def test_probe_http_rejects_header_injection_and_empty_userinfo(self) -> None:
        async def run_bad_url() -> None:
            await probes.probe_http("https://@example.com/")

        with pytest.raises(ToolError) as url_err:
            asyncio.run(run_bad_url())
        assert url_err.value.code == "E_INVALID_TARGET"

        async def handler(_request: httpx.Request) -> httpx.Response:
            raise AssertionError("transport must not be called")

        async def run_bad_header() -> None:
            async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
                await probes.probe_http(
                    "https://example.com/",
                    headers={"X-Test": "ok\r\nEvil: 1"},
                    client=client,
                )

        with pytest.raises(ToolError) as hdr_err:
            asyncio.run(run_bad_header())
        assert hdr_err.value.code == "E_INVALID_ARGUMENT"

    def test_probe_http_redacts_urls_in_result_and_manifest(self) -> None:
        async def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/start":
                return httpx.Response(
                    302,
                    headers={"location": "/done?access_token=redirsecret"},
                    request=request,
                )
            return httpx.Response(200, text="ok", request=request)

        async def run() -> dict:
            async with httpx.AsyncClient(
                transport=httpx.MockTransport(handler), follow_redirects=False
            ) as client:
                return await probes.probe_http(
                    "https://example.com/start?api_key=startsecret",
                    client=client,
                )

        result = asyncio.run(run())
        serialized = json.dumps(result)
        assert "startsecret" not in serialized
        assert "redirsecret" not in serialized

    def test_zap_sends_api_key_header_not_query_and_redacts_errors(self) -> None:
        seen_headers: list[dict[str, str]] = []
        seen_urls: list[str] = []

        async def handler(request: httpx.Request) -> httpx.Response:
            seen_headers.append(dict(request.headers))
            seen_urls.append(str(request.url))
            raise httpx.ConnectError("boom apikey=zap_secret_key_123")

        async def run() -> None:
            async with (
                httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http,
                zap._ZapClient("http://zap.invalid", "zap_secret_key_123", http_client=http) as cli,
            ):
                await cli.get("/JSON/core/view/numberOfMessages/")

        with pytest.raises(ToolError) as exc_info:
            asyncio.run(run())
        assert "zap_secret_key_123" not in str(exc_info.value)
        assert seen_headers[0].get("x-zap-api-key") == "zap_secret_key_123"
        assert "zap_secret_key_123" not in seen_urls[0]

    def test_observations_html_spider_and_zap_use_canonical_origin_and_guard_int(self) -> None:
        assert zap._origin("https://Example.COM:443/path")[0] == "https://example.com"
        assert zap._origin("http://Example.COM:8080/path")[0] == "http://example.com:8080"
        assert html_spider._normalize_crawl_url("https://Example.COM:443/a") == (
            "https://example.com/a"
        )

        execution = ToolExecutionResult(
            execution_id="EXEC-100",
            assessment_id="ASM-100",
            tool_id="nmap",
            target="http://127.0.0.1:80/",
            result_type="NMAP_SCAN",
            result_data={
                "data": {
                    "hosts": [
                        {
                            "address": "127.0.0.1",
                            "state": "up",
                            "services": [
                                {"port": "not-an-int", "protocol": "tcp", "state": "open"}
                            ],
                        }
                    ]
                }
            },
            status=ToolExecutionStatus.COMPLETED,
            started_at=datetime.now(UTC),
        )
        obs = extract_observations(execution, [])
        assert len(obs) == 1  # host kept, malformed service port skipped without raising

    def test_observations_strips_userinfo_and_skips_malformed_redirect(self) -> None:
        assert _url_parts("https://user:pass@Example.COM:443/api") == (
            "https://example.com",
            "/api",
        )
        execution = ToolExecutionResult(
            execution_id="EXEC-101",
            assessment_id="ASM-101",
            tool_id="http",
            target="https://example.com/",
            result_type="HTTPProbeResult",
            result_data={
                "data": {
                    "url": "https://example.com/",
                    "method": "GET",
                    "status": 200,
                    "redirects": [
                        {
                            "from": "https://example.com/a",
                            "to": "https://example.com/b",
                            "status": "not-an-int",
                        }
                    ],
                }
            },
            status=ToolExecutionStatus.COMPLETED,
            started_at=datetime.now(UTC),
        )
        obs = extract_observations(execution, [])
        assert len(obs) == 1  # endpoint kept, malformed redirect skipped

    def test_evidence_metadata_uses_redact_json(self) -> None:
        execution = ToolExecutionResult(
            execution_id="EXEC-102",
            assessment_id="ASM-102",
            tool_id="http",
            target="https://example.com/",
            result_type="HTTPProbeResult",
            result_data={"data": {}},
            status=ToolExecutionStatus.COMPLETED,
            started_at=datetime.now(UTC),
            artifact_manifests=[
                ArtifactManifest(
                    artifact_ref="evd-test-001",
                    artifact_type=ArtifactType.HTTP_RAW_EXCHANGE,
                    content="{}",
                    metadata={
                        "api-key": "k999",
                        "connect.sid": "s888",
                        "nested": {"note": "Bearer tok777"},
                    },
                )
            ],
        )
        records = create_evidence_records(execution)
        meta_text = json.dumps(records[0].metadata)
        for leaked in ("k999", "s888", "tok777"):
            assert leaked not in meta_text
        assert records[0].metadata["api-key"] == "[REDACTED]"
        assert records[0].metadata["connect.sid"] == "[REDACTED]"

    def test_triage_runner_declines_malformed_redirect_and_redacts_errors(self) -> None:
        ep = make_endpoint(
            origin="https://example.com",
            path="/submit",
            method="POST",
            discovery_sources=[DiscoverySource.HTTP_OBSERVATION],
            evidence_refs=["EVD-001"],
        )
        cand = InputCandidate(
            input_id="INP-001",
            endpoint_id=ep.endpoint_id,
            parameter_name="q",
            location=InputLocation.FORM,
            discovery_sources=[DiscoverySource.HTTP_OBSERVATION],
            evidence_refs=["EVD-001"],
        )
        model = TargetModel(
            assessment_id="ASM-103",
            target_id="TGT-103",
            last_updated=FIXED_TIME,
            scope_rules=make_scope_rules(
                target="https://example.com",
                authorized_scope=["https://example.com"],
                testing_mode=TestingMode.BLACKBOX,
            ),
            endpoints=[ep],
        )
        cfg = CanaryConfig(
            enable_blackbox_canary=True,
            follow_same_origin_post_redirect=True,
        )

        def bad_redirect_handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                302,
                headers={"location": "http://[invalid"},
                request=request,
            )

        res_redir = asyncio.run(
            run_blackbox_canary_triage(
                model,
                [cand],
                config=cfg,
                transport=httpx.MockTransport(bad_redirect_handler),
            )
        )
        assert res_redir.total_requests_sent == 1

        def err_handler(_request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("boom Bearer runnersecret777")

        res_err = asyncio.run(
            run_blackbox_canary_triage(
                model,
                [cand],
                config=cfg,
                transport=httpx.MockTransport(err_handler),
            )
        )
        assert not any("runnersecret777" in w for w in res_err.warnings)
