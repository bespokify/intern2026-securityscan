"""Hardening regression tests for policy.redaction, bounded HTTP, and L6 recon hygiene."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime

import httpx
import pytest

from mcp_servers.websec_tools import probes
from mcp_servers.websec_tools.errors import ToolError
from mcp_servers.websec_tools.recon import html_spider, openapi, zap
from websecuritycheck.domain import ToolExecutionResult, ToolExecutionStatus
from websecuritycheck.policy.redaction import redact_json, redact_text, redact_url
from websecuritycheck.recon.observations import extract_observations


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
        payload = {"api-key": "secret1", "connect.sid": "secret2", "msg": "Bearer tok999"}
        cleaned = redact_json(payload)
        assert cleaned["api-key"] == "[REDACTED]"
        assert cleaned["connect.sid"] == "[REDACTED]"
        assert "tok999" not in cleaned["msg"]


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
