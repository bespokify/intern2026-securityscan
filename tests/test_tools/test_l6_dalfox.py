"""Offline unit and security contract tests for Layer 6 Dalfox XSS tool."""

from __future__ import annotations

import asyncio
import json
from functools import wraps
from pathlib import Path

import pytest

from mcp_servers.websec_tools import server
from mcp_servers.websec_tools.errors import ToolError
from mcp_servers.websec_tools.validation import dalfox


def async_test(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        return asyncio.run(function(*args, **kwargs))

    return wrapper


@async_test
async def test_detect_xss_query_runs_safe_argv_cleans_config_and_redacts_secrets():
    captured_argv: list[str] = []
    captured_cfg: dict = {}

    async def fake_probe(
        url: str, *, method: str = "GET", timeout_seconds: float = 10.0, headers=None, body=None
    ):
        return {
            "data": {
                "url": url,
                "status": 200,
                "response_headers": {"Content-Type": "text/html"},
                "response_body_text": "<div>hello</div>",
            }
        }

    async def fake_runner(argv: list[str], timeout: float) -> tuple[int, bytes, bytes]:
        captured_argv.extend(argv)
        out_path = Path(argv[argv.index("-o") + 1])
        cfg_path = Path(argv[argv.index("--config") + 1])
        captured_cfg.update(json.loads(cfg_path.read_text(encoding="utf-8")))
        poc = '<script>alert("wsc")</script>'
        out_path.write_text(
            json.dumps(
                [
                    {
                        "type": "V",
                        "inject_type": "inHTML-URL",
                        "poc": f"https://api.example.com/search?q={poc}",
                        "method": "GET",
                        "param": "q",
                        "payload": poc,
                        "cwe": "CWE-79",
                        "severity": "High",
                        "evidence": f"<div>{poc}</div>",
                    }
                ]
            ),
            encoding="utf-8",
        )
        return 0, b'{"type":"V","param":"q"}', b""

    res = await dalfox.detect_xss(
        "https://api.example.com/search?q=test",
        "q",
        parameter_location="QUERY",
        method="GET",
        headers={"Authorization": "Bearer super-secret-jwt"},
        cookies={"session": "secret-session-cookie"},
        runner=fake_runner,
        probe_fn=fake_probe,
        executable="/usr/bin/dalfox",
    )

    assert "url" in captured_argv
    assert "--skip-mining-all" in captured_argv
    assert "--only-poc=v,r" in captured_argv
    assert "--worker=1" in captured_argv
    unexpected_forbidden = dalfox.FORBIDDEN_FLAGS - {"-o", "--config"}
    assert not any(flag.casefold() in unexpected_forbidden for flag in captured_argv)
    assert captured_argv[captured_argv.index("-p") + 1] == "q"
    assert not Path(captured_argv[captured_argv.index("--config") + 1]).exists()
    assert any("Authorization: Bearer" in h for h in captured_cfg.get("header", []))
    assert "session=secret-session-cookie" in captured_cfg.get("cookie", "")

    data = res["data"]
    assert data["reflection_detected"] is True
    assert "HTML_TEXT" in data["reflection_contexts"]
    assert data["csp_observed"] is False
    assert len(data["findings"]) == 1
    assert data["findings"][0]["finding_type"] == "V"
    manifest_text = data["artifact_manifests"][0]["content"]
    assert data["artifact_manifests"][0]["redaction_applied"] is True
    assert "super-secret-jwt" not in manifest_text
    assert "secret-session-cookie" not in manifest_text


@async_test
async def test_detect_xss_form_passes_body_data():
    captured_argv: list[str] = []

    async def fake_probe(
        url: str, *, method: str = "GET", timeout_seconds: float = 10.0, headers=None, body=None
    ):
        return {
            "data": {
                "url": url,
                "status": 200,
                "response_headers": {},
                "response_body_text": "",
            }
        }

    async def fake_runner(argv: list[str], timeout: float) -> tuple[int, bytes, bytes]:
        captured_argv.extend(argv)
        return 0, b"", b""

    res = await dalfox.detect_xss(
        "https://api.example.com/comment",
        "comment",
        parameter_location="FORM",
        method="POST",
        body="comment=hello",
        runner=fake_runner,
        probe_fn=fake_probe,
        executable="/usr/bin/dalfox",
    )

    assert "--method" in captured_argv
    assert "POST" in captured_argv
    assert "--data" in captured_argv
    assert res["data"]["findings"] == []


@async_test
async def test_detect_xss_header_location_uses_bounded_probe_with_csp():
    canary_seen = ""

    async def fake_probe(
        url: str, *, method: str = "GET", timeout_seconds: float = 10.0, headers=None, body=None
    ):
        nonlocal canary_seen
        headers = headers or {}
        val = str(headers.get("X-Custom-Ref") or "")
        if "wscx" in val and "<" not in val:
            canary_seen = val
            resp_body = f"<span>{val}</span>"
        elif "<" in val:
            resp_body = f"<span>{val}</span>"
        else:
            resp_body = "<span>clean</span>"
        return {
            "data": {
                "url": url,
                "status": 200,
                "response_headers": {"Content-Security-Policy": "default-src 'self'"},
                "response_body_text": resp_body,
            }
        }

    res = await dalfox.detect_xss(
        "https://api.example.com/profile",
        "X-Custom-Ref",
        parameter_location="HEADER",
        method="GET",
        probe_fn=fake_probe,
    )

    data = res["data"]
    assert "wscx" in canary_seen
    assert data["reflection_detected"] is True
    assert data["csp_observed"] is True
    assert "<" in data["unencoded_chars"]
    assert "HTML_TEXT" in data["reflection_contexts"]
    assert len(data["findings"]) == 1


@async_test
async def test_detect_xss_rejects_forbidden_inputs_and_flags():
    with pytest.raises(ToolError) as exc_risk:
        await dalfox.detect_xss("https://api.example.com/s", "q", risk_profile="HIGH")
    assert exc_risk.value.code == "E_INVALID_ARGUMENT"

    with pytest.raises(ToolError) as exc_loc:
        await dalfox.detect_xss("https://api.example.com/s", "q", parameter_location="DOM")
    assert exc_loc.value.code == "E_UNSUPPORTED_INPUT"

    with pytest.raises(ToolError) as exc_param:
        await dalfox.detect_xss("https://api.example.com/s", "q;rm -rf")
    assert exc_param.value.code == "E_INVALID_ARGUMENT"

    with pytest.raises(ToolError) as exc_scheme:
        await dalfox.detect_xss("ftp://api.example.com/s", "q")
    assert exc_scheme.value.code == "E_INVALID_TARGET"

    with pytest.raises(ToolError) as exc_flag:
        dalfox._assert_safe_argv(["dalfox", "url", "https://api.example.com/s", "--blind=http://evil"])
    assert exc_flag.value.code == "E_INVALID_ARGUMENT"


def test_detect_xss_registered_in_server():
    assert "detect_xss" in [tool.__name__ for tool in server.TOOLS]


@async_test
async def test_detect_xss_v3_builds_scan_argv_and_v3_config():
    captured_argv: list[str] = []
    captured_cfg: dict = {}
    captured_cookie_raw: list[str] = []

    async def fake_probe(
        url: str, *, method: str = "GET", timeout_seconds: float = 10.0, headers=None, body=None
    ):
        return {
            "data": {
                "url": url,
                "status": 200,
                "response_headers": {"Content-Type": "text/html"},
                "response_body_text": "<div>ok</div>",
            }
        }

    async def fake_runner(argv: list[str], timeout: float) -> tuple[int, bytes, bytes]:
        captured_argv.extend(argv)
        out_path = Path(argv[argv.index("-o") + 1])
        cfg_path = Path(argv[argv.index("--config") + 1])
        captured_cfg.update(json.loads(cfg_path.read_text(encoding="utf-8")))
        cookie_path = Path(argv[argv.index("--cookie-from-raw") + 1])
        captured_cookie_raw.append(cookie_path.read_text(encoding="utf-8"))
        poc = "<svg onload=alert(1)>"
        out_path.write_text(
            json.dumps(
                {
                    "findings": [
                        {
                            "type": "V",
                            "inject_type": "inHTML-URL",
                            "method": "GET",
                            "parameter": "q",
                            "payload": poc,
                            "evidence": f"<div>{poc}</div>",
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        return 0, b"", b""

    res = await dalfox.detect_xss(
        "https://api.example.com/xssL1?q=test",
        "q",
        parameter_location="QUERY",
        method="GET",
        headers={"Authorization": "Bearer v3-secret"},
        cookies={"sessionid": "v3-cookie"},
        runner=fake_runner,
        probe_fn=fake_probe,
        executable="/usr/bin/dalfox",
        dalfox_major_version=3,
    )

    assert captured_argv[1] == "scan"
    assert "--skip-mining" in captured_argv
    assert "--skip-mining-all" not in captured_argv
    assert "--workers=1" in captured_argv
    assert any(a.startswith("--scan-timeout=") for a in captured_argv)
    assert captured_cfg.get("headers") == ["Authorization: Bearer v3-secret"]
    assert "cookies" not in captured_cfg
    assert captured_cookie_raw and "Cookie: sessionid=v3-cookie" in captured_cookie_raw[0]
    assert not Path(captured_argv[captured_argv.index("--cookie-from-raw") + 1]).exists()
    assert len(res["data"]["findings"]) == 1
    assert res["data"]["findings"][0]["finding_type"] == "V"

    # Empty v3 findings wrapper must return [] (not treat wrapper dict as a finding).
    assert dalfox._parse_json_records('{"findings": [], "meta": {"findings_count": 0}}') == []

    # Dalfox v3 prose evidence + filter.allowed must still populate unencoded_chars.
    v3_parsed = dalfox.parse_dalfox_output(
        json_output_text=json.dumps(
            {
                "findings": [
                    {
                        "type": "V",
                        "inject_type": "inHTML",
                        "method": "GET",
                        "parameter": "q",
                        "payload": "<svg>",
                        "evidence": "DOM verification successful for param q (DOM marker)",
                        "filter": {"allowed": ["<", ">", '"', "'"], "blocked": []},
                    }
                ]
            }
        ),
        stdout_text="",
        stderr_text="",
        target="https://api.example.com/xssL1",
        method="GET",
        parameter_name="q",
        parameter_location="QUERY",
    )
    assert len(v3_parsed.findings) == 1
    assert "<" in v3_parsed.findings[0].unencoded_chars
    assert ">" in v3_parsed.findings[0].unencoded_chars
    assert "<" in v3_parsed.unencoded_chars


@async_test
async def test_detect_xss_medium_budget_does_not_inject_self_timeout_delay():
    captured_argv: list[str] = []

    async def fake_probe(
        url: str, *, method: str = "GET", timeout_seconds: float = 10.0, headers=None, body=None
    ):
        return {
            "data": {
                "url": url,
                "status": 200,
                "response_headers": {"Content-Type": "text/html"},
                "response_body_text": "<div>wscprobewscx</div>",
            }
        }

    async def fake_runner(argv: list[str], timeout: float) -> tuple[int, bytes, bytes]:
        captured_argv.extend(argv)
        return 0, b"[]", b""

    await dalfox.detect_xss(
        "https://api.example.com/search?q=test",
        "q",
        max_requests=100,
        timeout_seconds=120.0,
        runner=fake_runner,
        probe_fn=fake_probe,
        executable="/usr/bin/dalfox",
        dalfox_major_version=2,
    )
    assert not any(arg.startswith("--delay=") for arg in captured_argv)


@async_test
async def test_detect_xss_tight_budget_uses_bounded_delay_independent_of_timeout():
    captured_argv: list[str] = []

    async def fake_probe(
        url: str, *, method: str = "GET", timeout_seconds: float = 10.0, headers=None, body=None
    ):
        return {
            "data": {
                "url": url,
                "status": 200,
                "response_headers": {"Content-Type": "text/html"},
                "response_body_text": "<div>ok</div>",
            }
        }

    async def fake_runner(argv: list[str], timeout: float) -> tuple[int, bytes, bytes]:
        captured_argv.extend(argv)
        return 0, b"[]", b""

    await dalfox.detect_xss(
        "https://api.example.com/search?q=test",
        "q",
        max_requests=10,
        timeout_seconds=120.0,
        runner=fake_runner,
        probe_fn=fake_probe,
        executable="/usr/bin/dalfox",
        dalfox_major_version=2,
    )
    delay_flags = [arg for arg in captured_argv if arg.startswith("--delay=")]
    assert delay_flags == ["--delay=200"]


@async_test
async def test_detect_xss_post_form_derives_csrf_header_into_config_and_probe_not_argv():
    captured_argv: list[str] = []
    captured_cfg: dict = {}
    probe_headers_seen: dict[str, str] = {}

    async def fake_probe(
        url: str, *, method: str = "GET", timeout_seconds: float = 10.0, headers=None, body=None
    ):
        probe_headers_seen.update(headers or {})
        return {
            "data": {
                "url": url,
                "status": 200,
                "response_headers": {"Content-Type": "text/html"},
                "response_body_text": "<div>ok</div>",
            }
        }

    async def fake_runner(argv: list[str], timeout: float) -> tuple[int, bytes, bytes]:
        captured_argv.extend(argv)
        cfg_path = Path(argv[argv.index("--config") + 1])
        captured_cfg.update(json.loads(cfg_path.read_text(encoding="utf-8")))
        return 0, b"[]", b""

    await dalfox.detect_xss(
        "https://api.example.com/xssL2",
        "username",
        parameter_location="FORM",
        method="POST",
        headers={"Cookie": "csrftoken=tok_dj_99; sessionid=s1"},
        runner=fake_runner,
        probe_fn=fake_probe,
        executable="/usr/bin/dalfox",
        dalfox_major_version=2,
    )

    assert probe_headers_seen.get("X-CSRFToken") == "tok_dj_99"
    assert any("X-CSRFToken: tok_dj_99" in h for h in captured_cfg.get("header", []))
    assert all("tok_dj_99" not in arg for arg in captured_argv)


@async_test
async def test_detect_xss_get_skips_csrf_header_and_preserves_explicit_header():
    get_headers: dict[str, str] = {}
    post_headers: dict[str, str] = {}

    async def fake_probe_get(
        url: str, *, method: str = "GET", timeout_seconds: float = 10.0, headers=None, body=None
    ):
        get_headers.update(headers or {})
        return {
            "data": {
                "url": url,
                "status": 200,
                "response_headers": {},
                "response_body_text": "",
            }
        }

    async def fake_probe_post(
        url: str, *, method: str = "GET", timeout_seconds: float = 10.0, headers=None, body=None
    ):
        post_headers.update(headers or {})
        return {
            "data": {
                "url": url,
                "status": 200,
                "response_headers": {},
                "response_body_text": "",
            }
        }

    async def fake_runner(argv: list[str], timeout: float) -> tuple[int, bytes, bytes]:
        return 0, b"[]", b""

    await dalfox.detect_xss(
        "https://api.example.com/search?q=1",
        "q",
        parameter_location="QUERY",
        method="GET",
        headers={"Cookie": "csrftoken=tok_1"},
        runner=fake_runner,
        probe_fn=fake_probe_get,
        executable="/usr/bin/dalfox",
        dalfox_major_version=2,
    )
    assert not any(k.casefold() == "x-csrftoken" for k in get_headers)

    await dalfox.detect_xss(
        "https://api.example.com/xssL2",
        "username",
        parameter_location="FORM",
        method="POST",
        headers={"Cookie": "csrftoken=tok_1", "X-CSRFToken": "custom_tok"},
        runner=fake_runner,
        probe_fn=fake_probe_post,
        executable="/usr/bin/dalfox",
        dalfox_major_version=2,
    )
    assert post_headers.get("X-CSRFToken") == "custom_tok"


@async_test
async def test_detect_xss_decodes_xsrf_cookie_and_drops_encoded_crlf():
    ok_headers: dict[str, str] = {}
    bad_headers: dict[str, str] = {}

    async def fake_probe_ok(
        url: str, *, method: str = "GET", timeout_seconds: float = 10.0, headers=None, body=None
    ):
        ok_headers.update(headers or {})
        return {
            "data": {
                "url": url,
                "status": 200,
                "response_headers": {},
                "response_body_text": "",
            }
        }

    async def fake_probe_bad(
        url: str, *, method: str = "GET", timeout_seconds: float = 10.0, headers=None, body=None
    ):
        bad_headers.update(headers or {})
        return {
            "data": {
                "url": url,
                "status": 200,
                "response_headers": {},
                "response_body_text": "",
            }
        }

    async def fake_runner(argv: list[str], timeout: float) -> tuple[int, bytes, bytes]:
        return 0, b"[]", b""

    await dalfox.detect_xss(
        "https://api.example.com/comment",
        "text",
        parameter_location="FORM",
        method="POST",
        headers={"Cookie": "XSRF-TOKEN=abc%3D%3D; sessionid=s1"},
        runner=fake_runner,
        probe_fn=fake_probe_ok,
        executable="/usr/bin/dalfox",
        dalfox_major_version=2,
    )
    assert ok_headers.get("X-XSRF-TOKEN") == "abc=="

    await dalfox.detect_xss(
        "https://api.example.com/comment",
        "text",
        parameter_location="FORM",
        method="POST",
        headers={"Cookie": "XSRF-TOKEN=bad%0d%0aX-Evil:1; sessionid=s1"},
        runner=fake_runner,
        probe_fn=fake_probe_bad,
        executable="/usr/bin/dalfox",
        dalfox_major_version=2,
    )
    assert not any(k.casefold() == "x-xsrf-token" for k in bad_headers)


