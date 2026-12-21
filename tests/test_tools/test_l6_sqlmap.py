"""Offline unit and security contract tests for Layer 6 SQLMap tool."""

from __future__ import annotations

import asyncio
from functools import wraps
from pathlib import Path

import pytest

from mcp_servers.websec_tools import server
from mcp_servers.websec_tools.errors import ToolError
from mcp_servers.websec_tools.validation import sqlmap


def async_test(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        return asyncio.run(function(*args, **kwargs))

    return wrapper


_SAMPLE_BOOLEAN_AND_ERROR_STDOUT = """\
[INFO] testing connection to the target URL
[INFO] heuristic (basic) test shows that GET parameter 'id' might be injectable (SQLite)
---
Parameter: id (GET)
    Type: boolean-based blind
    Title: AND boolean-based blind - WHERE or HAVING clause
    Payload: id=1 AND 4567=4567

    Type: error-based
    Title: SQLite OR error-based - WHERE or HAVING clause
    Payload: id=1' AND 1=CAST((SELECT 1) AS INT)-- -
---
[INFO] the back-end DBMS is SQLite
back-end DBMS: SQLite
"""


@async_test
async def test_detect_sqli_query_location_builds_safe_argv_and_parses_findings():
    captured_argv: list[str] = []
    captured_req_text = ""

    async def fake_runner(argv: list[str], timeout: float) -> tuple[int, bytes, bytes]:
        nonlocal captured_req_text
        captured_argv.extend(argv)
        req_path = Path(argv[argv.index("-r") + 1])
        captured_req_text = req_path.read_text(encoding="utf-8")
        return 0, _SAMPLE_BOOLEAN_AND_ERROR_STDOUT.encode("utf-8"), b""

    res = await sqlmap.detect_sqli(
        "https://api.example.com/items?id=1",
        "id",
        parameter_location="QUERY",
        method="GET",
        techniques=["ERROR", "BOOLEAN", "UNION"],
        headers={"Authorization": "Bearer super-secret-jwt"},
        cookies={"session": "secret-session-cookie"},
        runner=fake_runner,
    )

    assert "--batch" in captured_argv
    assert "--risk=1" in captured_argv
    assert "--level=1" in captured_argv
    assert "--technique=EBU" in captured_argv
    assert "--force-ssl" in captured_argv
    assert "--flush-session" in captured_argv
    assert captured_argv[captured_argv.index("-p") + 1] == "id"
    # Temporary request file should have been cleaned up after TemporaryDirectory exits
    assert not Path(captured_argv[captured_argv.index("-r") + 1]).exists()
    # Secrets present in the ephemeral request file, never leaked in artifact manifest
    assert "Authorization: Bearer super-secret-jwt" in captured_req_text
    assert "GET /items?id=1 HTTP/1.1" in captured_req_text

    data = res["data"]
    assert data["dbms_identified"] == "SQLite"
    assert data["heuristic_signal_detected"] is True
    assert [f["technique"] for f in data["findings"]] == ["BOOLEAN", "ERROR"]
    manifest_content = data["artifact_manifests"][0]["content"]
    assert data["artifact_manifests"][0]["redaction_applied"] is True
    assert "super-secret-jwt" not in manifest_content
    assert "secret-session-cookie" not in manifest_content


@async_test
async def test_detect_sqli_maps_all_supported_input_locations():
    observed: dict[str, tuple[list[str], str]] = {}

    def make_runner(label: str):
        async def runner(argv: list[str], timeout: float) -> tuple[int, bytes, bytes]:
            req_path = Path(argv[argv.index("-r") + 1])
            observed[label] = (list(argv), req_path.read_text(encoding="utf-8"))
            return 0, b"[INFO] parameter does not appear to be injectable", b""

        return runner

    await sqlmap.detect_sqli(
        "http://example.com/search",
        "q",
        parameter_location="FORM",
        method="POST",
        runner=make_runner("FORM"),
    )
    assert "--level=1" in observed["FORM"][0]
    assert observed["FORM"][0][observed["FORM"][0].index("-p") + 1] == "q"
    assert "q=1" in observed["FORM"][1]

    await sqlmap.detect_sqli(
        "http://example.com/api/filter",
        "filters.category",
        parameter_location="JSON_BODY",
        method="POST",
        body='{"filters":{"category":"books"}}',
        runner=make_runner("JSON_BODY"),
    )
    assert "-p" not in observed["JSON_BODY"][0]
    assert '"category":"books*"' in observed["JSON_BODY"][1]

    await sqlmap.detect_sqli(
        "http://example.com/profile",
        "pref_id",
        parameter_location="COOKIE",
        method="GET",
        runner=make_runner("COOKIE"),
    )
    assert "--level=2" in observed["COOKIE"][0]
    assert observed["COOKIE"][0][observed["COOKIE"][0].index("-p") + 1] == "pref_id"
    assert "Cookie: pref_id=1" in observed["COOKIE"][1]

    await sqlmap.detect_sqli(
        "http://example.com/tenant",
        "X-Tenant-Id",
        parameter_location="HEADER",
        method="GET",
        headers={"X-Tenant-Id": "acme"},
        runner=make_runner("CUSTOM_HEADER"),
    )
    assert "--level=1" in observed["CUSTOM_HEADER"][0]
    assert "-p" not in observed["CUSTOM_HEADER"][0]
    assert "X-Tenant-Id: acme*" in observed["CUSTOM_HEADER"][1]

    await sqlmap.detect_sqli(
        "http://example.com/home",
        "User-Agent",
        parameter_location="HEADER",
        method="GET",
        runner=make_runner("UA_HEADER"),
    )
    assert "--level=3" in observed["UA_HEADER"][0]
    assert observed["UA_HEADER"][0][observed["UA_HEADER"][0].index("-p") + 1] == "User-Agent"


@pytest.mark.parametrize(
    ("kwargs", "expected_code"),
    [
        ({"techniques": ["S"]}, "E_INVALID_ARGUMENT"),
        ({"techniques": ["ERROR", "STACKED"]}, "E_INVALID_ARGUMENT"),
        ({"risk_profile": "HIGH"}, "E_INVALID_ARGUMENT"),
        ({"parameter_location": "DOM"}, "E_UNSUPPORTED_INPUT"),
        ({"parameter_name": "--dump"}, "E_INVALID_ARGUMENT"),
        ({"executable": "--os-shell"}, "E_TOOL_UNAVAILABLE"),
        ({"method": "TRACE"}, "E_INVALID_ARGUMENT"),
    ],
)
@async_test
async def test_detect_sqli_rejects_forbidden_inputs(kwargs, expected_code):
    base = {
        "target": "https://example.com/item?id=1",
        "parameter_name": "id",
        "parameter_location": "QUERY",
        "method": "GET",
    }
    base.update(kwargs)
    with pytest.raises(ToolError) as exc_info:
        await sqlmap.detect_sqli(**base)
    assert exc_info.value.code == expected_code


def test_assert_safe_argv_blocks_dangerous_flags():
    with pytest.raises(ToolError) as exc_info:
        sqlmap._assert_safe_argv(
            [
                "sqlmap",
                "-u",
                "https://example.com",
                "--batch",
                "--risk=1",
                "--technique=E",
                "--flush-session",
                "--dump",
            ]
        )
    assert exc_info.value.code == "E_INVALID_ARGUMENT"

    with pytest.raises(ToolError):
        sqlmap._assert_safe_argv(
            [
                "sqlmap",
                "-u",
                "https://example.com",
                "--batch",
                "--risk=2",
                "--technique=E",
                "--flush-session",
            ]
        )

    with pytest.raises(ToolError):
        sqlmap._assert_safe_argv(
            [
                "sqlmap",
                "-u",
                "https://example.com",
                "--batch",
                "--risk=1",
                "--technique=ES",
                "--flush-session",
            ]
        )


def test_parse_sqlmap_output_redacts_secrets_and_detects_anomalies():
    stdout = (
        "Authorization: Bearer top-secret-token\n"
        "Cookie: sid=my-secret-cookie\n"
        "[WARNING] target URL content is not stable\n"
        "[CRITICAL] WAF/IPS identified\n"
        "[WARNING] HTTP error codes detected during run:\n429 (Too Many Requests) - 3 times\n"
    )
    parsed = sqlmap.parse_sqlmap_output(
        stdout_text=stdout,
        stderr_text="",
        session_log_text="",
        target="https://example.com/search?q=1",
        method="GET",
        parameter_name="q",
        parameter_location="QUERY",
        requested_techniques=["BOOLEAN"],
    )
    assert parsed.target_stable is False
    assert parsed.waf_or_filter_detected is True
    assert parsed.rate_limited is True
    content = parsed.artifact_manifests[0]["content"]
    assert "top-secret-token" not in content
    assert "my-secret-cookie" not in content
    assert "[REDACTED]" in content


def test_detect_sqli_is_registered_on_mcp_server():
    assert server.detect_sqli in server.TOOLS


@async_test
async def test_detect_sqli_supports_bounded_boundary_level_and_detects_http_500():
    seen_argv: list[str] = []

    async def fake_runner(argv: list[str], timeout: float) -> tuple[int, bytes, bytes]:
        seen_argv.extend(argv)
        stdout = (
            "[INFO] checking if the target is protected by some kind of WAF/IPS\n"
            "[INFO] target URL content is stable\n"
            "[WARNING] HTTP error codes detected during run:\n"
            "500 (Internal Server Error) - 13 times\n"
        )
        return 0, stdout.encode("utf-8"), b""

    res = await sqlmap.detect_sqli(
        "http://127.0.0.1:3000/rest/products/search?q=apple",
        "q",
        parameter_location="QUERY",
        method="GET",
        boundary_level=3,
        runner=fake_runner,
    )
    assert "--level=3" in seen_argv
    assert "--risk=1" in seen_argv
    assert seen_argv[seen_argv.index("-p") + 1] == "q"
    assert res["data"]["level_used"] == 3
    assert res["data"]["server_error_detected"] is True
    assert res["data"]["waf_or_filter_detected"] is False

    with pytest.raises(ToolError) as exc_info:
        await sqlmap.detect_sqli(
            "http://127.0.0.1:3000/rest/products/search?q=apple",
            "q",
            boundary_level=4,
            runner=fake_runner,
        )
    assert exc_info.value.code == "E_INVALID_ARGUMENT"


@async_test
async def test_detect_sqli_injection_context_hints_argv_and_safety():
    captured: list[list[str]] = []

    async def fake_runner(argv: list[str], timeout: float) -> tuple[int, bytes, bytes]:
        captured.append(list(argv))
        return 0, b"[INFO] target URL content is stable\n", b""

    # 1. With all 3 hints: exact values (including trailing/internal spaces and SQL comment `-- -`)
    await sqlmap.detect_sqli(
        "http://127.0.0.1:3000/rest/products/search?q=apple",
        "q",
        parameter_location="QUERY",
        method="GET",
        techniques=["UNION"],
        injection_prefix="')) ",
        injection_suffix="-- -",
        union_columns=9,
        runner=fake_runner,
    )
    argv_with_hints = captured[-1]
    assert "--prefix=')) " in argv_with_hints
    assert "--suffix=-- -" in argv_with_hints
    assert "--union-cols=9" in argv_with_hints
    assert "--batch" in argv_with_hints
    assert "--risk=1" in argv_with_hints
    assert "--flush-session" in argv_with_hints

    # 2. Without hints: none of the hint flags appear in argv
    await sqlmap.detect_sqli(
        "http://127.0.0.1:3000/rest/products/search?q=apple",
        "q",
        parameter_location="QUERY",
        method="GET",
        runner=fake_runner,
    )
    argv_default = captured[-1]
    assert not any(arg.startswith("--prefix=") for arg in argv_default)
    assert not any(arg.startswith("--suffix=") for arg in argv_default)
    assert not any(arg.startswith("--union-cols=") for arg in argv_default)

    # 3. Direct _assert_safe_argv checks: passes with valid hints, blocks forbidden flags
    sqlmap._assert_safe_argv(argv_with_hints)
    for bad_extra in ("--dump", "--risk=2", "--os-shell", "--prefix=--dump", "--union-cols=25"):
        with pytest.raises(ToolError) as exc_info:
            sqlmap._assert_safe_argv([*argv_with_hints, bad_extra])
        assert exc_info.value.code == "E_INVALID_ARGUMENT"

    # 4. L6 validation rejects control chars, >64 len, CLI-flag-like values, bad union_columns
    invalid_cases = [
        {"injection_prefix": "'))\n--"},
        {"injection_suffix": "abc\x00def"},
        {"injection_prefix": "a" * 65},
        {"injection_prefix": "--dump"},
        {"injection_suffix": " -r"},
        {"union_columns": 0},
        {"union_columns": 21},
        {"union_columns": True},
    ]
    for kwargs in invalid_cases:
        with pytest.raises(ToolError) as exc_info:
            await sqlmap.detect_sqli(
                "http://127.0.0.1:3000/rest/products/search?q=apple",
                "q",
                runner=fake_runner,
                **kwargs,
            )
        assert exc_info.value.code == "E_INVALID_ARGUMENT"


@async_test
async def test_run_subprocess_defaults_to_devnull_stdin(monkeypatch):
    from mcp_servers.websec_tools.validation import _common

    captured_kwargs: dict = {}

    class _FakeProc:
        pid = 12345
        returncode = 0

        def __init__(self) -> None:
            self.stdout = asyncio.StreamReader()
            self.stdout.feed_data(b"ok")
            self.stdout.feed_eof()
            self.stderr = asyncio.StreamReader()
            self.stderr.feed_eof()

        async def wait(self) -> int:
            return 0

        def kill(self) -> None:
            pass

    async def fake_exec(*argv, **kwargs):
        captured_kwargs.update(kwargs)
        return _FakeProc()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    code, out, err = await _common.run_subprocess(["echo", "hi"], 5.0, tool_label="TestTool")
    assert code == 0
    assert out == b"ok"
    assert err == b""
    assert captured_kwargs["stdin"] == asyncio.subprocess.DEVNULL
    assert captured_kwargs["stdout"] == asyncio.subprocess.PIPE
    assert captured_kwargs["stderr"] == asyncio.subprocess.PIPE


@async_test
async def test_run_subprocess_use_pty_stdin_opens_and_closes_fds(monkeypatch):
    import os

    from mcp_servers.websec_tools.validation import _common

    closed_fds: list[int] = []
    captured_stdin: list[int] = []

    class _FakeProc:
        pid = 12346
        returncode = 0

        def __init__(self) -> None:
            self.stdout = asyncio.StreamReader()
            self.stdout.feed_data(b"pty-ok")
            self.stdout.feed_eof()
            self.stderr = asyncio.StreamReader()
            self.stderr.feed_eof()

        async def wait(self) -> int:
            # slave_fd must already be closed in parent before wait completes; master stays open
            assert 102 in closed_fds
            assert 101 not in closed_fds
            return 0

        def kill(self) -> None:
            pass

    async def fake_exec(*argv, **kwargs):
        captured_stdin.append(kwargs["stdin"])
        return _FakeProc()

    monkeypatch.setattr(os, "openpty", lambda: (101, 102), raising=False)
    monkeypatch.setattr(os, "close", lambda fd: closed_fds.append(fd))
    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)

    code, out, _err = await _common.run_subprocess(
        ["sqlmap", "--batch"], 5.0, tool_label="SQLMap", use_pty_stdin=True
    )
    assert code == 0
    assert out == b"pty-ok"
    assert captured_stdin == [102]
    assert closed_fds == [102, 101]

    # Verify both fds are also closed on FileNotFoundError
    closed_fds.clear()

    async def failing_exec(*argv, **kwargs):
        raise FileNotFoundError("no such binary")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", failing_exec)
    with pytest.raises(ToolError) as exc_info:
        await _common.run_subprocess(
            ["missing-sqlmap"], 5.0, tool_label="SQLMap", use_pty_stdin=True
        )
    assert exc_info.value.code == "E_TOOL_UNAVAILABLE"
    assert closed_fds == [102, 101]


@async_test
async def test_sqlmap_default_runner_enables_pty_stdin(monkeypatch):
    captured: dict = {}

    async def fake_run_subprocess(argv, timeout, *, tool_label, use_pty_stdin=False):
        captured["tool_label"] = tool_label
        captured["use_pty_stdin"] = use_pty_stdin
        return 0, b"", b""

    monkeypatch.setattr(sqlmap, "run_subprocess", fake_run_subprocess)
    await sqlmap._default_runner(["sqlmap", "--batch"], 10.0)
    assert captured == {"tool_label": "SQLMap", "use_pty_stdin": True}


@async_test
async def test_detect_sqli_form_post_preflights_hidden_csrf_and_sibling_inputs_same_origin():
    captured_req_http: list[str] = []

    async def fake_probe(
        url: str, *, method: str = "GET", timeout_seconds: float = 10.0, headers=None, body=None
    ):
        return {
            "data": {
                "url": url,
                "status": 200,
                "response_headers": {"Content-Type": "text/html"},
                "response_body_text": (
                    '<form method="POST" action="/injection_sql_lab">'
                    '<input type="hidden" name="csrfmiddlewaretoken" value="tok123">'
                    '<input type="text" name="name">'
                    '<input type="password" name="pass">'
                    "</form>"
                ),
            }
        }

    async def fake_runner(argv: list[str], timeout: float) -> tuple[int, bytes, bytes]:
        req_path = Path(argv[argv.index("-r") + 1])
        captured_req_http.append(req_path.read_text(encoding="utf-8"))
        return 0, b"", b""

    await sqlmap.detect_sqli(
        "http://192.168.137.1:8000/injection_sql_lab",
        "name",
        parameter_location="FORM",
        method="POST",
        headers={"Cookie": "csrftoken=cookietok; sessionid=sess1"},
        runner=fake_runner,
        probe_fn=fake_probe,
        executable="/usr/bin/sqlmap",
    )
    assert captured_req_http
    raw = captured_req_http[0]
    assert "X-CSRFToken: cookietok" in raw
    assert "csrfmiddlewaretoken=tok123" in raw
    assert "pass=" in raw
    assert "name=1" in raw


@async_test
async def test_detect_sqli_form_preflight_ignores_cross_origin_action():
    captured_req_http: list[str] = []

    async def fake_probe(
        url: str, *, method: str = "GET", timeout_seconds: float = 10.0, headers=None, body=None
    ):
        return {
            "data": {
                "url": url,
                "status": 200,
                "response_headers": {"Content-Type": "text/html"},
                "response_body_text": (
                    '<form method="POST" action="https://evil.example/steal">'
                    '<input type="hidden" name="csrfmiddlewaretoken" value="evil_tok">'
                    '<input type="text" name="name">'
                    "</form>"
                ),
            }
        }

    async def fake_runner(argv: list[str], timeout: float) -> tuple[int, bytes, bytes]:
        req_path = Path(argv[argv.index("-r") + 1])
        captured_req_http.append(req_path.read_text(encoding="utf-8"))
        return 0, b"", b""

    await sqlmap.detect_sqli(
        "http://192.168.137.1:8000/injection_sql_lab",
        "name",
        parameter_location="FORM",
        method="POST",
        runner=fake_runner,
        probe_fn=fake_probe,
        executable="/usr/bin/sqlmap",
    )
    assert captured_req_http
    assert "evil_tok" not in captured_req_http[0]


@async_test
async def test_detect_sqli_preflight_prefers_post_form_over_get_and_checks_final_url_origin():
    captured_req_http: list[str] = []
    large_prefix = "<!-- " + ("x" * 4096) + " -->"

    async def fake_probe_post_vs_get(
        url: str, *, method: str = "GET", timeout_seconds: float = 10.0, headers=None, body=None
    ):
        return {
            "data": {
                "url": url,
                "final_url": url,
                "status": 200,
                "response_body_text": (
                    large_prefix
                    + '<form method="GET" action="/search"><input name="name"></form>'
                    + '<form method="POST" action="/injection_sql_lab">'
                    + '<input type="hidden" name="csrfmiddlewaretoken" value="post_tok_4k">'
                    + '<input type="text" name="name"><input type="password" name="pass">'
                    + "</form>"
                ),
            }
        }

    async def fake_runner(argv: list[str], timeout: float) -> tuple[int, bytes, bytes]:
        req_path = Path(argv[argv.index("-r") + 1])
        captured_req_http.append(req_path.read_text(encoding="utf-8"))
        return 0, b"", b""

    await sqlmap.detect_sqli(
        "http://192.168.137.1:8000/injection_sql_lab",
        "name",
        parameter_location="FORM",
        method="POST",
        runner=fake_runner,
        probe_fn=fake_probe_post_vs_get,
        executable="/usr/bin/sqlmap",
    )
    assert "csrfmiddlewaretoken=post_tok_4k" in captured_req_http[-1]

    async def fake_probe_cross_origin_final_url(
        url: str, *, method: str = "GET", timeout_seconds: float = 10.0, headers=None, body=None
    ):
        return {
            "data": {
                "url": url,
                "final_url": "https://other.example/login",
                "status": 200,
                "response_body_text": (
                    '<form method="POST">'
                    '<input type="hidden" name="csrfmiddlewaretoken" value="xorigin_tok">'
                    '<input name="name"></form>'
                ),
            }
        }

    await sqlmap.detect_sqli(
        "http://192.168.137.1:8000/injection_sql_lab",
        "name",
        parameter_location="FORM",
        method="POST",
        runner=fake_runner,
        probe_fn=fake_probe_cross_origin_final_url,
        executable="/usr/bin/sqlmap",
    )
    assert "xorigin_tok" not in captured_req_http[-1]


def test_parse_sqlmap_output_keeps_verified_finding_repeatable_despite_dynamic_csrf_instability():
    stdout_with_finding = (
        "[WARNING] target URL content is not stable (i.e. content differs)\n"
        "Parameter: name (POST)\n"
        "    Type: boolean-based blind\n"
        "    Title: AND boolean-based blind - WHERE or HAVING clause\n"
        "    Payload: name=admin' AND 1234=1234 AND 'a'='a\n"
    )
    parsed_hit = sqlmap.parse_sqlmap_output(
        stdout_text=stdout_with_finding,
        session_log_text="",
        stderr_text="",
        target="http://lab.local/injection_sql_lab",
        method="POST",
        parameter_name="name",
        parameter_location="FORM",
        requested_techniques=["BOOLEAN"],
    )
    assert len(parsed_hit.findings) == 1
    assert parsed_hit.target_stable is True
    assert "SQLMap reported unstable target responses" in parsed_hit.warnings

    # TIME-based block or finding without Payload must NOT override target_stable=False.
    parsed_time = sqlmap.parse_sqlmap_output(
        stdout_text=(
            "[WARNING] target URL content is not stable (i.e. content differs)\n"
            "Parameter: name (POST)\n"
            "    Type: time-based blind\n"
            "    Title: SQLite > 2.0 AND time-based blind\n"
            "    Payload: name=admin' AND LIKE('ABCDEFG',UPPER(HEX(RANDOMBLOB(500000000/2))))\n"
        ),
        session_log_text="",
        stderr_text="",
        target="http://lab.local/injection_sql_lab",
        method="POST",
        parameter_name="name",
        parameter_location="FORM",
        requested_techniques=["TIME"],
    )
    assert parsed_time.target_stable is False

    parsed_miss = sqlmap.parse_sqlmap_output(
        stdout_text="[WARNING] target URL content is not stable (i.e. content differs)\n",
        session_log_text="",
        stderr_text="",
        target="http://lab.local/injection_sql_lab",
        method="POST",
        parameter_name="name",
        parameter_location="FORM",
        requested_techniques=["BOOLEAN"],
    )
    assert parsed_miss.findings == []
    assert parsed_miss.target_stable is False


@async_test
async def test_detect_sqli_merges_caller_body_with_preflight_csrf_token():
    captured_req_http: list[str] = []

    async def fake_probe(
        url: str, *, method: str = "GET", timeout_seconds: float = 10.0, headers=None, body=None
    ):
        return {
            "data": {
                "url": url,
                "final_url": url,
                "status": 200,
                "response_body_text": (
                    '<form method="POST" action="/injection_sql_lab">'
                    '<input type="hidden" name="csrfmiddlewaretoken" value="merged_tok">'
                    '<input type="text" name="name">'
                    '<input type="password" name="pass">'
                    "</form>"
                ),
            }
        }

    async def fake_runner(argv: list[str], timeout: float) -> tuple[int, bytes, bytes]:
        req_path = Path(argv[argv.index("-r") + 1])
        captured_req_http.append(req_path.read_text(encoding="utf-8"))
        return 0, b"", b""

    await sqlmap.detect_sqli(
        "http://192.168.137.1:8000/injection_sql_lab",
        "name",
        parameter_location="FORM",
        method="POST",
        body="name=admin",
        runner=fake_runner,
        probe_fn=fake_probe,
        executable="/usr/bin/sqlmap",
    )
    assert captured_req_http
    raw = captured_req_http[0]
    assert "name=admin" in raw
    assert "csrfmiddlewaretoken=merged_tok" in raw
    assert "pass=" in raw


@async_test
async def test_detect_sqli_supports_medium_risk_and_still_blocks_risk3():
    seen_argvs: list[list[str]] = []

    async def fake_runner(argv: list[str], timeout: float) -> tuple[int, bytes, bytes]:
        seen_argvs.append(list(argv))
        return 0, b"", b""

    await sqlmap.detect_sqli(
        "http://lab.local:3000/rest/products/search?q=apple",
        "q",
        parameter_location="QUERY",
        method="GET",
        risk_profile="MEDIUM",
        runner=fake_runner,
        executable="/usr/bin/sqlmap",
    )
    assert seen_argvs and "--risk=2" in seen_argvs[0]
    assert "--risk=3" not in seen_argvs[0]

    with pytest.raises(ToolError) as exc_info:
        await sqlmap.detect_sqli(
            "http://lab.local:3000/rest/products/search?q=apple",
            "q",
            parameter_location="QUERY",
            method="GET",
            risk_profile="HIGH",
            runner=fake_runner,
            executable="/usr/bin/sqlmap",
        )
    assert exc_info.value.code == "E_INVALID_ARGUMENT"

    with pytest.raises(ToolError):
        sqlmap._assert_safe_argv(
            [
                "/usr/bin/sqlmap",
                "--batch",
                "--risk=3",
                "--flush-session",
                "--technique=EBU",
            ],
            risk_profile="MEDIUM",
        )


