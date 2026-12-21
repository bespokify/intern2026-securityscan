"""Security hardening contract tests for Layer 6 tools (Task 4)."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import sys
from functools import wraps
from pathlib import Path

import httpx
import pytest

from mcp_servers.websec_tools.errors import ToolError
from mcp_servers.websec_tools.validation import _common, dalfox, nuclei, sqlmap
from websecuritycheck.validation import (
    CapabilityExecutionStatus,
    CveSafeCheckCapabilityInput,
    InMemoryRequestMaterializer,
    NucleiCveAdapter,
)


def async_test(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        return asyncio.run(function(*args, **kwargs))

    return wrapper


def _pin_template(
    root: Path, filename: str, content: str, *, template_id: str | None = None
) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    tpl = root / filename
    tpl.write_text(content, encoding="utf-8")
    digest = hashlib.sha256(tpl.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
    index_path = root / "allowlist.json"
    if index_path.is_file():
        payload = json.loads(index_path.read_text(encoding="utf-8"))
    else:
        payload = {"schema_version": "0.2.0", "templates": {}}
    ref = f"tpl-{Path(filename).stem}"
    payload["templates"][ref] = {
        "template_id": template_id or Path(filename).stem,
        "file": filename,
        "sha256": digest,
        "cve_ids": [],
    }
    index_path.write_text(json.dumps(payload), encoding="utf-8")
    return tpl


# ---------------------------------------------------------------------------
# 1. Layer 6 Nuclei: fail-closed allowlist SHA-256 pinning & static safety
# ---------------------------------------------------------------------------


@async_test
async def test_check_cve_nuclei_fails_closed_on_tampered_missing_or_unpinned_allowlist(
    tmp_path: Path,
):
    safe_yaml = (
        "id: safe-check\n"
        "info:\n"
        "  name: Safe\n"
        "  severity: info\n"
        "http:\n"
        "  - method: GET\n"
        "    path:\n"
        "      - '{{BaseURL}}/'\n"
    )

    called = False

    async def fail_if_called(argv: list[str], timeout: float) -> tuple[int, bytes, bytes]:
        nonlocal called
        called = True
        return 0, b"", b""

    # (a) Tampered YAML digest
    tampered_dir = tmp_path / "tampered"
    tampered_tpl = _pin_template(tampered_dir, "safe.yaml", safe_yaml, template_id="safe-check")
    tampered_tpl.write_text(safe_yaml + "\n# tampered\n", encoding="utf-8")
    with pytest.raises(ToolError) as exc_tampered:
        await nuclei.check_cve_nuclei(
            "https://api.example.com",
            [tampered_tpl],
            allowlist_root=tampered_dir,
            runner=fail_if_called,
            executable="/usr/bin/nuclei",
        )
    assert exc_tampered.value.code == "E_POLICY_BLOCKED"
    assert called is False

    # (b) Missing allowlist.json
    missing_dir = tmp_path / "missing"
    missing_dir.mkdir()
    missing_tpl = missing_dir / "safe.yaml"
    missing_tpl.write_text(safe_yaml, encoding="utf-8")
    with pytest.raises(ToolError) as exc_missing:
        await nuclei.check_cve_nuclei(
            "https://api.example.com",
            [missing_tpl],
            allowlist_root=missing_dir,
            runner=fail_if_called,
            executable="/usr/bin/nuclei",
        )
    assert exc_missing.value.code == "E_POLICY_BLOCKED"
    assert called is False

    # (c) Unpinned template alongside valid allowlist.json
    unpinned_dir = tmp_path / "unpinned"
    _pin_template(unpinned_dir, "other.yaml", safe_yaml, template_id="safe-check")
    unpinned_tpl = unpinned_dir / "rogue.yaml"
    unpinned_tpl.write_text(safe_yaml, encoding="utf-8")
    with pytest.raises(ToolError) as exc_unpinned:
        await nuclei.check_cve_nuclei(
            "https://api.example.com",
            [unpinned_tpl],
            allowlist_root=unpinned_dir,
            runner=fail_if_called,
            executable="/usr/bin/nuclei",
        )
    assert exc_unpinned.value.code == "E_POLICY_BLOCKED"
    assert called is False

    # (d) Malformed allowlist.json
    malformed_dir = tmp_path / "malformed"
    malformed_dir.mkdir()
    malformed_tpl = malformed_dir / "safe.yaml"
    malformed_tpl.write_text(safe_yaml, encoding="utf-8")
    (malformed_dir / "allowlist.json").write_text("{not-json", encoding="utf-8")
    with pytest.raises(ToolError) as exc_malformed:
        await nuclei.check_cve_nuclei(
            "https://api.example.com",
            [malformed_tpl],
            allowlist_root=malformed_dir,
            runner=fail_if_called,
            executable="/usr/bin/nuclei",
        )
    assert exc_malformed.value.code == "E_POLICY_BLOCKED"
    assert called is False

    # (e) Invalid SHA-256 format in allowlist.json
    bad_hash_dir = tmp_path / "bad_hash"
    bad_hash_dir.mkdir()
    bad_hash_tpl = bad_hash_dir / "safe.yaml"
    bad_hash_tpl.write_text(safe_yaml, encoding="utf-8")
    (bad_hash_dir / "allowlist.json").write_text(
        json.dumps(
            {
                "schema_version": "0.2.0",
                "templates": {
                    "tpl-safe": {
                        "template_id": "safe-check",
                        "file": "safe.yaml",
                        "sha256": "not-a-sha256",
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ToolError) as exc_hash:
        await nuclei.check_cve_nuclei(
            "https://api.example.com",
            [bad_hash_tpl],
            allowlist_root=bad_hash_dir,
            runner=fail_if_called,
            executable="/usr/bin/nuclei",
        )
    assert exc_hash.value.code == "E_POLICY_BLOCKED"
    assert called is False


@pytest.mark.parametrize(
    ("name", "yaml_body"),
    [
        (
            "post_method.yaml",
            "id: post-check\nhttp:\n  - method: POST\n    path:\n      - '{{BaseURL}}/'\n",
        ),
        (
            "missing_method.yaml",
            "id: no-method\nhttp:\n  - path:\n      - '{{BaseURL}}/'\n",
        ),
        (
            "raw_block.yaml",
            "id: raw-check\nhttp:\n  - raw:\n      - 'GET / HTTP/1.1'\n",
        ),
        (
            "bare_redirects.yaml",
            (
                "id: redir-check\nhttp:\n  - method: GET\n    redirects: true\n"
                "    path:\n      - '{{BaseURL}}/'\n"
            ),
        ),
        (
            "traversal_id.yaml",
            "id: ../bad\nhttp:\n  - method: GET\n    path:\n      - '{{BaseURL}}/'\n",
        ),
        (
            "upper_id.yaml",
            "id: UPPER CASE\nhttp:\n  - method: GET\n    path:\n      - '{{BaseURL}}/'\n",
        ),
        (
            "leading_dash_id.yaml",
            "id: -leading\nhttp:\n  - method: GET\n    path:\n      - '{{BaseURL}}/'\n",
        ),
    ],
)
def test_validate_allowlisted_template_rejects_unsafe_pinned_templates(
    tmp_path: Path, name: str, yaml_body: str
):
    tpl = _pin_template(tmp_path, name, yaml_body)
    with pytest.raises(ToolError) as exc_info:
        nuclei.validate_allowlisted_template(tpl, allowlist_root=tmp_path)
    assert exc_info.value.code == "E_INVALID_ARGUMENT"


def test_validate_allowlisted_template_permits_host_redirects_true(tmp_path: Path):
    body = (
        "id: safe-host-redirect\n"
        "http:\n"
        "  - method: GET\n"
        "    host-redirects: true\n"
        "    max-redirects: 2\n"
        "    path:\n"
        "      - '{{BaseURL}}/'\n"
    )
    tpl = _pin_template(tmp_path, "host_redir.yaml", body, template_id="safe-host-redirect")
    tpl_id, resolved = nuclei.validate_allowlisted_template(tpl, allowlist_root=tmp_path)
    assert tpl_id == "safe-host-redirect"
    assert resolved == tpl.resolve()


@async_test
async def test_nuclei_strips_host_header_and_redacts_findings_and_metadata_target(tmp_path: Path):
    safe_yaml = (
        "id: safe-redact\n"
        "http:\n"
        "  - method: GET\n"
        "    path:\n"
        "      - '{{BaseURL}}/info'\n"
    )
    tpl = _pin_template(tmp_path, "safe.yaml", safe_yaml, template_id="safe-redact")
    captured_cfg_text = ""

    async def fake_runner(argv: list[str], timeout: float) -> tuple[int, bytes, bytes]:
        nonlocal captured_cfg_text
        cfg_path = Path(argv[argv.index("-config") + 1])
        captured_cfg_text = cfg_path.read_text(encoding="utf-8")
        out_path = Path(argv[argv.index("-o") + 1])
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.sigvalue123"
        out_path.write_text(
            json.dumps(
                {
                    "template-id": "safe-redact",
                    "matcher-status": True,
                    "matched-at": "https://api.example.com/info?token=secret-url-tok&x=1",
                    "extracted-results": [f"token={jwt}", '{"password": "extracted-password"}'],
                }
            )
            + "\n",
            encoding="utf-8",
        )
        return 0, b"", b""

    res = await nuclei.check_cve_nuclei(
        "https://api.example.com/info?api_key=query-secret-val",
        [tpl],
        headers={"Host": "internal.service", "X-Safe": "1"},
        allowlist_root=tmp_path,
        runner=fake_runner,
        executable="/usr/bin/nuclei",
    )
    assert "internal.service" not in captured_cfg_text
    assert "Host:" not in captured_cfg_text
    assert "X-Safe: 1" in captured_cfg_text

    data = res["data"]
    assert "query-secret-val" not in data["target"]
    for manifest in data["artifact_manifests"]:
        target_meta = manifest["metadata"]["target"]
        assert "query-secret-val" not in target_meta

    # Parser-level defense-in-depth also scrubs URL userinfo
    parsed_userinfo = nuclei.parse_nuclei_output(
        jsonl_output_text="",
        stdout_text="",
        stderr_text="",
        target="https://user:pass123@api.example.com/info?api_key=query-secret-val",
        executed_template_ids=["safe-redact"],
    )
    assert "pass123" not in parsed_userinfo.target
    assert "pass123" not in parsed_userinfo.artifact_manifests[0]["metadata"]["target"]

    finding = data["findings"][0]
    assert "secret-url-tok" not in finding["matched_at"]
    assert "sigvalue123" not in " ".join(finding["extracted_results"])
    assert "extracted-password" not in " ".join(finding["extracted_results"])


@async_test
async def test_nuclei_adapter_delegates_unsafe_post_template_rejection(tmp_path: Path):
    post_tpl = _pin_template(
        tmp_path,
        "post.yaml",
        "id: post-bad\nhttp:\n  - method: POST\n    path:\n      - '{{BaseURL}}/'\n",
        template_id="post-bad",
    )
    mat = InMemoryRequestMaterializer()
    mat.register_template_allowlist("tpl-post", post_tpl, allowlist_root=tmp_path)
    called = False

    async def fail_check(*args, **kwargs):
        nonlocal called
        called = True
        raise AssertionError("check_fn must not be called")

    adapter = NucleiCveAdapter(
        authorized_scope=["https://api.example.com"],
        materializer=mat,
        check_fn=fail_check,
    )
    out = await adapter.execute(
        CveSafeCheckCapabilityInput(
            target_url="https://api.example.com",
            template_allowlist_refs=["tpl-post"],
        )
    )
    assert called is False
    assert out.execution_status == CapabilityExecutionStatus.FAILED
    assert out.error_code == "E_POLICY_BLOCKED"


# ---------------------------------------------------------------------------
# 2. Layer 6 SQLMap hardening
# ---------------------------------------------------------------------------


def test_sqlmap_build_request_rejects_host_mismatch_non_origin_raw_headers_and_markers():
    # Conflicting caller Host header
    with pytest.raises(ToolError) as exc_host:
        sqlmap._build_request_and_profile(
            target="https://app.example.com/items?id=1",
            method="GET",
            parameter_name="id",
            parameter_location="QUERY",
            headers={"Host": "internal.service"},
            cookies={},
            body=None,
            sample_value="1",
            raw_request=None,
        )
    assert exc_host.value.code == "E_INVALID_ARGUMENT"

    # Conflicting Host header inside raw_request
    with pytest.raises(ToolError) as exc_raw_host:
        sqlmap._build_request_and_profile(
            target="https://app.example.com/items?id=1",
            method="GET",
            parameter_name="id",
            parameter_location="QUERY",
            headers={},
            cookies={},
            body=None,
            sample_value="1",
            raw_request="GET /items?id=1 HTTP/1.1\r\nHost: internal.service\r\n\r\n",
        )
    assert exc_raw_host.value.code == "E_INVALID_ARGUMENT"

    # Non-origin-form raw_target
    for bad_target in ("https://evil/path?x=1", "//evil/path?x=1"):
        with pytest.raises(ToolError) as exc_rt:
            sqlmap._build_request_and_profile(
                target="https://app.example.com/items",
                method="GET",
                parameter_name="id",
                parameter_location="QUERY",
                headers={},
                cookies={},
                body=None,
                sample_value="1",
                raw_request=f"GET {bad_target} HTTP/1.1\r\nHost: app.example.com\r\n\r\n",
            )
        assert exc_rt.value.code == "E_INVALID_ARGUMENT"

    # Invalid raw_headers (empty name, bad Cookie delimiter)
    with pytest.raises(ToolError) as exc_hdr:
        sqlmap._build_request_and_profile(
            target="https://app.example.com/items",
            method="GET",
            parameter_name="id",
            parameter_location="QUERY",
            headers={},
            cookies={},
            body=None,
            sample_value="1",
            raw_request="GET /items HTTP/1.1\r\nHost: app.example.com\r\n: bad\r\n\r\n",
        )
    assert exc_hdr.value.code == "E_INVALID_ARGUMENT"

    with pytest.raises(ToolError) as exc_cookie:
        sqlmap._build_request_and_profile(
            target="https://app.example.com/items",
            method="GET",
            parameter_name="id",
            parameter_location="QUERY",
            headers={},
            cookies={},
            body=None,
            sample_value="1",
            raw_request=(
                "GET /items HTTP/1.1\r\nHost: app.example.com\r\n"
                "Cookie: bad=name=extra; =novalue\r\n\r\n"
            ),
        )
    assert exc_cookie.value.code == "E_INVALID_ARGUMENT"

    # Unexpected '*' injection marker outside target slot
    marker_cases = [
        {
            "target": "https://app.example.com/items?other=1*&id=2",
            "headers": {},
            "cookies": {},
            "body": None,
            "parameter_location": "QUERY",
        },
        {
            "target": "https://app.example.com/items?id=2",
            "headers": {"X-Other": "val*"},
            "cookies": {},
            "body": None,
            "parameter_location": "QUERY",
        },
        {
            "target": "https://app.example.com/items",
            "headers": {},
            "cookies": {"other": "val*"},
            "body": None,
            "parameter_location": "QUERY",
        },
        {
            "target": "https://app.example.com/items",
            "headers": {},
            "cookies": {},
            "body": "other=1*&id=2",
            "parameter_location": "FORM",
        },
    ]
    for case in marker_cases:
        with pytest.raises(ToolError) as exc_star:
            sqlmap._build_request_and_profile(
                method="POST" if case["parameter_location"] == "FORM" else "GET",
                parameter_name="id",
                sample_value="1",
                raw_request=None,
                **case,
            )
        assert exc_star.value.code == "E_INVALID_ARGUMENT"


@async_test
async def test_sqlmap_argv_enforces_ignore_proxy_no_follow_and_time_timeout():
    captured_argv: list[str] = []

    async def fake_runner(argv: list[str], timeout: float) -> tuple[int, bytes, bytes]:
        captured_argv.extend(argv)
        return 0, b"", b""

    res = await sqlmap.detect_sqli(
        "https://app.example.com/items?id=1&token=super-secret-query",
        "id",
        techniques=["TIME"],
        timeout_seconds=5.0,
        runner=fake_runner,
    )
    assert "--ignore-proxy" in captured_argv
    assert "--answers=follow=N" in captured_argv
    timeout_arg = next(arg for arg in captured_argv if arg.startswith("--timeout="))
    assert int(timeout_arg.split("=", 1)[1]) >= 5

    # Redacted target metadata
    target_meta = res["data"]["artifact_manifests"][0]["metadata"]["target"]
    assert "super-secret-query" not in target_meta
    assert "super-secret-query" not in res["data"]["target"]

    # Parser-level defense-in-depth also scrubs URL userinfo
    parsed_userinfo = sqlmap.parse_sqlmap_output(
        stdout_text="",
        stderr_text="",
        session_log_text="",
        target="https://user:pw@app.example.com/items?id=1&token=super-secret-query",
        method="GET",
        parameter_name="id",
        parameter_location="QUERY",
        requested_techniques=["TIME"],
    )
    assert "pw@" not in parsed_userinfo.target
    assert "pw@" not in parsed_userinfo.artifact_manifests[0]["metadata"]["target"]


@async_test
async def test_sqlmap_preflight_probe_streams_and_caps_response(monkeypatch):
    yielded_bytes = 0

    class _OversizedStream(httpx.AsyncByteStream):
        async def __aiter__(self):
            nonlocal yielded_bytes
            chunk = b"a" * 32_768
            for _ in range(32):  # 1 MB if fully drained
                yielded_bytes += len(chunk)
                yield chunk

    transport = httpx.MockTransport(
        lambda request: httpx.Response(200, stream=_OversizedStream())
    )
    real_client = httpx.AsyncClient

    def patched_client(*args, **kwargs):
        return real_client(*args, transport=transport, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", patched_client)
    res = await sqlmap._default_form_preflight_probe("https://app.example.com/form")
    body = res["data"]["response_body_text"]
    assert len(body) == 256_000
    assert yielded_bytes < 1_048_576


# ---------------------------------------------------------------------------
# 3. Layer 6 Dalfox hardening
# ---------------------------------------------------------------------------


@async_test
async def test_dalfox_v3_uses_real_netloc_strips_host_redacts_and_uses_max_requests():
    captured_argvs: list[list[str]] = []
    captured_cfgs: list[dict] = []
    captured_cookie_raw: list[str] = []

    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMSJ9.abc123sig"

    async def fake_probe(
        url: str, *, method: str = "GET", timeout_seconds: float = 10.0, headers=None, body=None
    ):
        return {
            "data": {
                "url": url,
                "status": 200,
                "response_headers": {},
                "response_body_text": "<div>clean</div>",
            }
        }

    async def fake_runner(argv: list[str], timeout: float) -> tuple[int, bytes, bytes]:
        captured_argvs.append(list(argv))
        cfg_path = Path(argv[argv.index("--config") + 1])
        captured_cfgs.append(json.loads(cfg_path.read_text(encoding="utf-8")))
        cookie_path = Path(argv[argv.index("--cookie-from-raw") + 1])
        captured_cookie_raw.append(cookie_path.read_bytes().decode("utf-8"))
        out_path = Path(argv[argv.index("-o") + 1])
        out_path.write_text(
            json.dumps(
                {
                    "findings": [
                        {
                            "type": "V",
                            "inject_type": "inHTML",
                            "method": "GET",
                            "parameter": "q",
                            "payload": f"<script>/*{jwt}*/</script>",
                            "evidence": f'<div>{{"password": "leaked-pw"}} {jwt}</div>',
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        return 0, b"", b""

    res_low = await dalfox.detect_xss(
        "https://app.example.org:8443/search?q=test&token=url-secret-tok",
        "q",
        headers={"Host": "internal.service", "X-Safe": "1"},
        cookies={"sessionid": "cookie-val"},
        max_requests=10,
        timeout_seconds=120.0,
        runner=fake_runner,
        probe_fn=fake_probe,
        executable="/usr/bin/dalfox",
        dalfox_major_version=3,
    )
    await dalfox.detect_xss(
        "https://app.example.org:8443/search?q=test",
        "q",
        headers={"X-Safe": "1"},
        cookies={"sessionid": "cookie-val"},
        max_requests=200,
        timeout_seconds=120.0,
        runner=fake_runner,
        probe_fn=fake_probe,
        executable="/usr/bin/dalfox",
        dalfox_major_version=3,
    )

    assert "Host: app.example.org:8443\r\n" in captured_cookie_raw[0]
    assert "Host: localhost" not in captured_cookie_raw[0]
    assert all("internal.service" not in h for h in captured_cfgs[0].get("headers", []))
    assert all(not h.lower().startswith("host:") for h in captured_cfgs[0].get("headers", []))

    # max_requests must actively influence Dalfox execution parameters
    assert captured_argvs[0] != captured_argvs[1]
    assert any(a.startswith("--delay=") for a in captured_argvs[0])

    data = res_low["data"]
    assert "url-secret-tok" not in data["target"]
    manifest = data["artifact_manifests"][0]
    assert "url-secret-tok" not in manifest["metadata"]["target"]
    assert "url-secret-tok" not in manifest["content"]
    assert "abc123sig" not in (data["findings"][0]["redacted_payload_summary"] or "")
    assert "leaked-pw" not in (data["findings"][0]["evidence_snippet"] or "")
    assert "abc123sig" not in (data["findings"][0]["evidence_snippet"] or "")

    # Parser-level defense-in-depth also scrubs URL userinfo
    parsed_userinfo = dalfox.parse_dalfox_output(
        json_output_text="",
        stdout_text="",
        stderr_text="",
        target="https://user:pw@app.example.org:8443/search?q=test&token=url-secret-tok",
        method="GET",
        parameter_name="q",
        parameter_location="QUERY",
    )
    assert "pw@" not in parsed_userinfo.target
    assert "pw@" not in parsed_userinfo.artifact_manifests[0]["metadata"]["target"]


@pytest.mark.parametrize(
    "bad_body",
    [
        "comment=hi&password=secret",
        "comment=hi&token=abc",
        "comment=hi&secret=xyz",
        "comment=hi&api_key=123",
        "comment=hi&csrfmiddlewaretoken=tok",
        "foo=1;password=secret",
        "foo=1;token=abc",
        "--blind=http://evil",
    ],
)
@async_test
async def test_dalfox_rejects_sensitive_or_flag_like_form_data(bad_body: str):
    async def fail_probe(*args, **kwargs):
        raise AssertionError("probe must not be called")

    async def fail_runner(*args, **kwargs):
        raise AssertionError("runner must not be called")

    with pytest.raises(ToolError) as exc_info:
        await dalfox.detect_xss(
            "https://api.example.com/comment",
            "comment",
            parameter_location="FORM",
            method="POST",
            body=bad_body,
            probe_fn=fail_probe,
            runner=fail_runner,
            executable="/usr/bin/dalfox",
        )
    assert exc_info.value.code == "E_INVALID_ARGUMENT"


@pytest.mark.parametrize(
    "bad_flag",
    [
        "-b=http://evil",
        "--follow-redirects=true",
        "-H",
        "--header",
        "--header=X-Evil:1",
        "-C",
        "--cookie",
        "--cookie=a=b",
        "--config",
        "--config=/tmp/evil.json",
        "-o",
        "-o=/tmp/out.json",
        "--output",
        "--output=/tmp/out.json",
    ],
)
def test_dalfox_assert_safe_argv_blocks_expanded_forbidden_flags(bad_flag: str):
    with pytest.raises(ToolError) as exc_info:
        dalfox._assert_safe_argv(
            [
                "dalfox",
                "scan",
                "https://api.example.com",
                "--skip-mining",
                "--format=json",
                bad_flag,
            ]
        )
    assert exc_info.value.code == "E_INVALID_ARGUMENT"


def test_dalfox_shares_runner_type_and_caches_version_by_path_and_mtime(tmp_path: Path):
    assert dalfox.Runner is _common.Runner
    fake_bin = tmp_path / "dalfox"
    fake_bin.write_text("bin", encoding="utf-8")

    # Ensure cache invalidates when mtime_ns changes
    dalfox._DALFOX_VERSION_CACHE.clear()
    st1 = fake_bin.stat().st_mtime_ns
    calls: list[list[str]] = []

    async def fake_run(argv, timeout, *, tool_label):
        calls.append(list(argv))
        version = b"dalfox v3.1.0" if len(calls) == 1 else b"dalfox v2.9.0"
        return 0, version, b""

    mp = pytest.MonkeyPatch()
    mp.setattr(dalfox, "run_subprocess", fake_run)
    try:
        v1 = asyncio.run(dalfox._detect_dalfox_major_version(str(fake_bin)))
        v1_cached = asyncio.run(dalfox._detect_dalfox_major_version(str(fake_bin)))
        assert v1 == 3
        assert v1_cached == 3
        assert len(calls) == 1

        os.utime(fake_bin, ns=(st1, st1 + 1_000_000_000))
        v2 = asyncio.run(dalfox._detect_dalfox_major_version(str(fake_bin)))
        assert v2 == 2
        assert len(calls) == 2
    finally:
        mp.undo()


# ---------------------------------------------------------------------------
# 4. Shared _common hardening
# ---------------------------------------------------------------------------


@async_test
async def test_run_subprocess_sanitizes_env_and_streams_byte_caps(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-openai-secret")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-anthropic-secret")
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9999")
    monkeypatch.setenv("LD_PRELOAD", "/tmp/evil.so")
    monkeypatch.setenv("PYTHONPATH", "/tmp/evilpy")

    env_script = (
        "import json, os; "
        "keys = ['OPENAI_API_KEY','ANTHROPIC_API_KEY','HTTP_PROXY',"
        "'LD_PRELOAD','PYTHONPATH','SYSTEMROOT']; "
        "print(json.dumps({k: k in os.environ for k in keys}))"
    )
    rc, out, _err = await _common.run_subprocess(
        [sys.executable, "-c", env_script], 10.0, tool_label="EnvCheck"
    )
    assert rc == 0
    seen = json.loads(out.decode("utf-8"))
    assert seen["OPENAI_API_KEY"] is False
    assert seen["ANTHROPIC_API_KEY"] is False
    assert seen["HTTP_PROXY"] is False
    assert seen["LD_PRELOAD"] is False
    assert seen["PYTHONPATH"] is False
    if os.name == "nt":
        assert seen["SYSTEMROOT"] is True

    # Streaming stdout cap
    flood_script = (
        "import sys; sys.stdout.buffer.write(b'x' * (3 * 1024 * 1024)); sys.stdout.flush()"
    )
    with pytest.raises(ToolError) as exc_out:
        await _common.run_subprocess(
            [sys.executable, "-c", flood_script], 10.0, tool_label="FloodOut"
        )
    assert exc_out.value.code == "E_TOOL_FAILED"

    # Streaming stderr cap
    flood_err = "import sys; sys.stderr.buffer.write(b'e' * (3 * 1024 * 1024)); sys.stderr.flush()"
    with pytest.raises(ToolError) as exc_err:
        await _common.run_subprocess(
            [sys.executable, "-c", flood_err], 10.0, tool_label="FloodErr"
        )
    assert exc_err.value.code == "E_TOOL_FAILED"


def test_write_ephemeral_file_atomic_exclusive_and_safe_filename(tmp_path: Path):
    created = _common.write_ephemeral_file(tmp_path, "secret.conf", "hello=world")
    assert created == tmp_path / "secret.conf"
    assert created.read_text(encoding="utf-8") == "hello=world"

    # Pre-existing file must raise FileExistsError and remain untouched
    with pytest.raises(FileExistsError):
        _common.write_ephemeral_file(tmp_path, "secret.conf", "overwritten")
    assert created.read_text(encoding="utf-8") == "hello=world"

    # Unsafe filenames rejected
    for bad_name in ("../escape", "sub/file", "sub\\file", "", ".."):
        with pytest.raises(ToolError) as exc_info:
            _common.write_ephemeral_file(tmp_path, bad_name, "x")
        assert exc_info.value.code == "E_INVALID_ARGUMENT"


def test_opengrep_child_env_allowlist_includes_windows_vars():
    from mcp_servers.websec_tools.analysis import opengrep

    if os.name == "nt":
        assert "SYSTEMROOT" in opengrep._CHILD_ENV_ALLOWLIST
        assert "COMSPEC" in opengrep._CHILD_ENV_ALLOWLIST


def test_redact_sensitive_text_covers_json_headers_jwt_userinfo_and_query_secrets():
    jwt = (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
        "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
    )
    sample = "\n".join(
        [
            '{"password": "my secret pass", "api_key": "sk-json-999"}',
            "Authorization: Bearer top-bearer-secret",
            "Cookie: session=abc-cookie-123",
            "Set-Cookie: sid=xyz-cookie-456; HttpOnly",
            "X-Api-Key: hdr-api-secret",
            f"raw jwt={jwt}",
            "https://alice:wonderland@example.com/path?token=qtok999&safe=ok",
        ]
    )
    redacted = _common.redact_sensitive_text(sample)
    for secret in (
        "my secret pass",
        "sk-json-999",
        "top-bearer-secret",
        "abc-cookie-123",
        "xyz-cookie-456",
        "hdr-api-secret",
        "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
        "wonderland",
        "qtok999",
    ):
        assert secret not in redacted, f"Secret leaked: {secret!r} in {redacted!r}"
    assert "safe=ok" in redacted


def test_split_raw_request_rejects_malformed_header_names_and_lines():
    for bad_raw in (
        "GET / HTTP/1.1\r\n: empty-name\r\n\r\n",
        "GET / HTTP/1.1\r\nBad Header: val\r\n\r\n",
        "GET / HTTP/1.1\r\nX-Foo : val\r\n\r\n",
        "GET / HTTP/1.1\r\nnot-a-header\r\n\r\n",
    ):
        with pytest.raises(ToolError) as exc_info:
            _common.split_raw_request(bad_raw)
        assert exc_info.value.code == "E_INVALID_ARGUMENT"


@pytest.mark.parametrize(
    "dup_raw",
    [
        "GET /items HTTP/1.1\r\nHost: evil.com\r\nHost: app.example.com\r\n\r\n",
        "GET /items HTTP/1.1\r\nHost: app.example.com\r\nhost: evil.com\r\n\r\n",
        "GET /items HTTP/1.1\r\nHost: app.example.com\r\nCookie: =invalid\r\nCookie: a=1\r\n\r\n",
    ],
)
def test_split_raw_request_and_sqlmap_reject_duplicate_headers(dup_raw: str):
    with pytest.raises(ToolError) as exc_split:
        _common.split_raw_request(dup_raw)
    assert exc_split.value.code == "E_INVALID_ARGUMENT"

    with pytest.raises(ToolError) as exc_sqlmap:
        sqlmap._build_request_and_profile(
            target="https://app.example.com/items?id=1",
            method="GET",
            parameter_name="id",
            parameter_location="QUERY",
            headers={},
            cookies={},
            body=None,
            sample_value="1",
            raw_request=dup_raw,
        )
    assert exc_sqlmap.value.code == "E_INVALID_ARGUMENT"
