"""Unit tests for SafeHttpVerifyAdapter (CRLF, Code Eval, SSTI, NoSQLi) and executor wiring."""

from __future__ import annotations

import asyncio
import json
from urllib.parse import parse_qs

import httpx

from websecuritycheck.domain.enums import InputLocation
from websecuritycheck.validation.executor import ValidationPlanExecutor
from websecuritycheck.validation.models import (
    DetectionStatus,
    SafeHttpVerifyCapabilityInput,
    SafeHttpVerifyMode,
    ValidationOutcome,
)
from websecuritycheck.validation.safe_http_verify_adapter import SafeHttpVerifyAdapter


def test_safe_http_verify_crlf_on_302_redirect_and_safe_negative() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        nxt = parse_qs(request.url.query.decode("utf-8")).get("next", [""])[0]
        if request.url.path == "/redirect" and "\r\nX-WebSec-Verify:" in nxt:
            val = nxt.split("X-WebSec-Verify:", 1)[1].strip()
            return httpx.Response(
                302,
                headers={"Location": "/home", "X-WebSec-Verify": val},
                text="",
            )
        # Safe endpoint strips CR/LF and reflects into an existing header value
        cleaned = nxt.replace("\r", "").replace("\n", "")
        return httpx.Response(
            302,
            headers={"Location": "/home", "X-Lab-Next": cleaned},
            text="",
        )

    adapter = SafeHttpVerifyAdapter(
        authorized_scope=["https://app.test"],
        transport=httpx.MockTransport(handler),
    )

    out_pos = asyncio.run(
        adapter.execute(
            SafeHttpVerifyCapabilityInput(
                target_url="https://app.test/redirect?next=/home",
                method="GET",
                parameter_name="next",
                parameter_location=InputLocation.QUERY,
                verify_mode=SafeHttpVerifyMode.CRLF_HEADER_INJECTION,
                payload_candidates=["/home\r\nX-WebSec-Verify: wsc-crlf-1"],
                expected_marker="wsc-crlf-1",
            )
        )
    )
    assert out_pos.detection_status == DetectionStatus.CONFIRMED
    assert len(out_pos.proofs) == 1
    assert out_pos.proofs[0].verified is True

    out_neg = asyncio.run(
        adapter.execute(
            SafeHttpVerifyCapabilityInput(
                target_url="https://app.test/safe/redirect?next=/home",
                method="GET",
                parameter_name="next",
                parameter_location=InputLocation.QUERY,
                verify_mode=SafeHttpVerifyMode.CRLF_HEADER_INJECTION,
                payload_candidates=["/home\r\nX-WebSec-Verify: wsc-crlf-1"],
                expected_marker="wsc-crlf-1",
            )
        )
    )
    assert out_neg.detection_status == DetectionStatus.NOT_DETECTED
    assert out_neg.proofs == []


def test_safe_http_verify_code_eval_json_body_and_safe_negative() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8") or "{}")
        expr = str(body.get("expr") or "")
        if request.url.path == "/api/v1/calc":
            if expr == "137*73":
                return httpx.Response(200, json={"result": 10001})
            return httpx.Response(200, json={"result": 2})
        return httpx.Response(200, json={"echo": expr})

    adapter = SafeHttpVerifyAdapter(
        authorized_scope=["https://app.test"],
        transport=httpx.MockTransport(handler),
    )

    out_pos = asyncio.run(
        adapter.execute(
            SafeHttpVerifyCapabilityInput(
                target_url="https://app.test/api/v1/calc",
                method="POST",
                parameter_name="expr",
                parameter_location=InputLocation.JSON_BODY,
                verify_mode=SafeHttpVerifyMode.CODE_EVAL_ARITHMETIC,
                payload_candidates=["137*73"],
                expected_marker="10001",
            )
        )
    )
    assert out_pos.detection_status == DetectionStatus.CONFIRMED
    assert len(out_pos.proofs) == 1
    assert out_pos.proofs[0].verified is True

    out_neg = asyncio.run(
        adapter.execute(
            SafeHttpVerifyCapabilityInput(
                target_url="https://app.test/api/v1/safe/calc",
                method="POST",
                parameter_name="expr",
                parameter_location=InputLocation.JSON_BODY,
                verify_mode=SafeHttpVerifyMode.CODE_EVAL_ARITHMETIC,
                payload_candidates=["137*73"],
                expected_marker="10001",
            )
        )
    )
    assert out_neg.detection_status == DetectionStatus.NOT_DETECTED
    assert out_neg.proofs == []


def test_safe_http_verify_ssti_and_nosqli_modes() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raw_q = request.url.query.decode("utf-8")
        if request.url.path == "/render":
            tpl = parse_qs(raw_q).get("tpl", [""])[0]
            if tpl == "{{137*73}}":
                return httpx.Response(200, text="Output: 10001")
            return httpx.Response(200, text=f"Output: {tpl}")
        if request.url.path == "/users":
            if "$ne" in raw_q or "%24ne" in raw_q:
                return httpx.Response(
                    200,
                    json={"users": [{"id": 1}, {"id": 2}, {"id": 3}, {"id": 4}]},
                )
            return httpx.Response(200, json={"users": []})
        return httpx.Response(404)

    adapter = SafeHttpVerifyAdapter(
        authorized_scope=["https://app.test"],
        transport=httpx.MockTransport(handler),
    )

    ssti_out = asyncio.run(
        adapter.execute(
            SafeHttpVerifyCapabilityInput(
                target_url="https://app.test/render",
                method="GET",
                parameter_name="tpl",
                parameter_location=InputLocation.QUERY,
                verify_mode=SafeHttpVerifyMode.SSTI_ARITHMETIC,
                payload_candidates=["{{137*73}}"],
                expected_marker="10001",
            )
        )
    )
    assert ssti_out.detection_status == DetectionStatus.CONFIRMED

    nosqli_out = asyncio.run(
        adapter.execute(
            SafeHttpVerifyCapabilityInput(
                target_url="https://app.test/users",
                method="GET",
                parameter_name="user",
                parameter_location=InputLocation.QUERY,
                verify_mode=SafeHttpVerifyMode.NOSQL_OPERATOR_DIFF,
                payload_candidates=["[$ne]=__websec_never__"],
            )
        )
    )
    assert nosqli_out.detection_status == DetectionStatus.CONFIRMED


def test_safe_http_verify_scope_guard_and_executor_wiring() -> None:
    adapter = SafeHttpVerifyAdapter(authorized_scope=["https://app.test"])
    blocked = asyncio.run(
        adapter.execute(
            SafeHttpVerifyCapabilityInput(
                target_url="https://evil.other/calc",
                method="POST",
                parameter_name="expr",
                parameter_location=InputLocation.JSON_BODY,
                verify_mode=SafeHttpVerifyMode.CODE_EVAL_ARITHMETIC,
                payload_candidates=["137*73"],
                expected_marker="10001",
            )
        )
    )
    assert blocked.error_code == "E_SCOPE"

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/calc":
            body = json.loads(request.content.decode("utf-8") or "{}")
            if body.get("expr") == "137*73":
                return httpx.Response(200, json={"result": 10001})
        return httpx.Response(200, json={"result": 0})

    executor = ValidationPlanExecutor(
        authorized_scope=["https://app.test"],
        safe_http_adapter=SafeHttpVerifyAdapter(
            authorized_scope=["https://app.test"],
            transport=httpx.MockTransport(handler),
        ),
    )
    handoff = {
        "plan": {
            "plan_id": "PLAN-SAFE-1",
            "hypothesis_ref": "HYP-001",
            "execution_limits": {"aggregate_max_requests": 20},
            "test_cases": [
                {
                    "test_case_id": "TC-001",
                    "tactic_step_ref": "code_eval",
                    "capability_id": "SAFE_HTTP_VERIFY",
                    "dependencies": [],
                    "stop_conditions": ["VERIFIED_PROOF_FOUND"],
                    "max_requests": 6,
                    "capability_arguments": {
                        "verify_mode": "CODE_EVAL_ARITHMETIC",
                        "payload_candidates": ["137*73"],
                        "expected_marker": "10001",
                    },
                }
            ],
        },
        "resolved_target": {
            "endpoint": {"url": "https://app.test/api/v1/calc", "method": "POST"},
            "input": {"parameter": "expr", "location": "JSON_BODY"},
        },
    }
    res = asyncio.run(executor.execute_handoff(handoff))
    assert res.outcome == ValidationOutcome.CONFIRMED
    assert res.stop_reason == "VERIFIED_PROOF_FOUND"
    assert len(res.proofs) == 1


def test_safe_http_verify_blocks_nosql_400_fp_crlf_none_marker_fp_and_401_probe() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/nosql-400":
            if "wsc_baseline_1" in str(request.url):
                return httpx.Response(200, json=[])
            return httpx.Response(
                400,
                json={"error": "validation_failed", "message": "expected string"},
            )
        if request.url.path == "/crlf-noise":
            if "wsc_baseline_1" in str(request.url):
                return httpx.Response(200, text="ok")
            return httpx.Response(200, headers={"X-Error-Id": "req-999"}, text="ok")
        if request.url.path == "/auth-drop":
            if "wsc_baseline_1" in str(request.url):
                return httpx.Response(200, text="ok")
            return httpx.Response(401, text="expired")
        return httpx.Response(404)

    adapter = SafeHttpVerifyAdapter(
        authorized_scope=["https://app.test"],
        transport=httpx.MockTransport(handler),
    )

    nosql_fp = asyncio.run(
        adapter.execute(
            SafeHttpVerifyCapabilityInput(
                target_url="https://app.test/nosql-400",
                method="GET",
                parameter_name="user",
                parameter_location=InputLocation.QUERY,
                verify_mode=SafeHttpVerifyMode.NOSQL_OPERATOR_DIFF,
                payload_candidates=["[$ne]=__websec_never__"],
            )
        )
    )
    assert nosql_fp.detection_status == DetectionStatus.NOT_DETECTED

    crlf_fp = asyncio.run(
        adapter.execute(
            SafeHttpVerifyCapabilityInput(
                target_url="https://app.test/crlf-noise",
                method="GET",
                parameter_name="next",
                parameter_location=InputLocation.QUERY,
                verify_mode=SafeHttpVerifyMode.CRLF_HEADER_INJECTION,
                payload_candidates=["/home\r\nX-WebSec-CRLF: ok"],
                expected_marker=None,
            )
        )
    )
    assert crlf_fp.detection_status == DetectionStatus.NOT_DETECTED

    auth_drop = asyncio.run(
        adapter.execute(
            SafeHttpVerifyCapabilityInput(
                target_url="https://app.test/auth-drop",
                method="GET",
                parameter_name="q",
                parameter_location=InputLocation.QUERY,
                verify_mode=SafeHttpVerifyMode.SSTI_ARITHMETIC,
                payload_candidates=["{{137*73}}"],
                expected_marker="10001",
            )
        )
    )
    assert auth_drop.error_code == "E_AUTH_EXPIRED"
    assert auth_drop.detection_status == DetectionStatus.INCONCLUSIVE


def test_safe_http_verify_cmd_echo_canary_and_guardrails() -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        host = request.url.params.get("host", "")
        if request.url.path == "/api/v1/ping":
            if "$((137*73))" in host:
                return httpx.Response(200, json={"output": "localhost\n10001"})
            return httpx.Response(200, json={"output": host})
        if request.url.path == "/api/v1/safe/ping":
            return httpx.Response(200, json={"output": host})
        if request.url.path == "/api/v1/safe/substr":
            return httpx.Response(200, json={"output": "id=1000123"})
        return httpx.Response(404)

    adapter = SafeHttpVerifyAdapter(
        authorized_scope=["https://app.test"],
        transport=httpx.MockTransport(handler),
    )

    # 1. Dangerous / non-allowlisted command payloads MUST be rejected with 0 HTTP requests sent
    for bad_payload in (
        "localhost; cat /etc/passwd",
        "localhost; c''at /etc/shadow",
        "localhost; bash -c id",
        "localhost; echo $((137*73)) > out.txt",
    ):
        blocked = asyncio.run(
            adapter.execute(
                SafeHttpVerifyCapabilityInput(
                    target_url="https://app.test/api/v1/ping",
                    method="GET",
                    parameter_name="host",
                    parameter_location=InputLocation.QUERY,
                    verify_mode=SafeHttpVerifyMode.CMD_ECHO_CANARY,
                    payload_candidates=[bad_payload],
                    expected_marker="10001",
                )
            )
        )
        assert blocked.error_code == "E_INVALID_ARGUMENT", bad_payload
    assert calls == 0

    # 2. Positive shell arithmetic evaluation => CONFIRMED
    confirmed = asyncio.run(
        adapter.execute(
            SafeHttpVerifyCapabilityInput(
                target_url="https://app.test/api/v1/ping",
                method="GET",
                parameter_name="host",
                parameter_location=InputLocation.QUERY,
                verify_mode=SafeHttpVerifyMode.CMD_ECHO_CANARY,
                payload_candidates=["localhost; echo $((137*73))"],
                expected_marker="10001",
            )
        )
    )
    assert confirmed.detection_status == DetectionStatus.CONFIRMED
    assert len(confirmed.proofs) == 1
    assert confirmed.proofs[0].verify_mode == SafeHttpVerifyMode.CMD_ECHO_CANARY

    # 3. Safe execFile literal echo => NOT_DETECTED (0 FP)
    safe_execfile = asyncio.run(
        adapter.execute(
            SafeHttpVerifyCapabilityInput(
                target_url="https://app.test/api/v1/safe/ping",
                method="GET",
                parameter_name="host",
                parameter_location=InputLocation.QUERY,
                verify_mode=SafeHttpVerifyMode.CMD_ECHO_CANARY,
                payload_candidates=["localhost; echo $((137*73))"],
                expected_marker="10001",
            )
        )
    )
    assert safe_execfile.detection_status == DetectionStatus.NOT_DETECTED

    # 4. Marker embedded verbatim in payload OR digit substring => NOT_DETECTED
    verbatim = asyncio.run(
        adapter.execute(
            SafeHttpVerifyCapabilityInput(
                target_url="https://app.test/api/v1/ping",
                method="GET",
                parameter_name="host",
                parameter_location=InputLocation.QUERY,
                verify_mode=SafeHttpVerifyMode.CMD_ECHO_CANARY,
                payload_candidates=["localhost; echo $((137*73))"],
                expected_marker="137",
            )
        )
    )
    assert verbatim.detection_status == DetectionStatus.NOT_DETECTED

    substr_fp = asyncio.run(
        adapter.execute(
            SafeHttpVerifyCapabilityInput(
                target_url="https://app.test/api/v1/safe/substr",
                method="GET",
                parameter_name="host",
                parameter_location=InputLocation.QUERY,
                verify_mode=SafeHttpVerifyMode.CMD_ECHO_CANARY,
                payload_candidates=["localhost; echo $((137*73))"],
                expected_marker="10001",
            )
        )
    )
    assert substr_fp.detection_status == DetectionStatus.NOT_DETECTED


def test_safe_http_verify_form_injects_django_csrf_and_merges_cookies() -> None:
    from websecuritycheck.validation.resolvers import (
        InMemoryRequestMaterializer,
        ResolvedAuthContext,
    )

    seen: list[tuple[str, str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(
            (
                request.headers.get("cookie", ""),
                request.headers.get("x-csrftoken", ""),
                request.content.decode("utf-8", errors="replace"),
            )
        )
        if request.headers.get("x-csrftoken") != "tok99":
            return httpx.Response(403, text="CSRF Failed")
        body = request.content.decode("utf-8", errors="replace")
        if "137%2A73" in body or "137*73" in body:
            return httpx.Response(200, text="Result: 10001")
        return httpx.Response(200, text="Result: ok")

    materializer = InMemoryRequestMaterializer()
    materializer.register_auth(
        "AUTH-CSRF",
        ResolvedAuthContext(
            headers={"Cookie": "sessionid=abc"},
            cookies={"csrftoken": "tok99"},
        ),
    )
    adapter = SafeHttpVerifyAdapter(
        authorized_scope=["https://app.test"],
        materializer=materializer,
        transport=httpx.MockTransport(handler),
    )
    out = asyncio.run(
        adapter.execute(
            SafeHttpVerifyCapabilityInput(
                target_url="https://app.test/cmd_lab",
                method="POST",
                parameter_name="domain",
                parameter_location=InputLocation.FORM,
                verify_mode=SafeHttpVerifyMode.CMD_ECHO_CANARY,
                payload_candidates=["127.0.0.1; echo $((137*73))"],
                expected_marker="10001",
                auth_ref="AUTH-CSRF",
            )
        )
    )
    assert out.detection_status == DetectionStatus.CONFIRMED
    assert seen
    cookie_hdr, csrf_hdr, form_body = seen[-1]
    assert "sessionid=abc" in cookie_hdr
    assert "csrftoken=tok99" in cookie_hdr
    assert csrf_hdr == "tok99"
    assert "csrfmiddlewaretoken=tok99" in form_body

