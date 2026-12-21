"""Unit tests for Stage 7 Blackbox Canary Probe Core & Guardrails."""

from __future__ import annotations

import asyncio
from pathlib import Path

import httpx
import pytest
from pydantic import ValidationError
from test_analysis.fixtures import FIXED_TIME, make_endpoint, make_scope_rules

from websecuritycheck.domain.analysis_models import (
    ConfidenceLevel,
    InputCandidate,
    VulnerabilityCategory,
)
from websecuritycheck.domain.enums import DiscoverySource, InputLocation, TestingMode
from websecuritycheck.domain.models import TargetModel
from websecuritycheck.triage import (
    CanaryConfig,
    CanarySignalRecord,
    CanaryStopReason,
    redact_headers,
    redact_text,
    run_blackbox_canary_triage,
)


def test_canary_signal_record_enforces_medium_confidence_cap_and_provenance() -> None:
    sig = CanarySignalRecord(
        signal_id="CAN-001",
        detector_id="sqli_canary",
        vulnerability_category=VulnerabilityCategory.SQL_INJECTION,
        endpoint_id="aabbccdd0011",
        input_ref="INP-001",
        parameter_name="q",
        location=InputLocation.QUERY,
        confidence=ConfidenceLevel.MEDIUM,
        rationale="SQLite syntax error differential observed",
        evidence_refs=("CAN-EVD-001",),
    )
    assert sig.provenance == "BLACKBOX_CANARY"
    assert sig.is_confirmed_vulnerability is False
    assert sig.confidence == ConfidenceLevel.MEDIUM
    assert CanaryConfig().enable_blackbox_canary is False
    assert CanaryStopReason.RATE_LIMITED == "RATE_LIMITED"

    with pytest.raises(ValidationError):
        CanarySignalRecord(
            signal_id="CAN-002",
            detector_id="sqli_canary",
            vulnerability_category=VulnerabilityCategory.SQL_INJECTION,
            endpoint_id="aabbccdd0011",
            input_ref="INP-001",
            parameter_name="q",
            location=InputLocation.QUERY,
            confidence=ConfidenceLevel.HIGH,
            rationale="Must be rejected",
            evidence_refs=("CAN-EVD-001",),
        )


def test_canary_redaction_strips_auth_headers_cookies_and_bearer_tokens() -> None:
    redacted_hdrs = redact_headers(
        {
            "Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.secret.sig",
            "Cookie": "session=supersecret",
            "Set-Cookie": "sid=topsecret; HttpOnly",
            "X-API-Key": "sk-live-12345",
            "Content-Type": "application/json",
        }
    )
    assert redacted_hdrs["Authorization"] == "[REDACTED]"
    assert redacted_hdrs["Cookie"] == "[REDACTED]"
    assert redacted_hdrs["Set-Cookie"] == "[REDACTED]"
    assert redacted_hdrs["X-API-Key"] == "[REDACTED]"
    assert redacted_hdrs["Content-Type"] == "application/json"

    scrubbed = redact_text(
        "token=Bearer eyJabc.def.ghi Basic dXNlcjpwYXNz "
        "https://alice:s3cr3t@app.lab.local/cb?access_token=tok123&session_id=sid999"
    )
    assert "eyJabc" not in scrubbed
    assert "dXNlcjpwYXNz" not in scrubbed
    assert "s3cr3t" not in scrubbed
    assert "tok123" not in scrubbed
    assert "sid999" not in scrubbed
    assert "[REDACTED]" in scrubbed

    with pytest.raises(ValidationError):
        CanaryConfig(extra_headers={"X-Bad": "val\r\nInjected: 1"})


def _make_target_and_inputs(
    endpoints_spec: list[tuple[str, str, str]],
    *,
    authorized_scope: list[str] | None = None,
    include_scope_rules: bool = True,
) -> tuple[TargetModel, list[InputCandidate]]:
    endpoints = []
    inputs = []
    for idx, (origin, path, method) in enumerate(endpoints_spec, start=1):
        ep = make_endpoint(
            origin=origin,
            path=path,
            method=method,
            discovery_sources=[DiscoverySource.HTTP_OBSERVATION],
            evidence_refs=["EVD-001"],
        )
        endpoints.append(ep)
        inputs.append(
            InputCandidate(
                input_id=f"INP-{idx:03d}",
                endpoint_id=ep.endpoint_id,
                location=InputLocation.QUERY if method == "GET" else InputLocation.FORM,
                parameter_name="q",
                discovery_sources=[DiscoverySource.HTTP_OBSERVATION],
                evidence_refs=["EVD-001"],
            )
        )
    scope_rules = (
        make_scope_rules(
            target=authorized_scope[0] if authorized_scope else "https://app.lab.local",
            authorized_scope=authorized_scope or ["https://app.lab.local"],
            testing_mode=TestingMode.BLACKBOX,
        )
        if include_scope_rules
        else None
    )
    tm = TargetModel(
        target_id="TGT-001",
        assessment_id="ASM-001",
        last_updated=FIXED_TIME,
        scope_rules=scope_rules,
        endpoints=endpoints,
    )
    return tm, inputs


class _BudgetHogDetector:
    detector_id = "hog"

    async def probe(self, *, endpoint, candidate, baseline, client):
        for i in range(10):
            await client.send_probe(
                method=endpoint.method,
                url=f"{endpoint.origin}{endpoint.path}?{candidate.parameter_name}=p{i}",
                payload_summary=f"p{i}",
            )
        return ()


class _SignalEmittingDetector:
    detector_id = "dummy_sqli"

    async def probe(self, *, endpoint, candidate, baseline, client):
        resp = await client.send_probe(
            method=endpoint.method,
            url=f"{endpoint.origin}{endpoint.path}?{candidate.parameter_name}=test",
            payload_summary="'",
        )
        return (
            CanarySignalRecord(
                signal_id="CAN-001",
                detector_id=self.detector_id,
                vulnerability_category=VulnerabilityCategory.SQL_INJECTION,
                endpoint_id=endpoint.endpoint_id,
                input_ref=candidate.input_id,
                parameter_name=candidate.parameter_name,
                location=candidate.location,
                confidence=ConfidenceLevel.MEDIUM,
                rationale="Differential observed",
                evidence=(resp.evidence,),
                evidence_refs=(resp.evidence.evidence_ref,),
            ),
        )


def test_canary_disabled_by_default_and_missing_scope_send_zero_requests() -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(200, text="ok")

    tm, inputs = _make_target_and_inputs([("https://app.lab.local", "/search", "GET")])
    res_disabled = asyncio.run(
        run_blackbox_canary_triage(
            tm, inputs, config=CanaryConfig(), transport=httpx.MockTransport(handler)
        )
    )
    assert res_disabled.stop_reason == CanaryStopReason.DISABLED
    assert res_disabled.total_requests_sent == 0
    assert calls == 0

    tm_no_scope, inputs_no_scope = _make_target_and_inputs(
        [("https://app.lab.local", "/search", "GET")], include_scope_rules=False
    )
    res_no_scope = asyncio.run(
        run_blackbox_canary_triage(
            tm_no_scope,
            inputs_no_scope,
            config=CanaryConfig(enable_blackbox_canary=True),
            transport=httpx.MockTransport(handler),
        )
    )
    assert res_no_scope.stop_reason == CanaryStopReason.OUT_OF_SCOPE
    assert res_no_scope.total_requests_sent == 0
    assert calls == 0


def test_canary_blocks_out_of_scope_endpoints_with_zero_requests() -> None:
    seen_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_urls.append(str(request.url))
        return httpx.Response(200, text="ok")

    tm, inputs = _make_target_and_inputs(
        [("https://evil.other.test", "/search", "GET")],
        authorized_scope=["https://app.lab.local"],
    )
    res = asyncio.run(
        run_blackbox_canary_triage(
            tm,
            inputs,
            config=CanaryConfig(enable_blackbox_canary=True),
            detectors=(_SignalEmittingDetector(),),
            transport=httpx.MockTransport(handler),
        )
    )
    assert seen_urls == []
    assert res.total_requests_sent == 0
    assert res.inputs_skipped == 1
    assert res.diagnostics[0].reason == CanaryStopReason.OUT_OF_SCOPE


def test_canary_enforces_per_input_and_total_request_budgets() -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(200, text="ok")

    tm, inputs = _make_target_and_inputs(
        [
            ("https://app.lab.local", "/a", "GET"),
            ("https://app.lab.local", "/b", "GET"),
        ]
    )
    res = asyncio.run(
        run_blackbox_canary_triage(
            tm,
            inputs,
            config=CanaryConfig(
                enable_blackbox_canary=True,
                max_requests_per_input=3,
                max_total_requests=5,
            ),
            detectors=(_BudgetHogDetector(),),
            transport=httpx.MockTransport(handler),
        )
    )
    assert res.stop_reason == CanaryStopReason.BUDGET_EXHAUSTED
    assert res.total_requests_sent == 5
    assert calls == 5


def test_canary_skips_delete_put_patch_and_destructive_post_paths() -> None:
    seen_paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_paths.append(f"{request.method} {request.url.path}")
        return httpx.Response(200, text="ok")

    tm, inputs = _make_target_and_inputs(
        [
            ("https://app.lab.local", "/api/items", "DELETE"),
            ("https://app.lab.local", "/api/items", "PUT"),
            ("https://app.lab.local", "/api/items", "PATCH"),
            ("https://app.lab.local", "/api/users/delete", "POST"),
            ("https://app.lab.local", "/checkout", "POST"),
            ("https://app.lab.local", "/logout", "POST"),
            ("https://app.lab.local", "/search", "GET"),
        ]
    )
    res = asyncio.run(
        run_blackbox_canary_triage(
            tm,
            inputs,
            config=CanaryConfig(enable_blackbox_canary=True),
            detectors=(_SignalEmittingDetector(),),
            transport=httpx.MockTransport(handler),
        )
    )
    assert all(p.startswith("GET /search") for p in seen_paths)
    assert res.inputs_tested == 1
    assert res.inputs_skipped == 6
    assert all(d.reason == CanaryStopReason.UNSAFE_METHOD_SKIPPED for d in res.diagnostics)


def test_canary_circuit_breaker_stops_on_429_and_consecutive_401_403() -> None:
    def handler_429(request: httpx.Request) -> httpx.Response:
        return httpx.Response(429, text="Too Many Requests")

    tm, inputs = _make_target_and_inputs(
        [
            ("https://app.lab.local", "/a", "GET"),
            ("https://app.lab.local", "/b", "GET"),
        ]
    )
    res_429 = asyncio.run(
        run_blackbox_canary_triage(
            tm,
            inputs,
            config=CanaryConfig(enable_blackbox_canary=True),
            detectors=(_SignalEmittingDetector(),),
            transport=httpx.MockTransport(handler_429),
        )
    )
    assert res_429.stop_reason == CanaryStopReason.RATE_LIMITED
    assert res_429.total_requests_sent == 1

    def handler_401(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, text="Unauthorized")

    tm4, inputs4 = _make_target_and_inputs(
        [
            ("https://app.lab.local", "/p1", "GET"),
            ("https://app.lab.local", "/p2", "GET"),
            ("https://app.lab.local", "/p3", "GET"),
            ("https://app.lab.local", "/p4", "GET"),
        ]
    )
    res_401 = asyncio.run(
        run_blackbox_canary_triage(
            tm4,
            inputs4,
            config=CanaryConfig(enable_blackbox_canary=True, max_consecutive_auth_failures=3),
            detectors=(_SignalEmittingDetector(),),
            transport=httpx.MockTransport(handler_401),
        )
    )
    assert res_401.stop_reason == CanaryStopReason.AUTH_FAILURE
    assert res_401.total_requests_sent == 3


def test_canary_captures_baseline_and_redacts_credentials_in_evidence() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Set-Cookie": "sid=topsecret; HttpOnly", "Content-Type": "text/html"},
            text="hello Bearer eyJabc.def.ghi",
        )

    tm, inputs = _make_target_and_inputs([("https://app.lab.local", "/search", "GET")])
    res = asyncio.run(
        run_blackbox_canary_triage(
            tm,
            inputs,
            config=CanaryConfig(
                enable_blackbox_canary=True,
                extra_headers={"Authorization": "Bearer secret-jwt", "Cookie": "sid=topsecret"},
            ),
            detectors=(_SignalEmittingDetector(),),
            transport=httpx.MockTransport(handler),
        )
    )
    assert res.stop_reason == CanaryStopReason.COMPLETED
    assert len(res.signals) == 1
    evd = res.signals[0].evidence[0]
    assert evd.request_headers["Authorization"] == "[REDACTED]"
    assert evd.request_headers["Cookie"] == "[REDACTED]"
    assert evd.response_headers["set-cookie"] == "[REDACTED]"
    dumped = res.model_dump_json()
    assert "secret-jwt" not in dumped
    assert "topsecret" not in dumped
    assert "eyJabc.def.ghi" not in dumped


def test_m2_static_analysis_never_imports_triage() -> None:
    analysis_root = Path(__file__).resolve().parents[2] / "src" / "websecuritycheck" / "analysis"
    for py_file in analysis_root.rglob("*.py"):
        content = py_file.read_text(encoding="utf-8")
        assert "websecuritycheck.triage" not in content
        assert "from ..triage" not in content


class _OffOriginDetector:
    detector_id = "off_origin"

    async def probe(self, *, endpoint, candidate, baseline, client):
        await client.send_probe(method="GET", url="https://evil.other.test/steal")
        return ()


def test_canary_enforces_excluded_scope_invalid_scope_and_no_redirect_follow() -> None:
    seen_hosts: list[str] = []

    def redirect_handler(request: httpx.Request) -> httpx.Response:
        seen_hosts.append(request.url.host)
        return httpx.Response(302, headers={"Location": "https://evil.other.test/redirected"})

    # 1. Off-origin 302 redirect is never followed
    tm, inputs = _make_target_and_inputs([("https://app.lab.local", "/search", "GET")])
    res_redir = asyncio.run(
        run_blackbox_canary_triage(
            tm,
            inputs,
            config=CanaryConfig(enable_blackbox_canary=True),
            detectors=(_SignalEmittingDetector(),),
            transport=httpx.MockTransport(redirect_handler),
        )
    )
    assert res_redir.stop_reason == CanaryStopReason.COMPLETED
    assert seen_hosts == ["app.lab.local", "app.lab.local"]

    # 2. excluded_scope blocks matching endpoint with 0 requests
    seen_hosts.clear()
    tm_excl, inputs_excl = _make_target_and_inputs(
        [("https://app.lab.local", "/admin/export", "GET")]
    )
    tm_excl = tm_excl.model_copy(
        update={
            "scope_rules": tm_excl.scope_rules.model_copy(
                update={"excluded_scope": ["https://app.lab.local/admin"]}
            )
        }
    )
    res_excl = asyncio.run(
        run_blackbox_canary_triage(
            tm_excl,
            inputs_excl,
            config=CanaryConfig(enable_blackbox_canary=True),
            detectors=(_SignalEmittingDetector(),),
            transport=httpx.MockTransport(redirect_handler),
        )
    )
    assert seen_hosts == []
    assert res_excl.inputs_skipped == 1
    assert res_excl.diagnostics[0].reason == CanaryStopReason.OUT_OF_SCOPE

    # 3. Invalid authorized_scope fails closed with 0 requests
    tm_bad, inputs_bad = _make_target_and_inputs([("https://app.lab.local", "/search", "GET")])
    tm_bad = tm_bad.model_copy(
        update={
            "scope_rules": tm_bad.scope_rules.model_copy(update={"authorized_scope": ["no-scheme"]})
        }
    )
    res_bad = asyncio.run(
        run_blackbox_canary_triage(
            tm_bad,
            inputs_bad,
            config=CanaryConfig(enable_blackbox_canary=True),
            transport=httpx.MockTransport(redirect_handler),
        )
    )
    assert res_bad.stop_reason == CanaryStopReason.OUT_OF_SCOPE
    assert res_bad.total_requests_sent == 0

    # 4. Detector attempting off-scope URL raises CanaryScopeViolationError (0 requests to evil)
    seen_hosts.clear()
    res_det_scope = asyncio.run(
        run_blackbox_canary_triage(
            tm,
            inputs,
            config=CanaryConfig(enable_blackbox_canary=True),
            detectors=(_OffOriginDetector(),),
            transport=httpx.MockTransport(redirect_handler),
        )
    )
    assert seen_hosts == ["app.lab.local"]  # baseline only
    assert any(d.reason == CanaryStopReason.OUT_OF_SCOPE for d in res_det_scope.diagnostics)


def test_canary_403_breaker_and_non_consecutive_reset() -> None:
    statuses = iter([403, 200, 403, 403, 403])

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(next(statuses, 200), text="resp")

    tm, inputs = _make_target_and_inputs(
        [
            ("https://app.lab.local", "/p1", "GET"),
            ("https://app.lab.local", "/p2", "GET"),
            ("https://app.lab.local", "/p3", "GET"),
            ("https://app.lab.local", "/p4", "GET"),
            ("https://app.lab.local", "/p5", "GET"),
        ]
    )
    res = asyncio.run(
        run_blackbox_canary_triage(
            tm,
            inputs,
            config=CanaryConfig(enable_blackbox_canary=True, max_consecutive_auth_failures=3),
            transport=httpx.MockTransport(handler),
        )
    )
    assert res.stop_reason == CanaryStopReason.AUTH_FAILURE
    assert res.total_requests_sent == 5


class _RemoteErrorDetector:
    detector_id = "remote_err"

    async def probe(self, *, endpoint, candidate, baseline, client):
        await client.send_probe(
            method=endpoint.method,
            url=f"{endpoint.origin}{endpoint.path}?{candidate.parameter_name}=err",
            payload_summary="err",
        )
        return ()


def test_canary_detector_http_error_does_not_abort_remaining_detectors() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if "err" in str(request.url):
            raise httpx.RemoteProtocolError("Server disconnected without sending a response.")
        return httpx.Response(200, text="ok")

    tm, inputs = _make_target_and_inputs([("https://app.lab.local", "/search", "GET")])
    res = asyncio.run(
        run_blackbox_canary_triage(
            tm,
            inputs,
            config=CanaryConfig(enable_blackbox_canary=True),
            detectors=(_RemoteErrorDetector(), _SignalEmittingDetector()),
            transport=httpx.MockTransport(handler),
        )
    )
    assert res.stop_reason == CanaryStopReason.COMPLETED
    assert len(res.signals) == 1
    assert any("Server disconnected" in w for w in res.warnings)


def test_canary_post_form_attaches_csrf_hidden_field_and_redacts_evidence() -> None:
    from urllib.parse import parse_qs

    from websecuritycheck.triage.detectors import SQLiCanaryDetector

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            form = parse_qs(request.content.decode("utf-8"))
            if form.get("csrfmiddlewaretoken", [""])[0] != "secret_csrf_val":
                return httpx.Response(403, text="CSRF verification failed")
            if form.get("q", [""])[0] == "'":
                return httpx.Response(500, text="SQLITE_ERROR: near quote")
        return httpx.Response(200, text="ok")

    tm, raw_inputs = _make_target_and_inputs(
        [("https://app.lab.local", "/sql_lab", "POST")],
    )
    inputs = [inp.model_copy(update={"location": InputLocation.FORM}) for inp in raw_inputs]
    res = asyncio.run(
        run_blackbox_canary_triage(
            tm,
            inputs,
            config=CanaryConfig(
                enable_blackbox_canary=True,
                default_form_fields={"csrfmiddlewaretoken": "secret_csrf_val"},
            ),
            detectors=(SQLiCanaryDetector(),),
            transport=httpx.MockTransport(handler),
        )
    )
    assert len(res.signals) == 1
    assert "secret_csrf_val" not in res.model_dump_json()


def test_unauthenticated_canary_does_not_trip_auth_breaker_on_401_login() -> None:
    import json

    from websecuritycheck.triage.detectors import SQLiCanaryDetector

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            body = json.loads(request.content.decode("utf-8"))
            val = str(body.get("email", ""))
            if val == "'":
                return httpx.Response(500, text="SQLITE_ERROR: near quote syntax error")
            return httpx.Response(401, text="Invalid email or password.")
        return httpx.Response(200, text="ok")

    ep = make_endpoint(
        origin="https://app.lab.local",
        path="/rest/user/login",
        method="POST",
        discovery_sources=[DiscoverySource.HTTP_OBSERVATION],
        evidence_refs=["EVD-001"],
    )
    inputs = [
        InputCandidate(
            input_id="INP-001",
            endpoint_id=ep.endpoint_id,
            location=InputLocation.JSON_BODY,
            parameter_name="email",
            discovery_sources=[DiscoverySource.HTTP_OBSERVATION],
            evidence_refs=["EVD-001"],
        ),
        InputCandidate(
            input_id="INP-002",
            endpoint_id=ep.endpoint_id,
            location=InputLocation.JSON_BODY,
            parameter_name="password",
            discovery_sources=[DiscoverySource.HTTP_OBSERVATION],
            evidence_refs=["EVD-001"],
        ),
    ]
    tm = TargetModel(
        target_id="TGT-001",
        assessment_id="ASM-001",
        last_updated=FIXED_TIME,
        scope_rules=make_scope_rules(
            target="https://app.lab.local",
            authorized_scope=["https://app.lab.local"],
            testing_mode=TestingMode.BLACKBOX,
        ),
        endpoints=[ep],
    )
    res = asyncio.run(
        run_blackbox_canary_triage(
            tm,
            inputs,
            config=CanaryConfig(enable_blackbox_canary=True, extra_headers={}),
            detectors=(SQLiCanaryDetector(),),
            transport=httpx.MockTransport(handler),
        )
    )
    assert res.stop_reason == CanaryStopReason.COMPLETED
    assert any(s.vulnerability_category == VulnerabilityCategory.SQL_INJECTION for s in res.signals)
