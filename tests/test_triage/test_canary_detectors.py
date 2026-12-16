"""Unit tests for Stage 8 Lightweight A05:2025 Canary Detectors."""

from __future__ import annotations

import asyncio
import json
from urllib.parse import parse_qs

import httpx
from test_analysis.fixtures import FIXED_TIME, make_endpoint, make_scope_rules

from websecuritycheck.domain.analysis_models import (
    ConfidenceLevel,
    InputCandidate,
    VulnerabilityCategory,
)
from websecuritycheck.domain.enums import DiscoverySource, InputLocation, TestingMode
from websecuritycheck.domain.models import EndpointDefinition, TargetModel
from websecuritycheck.triage import CanaryConfig, CanaryDetector, run_blackbox_canary_triage
from websecuritycheck.triage.detectors import (
    CRLFCanaryDetector,
    NoSQLiCanaryDetector,
    SQLiCanaryDetector,
    SSTICanaryDetector,
    XSSCanaryDetector,
    build_default_a05_canary_detectors,
)


def _make_target(endpoints: tuple[EndpointDefinition, ...]) -> TargetModel:
    return TargetModel(
        target_id="TGT-001",
        assessment_id="ASM-001",
        last_updated=FIXED_TIME,
        scope_rules=make_scope_rules(
            target="https://shop.lab.local",
            authorized_scope=["https://shop.lab.local"],
            testing_mode=TestingMode.BLACKBOX,
        ),
        endpoints=list(endpoints),
    )


def _make_input(
    *,
    input_id: str,
    endpoint_id: str,
    name: str,
    location: InputLocation = InputLocation.QUERY,
) -> InputCandidate:
    return InputCandidate(
        input_id=input_id,
        endpoint_id=endpoint_id,
        parameter_name=name,
        location=location,
        discovery_sources=[DiscoverySource.CRAWLER],
        evidence_refs=["EVD-001"],
    )


def test_sqli_canary_detects_dbms_error_and_quote_differential() -> None:
    ep_err = make_endpoint(method="GET", path="/search")
    ep_diff = make_endpoint(method="GET", path="/items")
    target = _make_target((ep_err, ep_diff))
    inputs = (
        _make_input(input_id="INP-001", endpoint_id=ep_err.endpoint_id, name="q"),
        _make_input(input_id="INP-002", endpoint_id=ep_diff.endpoint_id, name="id"),
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/search":
            q = parse_qs(request.url.query.decode("utf-8")).get("q", [""])[0]
            if q == "'":
                return httpx.Response(500, text='SQLITE_ERROR: near "\'": syntax error')
            return httpx.Response(200, json={"results": []})
        if request.url.path == "/items":
            val = parse_qs(request.url.query.decode("utf-8")).get("id", [""])[0]
            if val == "'":
                return httpx.Response(500, text="Internal Server Error")
            return httpx.Response(200, json={"items": []})
        return httpx.Response(404)

    result = asyncio.run(
        run_blackbox_canary_triage(
            target,
            inputs,
            config=CanaryConfig(enable_blackbox_canary=True, max_requests_per_input=5),
            detectors=(SQLiCanaryDetector(),),
            transport=httpx.MockTransport(handler),
        )
    )

    assert len(result.signals) == 2
    by_ep = {s.endpoint_id: s for s in result.signals}
    sig_err = by_ep[ep_err.endpoint_id]
    assert sig_err.detector_id == "sqli_canary"
    assert sig_err.vulnerability_category == VulnerabilityCategory.SQL_INJECTION
    assert sig_err.confidence == ConfidenceLevel.MEDIUM
    assert sig_err.provenance == "BLACKBOX_CANARY"
    assert sig_err.is_confirmed_vulnerability is False
    assert len(sig_err.evidence) >= 1

    sig_diff = by_ep[ep_diff.endpoint_id]
    assert sig_diff.detector_id == "sqli_canary"
    assert sig_diff.vulnerability_category == VulnerabilityCategory.SQL_INJECTION
    assert sig_diff.confidence in {ConfidenceLevel.LOW, ConfidenceLevel.MEDIUM}


def test_sqli_canary_detects_parenthesized_closing_quote() -> None:
    ep = make_endpoint(method="GET", path="/rest/products/search")
    target = _make_target((ep,))
    inputs = (_make_input(input_id="INP-001", endpoint_id=ep.endpoint_id, name="q"),)

    def handler(request: httpx.Request) -> httpx.Response:
        q = parse_qs(request.url.query.decode("utf-8")).get("q", [""])[0]
        if q == "'))":
            return httpx.Response(500, text="SQLITE_ERROR: near \")\": syntax error")
        return httpx.Response(200, json={"data": []})

    result = asyncio.run(
        run_blackbox_canary_triage(
            target,
            inputs,
            config=CanaryConfig(enable_blackbox_canary=True, max_requests_per_input=5),
            detectors=(SQLiCanaryDetector(),),
            transport=httpx.MockTransport(handler),
        )
    )

    assert len(result.signals) == 1
    assert result.signals[0].vulnerability_category == VulnerabilityCategory.SQL_INJECTION
    assert result.signals[0].confidence == ConfidenceLevel.MEDIUM


def test_sqli_canary_suppresses_constant_500_and_baseline_error_fp() -> None:
    ep_const = make_endpoint(method="GET", path="/safe-const-500")
    ep_base_err = make_endpoint(method="GET", path="/safe-baseline-err")
    target = _make_target((ep_const, ep_base_err))
    inputs = (
        _make_input(input_id="INP-001", endpoint_id=ep_const.endpoint_id, name="id"),
        _make_input(input_id="INP-002", endpoint_id=ep_base_err.endpoint_id, name="q"),
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/safe-const-500":
            val = parse_qs(request.url.query.decode("utf-8")).get("id", [""])[0]
            if val == "wsc_baseline_1":
                return httpx.Response(200, text="ok")
            return httpx.Response(500, text="Validation failed for non-numeric input")
        if request.url.path == "/safe-baseline-err":
            return httpx.Response(500, text="SQLITE_ERROR: pre-existing debug banner")
        return httpx.Response(404)

    result = asyncio.run(
        run_blackbox_canary_triage(
            target,
            inputs,
            config=CanaryConfig(enable_blackbox_canary=True, max_requests_per_input=5),
            detectors=(SQLiCanaryDetector(),),
            transport=httpx.MockTransport(handler),
        )
    )

    assert result.signals == ()


def test_xss_canary_detects_unencoded_html_reflection() -> None:
    ep_full = make_endpoint(method="GET", path="/greet")
    ep_attr = make_endpoint(method="GET", path="/profile")
    target = _make_target((ep_full, ep_attr))
    inputs = (
        _make_input(input_id="INP-001", endpoint_id=ep_full.endpoint_id, name="name"),
        _make_input(input_id="INP-002", endpoint_id=ep_attr.endpoint_id, name="bio"),
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/greet":
            name = parse_qs(request.url.query.decode("utf-8")).get("name", [""])[0]
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html; charset=utf-8"},
                text=f"<html><body>Hello {name}</body></html>",
            )
        if request.url.path == "/profile":
            bio = parse_qs(request.url.query.decode("utf-8")).get("bio", [""])[0]
            cleaned = bio.replace(">", "")
            return httpx.Response(
                200,
                headers={"Content-Type": "application/xhtml+xml"},
                text=f"<div data-bio='{cleaned}'></div>",
            )
        return httpx.Response(404)

    result = asyncio.run(
        run_blackbox_canary_triage(
            target,
            inputs,
            config=CanaryConfig(enable_blackbox_canary=True, max_requests_per_input=5),
            detectors=(XSSCanaryDetector(),),
            transport=httpx.MockTransport(handler),
        )
    )

    assert len(result.signals) == 2
    for sig in result.signals:
        assert sig.detector_id == "xss_canary"
        assert sig.vulnerability_category == VulnerabilityCategory.XSS
        assert sig.confidence == ConfidenceLevel.MEDIUM


def test_xss_canary_suppresses_json_and_html_escaped_fp() -> None:
    ep_json = make_endpoint(method="GET", path="/api/echo")
    ep_esc = make_endpoint(method="GET", path="/safe-escaped")
    target = _make_target((ep_json, ep_esc))
    inputs = (
        _make_input(input_id="INP-001", endpoint_id=ep_json.endpoint_id, name="q"),
        _make_input(input_id="INP-002", endpoint_id=ep_esc.endpoint_id, name="q"),
    )
    probe_count_json = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal probe_count_json
        if request.url.path == "/api/echo":
            probe_count_json += 1
            q = parse_qs(request.url.query.decode("utf-8")).get("q", [""])[0]
            return httpx.Response(
                200,
                headers={"Content-Type": "application/json"},
                text=json.dumps({"q": q}),
            )
        if request.url.path == "/safe-escaped":
            q = parse_qs(request.url.query.decode("utf-8")).get("q", [""])[0]
            escaped = (
                q.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace('"', "&quot;")
                .replace("'", "&#x27;")
            )
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html; charset=utf-8"},
                text=f"<html><body>{escaped}</body></html>",
            )
        return httpx.Response(404)

    result = asyncio.run(
        run_blackbox_canary_triage(
            target,
            inputs,
            config=CanaryConfig(enable_blackbox_canary=True, max_requests_per_input=5),
            detectors=(XSSCanaryDetector(),),
            transport=httpx.MockTransport(handler),
        )
    )

    assert result.signals == ()
    assert probe_count_json == 1  # Early exit on non-HTML baseline without sending XSS probe


def test_ssti_canary_detects_evaluated_math_expressions() -> None:
    ep_jinja = make_endpoint(method="GET", path="/render-jinja")
    ep_el = make_endpoint(method="GET", path="/render-el")
    target = _make_target((ep_jinja, ep_el))
    inputs = (
        _make_input(input_id="INP-001", endpoint_id=ep_jinja.endpoint_id, name="tpl"),
        _make_input(input_id="INP-002", endpoint_id=ep_el.endpoint_id, name="expr"),
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/render-jinja":
            tpl = parse_qs(request.url.query.decode("utf-8")).get("tpl", [""])[0]
            if tpl == "{{7*7}}":
                return httpx.Response(200, text="Result: 49")
            if tpl == "{{7*8}}":
                return httpx.Response(200, text="Result: 56")
            return httpx.Response(200, text=f"Result: {tpl}")
        if request.url.path == "/render-el":
            expr = parse_qs(request.url.query.decode("utf-8")).get("expr", [""])[0]
            if expr == "${7*7}":
                return httpx.Response(200, text="Out=49")
            if expr == "${7*8}":
                return httpx.Response(200, text="Out=56")
            return httpx.Response(200, text=f"Out={expr}")
        return httpx.Response(404)

    result = asyncio.run(
        run_blackbox_canary_triage(
            target,
            inputs,
            config=CanaryConfig(enable_blackbox_canary=True, max_requests_per_input=10),
            detectors=(SSTICanaryDetector(),),
            transport=httpx.MockTransport(handler),
        )
    )

    assert len(result.signals) == 2
    for sig in result.signals:
        assert sig.detector_id == "ssti_canary"
        assert sig.vulnerability_category == VulnerabilityCategory.SSTI
        assert sig.confidence == ConfidenceLevel.MEDIUM


def test_ssti_canary_suppresses_baseline_49_and_single_echo_fp() -> None:
    ep_base49 = make_endpoint(method="GET", path="/safe-price")
    ep_echo = make_endpoint(method="GET", path="/safe-echo")
    ep_coincidence = make_endpoint(method="GET", path="/safe-no-56")
    target = _make_target((ep_base49, ep_echo, ep_coincidence))
    inputs = (
        _make_input(input_id="INP-001", endpoint_id=ep_base49.endpoint_id, name="q"),
        _make_input(input_id="INP-002", endpoint_id=ep_echo.endpoint_id, name="q"),
        _make_input(input_id="INP-003", endpoint_id=ep_coincidence.endpoint_id, name="q"),
    )

    def handler(request: httpx.Request) -> httpx.Response:
        q = parse_qs(request.url.query.decode("utf-8")).get("q", [""])[0]
        if request.url.path == "/safe-price":
            return httpx.Response(200, text="Price: $49 and $56")
        if request.url.path == "/safe-echo":
            return httpx.Response(200, text=f"You searched: {q} (49 items)")
        if request.url.path == "/safe-no-56":
            if q == "{{7*7}}":
                return httpx.Response(200, text="Item #49")
            return httpx.Response(200, text="Item #10")
        return httpx.Response(404)

    result = asyncio.run(
        run_blackbox_canary_triage(
            target,
            inputs,
            config=CanaryConfig(enable_blackbox_canary=True, max_requests_per_input=10),
            detectors=(SSTICanaryDetector(),),
            transport=httpx.MockTransport(handler),
        )
    )

    assert result.signals == ()


def test_crlf_canary_detects_response_header_injection() -> None:
    ep_query = make_endpoint(method="GET", path="/redirect")
    ep_form = make_endpoint(method="POST", path="/prefs")
    target = _make_target((ep_query, ep_form))
    inputs = (
        _make_input(input_id="INP-001", endpoint_id=ep_query.endpoint_id, name="next"),
        _make_input(
            input_id="INP-002",
            endpoint_id=ep_form.endpoint_id,
            name="lang",
            location=InputLocation.FORM,
        ),
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/redirect":
            raw_q = request.url.query.decode("utf-8")
            if "%0d%0aX-Wsc-Canary:1" in raw_q or "%0d%0aX-Wsc-Canary%3A1" in raw_q:
                return httpx.Response(302, headers={"Location": "/", "X-Wsc-Canary": "1"})
            return httpx.Response(302, headers={"Location": "/"})
        if request.url.path == "/prefs":
            body = request.content.decode("utf-8")
            if "X-Wsc-Canary" in body:
                return httpx.Response(200, headers={"x-wsc-canary": "1"}, text="saved")
            return httpx.Response(200, text="saved")
        return httpx.Response(404)

    result = asyncio.run(
        run_blackbox_canary_triage(
            target,
            inputs,
            config=CanaryConfig(enable_blackbox_canary=True, max_requests_per_input=5),
            detectors=(CRLFCanaryDetector(),),
            transport=httpx.MockTransport(handler),
        )
    )

    assert len(result.signals) == 2
    for sig in result.signals:
        assert sig.detector_id == "crlf_canary"
        assert sig.vulnerability_category == VulnerabilityCategory.CRLF_INJECTION
        assert sig.confidence == ConfidenceLevel.MEDIUM


def test_crlf_canary_suppresses_body_only_reflection_and_stripped_newline_fp() -> None:
    ep_body = make_endpoint(method="GET", path="/safe-body-crlf")
    ep_strip = make_endpoint(method="GET", path="/safe-stripped")
    target = _make_target((ep_body, ep_strip))
    inputs = (
        _make_input(input_id="INP-001", endpoint_id=ep_body.endpoint_id, name="q"),
        _make_input(input_id="INP-002", endpoint_id=ep_strip.endpoint_id, name="q"),
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/safe-body-crlf":
            return httpx.Response(200, text="Echo: wsc\r\nX-Wsc-Canary: 1")
        if request.url.path == "/safe-stripped":
            return httpx.Response(200, text="Echo: wscX-Wsc-Canary: 1")
        return httpx.Response(404)

    result = asyncio.run(
        run_blackbox_canary_triage(
            target,
            inputs,
            config=CanaryConfig(enable_blackbox_canary=True, max_requests_per_input=5),
            detectors=(CRLFCanaryDetector(),),
            transport=httpx.MockTransport(handler),
        )
    )

    assert result.signals == ()


def test_nosqli_canary_detects_operator_injection_on_query_and_json() -> None:
    ep_query = make_endpoint(method="GET", path="/users")
    ep_json = make_endpoint(method="POST", path="/login")
    target = _make_target((ep_query, ep_json))
    inputs = (
        _make_input(
            input_id="INP-001",
            endpoint_id=ep_query.endpoint_id,
            name="user",
            location=InputLocation.QUERY,
        ),
        _make_input(
            input_id="INP-002",
            endpoint_id=ep_json.endpoint_id,
            name="username",
            location=InputLocation.JSON_BODY,
        ),
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/users":
            qs = parse_qs(request.url.query.decode("utf-8"))
            if "user[$ne]" in qs:
                return httpx.Response(
                    200,
                    json=[{"id": 1, "user": "admin"}, {"id": 2, "user": "alice"}],
                )
            return httpx.Response(200, json=[])
        if request.url.path == "/login":
            payload = json.loads(request.content.decode("utf-8"))
            if isinstance(payload.get("username"), dict) and "$ne" in payload["username"]:
                return httpx.Response(200, json={"ok": True, "user": "admin"})
            return httpx.Response(401, json={"ok": False})
        return httpx.Response(404)

    result = asyncio.run(
        run_blackbox_canary_triage(
            target,
            inputs,
            config=CanaryConfig(enable_blackbox_canary=True, max_requests_per_input=5),
            detectors=(NoSQLiCanaryDetector(),),
            transport=httpx.MockTransport(handler),
        )
    )

    assert len(result.signals) == 2
    for sig in result.signals:
        assert sig.detector_id == "nosqli_canary"
        assert sig.vulnerability_category == VulnerabilityCategory.NOSQL_INJECTION
        assert sig.confidence == ConfidenceLevel.MEDIUM


def test_nosqli_canary_suppresses_identical_dynamic_and_400_error_fp() -> None:
    ep_same = make_endpoint(method="GET", path="/safe-ignored")
    ep_err = make_endpoint(method="POST", path="/safe-strict-json")
    ep_nonce = make_endpoint(method="GET", path="/safe-dynamic-nonce")
    target = _make_target((ep_same, ep_err, ep_nonce))
    inputs = (
        _make_input(
            input_id="INP-001",
            endpoint_id=ep_same.endpoint_id,
            name="q",
            location=InputLocation.QUERY,
        ),
        _make_input(
            input_id="INP-002",
            endpoint_id=ep_err.endpoint_id,
            name="username",
            location=InputLocation.JSON_BODY,
        ),
        _make_input(
            input_id="INP-003",
            endpoint_id=ep_nonce.endpoint_id,
            name="q",
            location=InputLocation.QUERY,
        ),
    )
    nonce_counter = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal nonce_counter
        if request.url.path == "/safe-ignored":
            return httpx.Response(200, json={"items": []})
        if request.url.path == "/safe-strict-json":
            payload = json.loads(request.content.decode("utf-8"))
            if not isinstance(payload.get("username"), str):
                return httpx.Response(400, json={"error": "username must be string"})
            return httpx.Response(200, json={"ok": False})
        if request.url.path == "/safe-dynamic-nonce":
            nonce_counter += 1
            pad = "x" * (nonce_counter * 25)
            return httpx.Response(200, json={"nonce": nonce_counter, "pad": pad})
        return httpx.Response(404)

    result = asyncio.run(
        run_blackbox_canary_triage(
            target,
            inputs,
            config=CanaryConfig(enable_blackbox_canary=True, max_requests_per_input=5),
            detectors=(NoSQLiCanaryDetector(),),
            transport=httpx.MockTransport(handler),
        )
    )

    assert result.signals == ()


def test_build_default_a05_canary_detectors_returns_ordered_protocol_instances() -> None:
    detectors = build_default_a05_canary_detectors()
    assert [d.detector_id for d in detectors] == [
        "sqli_canary",
        "xss_canary",
        "ssti_canary",
        "crlf_canary",
        "nosqli_canary",
        "cmdi_canary",
    ]
    assert all(isinstance(d, CanaryDetector) for d in detectors)


def test_sqli_canary_suppresses_benign_ora_substring_and_200_ambiguous_keyword() -> None:
    ep_ora = make_endpoint(method="GET", path="/packages")
    ep_odbc = make_endpoint(method="GET", path="/docs")
    target = _make_target((ep_ora, ep_odbc))
    inputs = (
        _make_input(input_id="INP-001", endpoint_id=ep_ora.endpoint_id, name="q"),
        _make_input(input_id="INP-002", endpoint_id=ep_odbc.endpoint_id, name="q"),
    )

    def handler(request: httpx.Request) -> httpx.Response:
        q = parse_qs(request.url.query.decode("utf-8")).get("q", [""])[0]
        if q == "wsc_baseline_1":
            return httpx.Response(200, json={"items": []})
        if request.url.path == "/packages":
            return httpx.Response(200, json={"items": ["aurora-theme", "fedora-40"]})
        if request.url.path == "/docs":
            return httpx.Response(200, json={"items": ["ODBC driver guide", "SQLSTATE overview"]})
        return httpx.Response(404)

    result = asyncio.run(
        run_blackbox_canary_triage(
            target,
            inputs,
            config=CanaryConfig(enable_blackbox_canary=True, max_requests_per_input=5),
            detectors=(SQLiCanaryDetector(),),
            transport=httpx.MockTransport(handler),
        )
    )

    assert result.signals == ()


def test_xss_canary_suppresses_attribute_escaped_quotes_fp() -> None:
    ep = make_endpoint(method="GET", path="/search")
    target = _make_target((ep,))
    inputs = (_make_input(input_id="INP-001", endpoint_id=ep.endpoint_id, name="q"),)

    def handler(request: httpx.Request) -> httpx.Response:
        q = parse_qs(request.url.query.decode("utf-8")).get("q", [""])[0]
        escaped = q.replace('"', "&quot;").replace("'", "&#x27;").replace(">", "&gt;")
        return httpx.Response(
            200,
            headers={"Content-Type": "text/html; charset=utf-8"},
            text=f'<input name="q" value="{escaped}">',
        )

    result = asyncio.run(
        run_blackbox_canary_triage(
            target,
            inputs,
            config=CanaryConfig(enable_blackbox_canary=True, max_requests_per_input=5),
            detectors=(XSSCanaryDetector(),),
            transport=httpx.MockTransport(handler),
        )
    )

    assert result.signals == ()


def test_ssti_canary_suppresses_shared_numbers_and_substrings_fp() -> None:
    ep_shared = make_endpoint(method="GET", path="/safe-shared-err")
    ep_sub = make_endpoint(method="GET", path="/safe-substring")
    target = _make_target((ep_shared, ep_sub))
    inputs = (
        _make_input(input_id="INP-001", endpoint_id=ep_shared.endpoint_id, name="q"),
        _make_input(input_id="INP-002", endpoint_id=ep_sub.endpoint_id, name="q"),
    )

    def handler(request: httpx.Request) -> httpx.Response:
        q = parse_qs(request.url.query.decode("utf-8")).get("q", [""])[0]
        if q == "wsc_baseline_1":
            return httpx.Response(200, text="ok")
        if request.url.path == "/safe-shared-err":
            return httpx.Response(400, text="Validation error at line 49, col 56")
        if request.url.path == "/safe-substring":
            if q == "{{7*7}}":
                return httpx.Response(200, text="Code: 1490")
            if q == "{{7*8}}":
                return httpx.Response(200, text="Code: 2560")
        return httpx.Response(200, text="ok")

    result = asyncio.run(
        run_blackbox_canary_triage(
            target,
            inputs,
            config=CanaryConfig(enable_blackbox_canary=True, max_requests_per_input=10),
            detectors=(SSTICanaryDetector(),),
            transport=httpx.MockTransport(handler),
        )
    )

    assert result.signals == ()


def test_nosqli_canary_suppresses_optional_param_fallback_and_tight_budget_fp() -> None:
    ep_opt = make_endpoint(method="GET", path="/safe/sqli")
    ep_dyn = make_endpoint(method="GET", path="/safe/dynamic")
    target = _make_target((ep_opt, ep_dyn))
    inputs = (
        _make_input(input_id="INP-001", endpoint_id=ep_opt.endpoint_id, name="q"),
        _make_input(input_id="INP-002", endpoint_id=ep_dyn.endpoint_id, name="q"),
    )
    dyn_seq = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal dyn_seq
        if request.url.path == "/safe/sqli":
            qs = parse_qs(request.url.query.decode("utf-8"))
            q_val = qs.get("q", [""])[0]
            if q_val == "":
                return httpx.Response(200, json={"items": ["apple", "banana", "cherry"]})
            return httpx.Response(200, json={"items": []})
        if request.url.path == "/safe/dynamic":
            dyn_seq += 1
            return httpx.Response(200, json={"nonce": dyn_seq, "pad": "a" * (dyn_seq * 20)})
        return httpx.Response(404)

    result_opt = asyncio.run(
        run_blackbox_canary_triage(
            target,
            (inputs[0],),
            config=CanaryConfig(enable_blackbox_canary=True, max_requests_per_input=5),
            detectors=(NoSQLiCanaryDetector(),),
            transport=httpx.MockTransport(handler),
        )
    )
    assert result_opt.signals == ()

    result_tight = asyncio.run(
        run_blackbox_canary_triage(
            target,
            (inputs[1],),
            config=CanaryConfig(enable_blackbox_canary=True, max_requests_per_input=3),
            detectors=(NoSQLiCanaryDetector(),),
            transport=httpx.MockTransport(handler),
        )
    )
    assert result_tight.signals == ()


def test_detectors_skip_sensitive_headers_and_avoid_signal_id_collisions() -> None:
    ep = make_endpoint(method="GET", path="/profile")
    target = _make_target((ep,))
    auth_hdr = _make_input(
        input_id="INP-001",
        endpoint_id=ep.endpoint_id,
        name="Authorization",
        location=InputLocation.HEADER,
    )
    q_same_id = _make_input(
        input_id="INP-002",
        endpoint_id=ep.endpoint_id,
        name="a",
        location=InputLocation.QUERY,
    )
    f_same_id = _make_input(
        input_id="INP-002",
        endpoint_id=ep.endpoint_id,
        name="b",
        location=InputLocation.FORM,
    )
    seen_auth_probes = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal seen_auth_probes
        if "authorization" in {k.lower() for k in request.headers}:
            seen_auth_probes += 1
        return httpx.Response(500, text="SQLITE_ERROR: syntax error")

    result_hdr = asyncio.run(
        run_blackbox_canary_triage(
            target,
            (auth_hdr,),
            config=CanaryConfig(enable_blackbox_canary=True, max_requests_per_input=5),
            detectors=(SQLiCanaryDetector(),),
            transport=httpx.MockTransport(handler),
        )
    )
    assert result_hdr.signals == ()
    assert seen_auth_probes == 0

    def handler_sqli(request: httpx.Request) -> httpx.Response:
        if request.url.query and "wsc_baseline_1" in request.url.query.decode("utf-8"):
            return httpx.Response(200, text="ok")
        if request.content and b"wsc_baseline_1" in request.content:
            return httpx.Response(200, text="ok")
        return httpx.Response(500, text="SQLITE_ERROR: syntax error")

    result_ids = asyncio.run(
        run_blackbox_canary_triage(
            target,
            (q_same_id, f_same_id),
            config=CanaryConfig(enable_blackbox_canary=True, max_requests_per_input=5),
            detectors=(SQLiCanaryDetector(),),
            transport=httpx.MockTransport(handler_sqli),
        )
    )
    assert len(result_ids.signals) == 2
    assert len({s.signal_id for s in result_ids.signals}) == 2


def test_canary_prg_post_redirect_follows_same_origin_once_and_blocks_login_redirect() -> None:
    ep_search = make_endpoint(method="POST", path="/app/usersearch")
    ep_protected = make_endpoint(method="POST", path="/app/protected")
    target = _make_target((ep_search, ep_protected))
    inputs = (
        _make_input(
            input_id="INP-001",
            endpoint_id=ep_search.endpoint_id,
            name="login",
            location=InputLocation.FORM,
        ),
        _make_input(
            input_id="INP-002",
            endpoint_id=ep_protected.endpoint_id,
            name="login",
            location=InputLocation.FORM,
        ),
    )
    flash_error = False
    login_hits = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal flash_error, login_hits
        if request.url.path == "/login":
            login_hits += 1
            return httpx.Response(200, text="<html>Login</html>")
        if request.url.path == "/app/usersearch":
            if request.method == "POST":
                body = request.content.decode("utf-8")
                flash_error = "%27" in body or "'" in body
                return httpx.Response(302, headers={"Location": "/app/usersearch"})
            if flash_error:
                return httpx.Response(
                    200,
                    headers={"Content-Type": "text/html"},
                    text="<p>ER_PARSE_ERROR: near '''</p>",
                )
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html"},
                text="<p>Not found</p>",
            )
        if request.url.path == "/app/protected":
            return httpx.Response(302, headers={"Location": "/login"})
        return httpx.Response(404)

    result = asyncio.run(
        run_blackbox_canary_triage(
            target,
            inputs,
            config=CanaryConfig(
                enable_blackbox_canary=True,
                max_requests_per_input=10,
                follow_same_origin_post_redirect=True,
            ),
            detectors=(SQLiCanaryDetector(),),
            transport=httpx.MockTransport(handler),
        )
    )
    assert len(result.signals) == 1
    assert result.signals[0].endpoint_id == ep_search.endpoint_id
    assert result.signals[0].vulnerability_category == VulnerabilityCategory.SQL_INJECTION
    assert login_hits == 0


def test_sqli_canary_ignores_er_parse_error_if_present_in_baseline() -> None:
    ep = make_endpoint(method="GET", path="/docs/mysql-errors")
    target = _make_target((ep,))
    inputs = (_make_input(input_id="INP-001", endpoint_id=ep.endpoint_id, name="q"),)

    def handler(request: httpx.Request) -> httpx.Response:
        q = parse_qs(request.url.query.decode("utf-8")).get("q", [""])[0]
        return httpx.Response(
            200,
            text=f"MySQL guide: ER_PARSE_ERROR explanation (query={q})",
        )

    result = asyncio.run(
        run_blackbox_canary_triage(
            target,
            inputs,
            config=CanaryConfig(enable_blackbox_canary=True, max_requests_per_input=5),
            detectors=(SQLiCanaryDetector(),),
            transport=httpx.MockTransport(handler),
        )
    )
    assert result.signals == ()


def test_xss_canary_probes_when_baseline_is_302_and_blocks_json_fp() -> None:
    ep_html = make_endpoint(method="POST", path="/app/products")
    ep_json = make_endpoint(method="POST", path="/api/products")
    target = _make_target((ep_html, ep_json))
    inputs = (
        _make_input(
            input_id="INP-001",
            endpoint_id=ep_html.endpoint_id,
            name="name",
            location=InputLocation.FORM,
        ),
        _make_input(
            input_id="INP-002",
            endpoint_id=ep_json.endpoint_id,
            name="name",
            location=InputLocation.FORM,
        ),
    )

    def handler(request: httpx.Request) -> httpx.Response:
        body = request.content.decode("utf-8")
        if "wsc_baseline_1" in body:
            return httpx.Response(
                302,
                headers={"Content-Type": "text/plain", "Location": "/app/products"},
                text="Found. Redirecting to /app/products",
            )
        if request.url.path == "/app/products":
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html; charset=utf-8"},
                text="<div>Results for wsc9x4k<'\"></div>",
            )
        return httpx.Response(
            200,
            headers={"Content-Type": "application/json"},
            json={"echo": "wsc9x4k<'\">"},
        )

    result = asyncio.run(
        run_blackbox_canary_triage(
            target,
            inputs,
            config=CanaryConfig(enable_blackbox_canary=True, max_requests_per_input=5),
            detectors=(XSSCanaryDetector(),),
            transport=httpx.MockTransport(handler),
        )
    )
    assert len(result.signals) == 1
    assert result.signals[0].endpoint_id == ep_html.endpoint_id
    assert result.signals[0].vulnerability_category == VulnerabilityCategory.XSS


def test_cmdi_canary_detects_dual_shell_arithmetic_and_suppresses_literal_echo_fp() -> None:
    from websecuritycheck.triage import CMDiCanaryDetector

    ep_vuln = make_endpoint(method="GET", path="/vuln/cmdi")
    ep_safe = make_endpoint(method="GET", path="/safe/execfile")
    ep_base = make_endpoint(method="GET", path="/safe/has-10001")
    target = _make_target((ep_vuln, ep_safe, ep_base))
    inputs = (
        _make_input(input_id="INP-001", endpoint_id=ep_vuln.endpoint_id, name="host"),
        _make_input(input_id="INP-002", endpoint_id=ep_safe.endpoint_id, name="host"),
        _make_input(input_id="INP-003", endpoint_id=ep_base.endpoint_id, name="host"),
    )

    def handler(request: httpx.Request) -> httpx.Response:
        host = parse_qs(request.url.query.decode("utf-8")).get("host", [""])[0]
        if request.url.path == "/vuln/cmdi":
            if "$((137*73))" in host:
                return httpx.Response(200, json={"output": "ok\n10001"})
            if "$((139*71))" in host:
                return httpx.Response(200, json={"output": "ok\n9869"})
            return httpx.Response(200, json={"output": host})
        if request.url.path == "/safe/execfile":
            return httpx.Response(200, json={"output": host})
        if request.url.path == "/safe/has-10001":
            return httpx.Response(200, text="Order #10001 and #9869")
        return httpx.Response(404)

    result = asyncio.run(
        run_blackbox_canary_triage(
            target,
            inputs,
            config=CanaryConfig(enable_blackbox_canary=True, max_requests_per_input=10),
            detectors=(CMDiCanaryDetector(),),
            transport=httpx.MockTransport(handler),
        )
    )
    assert len(result.signals) == 1
    sig = result.signals[0]
    assert sig.endpoint_id == ep_vuln.endpoint_id
    assert sig.detector_id == "cmdi_canary"
    assert sig.vulnerability_category == VulnerabilityCategory.OS_COMMAND_INJECTION
    assert sig.confidence == ConfidenceLevel.MEDIUM
