"""Characterization tests for canary baseline truncation FP fix & dual-eval probe."""

from __future__ import annotations

import asyncio
import hashlib
from urllib.parse import parse_qs

import httpx
from test_analysis.fixtures import FIXED_TIME, make_endpoint, make_scope_rules

from websecuritycheck.domain.analysis_models import InputCandidate
from websecuritycheck.domain.enums import DiscoverySource, InputLocation, TestingMode
from websecuritycheck.domain.models import EndpointDefinition, TargetModel
from websecuritycheck.triage import (
    DBMS_ERROR_SIGNATURES,
    CanaryBaseline,
    CanaryConfig,
    CanaryEvidence,
    CanaryHttpResponse,
    CMDiCanaryDetector,
    SQLiCanaryDetector,
    SSTICanaryDetector,
    XSSCanaryDetector,
    run_blackbox_canary_triage,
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


def test_ssti_and_cmdi_do_not_fp_when_expected_tokens_appear_after_byte_500() -> None:
    padding = "<html><body>" + ("x" * 700)
    ep_ssti = make_endpoint(method="GET", path="/article-ssti")
    ep_cmdi = make_endpoint(method="GET", path="/article-cmdi")
    target = _make_target((ep_ssti, ep_cmdi))
    inputs = (
        _make_input(input_id="INP-001", endpoint_id=ep_ssti.endpoint_id, name="q"),
        _make_input(input_id="INP-002", endpoint_id=ep_cmdi.endpoint_id, name="cmd"),
    )

    def handler(request: httpx.Request) -> httpx.Response:
        qs = parse_qs(request.url.query.decode("utf-8"))
        if request.url.path == "/article-ssti":
            q = qs.get("q", [""])[0]
            if q == "{{7*7}}":
                return httpx.Response(
                    200,
                    headers={"Content-Type": "text/html"},
                    text=f"{padding}<p>Price: 49</p></body></html>",
                )
            if q == "{{7*8}}":
                return httpx.Response(
                    200,
                    headers={"Content-Type": "text/html"},
                    text=f"{padding}<p>Price: 56</p></body></html>",
                )
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html"},
                text=f"{padding}<p>Price: 49 and 56</p></body></html>",
            )
        if request.url.path == "/article-cmdi":
            cmd = qs.get("cmd", [""])[0]
            if cmd == "; echo $((137*73))":
                return httpx.Response(
                    200,
                    headers={"Content-Type": "text/html"},
                    text=f"{padding}<p>Build 10001</p></body></html>",
                )
            if cmd == "; echo $((139*71))":
                return httpx.Response(
                    200,
                    headers={"Content-Type": "text/html"},
                    text=f"{padding}<p>Build 9869</p></body></html>",
                )
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html"},
                text=f"{padding}<p>Build 10001 / 9869</p></body></html>",
            )
        return httpx.Response(404)

    result = asyncio.run(
        run_blackbox_canary_triage(
            target,
            inputs,
            config=CanaryConfig(enable_blackbox_canary=True, max_requests_per_input=10),
            detectors=(SSTICanaryDetector(), CMDiCanaryDetector()),
            transport=httpx.MockTransport(handler),
        )
    )
    assert result.signals == ()


def test_sqli_and_xss_do_not_fp_when_baseline_marker_appears_after_byte_500() -> None:
    padding = "<html><body>" + ("y" * 700)
    ep_sqli = make_endpoint(method="GET", path="/docs-sqli")
    ep_xss = make_endpoint(method="GET", path="/docs-xss")
    target = _make_target((ep_sqli, ep_xss))
    inputs = (
        _make_input(input_id="INP-001", endpoint_id=ep_sqli.endpoint_id, name="q"),
        _make_input(input_id="INP-002", endpoint_id=ep_xss.endpoint_id, name="q"),
    )

    def handler(request: httpx.Request) -> httpx.Response:
        qs = parse_qs(request.url.query.decode("utf-8"))
        q = qs.get("q", [""])[0]
        if request.url.path == "/docs-sqli":
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html"},
                text=f"{padding}<p>Example: SQLITE_ERROR (ref={len(q)})</p></body></html>",
            )
        if request.url.path == "/docs-xss":
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html"},
                text=f"{padding}<p>Example: wsc9x4k<'\" (ref={len(q)})</p></body></html>",
            )
        return httpx.Response(404)

    result = asyncio.run(
        run_blackbox_canary_triage(
            target,
            inputs,
            config=CanaryConfig(enable_blackbox_canary=True, max_requests_per_input=6),
            detectors=(SQLiCanaryDetector(), XSSCanaryDetector()),
            transport=httpx.MockTransport(handler),
        )
    )
    assert result.signals == ()


def test_canary_baseline_keeps_body_excerpt_bounded_and_does_not_serialize_full_body() -> None:
    padding = "<html><body>" + ("z" * 900) + "49 56 Bearer secret_tok_xyz</body></html>"
    ep = make_endpoint(method="GET", path="/page")
    target = _make_target((ep,))
    inputs = (_make_input(input_id="INP-001", endpoint_id=ep.endpoint_id, name="q"),)
    captured_baselines: list[CanaryBaseline] = []

    class _SpyDetector:
        detector_id = "spy"

        async def probe(
            self,
            *,
            endpoint,
            candidate,
            baseline,
            client,
        ):
            captured_baselines.append(baseline)
            assert len(baseline.body_excerpt) <= 500 + len("...[truncated]")
            assert baseline.body_excerpt.endswith("...[truncated]")
            dumped = baseline.model_dump_json()
            assert "secret_tok_xyz" not in dumped
            assert ("z" * 600) not in dumped
            assert "49 56" in client.get_baseline_body(baseline)
            return ()

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"Content-Type": "text/html"}, text=padding)

    asyncio.run(
        run_blackbox_canary_triage(
            target,
            inputs,
            config=CanaryConfig(enable_blackbox_canary=True, max_requests_per_input=3),
            detectors=(_SpyDetector(),),
            transport=httpx.MockTransport(handler),
        )
    )
    assert len(captured_baselines) == 1
    assert set(CanaryBaseline.model_fields) == {
        "url",
        "method",
        "status_code",
        "content_type",
        "body_length",
        "body_sha256",
        "headers",
        "body_excerpt",
    }


def test_canary_http_response_utf8_metrics_and_dbms_export() -> None:
    body = "héllo 世界"
    encoded = body.encode("utf-8")
    evd = CanaryEvidence(
        evidence_ref="CAN-EVD-001",
        method="GET",
        url="https://shop.lab.local/test",
        status_code=200,
    )
    resp = CanaryHttpResponse(
        method="GET",
        url="https://shop.lab.local/test",
        status_code=200,
        headers={},
        body_text=body,
        evidence=evd,
    )
    assert resp.body_length == len(encoded)
    assert resp.body_sha256 == hashlib.sha256(encoded).hexdigest()
    assert "SQLITE_ERROR" in DBMS_ERROR_SIGNATURES
    assert "ER_PARSE_ERROR" in DBMS_ERROR_SIGNATURES
