"""Offline contract, adapter, and deterministic verifier tests for Module 3 XSS."""

from __future__ import annotations

import asyncio
import json
from functools import wraps
from pathlib import Path

from mcp_servers.websec_tools.errors import ToolError, envelope
from websecuritycheck.domain.enums import InputLocation
from websecuritycheck.domain.models import ExecutionPolicy
from websecuritycheck.validation import (
    BrowserInteractionCapabilityInput,
    BrowserInteractionCapabilityOutput,
    CapabilityExecutionStatus,
    DalfoxDetectionAdapter,
    DetectionStatus,
    HttpRequestCapabilityOutput,
    InMemoryRequestMaterializer,
    PlaywrightXssAdapter,
    ReflectionContext,
    ResolvedAuthContext,
    XssDetectionCapabilityInput,
    XssDetectionCapabilityOutput,
    XSSProof,
    verify_browser_xss_proofs,
    verify_xss_detection_proofs,
)


def async_test(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        return asyncio.run(function(*args, **kwargs))

    return wrapper


def _ready_baseline() -> HttpRequestCapabilityOutput:
    return HttpRequestCapabilityOutput(
        execution_status=CapabilityExecutionStatus.COMPLETED,
        http_status=200,
        reachable=True,
        auth_failure_detected=False,
        rate_limited=False,
        waf_or_filter_detected=False,
        target_stable=True,
        baseline_ready=True,
        artifact_refs=["art-http-base-1"],
    )


def test_xss_output_models_match_capabilities_catalog_fields():
    catalog = json.loads(
        Path("tactics/schemas/capabilities_catalog.json").read_text(encoding="utf-8")
    )
    caps = {item["id"]: item for item in catalog["capabilities"]}
    assert set(XssDetectionCapabilityOutput.model_fields) == set(
        caps["XSS_DETECTION"]["output_fields"]
    )
    assert set(BrowserInteractionCapabilityOutput.model_fields) == set(
        caps["BROWSER_INTERACTION"]["output_fields"]
    )


@async_test
async def test_dalfox_adapter_confirms_unencoded_http_reflection_and_stores_poc():
    materializer = InMemoryRequestMaterializer()
    materializer.register_auth(
        "auth-1",
        ResolvedAuthContext(headers={"Authorization": "Bearer topsecret-jwt"}),
    )

    async def fake_detect(url: str, parameter_name: str, **kwargs):
        assert kwargs["headers"] == {"Authorization": "Bearer topsecret-jwt"}
        return envelope(
            "dalfox ok",
            {
                "findings": [
                    {
                        "finding_type": "V",
                        "parameter_name": parameter_name,
                        "inject_type": "inHTML-URL",
                        "reflection_context": "HTML_TEXT",
                        "method": "GET",
                        "redacted_payload_summary": (
                            '<script>alert("wsc")</script> Bearer topsecret-jwt'
                        ),
                        "unencoded_chars": ["<", ">", '"'],
                        "executable_poc": '<script>alert("wsc")</script>',
                    }
                ],
                "reflection_detected": True,
                "reflection_contexts": ["HTML_TEXT"],
                "unencoded_chars": ["<", ">", '"'],
                "csp_observed": False,
                "target_stable": True,
                "auth_failure_detected": False,
                "rate_limited": False,
                "waf_or_filter_detected": False,
                "artifact_manifests": [
                    {
                        "artifact_ref": "art-dalfox-run-1",
                        "artifact_type": "TOOL_RAW_OUTPUT",
                        "media_type": "application/json",
                        "redaction_applied": True,
                    }
                ],
            },
        )

    adapter = DalfoxDetectionAdapter(
        authorized_scope=["https://api.example.com"],
        materializer=materializer,
        detect_fn=fake_detect,
    )
    out = await adapter.execute(
        XssDetectionCapabilityInput(
            target_url="https://api.example.com/search",
            method="GET",
            parameter_name="q",
            parameter_location=InputLocation.QUERY,
            auth_ref="auth-1",
            baseline_artifact_refs=["art-http-base-1"],
        ),
        baseline=_ready_baseline(),
    )

    assert out.detection_status == DetectionStatus.CONFIRMED
    assert out.needs_browser_verification is False
    assert len(out.proofs) == 1
    assert out.proofs[0].verified is True
    assert "topsecret-jwt" not in (out.proofs[0].redacted_payload_summary or "")
    poc_ref = materializer.latest_candidate_payload_ref("https://api.example.com/search", "q")
    assert poc_ref is not None
    assert materializer.resolve_candidate_payload(poc_ref) == '<script>alert("wsc")</script>'


@async_test
async def test_dalfox_adapter_csp_observed_escalates_without_http_confirmation():
    async def fake_detect(url: str, parameter_name: str, **kwargs):
        return envelope(
            "dalfox csp",
            {
                "findings": [
                    {
                        "finding_type": "V",
                        "parameter_name": parameter_name,
                        "reflection_context": "HTML_TEXT",
                        "unencoded_chars": ["<", ">"],
                        "executable_poc": "<script>alert(1)</script>",
                        "redacted_payload_summary": "<script>alert(1)</script>",
                    }
                ],
                "reflection_detected": True,
                "reflection_contexts": ["HTML_TEXT"],
                "unencoded_chars": ["<", ">"],
                "csp_observed": True,
                "target_stable": True,
                "artifact_manifests": [
                    {
                        "artifact_ref": "art-dalfox-csp-1",
                        "artifact_type": "TOOL_RAW_OUTPUT",
                        "media_type": "application/json",
                        "redaction_applied": True,
                    }
                ],
            },
        )

    adapter = DalfoxDetectionAdapter(
        authorized_scope=["https://api.example.com"],
        detect_fn=fake_detect,
    )
    out = await adapter.execute(
        XssDetectionCapabilityInput(
            target_url="https://api.example.com/search",
            method="GET",
            parameter_name="q",
            parameter_location=InputLocation.QUERY,
            baseline_artifact_refs=["art-http-base-1"],
        ),
        baseline=_ready_baseline(),
    )

    assert out.csp_observed is True
    assert out.needs_browser_verification is True
    assert out.detection_status == DetectionStatus.HEURISTIC_ONLY
    assert out.proofs[0].verified is False


@async_test
async def test_dalfox_adapter_encoded_reflection_stays_not_detected():
    async def fake_detect(url: str, parameter_name: str, **kwargs):
        return envelope(
            "encoded only",
            {
                "findings": [],
                "reflection_detected": True,
                "reflection_contexts": ["HTML_TEXT"],
                "unencoded_chars": [],
                "csp_observed": False,
                "target_stable": True,
                "artifact_manifests": [
                    {
                        "artifact_ref": "art-dalfox-enc-1",
                        "artifact_type": "TOOL_RAW_OUTPUT",
                        "media_type": "application/json",
                        "redaction_applied": True,
                    }
                ],
            },
        )

    adapter = DalfoxDetectionAdapter(
        authorized_scope=["https://api.example.com"],
        detect_fn=fake_detect,
    )
    out = await adapter.execute(
        XssDetectionCapabilityInput(
            target_url="https://api.example.com/search",
            method="GET",
            parameter_name="q",
            parameter_location=InputLocation.QUERY,
            baseline_artifact_refs=["art-http-base-1"],
        ),
        baseline=_ready_baseline(),
    )

    assert out.reflection_detected is True
    assert out.detection_status == DetectionStatus.NOT_DETECTED
    assert out.needs_browser_verification is False
    assert out.proofs == []


@async_test
async def test_dalfox_and_playwright_adapters_fail_closed_on_scope_policy_and_timeout():
    policy = ExecutionPolicy(
        allowed_tool_ids=["http"],
    )
    dalfox_adapter = DalfoxDetectionAdapter(authorized_scope=["https://allowed.example.com"])
    scope_out = await dalfox_adapter.execute(
        XssDetectionCapabilityInput(
            target_url="https://other.example.com/s",
            parameter_name="q",
            parameter_location=InputLocation.QUERY,
            baseline_artifact_refs=["art-base-1"],
        )
    )
    assert scope_out.error_code == "E_SCOPE"

    policy_dalfox = DalfoxDetectionAdapter(policy=policy)
    pol_out = await policy_dalfox.execute(
        XssDetectionCapabilityInput(
            target_url="https://allowed.example.com/s",
            parameter_name="q",
            parameter_location=InputLocation.QUERY,
            baseline_artifact_refs=["art-base-1"],
        )
    )
    assert pol_out.error_code == "E_SCOPE"

    async def timeout_fn(*args, **kwargs):
        raise ToolError("E_TIMEOUT", "timed out")

    pw_timeout = PlaywrightXssAdapter(verify_fn=timeout_fn)
    pw_out = await pw_timeout.execute(
        BrowserInteractionCapabilityInput(
            target_url="https://allowed.example.com/s",
            parameter_name="q",
            parameter_location=InputLocation.DOM,
            canary_token="wsc_canary_1234",
        )
    )
    assert pw_out.execution_status == CapabilityExecutionStatus.TIMEOUT
    assert pw_out.error_code == "E_TIMEOUT"


@async_test
async def test_playwright_adapter_and_verifier_enforce_canary_match_and_csp():
    materializer = InMemoryRequestMaterializer()
    poc_ref = materializer.record_candidate_payload(
        "art-dalfox-poc-1234",
        '<img src=x onerror="window.__websecCanary(\'wsc_can_999\', \'onerror_attr\')">',
        target_url="https://api.example.com/dom",
        parameter_name="q",
    )

    async def fake_verify(url: str, parameter_name: str, **kwargs):
        assert kwargs["candidate_payload"] is not None
        return envelope(
            "matched",
            {
                "js_execution_confirmed": True,
                "matched_canary_token": True,
                "execution_sink": "onerror_attr",
                "csp_blocked": False,
                "artifact_manifests": [
                    {
                        "artifact_ref": "art-browser-trace-1",
                        "artifact_type": "BROWSER_TRACE",
                        "media_type": "application/json",
                        "redaction_applied": True,
                    }
                ],
            },
        )

    adapter = PlaywrightXssAdapter(
        authorized_scope=["https://api.example.com"],
        materializer=materializer,
        verify_fn=fake_verify,
    )
    confirmed = await adapter.execute(
        BrowserInteractionCapabilityInput(
            target_url="https://api.example.com/dom",
            parameter_name="q",
            parameter_location=InputLocation.DOM,
            canary_token="wsc_can_999",
            candidate_payload_ref=poc_ref,
        ),
        baseline=_ready_baseline(),
    )
    assert confirmed.matched_canary_token is True
    assert len(confirmed.proofs) == 1
    assert confirmed.proofs[0].verified is True

    # Verifier rejects claimed verified=True if CSP blocked or canary mismatched
    tampered = BrowserInteractionCapabilityOutput(
        execution_status=CapabilityExecutionStatus.COMPLETED,
        js_execution_confirmed=True,
        matched_canary_token=False,
        execution_sink="script",
        csp_blocked=True,
        proofs=[
            XSSProof(
                parameter_name="q",
                verification_method="playwright_canary_callback",
                matched_canary_token=False,
                evidence_refs=["art-browser-trace-1"],
                verified=True,
            )
        ],
    )
    checked = verify_browser_xss_proofs(tampered, baseline=_ready_baseline())
    assert checked.proofs[0].verified is False

    # HTTP verifier rejects STYLE context without browser confirmation
    http_style = XssDetectionCapabilityOutput(
        execution_status=CapabilityExecutionStatus.COMPLETED,
        detection_status=DetectionStatus.CONFIRMED,
        reflection_detected=True,
        reflection_contexts=[ReflectionContext.STYLE],
        unencoded_chars=["<", ">"],
        csp_observed=False,
        proofs=[
            XSSProof(
                parameter_name="q",
                verification_method="dalfox_unencoded_reflection",
                reflection_context=ReflectionContext.STYLE,
                evidence_refs=["art-dalfox-run-1"],
                verified=True,
            )
        ],
    )
    checked_http = verify_xss_detection_proofs(
        http_style, baseline=_ready_baseline(), has_executable_poc=True
    )
    assert checked_http.proofs[0].verified is False
    assert checked_http.needs_browser_verification is True
    assert checked_http.detection_status == DetectionStatus.HEURISTIC_ONLY
