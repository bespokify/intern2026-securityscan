"""Unit and contract invariant tests for Module 3 SQLi & HTTP baseline adapters."""

from __future__ import annotations

import asyncio
from functools import wraps

import pytest
from pydantic import ValidationError

from mcp_servers.websec_tools.errors import envelope
from websecuritycheck.domain.enums import InputLocation
from websecuritycheck.domain.models import ExecutionPolicy
from websecuritycheck.validation import (
    CapabilityExecutionStatus,
    DetectionStatus,
    HttpBaselineAdapter,
    HttpRequestCapabilityInput,
    HttpRequestCapabilityOutput,
    InMemoryRequestMaterializer,
    ResolvedAuthContext,
    SqliDetectionCapabilityInput,
    SqliDetectionCapabilityOutput,
    SQLiProof,
    SQLiTechnique,
    SqlmapDetectionAdapter,
    verify_sqli_proofs,
)


def async_test(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        return asyncio.run(function(*args, **kwargs))

    return wrapper


def _fake_probe_envelope(
    *,
    status: int = 200,
    size: int = 120,
    body: str = "ok",
    headers: dict | None = None,
    ref: str = "http-exchange-001",
):
    return envelope(
        f"GET {status}",
        {
            "target": "https://shop.example.com/search?q=test",
            "method": "GET",
            "final_url": "https://shop.example.com/search?q=test",
            "status": status,
            "http_version": "HTTP/1.1",
            "redirects": [],
            "request_headers": {},
            "response_headers": headers or {},
            "request_content_type": None,
            "response_content_type": "text/html",
            "request_parameter_names": [],
            "response_body_size": size,
            "response_body_text": body,
            "body_truncated": False,
            "redacted_headers": [],
            "artifact_manifests": [
                {
                    "artifact_ref": ref,
                    "artifact_type": "HTTP_RAW_EXCHANGE",
                    "content": "{}",
                    "media_type": "application/json",
                    "redaction_applied": True,
                }
            ],
        },
        False,
    )


@async_test
async def test_http_baseline_adapter_evaluates_stability_and_three_valued_logic():
    counter = 0

    async def stable_probe(url, method="GET", headers=None, body=None):
        nonlocal counter
        counter += 1
        return _fake_probe_envelope(status=200, size=100, ref=f"http-exchange-00{counter}")

    adapter = HttpBaselineAdapter(
        authorized_scope=["https://shop.example.com"],
        probe_fn=stable_probe,
    )
    out2 = await adapter.execute(
        HttpRequestCapabilityInput(target_url="https://shop.example.com/search", sample_count=2)
    )
    assert out2.execution_status == CapabilityExecutionStatus.COMPLETED
    assert out2.reachable is True
    assert out2.target_stable is True
    assert out2.baseline_ready is True
    assert len(out2.artifact_refs) == 2

    # sample_count == 1 -> target_stable must be None (three-valued logic) and baseline_ready False
    out1 = await adapter.execute(
        HttpRequestCapabilityInput(target_url="https://shop.example.com/search", sample_count=1)
    )
    assert out1.target_stable is None
    assert out1.baseline_ready is False


@async_test
async def test_http_baseline_adapter_detects_auth_rate_limit_and_scope_errors():
    async def unauthorized_probe(url, method="GET", headers=None, body=None):
        return _fake_probe_envelope(status=401, body="Unauthorized")

    auth_adapter = HttpBaselineAdapter(
        authorized_scope=["https://shop.example.com"],
        probe_fn=unauthorized_probe,
    )
    res_auth = await auth_adapter.execute(
        HttpRequestCapabilityInput(target_url="https://shop.example.com/admin", sample_count=2)
    )
    assert res_auth.auth_failure_detected is True
    assert res_auth.baseline_ready is False

    async def rate_limited_probe(url, method="GET", headers=None, body=None):
        return _fake_probe_envelope(status=429, headers={"retry-after": "30"})

    rl_adapter = HttpBaselineAdapter(
        authorized_scope=["https://shop.example.com"],
        probe_fn=rate_limited_probe,
    )
    res_rl = await rl_adapter.execute(
        HttpRequestCapabilityInput(target_url="https://shop.example.com/search", sample_count=2)
    )
    assert res_rl.rate_limited is True
    assert res_rl.baseline_ready is False

    res_scope = await rl_adapter.execute(
        HttpRequestCapabilityInput(target_url="https://evil.example.net/search", sample_count=2)
    )
    assert res_scope.execution_status == CapabilityExecutionStatus.FAILED
    assert res_scope.error_code == "E_SCOPE"


@async_test
async def test_sqlmap_adapter_materializes_auth_and_verifies_confirmed_proof():
    captured_call: dict = {}

    async def fake_detect(target, parameter_name, **kwargs):
        captured_call["target"] = target
        captured_call["parameter_name"] = parameter_name
        captured_call.update(kwargs)
        return envelope(
            "confirmed",
            {
                "tool": "sqlmap",
                "target": target,
                "method": kwargs["method"],
                "parameter_name": parameter_name,
                "parameter_location": kwargs["parameter_location"],
                "requested_techniques": kwargs["techniques"],
                "findings": [
                    {
                        "parameter_name": parameter_name,
                        "location_label": "GET",
                        "technique": "ERROR",
                        "sqlmap_type": "error-based",
                        "title": "SQLite error-based",
                        "redacted_payload_summary": (
                            "id=1' AND Authorization: Bearer raw-leak-token"
                        ),
                        "dbms_identified": "SQLite",
                    }
                ],
                "dbms_identified": "SQLite",
                "heuristic_signal_detected": True,
                "target_stable": True,
                "auth_failure_detected": False,
                "rate_limited": False,
                "waf_or_filter_detected": False,
                "warnings": [],
                "artifact_manifests": [
                    {
                        "artifact_ref": "sqlmap-output-abc123",
                        "artifact_type": "TOOL_RAW_OUTPUT",
                        "content": "back-end DBMS: SQLite",
                        "media_type": "text/plain",
                        "redaction_applied": True,
                    }
                ],
            },
            False,
        )

    materializer = InMemoryRequestMaterializer()
    materializer.register_raw_request(
        "http-req-001",
        "GET /items?id=1 HTTP/1.1\r\nHost: shop.example.com\r\n\r\n",
    )
    materializer.register_auth(
        "VAULT-USER-1",
        ResolvedAuthContext(headers={"Authorization": "Bearer secret-user-jwt"}),
    )

    baseline = HttpRequestCapabilityOutput(
        execution_status=CapabilityExecutionStatus.COMPLETED,
        http_status=200,
        reachable=True,
        auth_failure_detected=False,
        rate_limited=False,
        waf_or_filter_detected=False,
        target_stable=True,
        baseline_ready=True,
        artifact_refs=["http-exchange-base-1"],
    )

    adapter = SqlmapDetectionAdapter(
        authorized_scope=["https://shop.example.com"],
        policy=ExecutionPolicy(),
        materializer=materializer,
        detect_fn=fake_detect,
    )
    output = await adapter.execute(
        SqliDetectionCapabilityInput(
            request_artifact_ref="http-req-001",
            target_url="https://shop.example.com/items?id=1",
            method="GET",
            parameter_name="id",
            parameter_location=InputLocation.QUERY,
            auth_ref="VAULT-USER-1",
            baseline_artifact_refs=["http-exchange-base-1"],
            techniques=[SQLiTechnique.ERROR, SQLiTechnique.BOOLEAN],
        ),
        baseline=baseline,
    )

    assert captured_call["headers"] == {"Authorization": "Bearer secret-user-jwt"}
    assert "GET /items?id=1 HTTP/1.1" in captured_call["raw_request"]
    assert output.execution_status == CapabilityExecutionStatus.COMPLETED
    assert output.detection_status == DetectionStatus.CONFIRMED
    assert output.confirmed_techniques == [SQLiTechnique.ERROR]
    assert len(output.proofs) == 1
    assert output.proofs[0].verified is True
    assert "raw-leak-token" not in (output.proofs[0].redacted_payload_summary or "")


def test_verifier_enforces_time_stability_and_heuristic_never_confirmed():
    unverified_baseline = HttpRequestCapabilityOutput(
        execution_status=CapabilityExecutionStatus.COMPLETED,
        http_status=200,
        reachable=True,
        auth_failure_detected=False,
        rate_limited=False,
        waf_or_filter_detected=False,
        target_stable=None,  # sample_count=1 -> cannot verify TIME
        baseline_ready=False,
        artifact_refs=["http-exchange-1"],
    )

    time_output = SqliDetectionCapabilityOutput(
        execution_status=CapabilityExecutionStatus.COMPLETED,
        detection_status=DetectionStatus.CONFIRMED,  # pre-claimed untruthfully
        tested_techniques=[SQLiTechnique.TIME],
        confirmed_techniques=[SQLiTechnique.TIME],
        target_stable=True,
        proofs=[
            SQLiProof(
                technique=SQLiTechnique.TIME,
                parameter_name="id",
                verification_method="timing_delay_contrast",
                control_observation_refs=["http-exchange-1"],
                test_observation_refs=["sqlmap-out-1"],
                evidence_refs=["sqlmap-out-1"],
                repeatable=True,
                verified=True,
            )
        ],
    )
    checked_time = verify_sqli_proofs(time_output, baseline=unverified_baseline)
    assert checked_time.detection_status == DetectionStatus.INCONCLUSIVE
    assert checked_time.confirmed_techniques == []
    assert checked_time.proofs[0].verified is False

    heuristic_output = SqliDetectionCapabilityOutput(
        execution_status=CapabilityExecutionStatus.COMPLETED,
        detection_status=DetectionStatus.CONFIRMED,
        tested_techniques=[SQLiTechnique.BOOLEAN],
        confirmed_techniques=[],
        heuristic_signal_detected=True,
        target_stable=True,
        proofs=[],
    )
    checked_heuristic = verify_sqli_proofs(heuristic_output)
    assert checked_heuristic.detection_status == DetectionStatus.HEURISTIC_ONLY
    assert checked_heuristic.confirmed_techniques == []


def test_sqli_input_validates_and_normalizes_dbms_hint():
    base = {
        "target_url": "https://shop.example.com/items?id=1",
        "method": "GET",
        "parameter_name": "id",
        "parameter_location": InputLocation.QUERY,
        "baseline_artifact_refs": ["http-exchange-base-1"],
    }

    blank = SqliDetectionCapabilityInput(**base, dbms_hint="   ")
    assert blank.dbms_hint is None

    valid = SqliDetectionCapabilityInput(**base, dbms_hint=" SQLite ")
    assert valid.dbms_hint == "SQLite"

    for bad_hint in ("--", "--dump", "-o"):
        with pytest.raises(ValidationError):
            SqliDetectionCapabilityInput(**base, dbms_hint=bad_hint)


@async_test
async def test_sqlmap_adapter_auto_escalates_boundary_level_on_http_500_when_budget_allows():
    calls: list[int | None] = []

    async def two_pass_detect(target, parameter_name, **kwargs):
        level = kwargs.get("boundary_level")
        calls.append(level)
        if level is None:
            return envelope(
                "pass1",
                {
                    "tool": "sqlmap",
                    "target": target,
                    "method": kwargs["method"],
                    "parameter_name": parameter_name,
                    "parameter_location": kwargs["parameter_location"],
                    "requested_techniques": kwargs["techniques"],
                    "findings": [],
                    "dbms_identified": None,
                    "heuristic_signal_detected": False,
                    "server_error_detected": True,
                    "level_used": 1,
                    "target_stable": True,
                    "auth_failure_detected": False,
                    "rate_limited": False,
                    "waf_or_filter_detected": False,
                    "warnings": [],
                    "artifact_manifests": [
                        {
                            "artifact_ref": "sqlmap-pass1-001",
                            "artifact_type": "TOOL_RAW_OUTPUT",
                            "content": "500 Internal Server Error",
                            "media_type": "text/plain",
                            "redaction_applied": True,
                        }
                    ],
                },
                False,
            )
        return envelope(
            "pass2",
            {
                "tool": "sqlmap",
                "target": target,
                "method": kwargs["method"],
                "parameter_name": parameter_name,
                "parameter_location": kwargs["parameter_location"],
                "requested_techniques": kwargs["techniques"],
                "findings": [
                    {
                        "parameter_name": parameter_name,
                        "location_label": "GET",
                        "technique": "UNION",
                        "sqlmap_type": "UNION query",
                        "title": "Generic UNION query",
                        "redacted_payload_summary": "q=apple')) UNION SELECT 1--",
                        "dbms_identified": "SQLite",
                    }
                ],
                "dbms_identified": "SQLite",
                "heuristic_signal_detected": False,
                "server_error_detected": False,
                "level_used": 3,
                "target_stable": True,
                "auth_failure_detected": False,
                "rate_limited": False,
                "waf_or_filter_detected": False,
                "warnings": [],
                "artifact_manifests": [
                    {
                        "artifact_ref": "sqlmap-pass2-002",
                        "artifact_type": "TOOL_RAW_OUTPUT",
                        "content": "UNION confirmed",
                        "media_type": "text/plain",
                        "redaction_applied": True,
                    }
                ],
            },
            False,
        )

    baseline = HttpRequestCapabilityOutput(
        execution_status=CapabilityExecutionStatus.COMPLETED,
        http_status=200,
        reachable=True,
        auth_failure_detected=False,
        rate_limited=False,
        waf_or_filter_detected=False,
        target_stable=True,
        baseline_ready=True,
        artifact_refs=["http-exchange-base-1"],
    )
    adapter = SqlmapDetectionAdapter(
        authorized_scope=["http://127.0.0.1:3000"],
        policy=ExecutionPolicy(),
        detect_fn=two_pass_detect,
    )
    output = await adapter.execute(
        SqliDetectionCapabilityInput(
            target_url="http://127.0.0.1:3000/rest/products/search?q=apple",
            method="GET",
            parameter_name="q",
            parameter_location=InputLocation.QUERY,
            baseline_artifact_refs=["http-exchange-base-1"],
            techniques=[SQLiTechnique.ERROR, SQLiTechnique.BOOLEAN, SQLiTechnique.UNION],
            max_requests=120,
            timeout_seconds=120,
        ),
        baseline=baseline,
    )
    assert calls == [None, 3]
    assert output.detection_status == DetectionStatus.CONFIRMED
    assert output.confirmed_techniques == [SQLiTechnique.UNION]
    assert output.artifact_refs == ["sqlmap-pass1-001", "sqlmap-pass2-002"]

    # Budget too low (< 80) -> must NOT escalate to Pass 2
    calls.clear()
    low_budget = await adapter.execute(
        SqliDetectionCapabilityInput(
            target_url="http://127.0.0.1:3000/rest/products/search?q=apple",
            method="GET",
            parameter_name="q",
            parameter_location=InputLocation.QUERY,
            baseline_artifact_refs=["http-exchange-base-1"],
            techniques=[SQLiTechnique.ERROR, SQLiTechnique.BOOLEAN, SQLiTechnique.UNION],
            max_requests=50,
            timeout_seconds=120,
        ),
        baseline=baseline,
    )
    assert calls == [None]
    assert low_budget.detection_status == DetectionStatus.NOT_DETECTED


def test_sqli_input_model_validates_injection_context_hints():
    # Default is None (backward-compatible)
    default_in = SqliDetectionCapabilityInput(
        target_url="http://127.0.0.1:3000/rest/products/search?q=apple",
        parameter_name="q",
        parameter_location=InputLocation.QUERY,
        baseline_artifact_refs=["http-exchange-base-1"],
    )
    assert default_in.injection_prefix is None
    assert default_in.injection_suffix is None
    assert default_in.union_columns is None

    # Valid hints preserve exact whitespace and SQL comment suffix `-- -`
    with_hints = SqliDetectionCapabilityInput(
        target_url="http://127.0.0.1:3000/rest/products/search?q=apple",
        parameter_name="q",
        parameter_location=InputLocation.QUERY,
        baseline_artifact_refs=["http-exchange-base-1"],
        injection_prefix="')) ",
        injection_suffix="-- -",
        union_columns=9,
    )
    assert with_hints.injection_prefix == "')) "
    assert with_hints.injection_suffix == "-- -"
    assert with_hints.union_columns == 9

    for bad_kwargs in [
        {"injection_prefix": "'))\n--"},
        {"injection_suffix": "test\r\n"},
        {"injection_suffix": "test\x00"},
        {"injection_prefix": "x" * 65},
        {"injection_prefix": "--dump"},
        {"injection_suffix": " -r"},
        {"union_columns": 0},
        {"union_columns": 21},
        {"union_columns": True},
        {"union_columns": False},
    ]:
        with pytest.raises(ValidationError):
            SqliDetectionCapabilityInput(
                target_url="http://127.0.0.1:3000/rest/products/search?q=apple",
                parameter_name="q",
                parameter_location=InputLocation.QUERY,
                baseline_artifact_refs=["http-exchange-base-1"],
                **bad_kwargs,
            )


@async_test
async def test_sqli_adapter_forwards_injection_hints_on_pass1_and_pass2():
    seen_calls: list[dict] = []

    async def two_pass_detect(target, parameter_name, **kwargs):
        seen_calls.append(
            {
                "boundary_level": kwargs.get("boundary_level"),
                "injection_prefix": kwargs.get("injection_prefix"),
                "injection_suffix": kwargs.get("injection_suffix"),
                "union_columns": kwargs.get("union_columns"),
            }
        )
        if kwargs.get("boundary_level") is None:
            return envelope(
                "pass1",
                {
                    "tool": "sqlmap",
                    "target": target,
                    "method": "GET",
                    "parameter_name": parameter_name,
                    "parameter_location": "QUERY",
                    "requested_techniques": ["UNION"],
                    "findings": [],
                    "dbms_identified": None,
                    "heuristic_signal_detected": False,
                    "server_error_detected": True,
                    "level_used": 1,
                    "target_stable": True,
                    "auth_failure_detected": False,
                    "rate_limited": False,
                    "waf_or_filter_detected": False,
                    "warnings": [],
                    "artifact_manifests": [],
                },
                False,
            )
        return envelope(
            "pass2",
            {
                "tool": "sqlmap",
                "target": target,
                "method": "GET",
                "parameter_name": parameter_name,
                "parameter_location": "QUERY",
                "requested_techniques": ["UNION"],
                "findings": [],
                "dbms_identified": None,
                "heuristic_signal_detected": False,
                "server_error_detected": False,
                "level_used": 3,
                "target_stable": True,
                "auth_failure_detected": False,
                "rate_limited": False,
                "waf_or_filter_detected": False,
                "warnings": [],
                "artifact_manifests": [],
            },
            False,
        )

    adapter = SqlmapDetectionAdapter(
        authorized_scope=["http://127.0.0.1:3000"],
        policy=ExecutionPolicy(),
        detect_fn=two_pass_detect,
    )
    await adapter.execute(
        SqliDetectionCapabilityInput(
            target_url="http://127.0.0.1:3000/rest/products/search?q=apple",
            method="GET",
            parameter_name="q",
            parameter_location=InputLocation.QUERY,
            baseline_artifact_refs=["http-exchange-base-1"],
            techniques=[SQLiTechnique.UNION],
            injection_prefix="')) ",
            injection_suffix="-- -",
            union_columns=9,
            max_requests=120,
            timeout_seconds=120,
        )
    )
    assert seen_calls == [
        {
            "boundary_level": None,
            "injection_prefix": "')) ",
            "injection_suffix": "-- -",
            "union_columns": 9,
        },
        {
            "boundary_level": 3,
            "injection_prefix": "')) ",
            "injection_suffix": "-- -",
            "union_columns": 9,
        },
    ]


@async_test
async def test_executor_forwards_injection_context_hints_from_cap_args():
    from websecuritycheck.validation import ValidationPlanExecutor

    captured_inputs: list[SqliDetectionCapabilityInput] = []

    async def fake_probe(url, method="GET", headers=None, body=None):
        return envelope(
            "GET 200",
            {
                "target": url,
                "method": method,
                "final_url": url,
                "status": 200,
                "http_version": "HTTP/1.1",
                "redirects": [],
                "request_headers": {},
                "response_headers": {"content-type": "application/json"},
                "request_content_type": None,
                "response_content_type": "application/json",
                "request_parameter_names": [],
                "response_body_size": 12,
                "response_body_text": '{"data":[]}',
                "body_truncated": False,
                "redacted_headers": [],
                "artifact_manifests": [
                    {
                        "artifact_ref": "http-exchange-base-001",
                        "artifact_type": "HTTP_RAW_EXCHANGE",
                        "content": "{}",
                        "media_type": "application/json",
                        "redaction_applied": True,
                    }
                ],
            },
            False,
        )

    class _CapturingSqlmapAdapter(SqlmapDetectionAdapter):
        async def execute(self, request, *, baseline=None):
            captured_inputs.append(request)
            return await super().execute(request, baseline=baseline)

    async def fake_detect(target, parameter_name, **kwargs):
        return envelope(
            "sqlmap",
            {
                "tool": "sqlmap",
                "target": target,
                "method": "GET",
                "parameter_name": parameter_name,
                "parameter_location": "QUERY",
                "requested_techniques": ["UNION"],
                "findings": [],
                "dbms_identified": None,
                "heuristic_signal_detected": False,
                "server_error_detected": False,
                "level_used": 1,
                "target_stable": True,
                "auth_failure_detected": False,
                "rate_limited": False,
                "waf_or_filter_detected": False,
                "warnings": [],
                "artifact_manifests": [],
            },
            False,
        )

    materializer = InMemoryRequestMaterializer()
    origin = "http://127.0.0.1:3000"
    executor = ValidationPlanExecutor(
        authorized_scope=[origin],
        materializer=materializer,
        http_adapter=HttpBaselineAdapter(
            authorized_scope=[origin], materializer=materializer, probe_fn=fake_probe
        ),
        sqli_adapter=_CapturingSqlmapAdapter(
            authorized_scope=[origin], materializer=materializer, detect_fn=fake_detect
        ),
    )
    handoff = {
        "schema_version": "0.1.0",
        "plan": {
            "plan_id": "PLAN-HINTS-001",
            "hypothesis_ref": "HYP-HINTS-001",
            "execution_limits": {"aggregate_max_requests": 100},
            "test_cases": [
                {
                    "test_case_id": "TC-001",
                    "tactic_step_ref": "baseline",
                    "capability_id": "HTTP_REQUEST",
                    "dependencies": [],
                    "stop_conditions": ["BASELINE_NOT_READY"],
                    "max_requests": 2,
                    "capability_arguments": {"sample_count": 2, "timeout_seconds": 15},
                },
                {
                    "test_case_id": "TC-002",
                    "tactic_step_ref": "sqli_union",
                    "capability_id": "SQLI_DETECTION",
                    "dependencies": ["TC-001"],
                    "stop_conditions": ["VERIFIED_PROOF_FOUND"],
                    "max_requests": 60,
                    "capability_arguments": {
                        "techniques": ["UNION"],
                        "dbms_hint": "sqlite",
                        "injection_prefix": "')) ",
                        "injection_suffix": "-- -",
                        "union_columns": 9,
                    },
                },
            ],
        },
        "resolved_target": {
            "endpoint": {"url": f"{origin}/rest/products/search?q=apple", "method": "GET"},
            "input": {"parameter": "q", "location": "QUERY"},
        },
    }
    await executor.execute_handoff(handoff)
    assert len(captured_inputs) == 1
    assert captured_inputs[0].injection_prefix == "')) "
    assert captured_inputs[0].injection_suffix == "-- -"
    assert captured_inputs[0].union_columns == 9
    assert captured_inputs[0].dbms_hint == "sqlite"


@async_test
async def test_sqlmap_adapter_blocks_medium_risk_under_default_low_policy():
    from websecuritycheck.validation.models import RiskProfile

    called = False

    async def unexpected_detect(*args, **kwargs):
        nonlocal called
        called = True
        return envelope("unexpected", {}, False)

    adapter = SqlmapDetectionAdapter(
        authorized_scope=["http://lab.local:3000"],
        policy=ExecutionPolicy(),
        materializer=InMemoryRequestMaterializer(),
        detect_fn=unexpected_detect,
    )
    req = SqliDetectionCapabilityInput(
        target_url="http://lab.local:3000/rest/user/login",
        method="POST",
        parameter_name="email",
        parameter_location=InputLocation.JSON_BODY,
        baseline_artifact_refs=["http-exchange-base-1"],
        risk_profile=RiskProfile.MEDIUM,
    )
    out = await adapter.execute(req)
    assert called is False
    assert out.execution_status == CapabilityExecutionStatus.FAILED
    assert out.detection_status == DetectionStatus.INCONCLUSIVE
    assert out.error_code == "E_POLICY_BLOCKED"


@async_test
async def test_sqlmap_adapter_allows_medium_risk_when_policy_opts_in():
    from websecuritycheck.validation.models import RiskProfile

    seen_risk: list[str] = []

    async def fake_detect(target, parameter_name, **kwargs):
        seen_risk.append(kwargs["risk_profile"])
        return envelope(
            "ok",
            {
                "tool": "sqlmap",
                "target": target,
                "method": kwargs["method"],
                "parameter_name": parameter_name,
                "parameter_location": kwargs["parameter_location"],
                "requested_techniques": kwargs["techniques"],
                "level_used": 2,
                "findings": [],
                "warnings": [],
                "artifact_manifests": [],
            },
            False,
        )

    adapter = SqlmapDetectionAdapter(
        authorized_scope=["http://lab.local:3000"],
        policy=ExecutionPolicy(max_risk_profile="MEDIUM"),
        materializer=InMemoryRequestMaterializer(),
        detect_fn=fake_detect,
    )
    req = SqliDetectionCapabilityInput(
        target_url="http://lab.local:3000/rest/user/login",
        method="POST",
        parameter_name="email",
        parameter_location=InputLocation.JSON_BODY,
        baseline_artifact_refs=["http-exchange-base-1"],
        risk_profile=RiskProfile.MEDIUM,
    )
    out = await adapter.execute(req)
    assert out.execution_status == CapabilityExecutionStatus.COMPLETED
    assert seen_risk and all(r == "MEDIUM" for r in seen_risk)
