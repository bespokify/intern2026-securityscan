"""Unit tests for Plan 2 Contract B (Dynamic M3) — UnauthAccessAdapter."""

from __future__ import annotations

import asyncio

import httpx

from websecuritycheck.domain.analysis_models import ValidationCapability
from websecuritycheck.validation import (
    CapabilityExecutionStatus,
    DetectionStatus,
    InMemoryRequestMaterializer,
    ResolvedAuthContext,
    UnauthAccessAdapter,
    UnauthAccessCapabilityInput,
    UnauthAccessMode,
    ValidationOutcome,
    ValidationPlanExecutor,
)


def test_unauth_access_adapter_confirms_missing_auth_and_blocks_fp_cases() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("authorization", "")
        if request.url.path == "/api/admin/users":
            # Vulnerable: returns full user list even without auth or with bad token
            return httpx.Response(
                200,
                json={"users": [{"id": 1, "email": "admin@app.test"}, {"id": 2, "email": "b@c"}]},
            )
        if request.url.path == "/api/admin/protected":
            if auth == "Bearer real-token":
                return httpx.Response(200, json={"secrets": ["s1"]})
            return httpx.Response(401, json={"error": "unauthorized"})
        if request.url.path == "/api/admin/login-page-200":
            if auth == "Bearer real-token":
                return httpx.Response(200, json={"users": [{"id": 1}]})
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html"},
                text=(
                    "<html><body><form action='/login'>"
                    "<input name='password'></form></body></html>"
                ),
            )
        if request.url.path == "/api/admin/empty-json-200":
            if auth == "Bearer real-token":
                return httpx.Response(200, json={"users": [{"id": 1}]})
            return httpx.Response(200, json={"error": "access denied"})
        return httpx.Response(404)

    materializer = InMemoryRequestMaterializer()
    auth_ref = "auth-admin"
    materializer.register_auth(
        auth_ref,
        ResolvedAuthContext(headers={"Authorization": "Bearer real-token"}),
    )
    adapter = UnauthAccessAdapter(
        authorized_scope=["https://app.test"],
        materializer=materializer,
        transport=httpx.MockTransport(handler),
    )

    assert ValidationCapability.UNAUTH_ACCESS_CHECK.value == "UNAUTH_ACCESS_CHECK"

    confirmed = asyncio.run(
        adapter.execute(
            UnauthAccessCapabilityInput(
                target_url="https://app.test/api/admin/users",
                method="GET",
                auth_ref=auth_ref,
                check_modes=[
                    UnauthAccessMode.NO_AUTH_HEADER,
                    UnauthAccessMode.INVALID_BEARER_TOKEN,
                ],
            )
        )
    )
    assert confirmed.execution_status == CapabilityExecutionStatus.COMPLETED
    assert confirmed.detection_status == DetectionStatus.CONFIRMED
    assert len(confirmed.proofs) == 1
    assert confirmed.proofs[0].verified is True

    for safe_path in (
        "/api/admin/protected",
        "/api/admin/login-page-200",
        "/api/admin/empty-json-200",
    ):
        neg = asyncio.run(
            adapter.execute(
                UnauthAccessCapabilityInput(
                    target_url=f"https://app.test{safe_path}",
                    method="GET",
                    auth_ref=auth_ref,
                )
            )
        )
        assert neg.detection_status == DetectionStatus.NOT_DETECTED, f"FP on {safe_path}"


def test_unauth_access_adapter_blocks_mutating_methods_scope_and_wires_into_executor() -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(200, json={"items": [{"id": 1}, {"id": 2}]})

    materializer = InMemoryRequestMaterializer()
    auth_ref = "auth-admin"
    materializer.register_auth(
        auth_ref,
        ResolvedAuthContext(headers={"Authorization": "Bearer real-token"}),
    )
    adapter = UnauthAccessAdapter(
        authorized_scope=["https://app.test"],
        materializer=materializer,
        transport=httpx.MockTransport(handler),
    )

    post_blocked = asyncio.run(
        adapter.execute(
            UnauthAccessCapabilityInput(
                target_url="https://app.test/api/admin/delete",
                method="POST",
                auth_ref=auth_ref,
            )
        )
    )
    assert post_blocked.error_code == "E_UNSUPPORTED_INPUT"
    assert calls == 0

    scope_blocked = asyncio.run(
        adapter.execute(
            UnauthAccessCapabilityInput(
                target_url="https://evil.other/api/admin/users",
                method="GET",
                auth_ref=auth_ref,
            )
        )
    )
    assert scope_blocked.error_code == "E_SCOPE"
    assert calls == 0

    executor = ValidationPlanExecutor(
        authorized_scope=["https://app.test"],
        materializer=materializer,
        unauth_access_adapter=adapter,
    )
    handoff = {
        "plan": {
            "plan_id": "PLAN-UNAUTH-1",
            "hypothesis_ref": "HYP-001",
            "execution_limits": {"aggregate_max_requests": 10},
            "test_cases": [
                {
                    "test_case_id": "TC-001",
                    "tactic_step_ref": "unauth_check",
                    "capability_id": "UNAUTH_ACCESS_CHECK",
                    "dependencies": [],
                    "stop_conditions": ["VERIFIED_PROOF_FOUND"],
                    "max_requests": 4,
                    "capability_arguments": {
                        "check_modes": ["NO_AUTH_HEADER", "INVALID_BEARER_TOKEN"],
                        "compare_with_authenticated_baseline": True,
                    },
                }
            ],
        },
        "resolved_target": {
            "endpoint": {"url": "https://app.test/api/admin/users", "method": "GET"},
            "auth_ref": auth_ref,
        },
    }
    res = asyncio.run(executor.execute_handoff(handoff))
    assert res.outcome == ValidationOutcome.CONFIRMED
    assert res.stop_reason == "VERIFIED_PROOF_FOUND"
    assert len(res.proofs) == 1


def test_unauth_access_clears_baseline_cookies_and_requires_auth_ref_when_comparing() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        has_token = request.headers.get("authorization") == "Bearer real-token"
        has_sess = "sid=valid_sess" in request.headers.get("cookie", "")
        if has_token or has_sess:
            return httpx.Response(
                200,
                headers={"Set-Cookie": "sid=valid_sess; Path=/"},
                json={"users": [{"id": 1}, {"id": 2}]},
            )
        return httpx.Response(401, json={"error": "unauthorized"})

    materializer = InMemoryRequestMaterializer()
    auth_ref = "auth-admin"
    materializer.register_auth(
        auth_ref,
        ResolvedAuthContext(headers={"Authorization": "Bearer real-token"}),
    )
    adapter = UnauthAccessAdapter(
        authorized_scope=["https://app.test"],
        materializer=materializer,
        transport=httpx.MockTransport(handler),
    )

    # Set-Cookie from baseline MUST NOT leak to NO_AUTH_HEADER / INVALID_BEARER_TOKEN probes
    safe_res = asyncio.run(
        adapter.execute(
            UnauthAccessCapabilityInput(
                target_url="https://app.test/api/admin/users",
                method="GET",
                auth_ref=auth_ref,
            )
        )
    )
    assert safe_res.detection_status == DetectionStatus.NOT_DETECTED

    # Missing auth_ref when compare_with_authenticated_baseline=True => INCONCLUSIVE
    missing_auth = asyncio.run(
        adapter.execute(
            UnauthAccessCapabilityInput(
                target_url="https://app.test/api/admin/users",
                method="GET",
                auth_ref=None,
                compare_with_authenticated_baseline=True,
            )
        )
    )
    assert missing_auth.detection_status == DetectionStatus.INCONCLUSIVE
