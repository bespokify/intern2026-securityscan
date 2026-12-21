"""Opt-in live Module 3 BROWSER_INTERACTION (Playwright DOM/Reflected XSS) tests.

Skipped by default in offline CI; run on Kali against express-lab with:
    RUN_LIVE_M3=1 pytest tests/test_validation/test_live_m3_browser.py -v -s
"""

from __future__ import annotations

import asyncio
import os
from functools import wraps
from typing import Any

import pytest

from websecuritycheck.domain.enums import InputLocation
from websecuritycheck.domain.models import BrowserExecutionPolicy, ExecutionPolicy
from websecuritycheck.validation import (
    HttpBaselineAdapter,
    InMemoryRequestMaterializer,
    PlaywrightXssAdapter,
    ResolvedAuthContext,
    ValidationOutcome,
    ValidationPlanExecutor,
)

LIVE_M3_REQUIRED = pytest.mark.skipif(
    os.getenv("RUN_LIVE_M3") != "1",
    reason="set RUN_LIVE_M3=1 to run live Module 3 BROWSER_INTERACTION tests",
)


def async_test(function: Any) -> Any:
    @wraps(function)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        return asyncio.run(function(*args, **kwargs))

    return wrapper


def _lab_origin() -> str:
    explicit = os.getenv("LIVE_M3_LAB_URL", "").strip().rstrip("/")
    if explicit:
        return explicit
    host = os.getenv("WEBSEC_LAB_HOST", "192.168.137.1").strip() or "192.168.137.1"
    return f"http://{host}:4101"


def _build_browser_handoff(
    *,
    plan_id: str,
    url: str,
    parameter: str = "q",
    auth_ref: str | None = None,
) -> dict[str, Any]:
    resolved_target: dict[str, Any] = {
        "endpoint": {"url": url, "method": "GET"},
        "input": {"parameter": parameter, "location": InputLocation.QUERY.value},
    }
    if auth_ref:
        resolved_target["auth_ref"] = auth_ref
    return {
        "schema_version": "0.1.0",
        "plan": {
            "plan_id": plan_id,
            "hypothesis_ref": f"HYP-{plan_id}",
            "execution_limits": {"aggregate_max_requests": 10},
            "test_cases": [
                {
                    "test_case_id": "TC-001",
                    "tactic_step_ref": "baseline",
                    "capability_id": "HTTP_REQUEST",
                    "dependencies": [],
                    "stop_conditions": ["BASELINE_NOT_READY", "AUTH_FAILURE", "RATE_LIMITED"],
                    "max_requests": 2,
                    "capability_arguments": {"sample_count": 2, "timeout_seconds": 15},
                },
                {
                    "test_case_id": "TC-002",
                    "tactic_step_ref": "browser_dom_xss_verification",
                    "capability_id": "BROWSER_INTERACTION",
                    "dependencies": ["TC-001"],
                    "stop_conditions": ["VERIFIED_PROOF_FOUND", "CSP_BLOCKED"],
                    "max_requests": 1,
                    "capability_arguments": {"timeout_seconds": 30},
                },
            ],
        },
        "resolved_target": resolved_target,
    }


def _build_live_executor(origin: str) -> tuple[ValidationPlanExecutor, str]:
    materializer = InMemoryRequestMaterializer()
    auth_ref = "AUTH-LAB-BROWSER"
    token = os.getenv("LIVE_M3_LAB_TOKEN", "lab-demo-token").strip()
    materializer.register_auth(
        auth_ref,
        ResolvedAuthContext(headers={"Authorization": f"Bearer {token}"}),
    )
    enabled_policy = ExecutionPolicy(browser_policy=BrowserExecutionPolicy(enabled=True))
    executor = ValidationPlanExecutor(
        authorized_scope=[origin],
        policy=enabled_policy,
        materializer=materializer,
        http_adapter=HttpBaselineAdapter(
            authorized_scope=[origin],
            policy=enabled_policy,
            materializer=materializer,
        ),
        browser_adapter=PlaywrightXssAdapter(
            authorized_scope=[origin],
            policy=enabled_policy,
            materializer=materializer,
        ),
    )
    return executor, auth_ref


@async_test
async def test_browser_handoff_contract_offline_positive_and_negative() -> None:
    """Offline contract check for the live BROWSER_INTERACTION handoff."""
    origin = "http://127.0.0.1:4101"

    async def fake_http_probe(target: str, **kwargs: Any) -> dict[str, Any]:
        return {
            "data": {
                "status": 200,
                "headers": {"content-type": "text/html"},
                "body_length": 42,
                "body_preview": "<html>ok</html>",
                "artifact_manifests": [],
            }
        }

    seen_auth_headers: list[str] = []

    async def fake_verify_xss(target: str, param: str, **kwargs: Any) -> dict[str, Any]:
        seen_auth_headers.append((kwargs.get("headers") or {}).get("Authorization", ""))
        is_vuln = "/safe/" not in target
        return {
            "data": {
                "js_execution_confirmed": is_vuln,
                "matched_canary_token": is_vuln,
                "execution_sink": "dom_script_eval" if is_vuln else None,
                "csp_blocked": False,
                "artifact_manifests": (
                    [{"artifact_ref": "ART-BRW-001", "artifact_type": "BROWSER_TRACE"}]
                    if is_vuln
                    else []
                ),
            }
        }

    materializer = InMemoryRequestMaterializer()
    materializer.register_auth(
        "AUTH-TEST",
        ResolvedAuthContext(headers={"Authorization": "Bearer lab-demo-token"}),
    )
    enabled_policy = ExecutionPolicy(browser_policy=BrowserExecutionPolicy(enabled=True))
    executor = ValidationPlanExecutor(
        authorized_scope=[origin],
        policy=enabled_policy,
        materializer=materializer,
        http_adapter=HttpBaselineAdapter(
            authorized_scope=[origin],
            policy=enabled_policy,
            materializer=materializer,
            probe_fn=fake_http_probe,
        ),
        browser_adapter=PlaywrightXssAdapter(
            authorized_scope=[origin],
            policy=enabled_policy,
            materializer=materializer,
            verify_fn=fake_verify_xss,
        ),
    )

    pos = await executor.execute_handoff(
        _build_browser_handoff(
            plan_id="LIVE-BRW-POS",
            url=f"{origin}/api/v1/search",
            parameter="q",
            auth_ref="AUTH-TEST",
        )
    )
    assert pos.outcome == ValidationOutcome.CONFIRMED
    assert any(getattr(p, "matched_canary_token", False) and p.verified for p in pos.proofs)
    assert seen_auth_headers and seen_auth_headers[0] == "Bearer lab-demo-token"

    neg = await executor.execute_handoff(
        _build_browser_handoff(
            plan_id="LIVE-BRW-NEG",
            url=f"{origin}/api/v1/safe/search",
            parameter="q",
            auth_ref="AUTH-TEST",
        )
    )
    assert neg.outcome == ValidationOutcome.NOT_CONFIRMED
    assert not any(p.verified for p in neg.proofs)


@LIVE_M3_REQUIRED
@async_test
async def test_live_m3_browser_interaction_confirms_xss_canary_on_express_lab() -> None:
    origin = _lab_origin()
    executor, auth_ref = _build_live_executor(origin)
    handoff = _build_browser_handoff(
        plan_id="LIVE-BRW-001",
        url=f"{origin}/api/v1/search",
        parameter="q",
        auth_ref=auth_ref,
    )
    result = await executor.execute_handoff(handoff)
    assert result.outcome == ValidationOutcome.CONFIRMED
    assert any(getattr(p, "matched_canary_token", False) and p.verified for p in result.proofs)


@LIVE_M3_REQUIRED
@async_test
async def test_live_m3_browser_interaction_negative_control_safe_xss() -> None:
    origin = _lab_origin()
    executor, auth_ref = _build_live_executor(origin)
    handoff = _build_browser_handoff(
        plan_id="LIVE-BRW-002",
        url=f"{origin}/api/v1/safe/search",
        parameter="q",
        auth_ref=auth_ref,
    )
    result = await executor.execute_handoff(handoff)
    assert result.outcome == ValidationOutcome.NOT_CONFIRMED
    assert not any(p.verified for p in result.proofs)
