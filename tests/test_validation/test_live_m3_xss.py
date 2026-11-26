"""Opt-in live Module 3 XSS smoke validation tests against explicit target URL.

Skipped by default in offline CI; run only with explicit authorization:
    RUN_LIVE_M3=1 LIVE_M3_XSS_URL="https://example.org/search?q=test" pytest -v
"""

from __future__ import annotations

import asyncio
import os
from functools import wraps

import pytest

from websecuritycheck.domain.enums import InputLocation
from websecuritycheck.validation import (
    DalfoxDetectionAdapter,
    HttpBaselineAdapter,
    InMemoryRequestMaterializer,
    PlaywrightXssAdapter,
    ValidationOutcome,
    ValidationPlanExecutor,
)


def async_test(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        return asyncio.run(function(*args, **kwargs))

    return wrapper


_LIVE_ENABLED = os.environ.get("RUN_LIVE_M3") == "1" and bool(os.environ.get("LIVE_M3_XSS_URL"))
pytestmark = pytest.mark.skipif(
    not _LIVE_ENABLED,
    reason="Set RUN_LIVE_M3=1 and LIVE_M3_XSS_URL to run live XSS validation tests",
)


@async_test
async def test_live_xss_plan_execution():
    target_url = os.environ["LIVE_M3_XSS_URL"]
    param_name = os.environ.get("LIVE_M3_XSS_PARAM", "q")
    location = os.environ.get("LIVE_M3_XSS_LOCATION", InputLocation.QUERY.value)
    scope_origin = "/".join(target_url.split("/")[:3])

    handoff = {
        "schema_version": "0.1.0",
        "plan": {
            "plan_id": "LIVE-XSS-001",
            "hypothesis_ref": "HYP-LIVE-XSS-001",
            "execution_limits": {"aggregate_max_requests": 100},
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
                    "tactic_step_ref": "primary_http_xss_detection",
                    "capability_id": "XSS_DETECTION",
                    "optional": True,
                    "dependencies": ["TC-001"],
                    "stop_conditions": ["VERIFIED_PROOF_FOUND", "AUTH_FAILURE", "RATE_LIMITED"],
                    "max_requests": 80,
                    "capability_arguments": {"risk_profile": "LOW", "timeout_seconds": 90},
                },
                {
                    "test_case_id": "TC-003",
                    "tactic_step_ref": "optional_browser_dom_verification",
                    "capability_id": "BROWSER_INTERACTION",
                    "optional": True,
                    "dependencies": ["TC-001"],
                    "stop_conditions": ["VERIFIED_PROOF_FOUND", "CSP_BLOCKED"],
                    "max_requests": 1,
                    "capability_arguments": {"timeout_seconds": 30},
                },
            ],
        },
        "resolved_target": {
            "endpoint": {"url": target_url, "method": "GET"},
            "input": {"parameter": param_name, "location": location},
        },
    }

    materializer = InMemoryRequestMaterializer()
    executor = ValidationPlanExecutor(
        authorized_scope=[scope_origin],
        materializer=materializer,
        http_adapter=HttpBaselineAdapter(
            authorized_scope=[scope_origin], materializer=materializer
        ),
        xss_adapter=DalfoxDetectionAdapter(
            authorized_scope=[scope_origin], materializer=materializer
        ),
        browser_adapter=PlaywrightXssAdapter(
            authorized_scope=[scope_origin], materializer=materializer
        ),
    )
    result = await executor.execute_handoff(handoff)
    assert result.outcome in {
        ValidationOutcome.CONFIRMED,
        ValidationOutcome.NOT_CONFIRMED,
        ValidationOutcome.INCONCLUSIVE,
    }
