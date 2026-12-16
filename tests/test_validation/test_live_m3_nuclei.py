"""Opt-in live Module 3 Nuclei CVE_SAFE_CHECK smoke test against explicit target URL.

Skipped by default in offline CI; run only with explicit authorization:
    RUN_LIVE_M3=1 LIVE_M3_CVE_URL="http://192.168.137.1:3000" pytest -v
"""

from __future__ import annotations

import asyncio
import os
from functools import wraps

import pytest

from websecuritycheck.validation import (
    HttpBaselineAdapter,
    InMemoryRequestMaterializer,
    NucleiCveAdapter,
    ValidationOutcome,
    ValidationPlanExecutor,
)


def async_test(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        return asyncio.run(function(*args, **kwargs))

    return wrapper


_LIVE_ENABLED = os.environ.get("RUN_LIVE_M3") == "1" and bool(os.environ.get("LIVE_M3_CVE_URL"))
pytestmark = pytest.mark.skipif(
    not _LIVE_ENABLED,
    reason="Set RUN_LIVE_M3=1 and LIVE_M3_CVE_URL to run live Nuclei CVE_SAFE_CHECK tests",
)


@async_test
async def test_live_cve_safe_check_plan_execution():
    target_url = os.environ["LIVE_M3_CVE_URL"]
    template_ref = os.environ.get("LIVE_M3_CVE_TEMPLATE_REF", "tpl-safe-http-reachability-check")
    scope_origin = "/".join(target_url.split("/")[:3])

    handoff = {
        "schema_version": "0.1.0",
        "plan": {
            "plan_id": "LIVE-CVE-001",
            "hypothesis_ref": "HYP-LIVE-CVE-001",
            "execution_limits": {"aggregate_max_requests": 60},
            "test_cases": [
                {
                    "test_case_id": "TC-001",
                    "tactic_step_ref": "baseline",
                    "capability_id": "HTTP_REQUEST",
                    "dependencies": [],
                    "stop_conditions": ["AUTH_FAILURE", "RATE_LIMITED", "WAF_OR_FILTER_DETECTED"],
                    "max_requests": 1,
                    "capability_arguments": {"sample_count": 1, "timeout_seconds": 15},
                },
                {
                    "test_case_id": "TC-002",
                    "tactic_step_ref": "safe_template_verification",
                    "capability_id": "CVE_SAFE_CHECK",
                    "dependencies": ["TC-001"],
                    "stop_conditions": ["VERIFIED_PROOF_FOUND", "AUTH_FAILURE", "RATE_LIMITED"],
                    "max_requests": 50,
                    "capability_arguments": {
                        "template_allowlist_refs": [template_ref],
                        "risk_profile": "LOW",
                        "timeout_seconds": 60,
                    },
                },
            ],
        },
        "resolved_target": {
            "endpoint": {"url": target_url, "method": "GET"},
            "input": None,
        },
    }

    materializer = InMemoryRequestMaterializer()
    executor = ValidationPlanExecutor(
        authorized_scope=[scope_origin],
        materializer=materializer,
        http_adapter=HttpBaselineAdapter(
            authorized_scope=[scope_origin], materializer=materializer
        ),
        cve_adapter=NucleiCveAdapter(
            authorized_scope=[scope_origin], materializer=materializer
        ),
    )
    result = await executor.execute_handoff(handoff)
    assert result.outcome in {
        ValidationOutcome.CONFIRMED,
        ValidationOutcome.NOT_CONFIRMED,
        ValidationOutcome.INCONCLUSIVE,
    }
