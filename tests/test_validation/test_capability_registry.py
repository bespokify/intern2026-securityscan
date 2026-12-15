"""Unit tests for Module 3 CapabilityRegistry."""

from __future__ import annotations

import asyncio

import pytest

from websecuritycheck.validation.executor import ValidationPlanExecutor
from websecuritycheck.validation.models import ValidationOutcome
from websecuritycheck.validation.registry import CapabilityRegistry


def test_registry_register_get_and_duplicate_guard() -> None:
    reg = CapabilityRegistry()

    async def _dummy(ctx, case) -> bool:
        return False

    reg.register("CUSTOM_CAP", _dummy)
    assert reg.get("CUSTOM_CAP") is _dummy
    assert "CUSTOM_CAP" in reg.registered_capabilities()

    with pytest.raises(ValueError, match="already registered"):
        reg.register("CUSTOM_CAP", _dummy)

    async def _dummy2(ctx, case) -> bool:
        return True

    reg.register("CUSTOM_CAP", _dummy2, overwrite=True)
    assert reg.get("CUSTOM_CAP") is _dummy2


def test_executor_uses_custom_registered_capability() -> None:
    called: list[str] = []

    async def _custom_handler(ctx, case) -> bool:
        called.append(str(case["test_case_id"]))
        ctx.executed_ok.add(str(case["test_case_id"]))
        ctx.capabilities_executed += 1
        return False

    reg = CapabilityRegistry()
    reg.register("CUSTOM_PROBE", _custom_handler)
    executor = ValidationPlanExecutor(
        authorized_scope=["https://app.test"],
        capability_registry=reg,
    )
    handoff = {
        "plan": {
            "plan_id": "PLAN-REG-1",
            "hypothesis_ref": "HYP-001",
            "execution_limits": {"aggregate_max_requests": 10},
            "test_cases": [
                {
                    "test_case_id": "TC-001",
                    "tactic_step_ref": "custom",
                    "capability_id": "CUSTOM_PROBE",
                    "dependencies": [],
                    "stop_conditions": [],
                    "max_requests": 1,
                    "capability_arguments": {},
                }
            ],
        },
        "resolved_target": {
            "endpoint": {"url": "https://app.test/items?id=1", "method": "GET"},
            "input": {"parameter": "id", "location": "QUERY"},
        },
    }

    result = asyncio.run(executor.execute_handoff(handoff))
    assert called == ["TC-001"]
    assert result.outcome == ValidationOutcome.NOT_CONFIRMED
