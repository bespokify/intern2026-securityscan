"""Unit tests for SingleStepRefinementFeedback emitted by ValidationPlanExecutor."""

from __future__ import annotations

import asyncio

from websecuritycheck.validation.executor import ValidationPlanExecutor
from websecuritycheck.validation.models import ValidationOutcome
from websecuritycheck.validation.registry import CapabilityRegistry


def test_executor_emits_eligible_refinement_feedback_on_inconclusive_with_budget() -> None:
    async def _waf_handler(ctx, case) -> bool:
        ctx.budget_used += 10
        ctx.stop_reason = "WAF_OR_FILTER_DETECTED"
        ctx.error_codes.append("E_WAF_BLOCKED")
        return True

    reg = CapabilityRegistry()
    reg.register("CUSTOM_WAF", _waf_handler)
    executor = ValidationPlanExecutor(
        authorized_scope=["https://app.test"],
        capability_registry=reg,
    )
    handoff = {
        "plan": {
            "plan_id": "PLAN-REF-1",
            "hypothesis_ref": "HYP-001",
            "execution_limits": {"aggregate_max_requests": 100},
            "test_cases": [
                {
                    "test_case_id": "TC-001",
                    "tactic_step_ref": "probe",
                    "capability_id": "CUSTOM_WAF",
                    "dependencies": [],
                    "stop_conditions": ["WAF_OR_FILTER_DETECTED"],
                    "max_requests": 10,
                    "capability_arguments": {},
                }
            ],
        },
        "resolved_target": {
            "endpoint": {"url": "https://app.test/search?q=1", "method": "GET"},
            "input": {"parameter": "q", "location": "QUERY"},
        },
    }

    result = asyncio.run(executor.execute_handoff(handoff))
    assert result.outcome == ValidationOutcome.INCONCLUSIVE
    assert result.refinement_feedback is not None
    fb = result.refinement_feedback
    assert fb.plan_id == "PLAN-REF-1"
    assert fb.requests_consumed == 10
    assert fb.remaining_budget == 90
    assert fb.refinement_eligible is True
    assert fb.stop_reason == "WAF_OR_FILTER_DETECTED"


def test_executor_marks_refinement_ineligible_when_budget_too_low() -> None:
    async def _waf_handler(ctx, case) -> bool:
        ctx.budget_used += 15
        ctx.stop_reason = "WAF_OR_FILTER_DETECTED"
        ctx.error_codes.append("E_WAF_BLOCKED")
        return True

    reg = CapabilityRegistry()
    reg.register("CUSTOM_WAF", _waf_handler)
    executor = ValidationPlanExecutor(
        authorized_scope=["https://app.test"],
        capability_registry=reg,
    )
    handoff = {
        "plan": {
            "plan_id": "PLAN-REF-2",
            "hypothesis_ref": "HYP-001",
            "execution_limits": {"aggregate_max_requests": 20},
            "test_cases": [
                {
                    "test_case_id": "TC-001",
                    "tactic_step_ref": "probe",
                    "capability_id": "CUSTOM_WAF",
                    "dependencies": [],
                    "stop_conditions": ["WAF_OR_FILTER_DETECTED"],
                    "max_requests": 15,
                    "capability_arguments": {},
                }
            ],
        },
        "resolved_target": {
            "endpoint": {"url": "https://app.test/search?q=1", "method": "GET"},
            "input": {"parameter": "q", "location": "QUERY"},
        },
    }

    result = asyncio.run(executor.execute_handoff(handoff))
    assert result.refinement_feedback is not None
    assert result.refinement_feedback.remaining_budget == 5
    assert result.refinement_feedback.refinement_eligible is False
