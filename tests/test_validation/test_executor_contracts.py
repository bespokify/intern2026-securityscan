"""Consolidated unit tests for Module 3 CapabilityRegistry, SAFE_HTTP_VERIFY, and RefinementFeedback."""

from __future__ import annotations

import asyncio

import pytest
from pydantic import ValidationError

from websecuritycheck.domain.analysis_models import ValidationCapability
from websecuritycheck.domain.enums import InputLocation
from websecuritycheck.validation.executor import ValidationPlanExecutor
from websecuritycheck.validation.models import (
    CapabilityExecutionStatus,
    DetectionStatus,
    PlanExecutionResult,
    RiskProfile,
    SafeHttpProof,
    SafeHttpVerifyCapabilityInput,
    SafeHttpVerifyCapabilityOutput,
    SafeHttpVerifyMode,
    SingleStepRefinementFeedback,
    ValidationOutcome,
)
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


def test_safe_http_verify_contract_and_guardrails() -> None:
    assert ValidationCapability.SAFE_HTTP_VERIFY == "SAFE_HTTP_VERIFY"
    assert SafeHttpVerifyMode.CODE_EVAL_ARITHMETIC == "CODE_EVAL_ARITHMETIC"

    valid = SafeHttpVerifyCapabilityInput(
        target_url="https://app.test/render",
        method="GET",
        parameter_name="tpl",
        parameter_location=InputLocation.QUERY,
        verify_mode=SafeHttpVerifyMode.SSTI_ARITHMETIC,
        payload_candidates=["{{137*73}}", "${137*73}"],
        expected_marker="10001",
        max_requests=6,
        timeout_seconds=15,
        risk_profile=RiskProfile.LOW,
    )
    assert valid.verify_mode == SafeHttpVerifyMode.SSTI_ARITHMETIC

    with pytest.raises(ValidationError):
        SafeHttpVerifyCapabilityInput(
            target_url="https://app.test/render",
            method="DELETE",  # type: ignore[arg-type]
            parameter_name="tpl",
            parameter_location=InputLocation.QUERY,
            verify_mode=SafeHttpVerifyMode.SSTI_ARITHMETIC,
            payload_candidates=["{{137*73}}"],
        )

    with pytest.raises(ValidationError):
        SafeHttpVerifyCapabilityInput(
            target_url="https://app.test/render",
            method="GET",
            parameter_name="tpl",
            parameter_location=InputLocation.QUERY,
            verify_mode=SafeHttpVerifyMode.SSTI_ARITHMETIC,
            payload_candidates=["p1", "p2", "p3", "p4", "p5", "p6"],
        )

    proof = SafeHttpProof(
        verify_mode=SafeHttpVerifyMode.SSTI_ARITHMETIC,
        matched_payload="{{137*73}}",
        evidence_excerpt="10001",
        verified=True,
    )
    out = SafeHttpVerifyCapabilityOutput(
        execution_status=CapabilityExecutionStatus.COMPLETED,
        detection_status=DetectionStatus.CONFIRMED,
        verify_mode=SafeHttpVerifyMode.SSTI_ARITHMETIC,
        proofs=[proof],
    )
    assert out.proofs[0].verified is True


def test_executor_emits_refinement_feedback_with_budget_gate() -> None:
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

    def _handoff(budget: int) -> dict:
        return {
            "plan": {
                "plan_id": f"PLAN-REF-{budget}",
                "hypothesis_ref": "HYP-001",
                "execution_limits": {"aggregate_max_requests": budget},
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

    res_ok = asyncio.run(executor.execute_handoff(_handoff(100)))
    assert res_ok.outcome == ValidationOutcome.INCONCLUSIVE
    assert res_ok.refinement_feedback is not None
    assert res_ok.refinement_feedback.remaining_budget == 90
    assert res_ok.refinement_feedback.refinement_eligible is True

    res_low = asyncio.run(executor.execute_handoff(_handoff(20)))
    assert res_low.refinement_feedback is not None
    assert res_low.refinement_feedback.remaining_budget == 10
    assert res_low.refinement_feedback.refinement_eligible is False

    fb_model = SingleStepRefinementFeedback(
        plan_id="PLAN-001",
        outcome=ValidationOutcome.INCONCLUSIVE,
        remaining_budget=50,
        refinement_eligible=True,
    )
    res_direct = PlanExecutionResult(
        plan_id="PLAN-001",
        hypothesis_ref="HYP-001",
        outcome=ValidationOutcome.INCONCLUSIVE,
        refinement_feedback=fb_model,
    )
    assert res_direct.refinement_feedback == fb_model
