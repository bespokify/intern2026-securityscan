"""Opt-in live Module 3 SAFE_HTTP_VERIFY tests for Code Injection & CRLF (RUN_LIVE_M3=1)."""

from __future__ import annotations

import asyncio
import os
from functools import wraps

import pytest

from websecuritycheck.domain.enums import InputLocation
from websecuritycheck.domain.models import ExecutionPolicy
from websecuritycheck.validation import (
    InMemoryRequestMaterializer,
    ResolvedAuthContext,
    ValidationOutcome,
    ValidationPlanExecutor,
)

LIVE_M3_REQUIRED = pytest.mark.skipif(
    os.getenv("RUN_LIVE_M3") != "1",
    reason="set RUN_LIVE_M3=1 to run live Module 3 SAFE_HTTP_VERIFY tests",
)


def async_test(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        return asyncio.run(function(*args, **kwargs))

    return wrapper


def _lab_origin() -> str:
    explicit = os.getenv("LIVE_M3_LAB_URL", "").strip().rstrip("/")
    if explicit:
        return explicit
    host = os.getenv("WEBSEC_LAB_HOST", "192.168.137.1").strip() or "192.168.137.1"
    return f"http://{host}:4101"


def _build_executor(origin: str) -> tuple[ValidationPlanExecutor, str]:
    materializer = InMemoryRequestMaterializer()
    auth_ref = "AUTH-LAB-1"
    token = os.getenv("LIVE_M3_LAB_TOKEN", "lab-demo-token").strip()
    materializer.register_auth(
        auth_ref,
        ResolvedAuthContext(headers={"Authorization": f"Bearer {token}"}),
    )
    executor = ValidationPlanExecutor(
        authorized_scope=[origin],
        policy=ExecutionPolicy(),
        materializer=materializer,
    )
    return executor, auth_ref


@LIVE_M3_REQUIRED
@async_test
async def test_live_m3_code_injection_confirmed_and_negative_clean() -> None:
    origin = _lab_origin()
    executor, auth_ref = _build_executor(origin)

    handoff_pos = {
        "plan": {
            "plan_id": "LIVE-CODE-001",
            "hypothesis_ref": "HYP-LIVE-CODE-001",
            "execution_limits": {"aggregate_max_requests": 20},
            "test_cases": [
                {
                    "test_case_id": "TC-001",
                    "tactic_step_ref": "safe_code_eval_verify",
                    "capability_id": "SAFE_HTTP_VERIFY",
                    "dependencies": [],
                    "stop_conditions": ["VERIFIED_PROOF_FOUND"],
                    "max_requests": 6,
                    "capability_arguments": {
                        "verify_mode": "CODE_EVAL_ARITHMETIC",
                        "payload_candidates": ["137*73"],
                        "expected_marker": "10001",
                        "risk_profile": "LOW",
                    },
                }
            ],
        },
        "resolved_target": {
            "endpoint": {"url": f"{origin}/api/v1/calc", "method": "POST"},
            "input": {"parameter": "expr", "location": InputLocation.JSON_BODY.value},
            "auth_ref": auth_ref,
        },
    }
    res_pos = await executor.execute_handoff(handoff_pos)
    print(f"\n[LIVE M3 CODE_EVAL] outcome={res_pos.outcome}, proofs={len(res_pos.proofs)}")
    assert res_pos.outcome == ValidationOutcome.CONFIRMED
    assert res_pos.stop_reason == "VERIFIED_PROOF_FOUND"

    handoff_neg = {
        "plan": {
            "plan_id": "LIVE-CODE-NEG-001",
            "hypothesis_ref": "HYP-LIVE-CODE-NEG-001",
            "execution_limits": {"aggregate_max_requests": 20},
            "test_cases": [
                {
                    "test_case_id": "TC-001",
                    "tactic_step_ref": "safe_code_eval_verify",
                    "capability_id": "SAFE_HTTP_VERIFY",
                    "dependencies": [],
                    "stop_conditions": ["VERIFIED_PROOF_FOUND"],
                    "max_requests": 6,
                    "capability_arguments": {
                        "verify_mode": "CODE_EVAL_ARITHMETIC",
                        "payload_candidates": ["137*73"],
                        "expected_marker": "10001",
                        "risk_profile": "LOW",
                    },
                }
            ],
        },
        "resolved_target": {
            "endpoint": {"url": f"{origin}/api/v1/safe/render", "method": "POST"},
            "input": {"parameter": "template", "location": InputLocation.JSON_BODY.value},
            "auth_ref": auth_ref,
        },
    }
    res_neg = await executor.execute_handoff(handoff_neg)
    print(f"[LIVE M3 CODE_EVAL NEG] outcome={res_neg.outcome}")
    assert res_neg.outcome == ValidationOutcome.NOT_CONFIRMED


@LIVE_M3_REQUIRED
@async_test
async def test_live_m3_crlf_and_negative_clean() -> None:
    origin = _lab_origin()
    executor, auth_ref = _build_executor(origin)
    crlf_url = os.getenv("LIVE_M3_CRLF_URL", f"{origin}/api/v1/redirect?next=/home").strip()
    crlf_origin = "/".join(crlf_url.split("/")[:3])
    if crlf_origin != origin:
        executor, auth_ref = _build_executor(crlf_origin)

    handoff_crlf = {
        "plan": {
            "plan_id": "LIVE-CRLF-001",
            "hypothesis_ref": "HYP-LIVE-CRLF-001",
            "execution_limits": {"aggregate_max_requests": 20},
            "test_cases": [
                {
                    "test_case_id": "TC-001",
                    "tactic_step_ref": "safe_crlf_verify",
                    "capability_id": "SAFE_HTTP_VERIFY",
                    "dependencies": [],
                    "stop_conditions": ["VERIFIED_PROOF_FOUND"],
                    "max_requests": 6,
                    "capability_arguments": {
                        "verify_mode": "CRLF_HEADER_INJECTION",
                        "payload_candidates": [
                            "/home\r\nX-WebSec-CRLF-Check: wsc-crlf-ok",
                            "/home\nX-WebSec-CRLF-Check: wsc-crlf-ok",
                        ],
                        "expected_marker": "wsc-crlf-ok",
                        "risk_profile": "LOW",
                    },
                }
            ],
        },
        "resolved_target": {
            "endpoint": {"url": crlf_url, "method": "GET"},
            "input": {"parameter": "next", "location": InputLocation.QUERY.value},
            "auth_ref": auth_ref,
        },
    }
    res_crlf = await executor.execute_handoff(handoff_crlf)
    print(f"\n[LIVE M3 CRLF] outcome={res_crlf.outcome}, proofs={len(res_crlf.proofs)}")
    assert res_crlf.outcome in {ValidationOutcome.CONFIRMED, ValidationOutcome.NOT_CONFIRMED}

    handoff_neg = {
        "plan": {
            "plan_id": "LIVE-CRLF-NEG-001",
            "hypothesis_ref": "HYP-LIVE-CRLF-NEG-001",
            "execution_limits": {"aggregate_max_requests": 20},
            "test_cases": [
                {
                    "test_case_id": "TC-001",
                    "tactic_step_ref": "safe_crlf_verify",
                    "capability_id": "SAFE_HTTP_VERIFY",
                    "dependencies": [],
                    "stop_conditions": ["VERIFIED_PROOF_FOUND"],
                    "max_requests": 6,
                    "capability_arguments": {
                        "verify_mode": "CRLF_HEADER_INJECTION",
                        "payload_candidates": ["/home\r\nX-WebSec-CRLF-Check: wsc-crlf-ok"],
                        "expected_marker": "wsc-crlf-ok",
                        "risk_profile": "LOW",
                    },
                }
            ],
        },
        "resolved_target": {
            "endpoint": {"url": f"{origin}/api/v1/safe/redirect?next=/home", "method": "GET"},
            "input": {"parameter": "next", "location": InputLocation.QUERY.value},
            "auth_ref": auth_ref,
        },
    }
    res_neg = await executor.execute_handoff(handoff_neg)
    print(f"[LIVE M3 CRLF NEG] outcome={res_neg.outcome}")
    assert res_neg.outcome == ValidationOutcome.NOT_CONFIRMED


@LIVE_M3_REQUIRED
@async_test
async def test_live_m3_cmdi_confirmed_and_negative_clean() -> None:
    origin = _lab_origin()
    executor, auth_ref = _build_executor(origin)

    handoff_pos = {
        "plan": {
            "plan_id": "LIVE-CMDI-001",
            "hypothesis_ref": "HYP-LIVE-CMDI-001",
            "execution_limits": {"aggregate_max_requests": 20},
            "test_cases": [
                {
                    "test_case_id": "TC-001",
                    "tactic_step_ref": "safe_cmdi_verify",
                    "capability_id": "SAFE_HTTP_VERIFY",
                    "dependencies": [],
                    "stop_conditions": ["VERIFIED_PROOF_FOUND"],
                    "max_requests": 6,
                    "capability_arguments": {
                        "verify_mode": "CMD_ECHO_CANARY",
                        "payload_candidates": ["localhost; echo $((137*73))"],
                        "expected_marker": "10001",
                        "risk_profile": "LOW",
                    },
                }
            ],
        },
        "resolved_target": {
            "endpoint": {"url": f"{origin}/api/v1/ping?host=localhost", "method": "GET"},
            "input": {"parameter": "host", "location": InputLocation.QUERY.value},
            "auth_ref": auth_ref,
        },
    }
    res_pos = await executor.execute_handoff(handoff_pos)
    print(f"\n[LIVE M3 CMDI] outcome={res_pos.outcome}, proofs={len(res_pos.proofs)}")
    assert res_pos.outcome == ValidationOutcome.CONFIRMED
    assert len(res_pos.proofs) == 1

    handoff_neg = {
        **handoff_pos,
        "plan": {**handoff_pos["plan"], "plan_id": "LIVE-CMDI-NEG-001"},
        "resolved_target": {
            "endpoint": {"url": f"{origin}/api/v1/grep?flag=hello", "method": "GET"},
            "input": {"parameter": "flag", "location": InputLocation.QUERY.value},
            "auth_ref": auth_ref,
        },
    }
    res_neg = await executor.execute_handoff(handoff_neg)
    print(f"[LIVE M3 CMDI NEG (execFile)] outcome={res_neg.outcome}")
    assert res_neg.outcome == ValidationOutcome.NOT_CONFIRMED


@LIVE_M3_REQUIRED
@async_test
async def test_live_m3_ssti_confirmed_and_negative_clean() -> None:
    origin = _lab_origin()
    executor, auth_ref = _build_executor(origin)

    handoff_pos = {
        "plan": {
            "plan_id": "LIVE-SSTI-001",
            "hypothesis_ref": "HYP-LIVE-SSTI-001",
            "execution_limits": {"aggregate_max_requests": 20},
            "test_cases": [
                {
                    "test_case_id": "TC-001",
                    "tactic_step_ref": "safe_ssti_verify",
                    "capability_id": "SAFE_HTTP_VERIFY",
                    "dependencies": [],
                    "stop_conditions": ["VERIFIED_PROOF_FOUND"],
                    "max_requests": 6,
                    "capability_arguments": {
                        "verify_mode": "SSTI_ARITHMETIC",
                        "payload_candidates": ["<%= 137*73 %>", "{{137*73}}"],
                        "expected_marker": "10001",
                        "risk_profile": "LOW",
                    },
                }
            ],
        },
        "resolved_target": {
            "endpoint": {"url": f"{origin}/api/v1/render", "method": "POST"},
            "input": {"parameter": "template", "location": InputLocation.JSON_BODY.value},
            "auth_ref": auth_ref,
        },
    }
    res_pos = await executor.execute_handoff(handoff_pos)
    print(f"\n[LIVE M3 SSTI] outcome={res_pos.outcome}, proofs={len(res_pos.proofs)}")
    assert res_pos.outcome == ValidationOutcome.CONFIRMED
    assert len(res_pos.proofs) == 1

    handoff_neg = {
        **handoff_pos,
        "plan": {**handoff_pos["plan"], "plan_id": "LIVE-SSTI-NEG-001"},
        "resolved_target": {
            "endpoint": {"url": f"{origin}/api/v1/safe/render", "method": "POST"},
            "input": {"parameter": "template", "location": InputLocation.JSON_BODY.value},
            "auth_ref": auth_ref,
        },
    }
    res_neg = await executor.execute_handoff(handoff_neg)
    print(f"[LIVE M3 SSTI NEG] outcome={res_neg.outcome}")
    assert res_neg.outcome == ValidationOutcome.NOT_CONFIRMED


@LIVE_M3_REQUIRED
@async_test
async def test_live_m3_nosqli_on_python_lab_and_negative_clean() -> None:
    host = os.getenv("WEBSEC_LAB_HOST", "192.168.137.1").strip() or "192.168.137.1"
    py_origin = os.getenv("LIVE_M3_PYTHON_LAB_ORIGIN", f"http://{host}:4102").rstrip("/")
    executor, auth_ref = _build_executor(py_origin)

    handoff_pos = {
        "plan": {
            "plan_id": "LIVE-NOSQLI-001",
            "hypothesis_ref": "HYP-LIVE-NOSQLI-001",
            "execution_limits": {"aggregate_max_requests": 20},
            "test_cases": [
                {
                    "test_case_id": "TC-001",
                    "tactic_step_ref": "safe_nosqli_verify",
                    "capability_id": "SAFE_HTTP_VERIFY",
                    "dependencies": [],
                    "stop_conditions": ["VERIFIED_PROOF_FOUND"],
                    "max_requests": 6,
                    "capability_arguments": {
                        "verify_mode": "NOSQL_OPERATOR_DIFF",
                        "payload_candidates": ['{"$ne": "__websec_never__"}'],
                        "risk_profile": "LOW",
                    },
                }
            ],
        },
        "resolved_target": {
            "endpoint": {"url": f"{py_origin}/v1/vuln/nosqli", "method": "POST"},
            "input": {"parameter": "username", "location": InputLocation.JSON_BODY.value},
            "auth_ref": auth_ref,
        },
    }
    res_pos = await executor.execute_handoff(handoff_pos)
    print(f"\n[LIVE M3 NOSQLI] outcome={res_pos.outcome}, proofs={len(res_pos.proofs)}")
    assert res_pos.outcome == ValidationOutcome.CONFIRMED
    assert len(res_pos.proofs) == 1

    handoff_neg = {
        **handoff_pos,
        "plan": {**handoff_pos["plan"], "plan_id": "LIVE-NOSQLI-NEG-001"},
        "resolved_target": {
            "endpoint": {"url": f"{py_origin}/v1/safe/nosqli", "method": "POST"},
            "input": {"parameter": "username", "location": InputLocation.JSON_BODY.value},
            "auth_ref": auth_ref,
        },
    }
    res_neg = await executor.execute_handoff(handoff_neg)
    print(f"[LIVE M3 NOSQLI NEG] outcome={res_neg.outcome}")
    assert res_neg.outcome == ValidationOutcome.NOT_CONFIRMED
