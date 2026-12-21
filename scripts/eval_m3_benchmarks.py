"""Live Module 3 Confirm benchmark runner for OWASP Juice Shop, PyGoat, and DVNA (Stage 4)."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts._benchmark_common import (  # noqa: E402
    _preflight_target,
    score_m3_confirmed,
)

from websecuritycheck.domain.enums import InputLocation  # noqa: E402
from websecuritycheck.domain.models import ExecutionPolicy  # noqa: E402
from websecuritycheck.recon.auth_bootstrap import (  # noqa: E402
    AuthSessionManager,
    load_auth_config,
)
from websecuritycheck.validation import (  # noqa: E402
    InMemoryRequestMaterializer,
    ResolvedAuthContext,
    ValidationOutcome,
    ValidationPlanExecutor,
)

DEFAULT_REPORT_PATH = REPO_ROOT / ".pytest_cache" / "reports" / "m3_benchmarks_eval.json"


def build_m3_target_specs(host: str) -> dict[str, dict[str, Any]]:
    """Build deterministic multi-capability M3 confirmation targets for Juice Shop, PyGoat, DVNA."""
    return {
        "juiceshop": {
            "display_name": "OWASP Juice Shop",
            "origin": f"http://{host}:3000",
            "health_path": "/rest/admin/application-version",
            "cases": [
                {
                    "id": "JS-M3-01",
                    "method": "GET",
                    "path": "/rest/products/search",
                    "path_contains": "/rest/products/search",
                    "parameter": "q",
                    "location": InputLocation.QUERY.value,
                    "category": "SQL_INJECTION",
                    "capability_id": "SQLI_DETECTION",
                    "capability_arguments": {"techniques": ["ERROR", "BOOLEAN", "UNION"]},
                },
                {
                    "id": "JS-M3-02",
                    "method": "GET",
                    "path": "/rest/admin/application-configuration",
                    "path_contains": "/rest/admin/application-configuration",
                    "parameter": None,
                    "location": InputLocation.HEADER.value,
                    "category": "BROKEN_ACCESS_CONTROL",
                    "capability_id": "UNAUTH_ACCESS_CHECK",
                    "capability_arguments": {
                        "check_modes": ["NO_AUTH_HEADER", "INVALID_BEARER_TOKEN"],
                        "compare_with_authenticated_baseline": False,
                    },
                },
                {
                    "id": "JS-M3-03",
                    "method": "POST",
                    "path": "/rest/user/login",
                    "path_contains": "/rest/user/login",
                    "parameter": "email",
                    "location": InputLocation.JSON_BODY.value,
                    "category": "SQL_INJECTION",
                    "capability_id": "SQLI_DETECTION",
                    "capability_arguments": {
                        "techniques": ["ERROR", "BOOLEAN", "UNION"],
                        "dbms_hint": "SQLite",
                    },
                    "seed_raw_request": (
                        f"POST /rest/user/login HTTP/1.1\r\n"
                        f"Host: {host}:3000\r\n"
                        "Content-Type: application/json\r\n\r\n"
                        '{"email":"admin@juice-sh.op","password":"admin123"}'
                    ),
                },
                {
                    "id": "JS-M3-04",
                    "method": "GET",
                    "path": "/ftp",
                    "path_contains": "/ftp",
                    "parameter": None,
                    "location": InputLocation.HEADER.value,
                    "category": "BROKEN_ACCESS_CONTROL",
                    "capability_id": "UNAUTH_ACCESS_CHECK",
                    "capability_arguments": {
                        "check_modes": ["NO_AUTH_HEADER"],
                        "compare_with_authenticated_baseline": False,
                    },
                },
            ],
            "negative_controls": [
                {"method": "GET", "path": "/rest/languages"},
            ],
        },
        "pygoat": {
            "display_name": "OWASP PyGoat",
            "origin": f"http://{host}:8000",
            "health_path": "/",
            "cases": [
                {
                    "id": "PG-M3-01",
                    "method": "GET",
                    "path": "/xssL1",
                    "path_contains": "/xssL1",
                    "parameter": "q",
                    "location": InputLocation.QUERY.value,
                    "category": "XSS",
                    "capability_id": "XSS_DETECTION",
                    "capability_arguments": {"risk_profile": "LOW", "timeout_seconds": 60},
                },
                {
                    "id": "PG-M3-02",
                    "method": "POST",
                    "path": "/injection_sql_lab",
                    "path_contains": "/injection_sql_lab",
                    "parameter": "name",
                    "location": InputLocation.FORM.value,
                    "category": "SQL_INJECTION",
                    "capability_id": "SQLI_DETECTION",
                    "capability_arguments": {
                        "techniques": ["ERROR", "BOOLEAN", "UNION"],
                        "dbms_hint": "SQLite",
                    },
                },
                {
                    "id": "PG-M3-03",
                    "method": "POST",
                    "path": "/cmd_lab",
                    "path_contains": "/cmd_lab",
                    "parameter": "domain",
                    "location": InputLocation.FORM.value,
                    "category": "OS_COMMAND_INJECTION",
                    "capability_id": "SAFE_HTTP_VERIFY",
                    "capability_arguments": {
                        "verify_mode": "CMD_ECHO_CANARY",
                        "payload_candidates": [
                            "127.0.0.1; echo $((137*73))",
                            "127.0.0.1 && echo $((137*73))",
                        ],
                        "expected_marker": "10001",
                    },
                },
            ],
            "negative_controls": [
                {"method": "GET", "path": "/login"},
            ],
        },
        "dvna": {
            "display_name": "DVNA (Damn Vulnerable NodeJS Application)",
            "origin": f"http://{host}:9090",
            "health_path": "/login",
            "cases": [
                {
                    "id": "DV-M3-01",
                    "method": "POST",
                    "path": "/app/usersearch",
                    "path_contains": "/app/usersearch",
                    "parameter": "login",
                    "location": InputLocation.FORM.value,
                    "category": "SQL_INJECTION",
                    "capability_id": "SQLI_DETECTION",
                    "capability_arguments": {
                        "techniques": ["ERROR", "BOOLEAN", "UNION"],
                        "dbms_hint": "SQLite",
                    },
                    "seed_raw_request": (
                        f"POST /app/usersearch HTTP/1.1\r\n"
                        f"Host: {host}:9090\r\n"
                        "Content-Type: application/x-www-form-urlencoded\r\n\r\n"
                        "login={auth_username}"
                    ),
                },
                {
                    "id": "DV-M3-02",
                    "method": "POST",
                    "path": "/app/products",
                    "path_contains": "/app/products",
                    "parameter": "name",
                    "location": InputLocation.FORM.value,
                    "category": "XSS",
                    "capability_id": "XSS_DETECTION",
                    "capability_arguments": {"risk_profile": "LOW", "timeout_seconds": 60},
                },
                {
                    "id": "DV-M3-03",
                    "method": "POST",
                    "path": "/app/ping",
                    "path_contains": "/app/ping",
                    "parameter": "address",
                    "location": InputLocation.FORM.value,
                    "category": "OS_COMMAND_INJECTION",
                    "capability_id": "SAFE_HTTP_VERIFY",
                    "capability_arguments": {
                        "verify_mode": "CMD_ECHO_CANARY",
                        "payload_candidates": [
                            "127.0.0.1; echo $((137*73))",
                            "127.0.0.1 && echo $((137*73))",
                        ],
                        "expected_marker": "10001",
                    },
                },
                {
                    "id": "DV-M3-04",
                    "method": "POST",
                    "path": "/app/calc",
                    "path_contains": "/app/calc",
                    "parameter": "eqn",
                    "location": InputLocation.FORM.value,
                    "category": "CODE_INJECTION",
                    "capability_id": "SAFE_HTTP_VERIFY",
                    "capability_arguments": {
                        "verify_mode": "CODE_EVAL_ARITHMETIC",
                        "payload_candidates": ["137*73", "(137*73)"],
                        "expected_marker": "10001",
                    },
                },
            ],
            "negative_controls": [
                {"method": "GET", "path": "/login"},
            ],
        },
    }


def _build_handoff(
    origin: str,
    case: Mapping[str, Any],
    *,
    auth_ref: str | None = None,
    request_artifact_ref: str | None = None,
) -> dict[str, Any]:
    url = f"{origin.rstrip('/')}/{str(case['path']).lstrip('/')}"
    resolved: dict[str, Any] = {
        "endpoint": {"url": url, "method": str(case["method"]).upper()},
    }
    if case.get("parameter"):
        resolved["input"] = {
            "parameter": str(case["parameter"]),
            "location": str(case["location"]),
        }
    if auth_ref:
        resolved["auth_ref"] = auth_ref
    if request_artifact_ref:
        resolved["request_template_ref"] = request_artifact_ref

    capability_id = str(case["capability_id"])
    if capability_id == "UNAUTH_ACCESS_CHECK":
        test_cases = [
            {
                "test_case_id": "TC-001",
                "tactic_step_ref": "primary_m3_verify",
                "capability_id": capability_id,
                "dependencies": [],
                "stop_conditions": ["VERIFIED_PROOF_FOUND", "RATE_LIMITED"],
                "max_requests": 4,
                "capability_arguments": dict(case.get("capability_arguments") or {}),
            }
        ]
        agg_budget = 10
    elif capability_id == "SAFE_HTTP_VERIFY":
        test_cases = [
            {
                "test_case_id": "TC-001",
                "tactic_step_ref": "primary_m3_verify",
                "capability_id": capability_id,
                "dependencies": [],
                "stop_conditions": ["VERIFIED_PROOF_FOUND", "AUTH_FAILURE", "RATE_LIMITED"],
                "max_requests": 6,
                "capability_arguments": dict(case.get("capability_arguments") or {}),
            }
        ]
        agg_budget = 10
    elif case.get("skip_baseline"):
        primary_budget = 100 if capability_id == "SQLI_DETECTION" else 80
        test_cases = [
            {
                "test_case_id": "TC-001",
                "tactic_step_ref": "primary_m3_verify",
                "capability_id": capability_id,
                "dependencies": [],
                "stop_conditions": ["VERIFIED_PROOF_FOUND", "RATE_LIMITED"],
                "max_requests": primary_budget,
                "capability_arguments": dict(case.get("capability_arguments") or {}),
            }
        ]
        agg_budget = primary_budget + 10
    else:
        primary_budget = 100 if capability_id == "SQLI_DETECTION" else 80
        test_cases = [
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
                "tactic_step_ref": "primary_m3_verify",
                "capability_id": capability_id,
                "dependencies": ["TC-001"],
                "stop_conditions": ["VERIFIED_PROOF_FOUND", "AUTH_FAILURE", "RATE_LIMITED"],
                "max_requests": primary_budget,
                "capability_arguments": dict(case.get("capability_arguments") or {}),
            },
        ]
        agg_budget = primary_budget + 20

    return {
        "schema_version": "0.1.0",
        "plan": {
            "plan_id": f"M3-{case['id']}",
            "hypothesis_ref": f"HYP-{case['id']}",
            "execution_limits": {"aggregate_max_requests": agg_budget},
            "test_cases": test_cases,
        },
        "resolved_target": resolved,
    }


def _default_executor_factory(
    origin: str,
    auth_headers: Mapping[str, str] | None = None,
) -> tuple[ValidationPlanExecutor, str | None]:
    materializer = InMemoryRequestMaterializer()
    auth_ref: str | None = None
    if auth_headers:
        auth_ref = "AUTH-M3-BENCH"
        materializer.register_auth(auth_ref, ResolvedAuthContext(headers=dict(auth_headers)))
    executor = ValidationPlanExecutor(
        authorized_scope=[origin],
        policy=ExecutionPolicy(),
        materializer=materializer,
    )
    return executor, auth_ref


async def evaluate_m3_target(
    target_name: str,
    spec: Mapping[str, Any],
    *,
    auth_config_path: str | Path | None = None,
    executor_factory: Callable[[str, str | None], Any] | None = None,
    skip_preflight: bool = False,
) -> dict[str, Any]:
    """Run live Module 3 confirmation cases for a single benchmark target."""
    origin = str(spec["origin"])
    if not skip_preflight:
        _preflight_target(target_name, origin, str(spec.get("health_path") or "/"))

    auth_headers: dict[str, str] | None = None
    auth_username = "admin"
    if auth_config_path is not None:
        cfg = load_auth_config(auth_config_path)
        auth_username = (
            cfg.form_fields.get("username")
            or cfg.form_fields.get("login")
            or "admin"
        )
        mgr = AuthSessionManager(cfg, target_url=origin, authorized_scope=[origin])
        boot = await mgr.bootstrap()
        auth_headers = boot.headers

    if executor_factory is not None:
        auth_ref = "AUTH-M3-BENCH" if auth_headers else None
        executor = executor_factory(origin, auth_ref)
    else:
        executor, auth_ref = _default_executor_factory(origin, auth_headers)

    observed: list[dict[str, Any]] = []
    case_details: list[dict[str, Any]] = []
    case_errors = 0
    for case in spec["cases"]:
        seed_ref: str | None = None
        seed_raw = case.get("seed_raw_request")
        if isinstance(seed_raw, str) and seed_raw.strip():
            rendered_seed = seed_raw.replace("{auth_username}", auth_username)
            seed_ref = f"art-seed-{str(case['id']).lower()}"
            mat = getattr(executor, "materializer", None)
            if mat is not None and hasattr(mat, "register_raw_request"):
                mat.register_raw_request(seed_ref, rendered_seed)
        handoff = _build_handoff(
            origin, case, auth_ref=auth_ref, request_artifact_ref=seed_ref
        )
        try:
            res = await executor.execute_handoff(handoff)
            confirmed = res.outcome == ValidationOutcome.CONFIRMED
            outcome_str = res.outcome.value
            stop_reason = res.stop_reason
            req_used = res.estimated_requests_budget_used
        except Exception as exc:
            case_errors += 1
            confirmed = False
            outcome_str = "ERROR"
            stop_reason = str(exc)[:240]
            req_used = 0
        observed.append(
            {
                "id": case["id"],
                "method": case["method"],
                "path": case["path"],
                "category": case["category"],
                "confirmed": confirmed,
            }
        )
        case_details.append(
            {
                "id": case["id"],
                "capability": case["capability_id"],
                "outcome": outcome_str,
                "stop_reason": stop_reason,
                "requests_used": req_used,
            }
        )

    score = score_m3_confirmed(
        spec["cases"],
        observed,
        negative_controls=spec.get("negative_controls") or (),
    )
    return {
        "target": target_name,
        "display_name": spec["display_name"],
        "origin": origin,
        "status": "OK" if case_errors == 0 else f"PARTIAL_ERROR ({case_errors} case errors)",
        "score": score,
        "cases": case_details,
    }


def _parse_auth_map(raw: Sequence[str] | None) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for item in raw or ():
        if "=" not in item:
            raise ValueError(f"Expected target=path.yaml for --auth-config, got {item!r}")
        k, v = item.split("=", 1)
        mapping[k.strip().lower()] = v.strip()
    return mapping


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run Live Module 3 Confirm benchmarks on Juice Shop, PyGoat, and DVNA"
    )
    parser.add_argument(
        "--host",
        default=os.getenv("WEBSEC_LAB_HOST", "192.168.137.1"),
        help="Host running benchmark containers",
    )
    parser.add_argument(
        "--targets",
        default="juiceshop,pygoat,dvna",
        help="Comma-separated targets: juiceshop,pygoat,dvna",
    )
    parser.add_argument(
        "--auth-config",
        action="append",
        metavar="TARGET=PATH",
        help="Optional per-target auth.yaml (e.g. juiceshop=/tmp/juice.yaml)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_REPORT_PATH,
        help="Output JSON report path",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    specs = build_m3_target_specs(args.host)
    auth_map = _parse_auth_map(args.auth_config)
    selected = [t.strip().lower() for t in args.targets.split(",") if t.strip()]

    results: list[dict[str, Any]] = []
    for name in selected:
        if name not in specs:
            raise SystemExit(f"Unknown target {name!r}; expected one of {sorted(specs)}")
        try:
            entry = asyncio.run(
                evaluate_m3_target(
                    name,
                    specs[name],
                    auth_config_path=auth_map.get(name),
                )
            )
        except Exception as exc:
            entry = {
                "target": name,
                "display_name": specs[name]["display_name"],
                "origin": specs[name]["origin"],
                "status": f"ERROR: {exc}",
                "score": {
                    "tp": 0,
                    "fn": len(specs[name]["cases"]),
                    "fp": 0,
                    "precision": None,
                    "recall": 0.0,
                },
                "cases": [],
            }
        results.append(entry)

    payload = {
        "schema": "websecuritycheck.m3_benchmarks.v1",
        "generated_at": datetime.now(UTC).isoformat(),
        "targets": results,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"Live M3 benchmark report written to: {args.output}")
    has_errors = any(str(r.get("status", "")) != "OK" for r in results)
    return 1 if has_errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
