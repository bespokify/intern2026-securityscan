"""Contract tests for expanded 3-Tier Benchmark Catalog and Live M3 handoffs."""

from __future__ import annotations

import json
from pathlib import Path

from scripts.eval_m3_benchmarks import _build_handoff, build_m3_target_specs

BENCHMARKS_DIR = Path(__file__).parents[1] / "test-targets" / "benchmarks"


def test_expanded_m3_target_specs_cover_12_multi_capability_cases() -> None:
    specs = build_m3_target_specs("127.0.0.1")
    assert set(specs) == {"juiceshop", "pygoat", "dvna"}
    total_cases = sum(len(s["cases"]) for s in specs.values())
    assert total_cases == 12

    capabilities = {c["capability_id"] for s in specs.values() for c in s["cases"]}
    assert capabilities == {
        "SQLI_DETECTION",
        "XSS_DETECTION",
        "SAFE_HTTP_VERIFY",
        "UNAUTH_ACCESS_CHECK",
        "CVE_SAFE_CHECK",
    }

    for target_name, spec in specs.items():
        for case in spec["cases"]:
            seed_ref = f"art-seed-{case['id'].lower()}" if case.get("seed_raw_request") else None
            handoff = _build_handoff(
                spec["origin"],
                case,
                auth_ref="AUTH-TEST" if target_name != "juiceshop" else None,
                request_artifact_ref=seed_ref,
            )
            assert handoff["plan"]["plan_id"] == f"M3-{case['id']}"
            assert handoff["plan"]["test_cases"]
            if case["capability_id"] == "SAFE_HTTP_VERIFY":
                tc = handoff["plan"]["test_cases"][0]
                assert tc["capability_id"] == "SAFE_HTTP_VERIFY"
                assert tc["capability_arguments"]["verify_mode"] in {
                    "CMD_ECHO_CANARY",
                    "CODE_EVAL_ARITHMETIC",
                }
                assert tc["max_requests"] <= 10
                assert all(
                    "139*71" not in p for p in tc["capability_arguments"]["payload_candidates"]
                )
            if seed_ref is not None:
                assert handoff["resolved_target"]["request_template_ref"] == seed_ref
            if case["id"] == "JS-M3-03":
                assert handoff["plan"]["test_cases"][0]["capability_id"] == "HTTP_REQUEST"
                assert handoff["plan"]["test_cases"][1]["capability_id"] == "SQLI_DETECTION"


def test_tier2_ground_truth_entries_have_source_ref_and_tier3_has_no_fp_suppression() -> None:
    for target in ("juiceshop", "pygoat", "dvna"):
        data = json.loads(
            (BENCHMARKS_DIR / f"ground_truth_{target}.json").read_text(encoding="utf-8")
        )
        for section in ("whitebox_expected", "blackbox_expected"):
            assert all(
                isinstance(item.get("source_ref"), str) and item["source_ref"].strip()
                for item in data[section]
            )
    tier3 = json.loads(
        (BENCHMARKS_DIR / "tier3_known_upstream.json").read_text(encoding="utf-8")
    )
    assert "fastapi-template" not in tier3["repos"]


def test_milestone_report_renders_known_upstream_tp_and_pass_gate(tmp_path) -> None:
    import json

    from scripts.generate_a05_milestone_report import build_milestone_summary_markdown

    t3_path = tmp_path / "tier3_clean_repos_eval.json"
    t3_path.write_text(
        json.dumps(
            {
                "schema": "websecuritycheck.tier3_clean_repos.v1",
                "all_passed": True,
                "repos": [
                    {
                        "name": "fastapi-template",
                        "by_severity": {
                            "CRITICAL": 0,
                            "HIGH": 0,
                            "MEDIUM": 0,
                            "LOW": 0,
                            "INFO": 0,
                        },
                        "known_upstream_tp": 0,
                        "passed_zero_crit_high_fp": True,
                    },
                    {
                        "name": "realworld-express",
                        "by_severity": {
                            "CRITICAL": 0,
                            "HIGH": 0,
                            "MEDIUM": 0,
                            "LOW": 0,
                            "INFO": 0,
                        },
                        "known_upstream_tp": 1,
                        "passed_zero_crit_high_fp": True,
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    md = build_milestone_summary_markdown({"tier3_clean_repos": t3_path})
    assert "Known Upstream TP" in md
    assert "| `fastapi-template` | 0 | 0 | 0 | 0 | 0 | PASS (0 CRIT/HIGH FP) |" in md
    assert "| `realworld-express` | 0 | 0 | 0 | 0 | 1 | PASS (0 CRIT/HIGH FP) |" in md


def test_m3_benchmark_substitutes_auth_username_and_escalates_form_sqli() -> None:
    import asyncio

    from scripts.eval_m3_benchmarks import build_m3_target_specs

    from websecuritycheck.domain.enums import InputLocation
    from websecuritycheck.validation.models import SqliDetectionCapabilityInput
    from websecuritycheck.validation.sqlmap_adapter import SqlmapDetectionAdapter

    specs = build_m3_target_specs("127.0.0.1")
    dv_case = next(c for c in specs["dvna"]["cases"] if c["id"] == "DV-M3-01")
    assert "{auth_username}" in dv_case["seed_raw_request"]
    assert dv_case["capability_arguments"].get("dbms_hint") == "SQLite"

    calls: list[int | None] = []

    async def fake_detect_sqli(target_url, param_name, **kwargs):
        calls.append(kwargs.get("boundary_level"))
        return {
            "data": {
                "target": target_url,
                "method": "POST",
                "parameter_name": param_name,
                "parameter_location": "FORM",
                "requested_techniques": ["ERROR", "BOOLEAN", "UNION"],
                "findings": [],
                "heuristic_signal_detected": False,
                "server_error_detected": False,
                "level_used": kwargs.get("boundary_level") or 1,
                "target_stable": True,
                "auth_failure_detected": False,
                "rate_limited": False,
                "waf_or_filter_detected": False,
                "artifact_manifests": [],
            }
        }

    adapter = SqlmapDetectionAdapter(
        authorized_scope=["http://127.0.0.1:9090"],
        detect_fn=fake_detect_sqli,
    )
    req = SqliDetectionCapabilityInput(
        target_url="http://127.0.0.1:9090/app/usersearch",
        method="POST",
        parameter_name="login",
        parameter_location=InputLocation.FORM,
        baseline_artifact_refs=["art-base-1"],
        max_requests=100,
        timeout_seconds=60,
    )
    asyncio.run(adapter.execute(req))
    assert calls == [None, 3]
