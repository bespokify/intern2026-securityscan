"""Contract tests for expanded 3-Tier Benchmark Catalog and Live M3 handoffs."""

from __future__ import annotations

from scripts.eval_m3_benchmarks import _build_handoff, build_m3_target_specs


def test_expanded_m3_target_specs_cover_11_multi_capability_cases() -> None:
    specs = build_m3_target_specs("127.0.0.1")
    assert set(specs) == {"juiceshop", "pygoat", "dvna"}
    total_cases = sum(len(s["cases"]) for s in specs.values())
    assert total_cases == 11

    capabilities = {c["capability_id"] for s in specs.values() for c in s["cases"]}
    assert capabilities == {
        "SQLI_DETECTION",
        "XSS_DETECTION",
        "SAFE_HTTP_VERIFY",
        "UNAUTH_ACCESS_CHECK",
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
            if seed_ref is not None:
                assert handoff["resolved_target"]["request_artifact_ref"] == seed_ref
