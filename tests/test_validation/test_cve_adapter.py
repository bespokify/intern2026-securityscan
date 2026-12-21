"""Offline contract, adapter, and deterministic verifier tests for Module 3 CVE_SAFE_CHECK."""

from __future__ import annotations

import asyncio
import json
from functools import wraps
from pathlib import Path

from mcp_servers.websec_tools.errors import ToolError, envelope
from websecuritycheck.domain.models import ExecutionPolicy
from websecuritycheck.validation import (
    CapabilityExecutionStatus,
    CveSafeCheckCapabilityInput,
    CveSafeCheckCapabilityOutput,
    DetectionStatus,
    HttpRequestCapabilityOutput,
    InMemoryRequestMaterializer,
    NucleiCveAdapter,
    ResolvedAuthContext,
    TemplateProof,
    verify_cve_safe_check_proofs,
)


def async_test(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        return asyncio.run(function(*args, **kwargs))

    return wrapper


def _reachable_baseline() -> HttpRequestCapabilityOutput:
    return HttpRequestCapabilityOutput(
        execution_status=CapabilityExecutionStatus.COMPLETED,
        http_status=200,
        reachable=True,
        auth_failure_detected=False,
        rate_limited=False,
        waf_or_filter_detected=False,
        target_stable=None,
        baseline_ready=False,
        artifact_refs=["art-http-base-1"],
    )


def test_cve_models_match_capabilities_catalog_fields():
    catalog = json.loads(
        Path("tactics/schemas/capabilities_catalog.json").read_text(encoding="utf-8")
    )
    caps = {item["id"]: item for item in catalog["capabilities"]}
    assert set(CveSafeCheckCapabilityInput.model_fields) == set(
        caps["CVE_SAFE_CHECK"]["allowed_inputs"]
    )
    assert set(CveSafeCheckCapabilityOutput.model_fields) == set(
        caps["CVE_SAFE_CHECK"]["output_fields"]
    )


@async_test
async def test_nuclei_adapter_confirms_allowlisted_template_and_redacts_summary(tmp_path: Path):
    import hashlib

    tpl_file = tmp_path / "cve-demo.yaml"
    tpl_content = "id: cve-2021-41773-safe\nhttp:\n  - method: GET\n"
    tpl_file.write_text(tpl_content, encoding="utf-8")
    tpl_sha = hashlib.sha256(tpl_content.encode("utf-8")).hexdigest()
    (tmp_path / "allowlist.json").write_text(
        json.dumps(
            {
                "schema_version": "0.2.0",
                "templates": {
                    "tpl-cve-2021-41773": {
                        "template_id": "cve-2021-41773-safe",
                        "file": "cve-demo.yaml",
                        "sha256": tpl_sha,
                    }
                },
            }
        ),
        encoding="utf-8",
    )

    materializer = InMemoryRequestMaterializer()
    materializer.register_template_allowlist(
        "tpl-cve-2021-41773", tpl_file, allowlist_root=tmp_path
    )
    materializer.register_auth(
        "auth-1",
        ResolvedAuthContext(headers={"Authorization": "Bearer topsecret-jwt"}),
    )

    async def fake_check(url: str, template_paths, **kwargs):
        assert template_paths == [tpl_file]
        assert kwargs["headers"] == {"Authorization": "Bearer topsecret-jwt"}
        return envelope(
            "matched",
            {
                "executed_template_ids": ["cve-2021-41773-safe"],
                "matched_template_ids": ["cve-2021-41773-safe"],
                "matcher_names": ["status-ok"],
                "findings": [
                    {
                        "template_id": "cve-2021-41773-safe",
                        "matcher_name": "status-ok",
                        "matched_at": "https://api.example.com/status",
                        "cve_ids": ["CVE-2021-41773"],
                        "redacted_evidence_summary": (
                            "template=cve-2021-41773-safe Bearer topsecret-jwt"
                        ),
                    }
                ],
                "target_stable": True,
                "auth_failure_detected": False,
                "rate_limited": False,
                "waf_or_filter_detected": False,
                "artifact_manifests": [
                    {
                        "artifact_ref": "art-nuclei-run-1",
                        "artifact_type": "TOOL_RAW_OUTPUT",
                        "media_type": "text/plain",
                        "redaction_applied": True,
                    }
                ],
            },
        )

    adapter = NucleiCveAdapter(
        authorized_scope=["https://api.example.com"],
        materializer=materializer,
        check_fn=fake_check,
    )
    out = await adapter.execute(
        CveSafeCheckCapabilityInput(
            target_url="https://api.example.com",
            cve_id="CVE-2021-41773",
            template_allowlist_refs=["tpl-cve-2021-41773"],
            auth_ref="auth-1",
        ),
        baseline=_reachable_baseline(),
    )

    assert out.execution_status == CapabilityExecutionStatus.COMPLETED
    assert out.detection_status == DetectionStatus.CONFIRMED
    assert out.matched_template_ids == ["cve-2021-41773-safe"]
    assert len(out.proofs) == 1
    assert out.proofs[0].verified is True
    assert "topsecret-jwt" not in (out.proofs[0].redacted_evidence_summary or "")


@async_test
async def test_nuclei_adapter_fails_closed_on_unapproved_template_scope_policy_and_timeout():
    adapter = NucleiCveAdapter(authorized_scope=["https://api.example.com"])

    # Unapproved / unknown template_allowlist_ref
    missing_out = await adapter.execute(
        CveSafeCheckCapabilityInput(
            target_url="https://api.example.com",
            template_allowlist_refs=["tpl-does-not-exist"],
        )
    )
    assert missing_out.error_code == "E_UNSUPPORTED_INPUT"
    assert missing_out.detection_status == DetectionStatus.INCONCLUSIVE

    # Out of scope
    scope_out = await adapter.execute(
        CveSafeCheckCapabilityInput(
            target_url="https://other.example.com",
            template_allowlist_refs=["tpl-safe-http-reachability-check"],
        )
    )
    assert scope_out.error_code == "E_SCOPE"

    # Blocked by policy
    policy_adapter = NucleiCveAdapter(policy=ExecutionPolicy(allowed_tool_ids=["http"]))
    pol_out = await policy_adapter.execute(
        CveSafeCheckCapabilityInput(
            target_url="https://api.example.com",
            template_allowlist_refs=["tpl-safe-http-reachability-check"],
        )
    )
    assert pol_out.error_code == "E_SCOPE"

    # Timeout mapping
    async def timeout_fn(*args, **kwargs):
        raise ToolError("E_TIMEOUT", "nuclei timed out")

    timeout_adapter = NucleiCveAdapter(check_fn=timeout_fn)
    to_out = await timeout_adapter.execute(
        CveSafeCheckCapabilityInput(
            target_url="https://api.example.com",
            template_allowlist_refs=["tpl-safe-http-reachability-check"],
        )
    )
    assert to_out.execution_status == CapabilityExecutionStatus.TIMEOUT
    assert to_out.error_code == "E_TIMEOUT"


def test_verify_cve_proofs_rejects_unallowlisted_template_and_missing_evidence():
    tampered = CveSafeCheckCapabilityOutput(
        execution_status=CapabilityExecutionStatus.COMPLETED,
        detection_status=DetectionStatus.CONFIRMED,
        matched_template_ids=["rogue-template"],
        matcher_names=["status-ok"],
        proofs=[
            TemplateProof(
                template_id="rogue-template",
                verification_method="nuclei_allowlisted_template_match",
                matcher_name="status-ok",
                evidence_refs=["art-nuclei-1"],
                verified=True,
            )
        ],
    )
    checked = verify_cve_safe_check_proofs(
        tampered,
        allowed_template_ids={"approved-template"},
        baseline=_reachable_baseline(),
    )
    assert checked.proofs[0].verified is False
    assert checked.detection_status == DetectionStatus.INCONCLUSIVE

    missing_ev = CveSafeCheckCapabilityOutput(
        execution_status=CapabilityExecutionStatus.COMPLETED,
        detection_status=DetectionStatus.CONFIRMED,
        matched_template_ids=["approved-template"],
        proofs=[
            TemplateProof(
                template_id="approved-template",
                verification_method="nuclei_allowlisted_template_match",
                matcher_name="status-ok",
                evidence_refs=[],
                verified=True,
            )
        ],
    )
    checked_ev = verify_cve_safe_check_proofs(
        missing_ev,
        allowed_template_ids={"approved-template"},
        baseline=_reachable_baseline(),
    )
    assert checked_ev.proofs[0].verified is False
    assert checked_ev.detection_status == DetectionStatus.INCONCLUSIVE


@async_test
async def test_nuclei_adapter_rejects_tampered_sha256_and_resolves_cve_refs(tmp_path: Path):
    tpl = tmp_path / "safe.yaml"
    tpl.write_text(
        "id: safe\ninfo:\n  name: Safe\n  severity: info\nhttp:\n  - method: GET\n"
        "    path:\n      - '{{BaseURL}}'\n",
        encoding="utf-8",
    )
    (tmp_path / "allowlist.json").write_text(
        json.dumps(
            {
                "schema_version": "0.2.0",
                "templates": {
                    "tpl-safe": {
                        "template_id": "safe",
                        "file": "safe.yaml",
                        "sha256": "0" * 64,
                        "cve_ids": ["CVE-2024-36401"],
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    materializer = InMemoryRequestMaterializer()
    materializer.register_template_allowlist("tpl-safe", tpl, allowlist_root=tmp_path)

    called = False

    async def unexpected_check(*args, **kwargs):
        nonlocal called
        called = True
        return envelope("unexpected", {}, False)

    adapter = NucleiCveAdapter(
        authorized_scope=["http://lab.local:3000"],
        policy=ExecutionPolicy(),
        materializer=materializer,
        check_fn=unexpected_check,
    )
    out = await adapter.execute(
        CveSafeCheckCapabilityInput(
            target_url="http://lab.local:3000",
            template_allowlist_refs=["tpl-safe"],
        )
    )
    assert called is False
    assert out.execution_status == CapabilityExecutionStatus.FAILED
    assert out.error_code == "E_POLICY_BLOCKED"

    refs = NucleiCveAdapter.resolve_refs_for_cve("CVE-2024-36401")
    assert "tpl-geoserver-cve-2024-36401-safe-version" in refs

    # Missing allowlist.json must fail closed with E_POLICY_BLOCKED
    unpinned_dir = tmp_path / "no_allowlist"
    unpinned_dir.mkdir()
    unpinned_tpl = unpinned_dir / "unpinned.yaml"
    unpinned_tpl.write_text("id: unpinned\nhttp:\n  - method: GET\n", encoding="utf-8")
    mat2 = InMemoryRequestMaterializer()
    mat2.register_template_allowlist("tpl-unpinned", unpinned_tpl, allowlist_root=unpinned_dir)
    adapter2 = NucleiCveAdapter(
        authorized_scope=["http://lab.local:3000"],
        policy=ExecutionPolicy(),
        materializer=mat2,
        check_fn=unexpected_check,
    )
    out2 = await adapter2.execute(
        CveSafeCheckCapabilityInput(
            target_url="http://lab.local:3000",
            template_allowlist_refs=["tpl-unpinned"],
        )
    )
    assert out2.execution_status == CapabilityExecutionStatus.FAILED
    assert out2.error_code == "E_POLICY_BLOCKED"


def test_curated_nuclei_templates_sha256_and_re2_compat():
    import hashlib
    import re

    root = Path("config/nuclei_templates")
    allowlist = json.loads((root / "allowlist.json").read_text(encoding="utf-8"))
    for ref, entry in allowlist["templates"].items():
        tpl_path = root / entry["file"]
        assert tpl_path.is_file(), f"Missing template for {ref}: {tpl_path}"
        normalized = tpl_path.read_bytes().replace(b"\r\n", b"\n")
        assert hashlib.sha256(normalized).hexdigest() == entry["sha256"], (
            f"SHA-256 mismatch for {ref}"
        )
        text = normalized.decode("utf-8")
        for forbidden in ("(?!", "(?=", "(?<!", "(?<="):
            assert forbidden not in text, (
                f"Template {ref} uses non-RE2 Perl lookaround {forbidden!r}"
            )
        assert not re.search(r"(?m)^\s*redirects\s*:\s*true\b", text), (
            f"Template {ref} uses cross-host redirects: true instead of host-redirects: true"
        )
