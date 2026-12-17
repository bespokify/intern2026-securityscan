"""Regression tests for Stage 1 whole-branch review findings (Critical + Important)."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from websecuritycheck.analysis.auth_guard.models import AuthGuardSurfaceRecord
from websecuritycheck.analysis.misconfig.models import MisconfigAuditRecord
from websecuritycheck.domain import (
    AssessmentConfig,
    Id,
    ScopeApprovalRecord,
    TargetModel,
)
from websecuritycheck.domain import TestingMode as _TestingMode
from websecuritycheck.predeploy import _run_default_canary_for_predeploy, build_predeploy_report
from websecuritycheck.results.filtering import (
    load_baseline_finding_ids,
    matches_websecignore,
)
from websecuritycheck.results.predeploy import ConfirmedFinding, PotentialFinding
from websecuritycheck.results.unified import (
    deduplicate_unified_findings,
    map_confirmed_to_unified,
    map_misconfig_to_unified,
    map_potential_to_unified,
)


def test_critical_1_default_canary_runner_imports_and_builds_valid_assessment() -> None:
    """Critical 1: _run_default_canary_for_predeploy imports & validates cleanly."""
    from websecuritycheck.domain.analysis_models import Module2AnalysisRequest

    assessment = AssessmentConfig(
        assessment_id=Id("ASM-001"),
        target="http://127.0.0.1:4101",  # type: ignore[arg-type]
        authorized_scope=["http://127.0.0.1:4101"],
        scope_approval=ScopeApprovalRecord(
            is_approved=True,
            approved_by="test",
            approval_timestamp=datetime.now(UTC),
            scope_signature_hash="0" * 64,
        ),
        testing_mode=_TestingMode.BLACKBOX,
    )
    dummy_model = TargetModel(
        target_id=Id("TGT-001"),
        assessment_id=Id("ASM-001"),
        last_updated=datetime.now(UTC),
        scope_rules=assessment,
        endpoints=[],
    )
    dummy_req = Module2AnalysisRequest(target_model=dummy_model)
    dummy_collected = SimpleNamespace(request=dummy_req, diagnostics=())

    with patch(
        "websecuritycheck.pipeline.collect_m1_with_diagnostics",
        new=AsyncMock(return_value=dummy_collected),
    ):
        canary_res, ep_lookup = asyncio.run(
            _run_default_canary_for_predeploy(
                "http://127.0.0.1:4101",
                authorized_scope=["http://127.0.0.1:4101"],
            )
        )
    assert canary_res.total_requests_sent == 0
    assert ep_lookup == {}


def test_critical_2_long_evidence_excerpt_does_not_crash_pydantic_max_length() -> None:
    """Critical 2: redact_text(..., max_chars=500) adds '...[truncated]' (514 > 512)."""
    long_proof = "A" * 600
    confirmed = ConfirmedFinding(
        finding_id="CNF-LONG",
        category="SQL_INJECTION",
        endpoint="GET /search",
        parameter="q",
        proof_summary=long_proof,
    )
    uf = map_confirmed_to_unified(confirmed)
    assert len(uf.evidence_excerpt) <= 512

    long_misconfig = MisconfigAuditRecord(
        audit_id="MIS-LONG",
        category="DEBUG_MODE_ENABLED",
        severity="HIGH",
        source="STATIC_CONFIG",
        title="Debug enabled",
        target_or_file="src/settings.py",
        line=1,
        evidence_excerpt="B" * 512,
        is_deploy_blocker=True,
    )
    uf_mis = map_misconfig_to_unified(long_misconfig)
    assert len(uf_mis.evidence_excerpt) <= 512


@pytest.mark.parametrize(
    ("category", "source", "expected_cwe"),
    [
        ("EXPRESS_STACKTRACE_LEAK", "STATIC_CONFIG", "CWE-209"),
        ("EXPOSED_GIT_HEAD", "DYNAMIC_PROBE", "CWE-538"),
        ("CORS_CREDENTIAL_REFLECTION", "DYNAMIC_PROBE", "CWE-942"),
    ],
)
def test_important_1_real_sdk_misconfig_categories_map_to_exact_cwes(
    category: str, source: str, expected_cwe: str
) -> None:
    """Important 1: Real emitted SDK misconfig categories must not fall back to CWE-16."""
    rec = MisconfigAuditRecord(
        audit_id="MIS-REAL",
        category=category,
        severity="HIGH",
        source=source,  # type: ignore[arg-type]
        title=f"Real {category}",
        target_or_file="src/app.js" if source == "STATIC_CONFIG" else "https://app.test/.git/HEAD",
        line=10 if source == "STATIC_CONFIG" else None,
        evidence_excerpt="redacted evidence",
        is_deploy_blocker=True,
    )
    uf = map_misconfig_to_unified(rec)
    assert uf.cwe_id == expected_cwe
    assert "OWASP security defaults" not in uf.remediation


def test_important_2_dedup_merges_methodless_endpoint_and_keeps_file_line_paired() -> None:
    """Important 2: Methodless M3 endpoint merges with GET SAST and keeps file/line paired."""
    m3_methodless = map_confirmed_to_unified(
        ConfirmedFinding(
            finding_id="CNF-ML",
            category="SQL_INJECTION",
            endpoint="https://app.test/api/v1/products",
            parameter="q",
            file_path="src/controller.ts",
            line=None,
            proof_summary="UNION SQLi confirmed",
        )
    )
    sast_with_method = map_potential_to_unified(
        PotentialFinding(
            finding_id="POT-SAST",
            category="SQL_INJECTION",
            source="M2_STATIC",
            endpoint="GET /api/v1/products",
            parameter="q",
            file_path="src/routes/products.ts",
            line=44,
            rationale="Raw SQL query",
        )
    )
    merged = deduplicate_unified_findings([m3_methodless, sast_with_method])
    assert len(merged) == 1
    uf = merged[0]
    assert set(uf.source_layers) == {"M3_CONFIRMED", "M2_SAST"}
    # file_path and line must come from the SAME finding (not controller.ts:44!)
    assert (uf.file_path, uf.line) in {
        ("src/routes/products.ts", 44),
        ("src/controller.ts", None),
    }
    assert not (uf.file_path == "src/controller.ts" and uf.line == 44)


def test_important_3_ignore_runs_before_auth_guard_grouping(tmp_path: Path) -> None:
    """Important 3: Ignoring route #1 must not drop unignored routes #2 and #3 in the same group."""
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "r1.ts").write_text(
        "r.get('/api/catalog/a', h); // websec: ignore[AUTH_GUARD_MISSING]\n",
        encoding="utf-8",
    )
    (tmp_path / "src" / "r2.ts").write_text(
        "r.get('/api/catalog/b', h);\nr.get('/api/catalog/c', h);\n",
        encoding="utf-8",
    )

    anomalies = [
        AuthGuardSurfaceRecord(
            route_id="R1",
            method="GET",
            path="/api/catalog/a",
            file_path="src/r1.ts",
            start_line=1,
            end_line=1,
            route_group_prefix="/api/catalog",
            route_group_auth_ratio=0.7,
            is_anomalous_unprotected=True,
        ),
        AuthGuardSurfaceRecord(
            route_id="R2",
            method="GET",
            path="/api/catalog/b",
            file_path="src/r2.ts",
            start_line=1,
            end_line=1,
            route_group_prefix="/api/catalog",
            route_group_auth_ratio=0.7,
            is_anomalous_unprotected=True,
        ),
        AuthGuardSurfaceRecord(
            route_id="R3",
            method="GET",
            path="/api/catalog/c",
            file_path="src/r2.ts",
            start_line=2,
            end_line=2,
            route_group_prefix="/api/catalog",
            route_group_auth_ratio=0.7,
            is_anomalous_unprotected=True,
        ),
    ]

    report = build_predeploy_report(
        target_url="https://app.test",
        auth_guard_anomalies=anomalies,
        source_dir=tmp_path,
    )
    assert report.suppressed_count == 1
    assert len(report.findings) == 1
    assert "2 routes" in report.findings[0].title
    assert "/api/catalog/a" not in report.findings[0].evidence_excerpt


def test_important_4_userinfo_and_query_tokens_redacted_in_location_and_sarif() -> None:
    """Important 4: 'GET https://user:secret@host/path?token=xyz' must redact userinfo & token."""
    raw_ep = "GET https://alice:supersecret@app.test/search?token=tok_live_999"
    report = build_predeploy_report(
        target_url="https://app.test",
        potential_findings=[
            PotentialFinding(
                finding_id="POT-SEC-EP",
                category="SQL_INJECTION",
                source="BLACKBOX_CANARY",
                endpoint=raw_ep,
                parameter="q",
                rationale="Canary triggered",
            )
        ],
    )
    uf = report.findings[0]
    sarif_text = report.to_sarif_json()
    html_text = report.to_html()

    for blob in (uf.location, sarif_text, html_text):
        assert "supersecret" not in blob
        assert "tok_live_999" not in blob


def test_important_5_websecignore_preserves_leading_dot_in_dotfiles() -> None:
    """Important 5: .env pattern must match config/.env and must NOT match src/env."""
    assert matches_websecignore("config/.env", [".env"]) is True
    assert matches_websecignore("src/env", [".env"]) is False
    assert matches_websecignore(".github/workflows/ci.yml", [".github/"]) is True
    assert matches_websecignore("github/workflows/ci.yml", [".github/"]) is False


def test_important_6_baseline_loader_rejects_malformed_types_with_value_error(
    tmp_path: Path,
) -> None:
    """Important 6: Malformed baseline JSON types must raise ValueError, not TypeError."""
    p_null = tmp_path / "null_findings.json"
    p_null.write_text(json.dumps({"findings": None}), encoding="utf-8")
    with pytest.raises(ValueError, match="findings"):
        load_baseline_finding_ids(p_null)

    p_str = tmp_path / "str_findings.json"
    p_str.write_text(json.dumps({"findings": "bad"}), encoding="utf-8")
    with pytest.raises(ValueError, match="findings"):
        load_baseline_finding_ids(p_str)
