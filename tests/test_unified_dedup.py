"""Unit tests for Cross-Layer Deduplication and AuthGuard noise reduction (Stage 1 Task 1.3)."""

from __future__ import annotations

from websecuritycheck.analysis.auth_guard.models import AuthGuardSurfaceRecord
from websecuritycheck.predeploy import build_predeploy_report
from websecuritycheck.results.predeploy import ConfirmedFinding, PotentialFinding
from websecuritycheck.results.unified import (
    deduplicate_unified_findings,
    group_static_auth_guard_findings,
    map_auth_guard_to_unified,
    map_confirmed_to_unified,
    map_potential_to_unified,
)
from websecuritycheck.validation.models import (
    PlanExecutionResult,
    SQLiProof,
    SQLiTechnique,
    ValidationOutcome,
)


def test_cross_layer_dedup_merges_m2_canary_and_m3_into_single_confirmed_finding() -> None:
    sast = map_potential_to_unified(
        PotentialFinding(
            finding_id="POT-SAST-001",
            category="SQL_INJECTION",
            source="M2_STATIC",
            endpoint="GET /api/v1/products",
            parameter="q",
            file_path="src/routes/products.ts",
            line=44,
            confidence="MEDIUM",
            rationale="Unsanitized query param concatenated into SQL",
        )
    )
    canary = map_potential_to_unified(
        PotentialFinding(
            finding_id="POT-CAN-001",
            category="SQL_INJECTION",
            source="BLACKBOX_CANARY",
            endpoint="GET https://app.test/api/v1/products?q=test",
            parameter="q",
            confidence="MEDIUM",
            rationale="SQLite syntax error triggered by quote canary",
        )
    )
    m3 = map_confirmed_to_unified(
        ConfirmedFinding(
            finding_id="CNF-001",
            category="SQL_INJECTION",
            cwe="CWE-89",
            severity="HIGH",
            endpoint="GET /api/v1/products",
            parameter="q",
            proof_summary="UNION-based SQLi verified by sqlmap",
        )
    )

    merged = deduplicate_unified_findings([sast, canary, m3])
    assert len(merged) == 1
    uf = merged[0]
    assert uf.confidence == "CONFIRMED"
    assert uf.severity == "HIGH"
    assert set(uf.source_layers) == {"M3_CONFIRMED", "CANARY", "M2_SAST"}
    assert uf.file_path == "src/routes/products.ts"
    assert uf.line == 44
    assert uf.is_deploy_blocker is True
    assert "UNION-based SQLi" in uf.evidence_excerpt


def test_cross_layer_dedup_elevates_sast_plus_canary_to_high_confidence() -> None:
    sast = map_potential_to_unified(
        PotentialFinding(
            finding_id="POT-SAST-002",
            category="XSS",
            source="M2_SAST",
            endpoint="GET /search",
            parameter="term",
            file_path="src/views/search.js",
            line=19,
            confidence="MEDIUM",
            rationale="Direct innerHTML sink",
        )
    )
    canary = map_potential_to_unified(
        PotentialFinding(
            finding_id="POT-CAN-002",
            category="XSS",
            source="BLACKBOX_CANARY",
            endpoint="GET /search",
            parameter="term",
            confidence="MEDIUM",
            rationale="Unescaped HTML canary reflected in response",
        )
    )

    merged = deduplicate_unified_findings([sast, canary])
    assert len(merged) == 1
    uf = merged[0]
    assert uf.confidence == "HIGH"
    assert set(uf.source_layers) == {"CANARY", "M2_SAST"}
    assert uf.file_path == "src/views/search.js"
    assert uf.line == 19


def test_cross_layer_dedup_keeps_distinct_parameters_or_categories_separate() -> None:
    f1 = map_potential_to_unified(
        PotentialFinding(
            finding_id="POT-1",
            category="SQL_INJECTION",
            source="M2_STATIC",
            endpoint="GET /search",
            parameter="q",
            rationale="SQL sink",
        )
    )
    f2 = map_potential_to_unified(
        PotentialFinding(
            finding_id="POT-2",
            category="SQL_INJECTION",
            source="BLACKBOX_CANARY",
            endpoint="GET /search",
            parameter="sort",
            rationale="SQL canary on sort param",
        )
    )
    f3 = map_potential_to_unified(
        PotentialFinding(
            finding_id="POT-3",
            category="XSS",
            source="BLACKBOX_CANARY",
            endpoint="GET /search",
            parameter="q",
            rationale="XSS canary on q param",
        )
    )
    merged = deduplicate_unified_findings([f1, f2, f3])
    assert len(merged) == 3


def test_auth_guard_grouping_collapses_non_sensitive_routes_by_prefix_and_keeps_sensitive() -> None:
    anomalies = [
        AuthGuardSurfaceRecord(
            route_id="R1",
            method="GET",
            path="/api/catalog/items",
            file_path="src/routes/catalog.ts",
            start_line=10,
            end_line=15,
            route_group_prefix="/api/catalog",
            route_group_auth_ratio=0.7,
            is_anomalous_unprotected=True,
        ),
        AuthGuardSurfaceRecord(
            route_id="R2",
            method="GET",
            path="/api/catalog/categories",
            file_path="src/routes/catalog.ts",
            start_line=20,
            end_line=25,
            route_group_prefix="/api/catalog",
            route_group_auth_ratio=0.7,
            is_anomalous_unprotected=True,
        ),
        AuthGuardSurfaceRecord(
            route_id="R3",
            method="POST",
            path="/api/catalog/reviews",
            file_path="src/routes/catalog.ts",
            start_line=30,
            end_line=35,
            route_group_prefix="/api/catalog",
            route_group_auth_ratio=0.7,
            is_anomalous_unprotected=True,
        ),
        AuthGuardSurfaceRecord(
            route_id="R4",
            method="GET",
            path="/api/admin/export",
            file_path="src/routes/admin.ts",
            start_line=12,
            end_line=18,
            route_group_prefix="/api/admin",
            route_group_auth_ratio=0.9,
            is_anomalous_unprotected=True,
        ),
    ]
    raw_unified = [map_auth_guard_to_unified(a) for a in anomalies]
    grouped = group_static_auth_guard_findings(raw_unified)

    # 3 non-sensitive /api/catalog routes collapse into 1 LOW-confidence grouped finding;
    # 1 sensitive /api/admin/export route stays individual at HIGH/MEDIUM.
    assert len(grouped) == 2
    by_conf = {f.confidence: f for f in grouped}
    assert "MEDIUM" in by_conf
    assert "/api/admin/export" in by_conf["MEDIUM"].location
    assert by_conf["MEDIUM"].severity == "HIGH"

    assert "LOW" in by_conf
    assert "3 routes" in by_conf["LOW"].title
    assert "/api/catalog" in by_conf["LOW"].location


def test_build_predeploy_report_applies_dedup_and_auth_grouping_automatically() -> None:
    m3_res = PlanExecutionResult(
        plan_id="PLAN-1",
        hypothesis_ref="HYP-1",
        outcome=ValidationOutcome.CONFIRMED,
        stop_reason="VERIFIED_PROOF_FOUND",
        confirmed_techniques=[SQLiTechnique.UNION],
        proofs=[
            SQLiProof(
                technique=SQLiTechnique.UNION,
                parameter_name="q",
                verification_method="union-query",
                redacted_payload_summary="UNION SQLi verified",
                verified=True,
            )
        ],
    )
    report = build_predeploy_report(
        target_url="https://app.test",
        m3_results=[
            (
                m3_res,
                {
                    "endpoint": "GET /api/products",
                    "category": "SQL_INJECTION",
                    "severity": "HIGH",
                },
            )
        ],
        potential_findings=[
            PotentialFinding(
                finding_id="POT-SAST-99",
                category="SQL_INJECTION",
                source="M2_STATIC",
                endpoint="GET /api/products",
                parameter="q",
                file_path="src/products.py",
                line=88,
                rationale="Raw SQL string formatting",
            )
        ],
    )
    assert len(report.findings) == 1
    assert report.findings[0].confidence == "CONFIRMED"
    assert set(report.findings[0].source_layers) == {"M3_CONFIRMED", "M2_SAST"}
    assert report.findings[0].file_path == "src/products.py"
