"""Unit tests for deterministic repository Dependency CVE audit facade."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx

from websecuritycheck.analysis.cve.repo_audit import (
    DependencyCveRecord,
    RepoCveAuditResult,
    scan_repository_cves,
)


def test_scan_repository_cves_matches_exact_pinned_npm_and_python_cves(tmp_path: Path) -> None:
    (tmp_path / "package-lock.json").write_text(
        json.dumps(
            {
                "name": "demo-app",
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "demo-app", "version": "1.0.0"},
                    "node_modules/ejs": {"version": "3.1.6"},
                },
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "requirements.txt").write_text("PyYAML==5.1\n", encoding="utf-8")

    result = asyncio.run(scan_repository_cves(tmp_path, live_osv=False))

    assert isinstance(result, RepoCveAuditResult)
    assert result.scanned_dependencies >= 2
    assert result.matched_products >= 2
    by_cve = {item.cve_id: item for item in result.findings}
    assert "CVE-2022-29078" in by_cve
    assert "CVE-2020-14343" in by_cve

    ejs_rec = by_cve["CVE-2022-29078"]
    assert isinstance(ejs_rec, DependencyCveRecord)
    assert ejs_rec.package_name == "ejs"
    assert ejs_rec.package_version == "3.1.6"
    assert ejs_rec.ecosystem == "npm"
    assert ejs_rec.manifest_file == "package-lock.json"
    assert ejs_rec.is_exact_version is True
    assert ejs_rec.severity == "CRITICAL"
    assert ejs_rec.confidence == "HIGH"
    assert ejs_rec.is_deploy_blocker is True

    yaml_rec = by_cve["CVE-2020-14343"]
    assert yaml_rec.package_name.casefold() == "pyyaml"
    assert yaml_rec.package_version == "5.1"
    assert yaml_rec.ecosystem == "PyPI"
    assert yaml_rec.manifest_file == "requirements.txt"
    assert yaml_rec.is_deploy_blocker is True


def test_scan_repository_cves_bounded_interval_and_wildcard_fail_closed(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "name": "interval-demo",
                "dependencies": {
                    "ejs": "~3.0.1",
                    "sequelize": "^6.0.0",
                    "express": "*",
                },
            }
        ),
        encoding="utf-8",
    )

    result = asyncio.run(scan_repository_cves(tmp_path, live_osv=False))
    cves = {item.cve_id: item for item in result.findings}

    # ~3.0.1 -> [3.0.1, 3.1.0) lies strictly inside >=2.0.0, <3.1.7
    assert "CVE-2022-29078" in cves
    ejs_rec = cves["CVE-2022-29078"]
    assert ejs_rec.is_exact_version is False
    assert ejs_rec.is_deploy_blocker is False

    # ^6.0.0 -> [6.0.0, 7.0.0) only partially overlaps <6.29.0 -> must NOT emit FP
    assert "CVE-2023-22578" not in cves
    assert all(item.package_name != "express" for item in result.findings)


def test_scan_repository_cves_deduplicates_package_json_and_lockfile(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        json.dumps({"name": "dup-demo", "dependencies": {"ejs": "3.1.6"}}),
        encoding="utf-8",
    )
    (tmp_path / "package-lock.json").write_text(
        json.dumps(
            {
                "name": "dup-demo",
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "dup-demo", "version": "1.0.0"},
                    "node_modules/ejs": {"version": "3.1.6"},
                },
            }
        ),
        encoding="utf-8",
    )

    result = asyncio.run(scan_repository_cves(tmp_path, live_osv=False))
    ejs_hits = [item for item in result.findings if item.cve_id == "CVE-2022-29078"]
    assert len(ejs_hits) == 1
    assert ejs_hits[0].manifest_file == "package-lock.json"


def test_scan_repository_cves_fails_closed_on_malformed_manifest(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text("{broken-json", encoding="utf-8")

    result = asyncio.run(scan_repository_cves(tmp_path, live_osv=False))
    assert result.findings == ()
    assert result.warnings


def test_scan_repository_cves_live_osv_falls_back_to_cache_on_network_error(
    tmp_path: Path,
) -> None:
    (tmp_path / "requirements.txt").write_text("PyYAML==5.1\n", encoding="utf-8")

    def failing_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, json={"error": "upstream unavailable"})

    transport = httpx.MockTransport(failing_handler)
    result = asyncio.run(
        scan_repository_cves(tmp_path, live_osv=True, transport=transport)
    )

    assert any(item.cve_id == "CVE-2020-14343" for item in result.findings)
    assert any("fell back" in w.lower() for w in result.warnings)


def test_scan_repository_cves_survives_malformed_affected_range_in_provider(
    tmp_path: Path,
) -> None:
    from websecuritycheck.analysis.cve.models import (
        CPEProductEntry,
        CVEAdvisoryRecord,
        ProductMatchKind,
    )
    from websecuritycheck.domain.enums import TechnologyCategory

    (tmp_path / "requirements.txt").write_text("PyYAML==5.1\n", encoding="utf-8")

    class MixedProvider:
        is_complete_source = False

        def resolve_product(self, normalized_name: str, category: TechnologyCategory):
            if normalized_name == "pyyaml":
                return (
                    ProductMatchKind.EXACT,
                    CPEProductEntry(
                        vendor="pyyaml",
                        product="pyyaml",
                        cpe_prefix="cpe:2.3:a:pyyaml:pyyaml",
                        exact_names=("pyyaml",),
                        allowed_categories=(TechnologyCategory.FRAMEWORK,),
                    ),
                )
            return ProductMatchKind.UNMAPPED, None

        def query_by_product(self, vendor: str, product: str):
            return (
                CVEAdvisoryRecord(
                    cve_id="CVE-2020-99999",  # type: ignore[arg-type]
                    vendor="pyyaml",
                    product="pyyaml",
                    cpe_prefix="cpe:2.3:a:pyyaml:pyyaml",
                    affected_range="INVALID_OPERATOR_RANGE",
                    primary_cwe_id="CWE-94",  # type: ignore[arg-type]
                    cwe_ids=("CWE-94",),  # type: ignore[arg-type]
                    cvss_score=9.8,
                    summary="Malformed advisory range from upstream",
                    advisory_source="OSV (bad)",
                    published_date="2026-01-01",
                ),
                CVEAdvisoryRecord(
                    cve_id="CVE-2020-14343",  # type: ignore[arg-type]
                    vendor="pyyaml",
                    product="pyyaml",
                    cpe_prefix="cpe:2.3:a:pyyaml:pyyaml",
                    affected_range=">=0.1.0, <5.4.0",
                    primary_cwe_id="CWE-94",  # type: ignore[arg-type]
                    cwe_ids=("CWE-94",),  # type: ignore[arg-type]
                    cvss_score=9.8,
                    summary="Valid advisory for PyYAML 5.1",
                    advisory_source="OSV (good)",
                    published_date="2026-01-01",
                ),
            )

    res = asyncio.run(scan_repository_cves(tmp_path, provider=MixedProvider()))
    assert [f.cve_id for f in res.findings] == ["CVE-2020-14343"]
    assert any("CVE-2020-99999" in w for w in res.warnings)


def test_scan_repository_cves_does_not_cross_match_npm_yaml_as_pypi_pyyaml(
    tmp_path: Path,
) -> None:
    (tmp_path / "package-lock.json").write_text(
        json.dumps(
            {
                "name": "node-app",
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "node-app", "version": "1.0.0"},
                    "node_modules/yaml": {"version": "2.2.1"},
                },
            }
        ),
        encoding="utf-8",
    )

    result = asyncio.run(scan_repository_cves(tmp_path, live_osv=False))
    assert not any(f.cve_id == "CVE-2020-14343" for f in result.findings)


def test_scan_repository_cves_isolates_provider_error_and_redacts_warnings(
    tmp_path: Path,
) -> None:
    from websecuritycheck.analysis.cve.models import (
        CPEProductEntry,
        CVEProviderError,
        ProductMatchKind,
    )
    from websecuritycheck.domain.enums import TechnologyCategory

    (tmp_path / "requirements.txt").write_text("PyYAML==5.1\n", encoding="utf-8")

    class FailingQueryProvider:
        is_complete_source = False
        warnings = ("Upstream error token=secret_provider_tok_999",)

        def resolve_product(self, normalized_name: str, category: TechnologyCategory):
            return (
                ProductMatchKind.EXACT,
                CPEProductEntry(
                    vendor="pyyaml",
                    product="pyyaml",
                    cpe_prefix="cpe:2.3:a:pyyaml:pyyaml",
                    exact_names=("pyyaml",),
                    allowed_categories=(TechnologyCategory.FRAMEWORK,),
                ),
            )

        def query_by_product(self, vendor: str, product: str):
            raise CVEProviderError("Upstream query failed token=secret_query_tok_888")

    res = asyncio.run(scan_repository_cves(tmp_path, provider=FailingQueryProvider()))
    assert res.findings == ()
    assert res.warnings
    joined = " ".join(res.warnings)
    assert "secret_provider_tok_999" not in joined
    assert "secret_query_tok_888" not in joined
