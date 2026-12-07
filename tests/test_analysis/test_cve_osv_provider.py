"""Unit tests for CachedOSVCVEProvider, LiveOSVCVEProvider, and OSV A05 CWE filtering."""

from __future__ import annotations

import asyncio
import json
import tempfile
from pathlib import Path

import httpx
import pytest

from websecuritycheck.analysis.cve import (
    InjectionScopePolicy,
    InjectionScopeStatus,
    aextract_cve_candidates,
    extract_cve_candidates,
)
from websecuritycheck.analysis.cve.osv_provider import (
    CachedOSVCVEProvider,
    LiveOSVCVEProvider,
    osv_record_to_advisories,
)
from websecuritycheck.domain.analysis_models import Module2AnalysisRequest
from websecuritycheck.domain.enums import TechnologyCategory, TestingMode
from websecuritycheck.domain.models import (
    EndpointDefinition,
    Id,
    TargetModel,
    TechnologyRecord,
)
from websecuritycheck.identity import stable_hash
from websecuritycheck.recon.endpoints import normalize_method, normalize_origin, normalize_path

from .fixtures import (
    FIXED_TIME,
    make_evidence_record,
    make_scope_rules,
    make_technology_record,
)


@pytest.fixture
def tmp_path():
    with tempfile.TemporaryDirectory(prefix="m2_osv_") as td:
        yield Path(td).resolve()


def _make_cve_request(technologies: list[TechnologyRecord]) -> Module2AnalysisRequest:
    origin = normalize_origin("https://app.lab.local")
    path = normalize_path("/api/items")
    method = normalize_method("GET")
    ep = EndpointDefinition(
        endpoint_id=stable_hash(origin, path, method),
        origin=origin,
        path=path,
        method=method,
        evidence_refs=[Id("EVD-001")],
    )
    target_model = TargetModel(
        target_id=Id("TGT-001"),
        assessment_id=Id("ASM-001"),
        last_updated=FIXED_TIME,
        technologies=technologies,
        endpoints=[ep],
        scope_rules=make_scope_rules(testing_mode=TestingMode.GRAYBOX),
    )
    return Module2AnalysisRequest(
        target_model=target_model,
        observations=[],
        evidence_records=[make_evidence_record("EVD-001")],
    )


def test_osv_record_to_advisories_converts_ranges_and_cwes() -> None:
    osv_vuln = {
        "id": "GHSA-wrvr-8mpx-r7pp",
        "aliases": ["CVE-2023-22578"],
        "summary": "Sequelize raw attribute SQL injection",
        "published": "2023-02-20T12:00:00Z",
        "database_specific": {
            "cwe_ids": ["CWE-89"],
            "cvss_score": 9.8,
        },
        "affected": [
            {
                "package": {"ecosystem": "npm", "name": "sequelize"},
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [
                            {"introduced": "6.0.0"},
                            {"fixed": "6.29.0"},
                        ],
                    }
                ],
            }
        ],
        "references": [
            {"type": "ADVISORY", "url": "https://github.com/advisories/GHSA-wrvr-8mpx-r7pp"}
        ],
    }

    advisories = osv_record_to_advisories(osv_vuln, ecosystem="npm", package_name="sequelize")
    assert len(advisories) == 1
    adv = advisories[0]
    assert adv.cve_id == "CVE-2023-22578"
    assert adv.primary_cwe_id == "CWE-89"
    assert adv.cwe_ids == ("CWE-89",)
    assert adv.affected_range == ">=6.0.0, <6.29.0"
    assert adv.cvss_score == 9.8
    assert adv.published_date == "2023-02-20"
    assert InjectionScopePolicy().evaluate(adv).status == InjectionScopeStatus.ALLOWED


def test_cached_osv_provider_matches_a05_cves_and_skips_not_affected() -> None:
    provider = CachedOSVCVEProvider()

    # Affected versions: sequelize 6.19.0 (SQLi), vm2 3.9.17 (Code Injection), ejs 3.1.6 (SSTI/Code)
    affected_req = _make_cve_request(
        [
            make_technology_record("sequelize", "6.19.0", TechnologyCategory.FRAMEWORK),
            make_technology_record("vm2", "3.9.17", TechnologyCategory.FRAMEWORK),
            make_technology_record("ejs", "3.1.6", TechnologyCategory.FRAMEWORK),
            make_technology_record("Django", "3.2.12", TechnologyCategory.FRAMEWORK),
        ]
    )
    res = extract_cve_candidates(affected_req, provider=provider)
    matched_cves = {c.cve_id for c in res.cve_candidates}
    assert "CVE-2023-22578" in matched_cves
    assert "CVE-2023-37466" in matched_cves
    assert "CVE-2022-29078" in matched_cves
    assert "CVE-2022-28346" in matched_cves

    # Patched versions should produce 0 candidates
    patched_req = _make_cve_request(
        [
            make_technology_record("sequelize", "6.37.5", TechnologyCategory.FRAMEWORK),
            make_technology_record("ejs", "3.1.10", TechnologyCategory.FRAMEWORK),
            make_technology_record("Django", "5.1.5", TechnologyCategory.FRAMEWORK),
        ]
    )
    patched_res = extract_cve_candidates(patched_req, provider=provider)
    assert patched_res.cve_candidates == ()


def test_cached_osv_provider_filters_out_100_percent_of_non_a05_cwes(tmp_path: Path) -> None:
    raw_cache = {
        "catalog_version": "2026.12-test",
        "provider_name": "cached_osv_test",
        "products": [
            {
                "ecosystem": "npm",
                "vendor": "express",
                "product": "express",
                "cpe_prefix": "cpe:2.3:a:expressjs:express",
                "exact_names": ["express"],
                "aliases": ["expressjs"],
                "allowed_categories": ["FRAMEWORK"],
            }
        ],
        "vulnerabilities": [
            {
                "id": "GHSA-redos-1333",
                "aliases": ["CVE-2024-90001"],
                "summary": "ReDoS in express path matching",
                "published": "2024-01-01T00:00:00Z",
                "database_specific": {"cwe_ids": ["CWE-1333"]},
                "affected": [
                    {
                        "package": {"ecosystem": "npm", "name": "express"},
                        "ranges": [
                            {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.20.0"}]}
                        ],
                    }
                ],
            },
            {
                "id": "GHSA-dos-400",
                "aliases": ["CVE-2024-90002"],
                "summary": "Denial of Service via unbounded resource consumption",
                "published": "2024-01-02T00:00:00Z",
                "database_specific": {"cwe_ids": ["CWE-400"]},
                "affected": [
                    {
                        "package": {"ecosystem": "npm", "name": "express"},
                        "ranges": [
                            {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.20.0"}]}
                        ],
                    }
                ],
            },
            {
                "id": "GHSA-info-200",
                "aliases": ["CVE-2024-90003"],
                "summary": "Information exposure in error page",
                "published": "2024-01-03T00:00:00Z",
                "database_specific": {"cwe_ids": ["CWE-200"]},
                "affected": [
                    {
                        "package": {"ecosystem": "npm", "name": "express"},
                        "ranges": [
                            {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.20.0"}]}
                        ],
                    }
                ],
            },
            {
                "id": "GHSA-xss-79",
                "aliases": ["CVE-2024-29041"],
                "summary": "Express XSS via untrusted redirect URL",
                "published": "2024-03-25T00:00:00Z",
                "database_specific": {"cwe_ids": ["CWE-79"]},
                "affected": [
                    {
                        "package": {"ecosystem": "npm", "name": "express"},
                        "ranges": [
                            {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.19.2"}]}
                        ],
                    }
                ],
            },
        ],
    }
    cache_file = tmp_path / "custom_osv_cache.json"
    cache_file.write_text(json.dumps(raw_cache), encoding="utf-8")

    provider = CachedOSVCVEProvider(cache_path=cache_file)
    advisories = provider.query_by_product("express", "express")
    assert [a.cve_id for a in advisories] == ["CVE-2024-29041"]

    req = _make_cve_request(
        [make_technology_record("express", "4.17.1", TechnologyCategory.FRAMEWORK)]
    )
    res = extract_cve_candidates(req, provider=provider)
    assert [c.cve_id for c in res.cve_candidates] == ["CVE-2024-29041"]


def test_live_osv_provider_opt_in_guard_and_a05_filtering() -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(
            200,
            json={
                "vulns": [
                    {
                        "id": "GHSA-live-sqli",
                        "aliases": ["CVE-2023-22578"],
                        "summary": "Sequelize raw attribute SQL injection",
                        "published": "2023-02-20T00:00:00Z",
                        "database_specific": {"cwe_ids": ["CWE-89"]},
                        "affected": [
                            {
                                "package": {"ecosystem": "npm", "name": "sequelize"},
                                "ranges": [
                                    {
                                        "type": "SEMVER",
                                        "events": [{"introduced": "6.0.0"}, {"fixed": "6.29.0"}],
                                    }
                                ],
                            }
                        ],
                    },
                    {
                        "id": "GHSA-live-redos",
                        "aliases": ["CVE-2024-99999"],
                        "summary": "ReDoS non-A05 vulnerability",
                        "published": "2024-01-01T00:00:00Z",
                        "database_specific": {"cwe_ids": ["CWE-1333"]},
                        "affected": [
                            {
                                "package": {"ecosystem": "npm", "name": "sequelize"},
                                "ranges": [
                                    {
                                        "type": "SEMVER",
                                        "events": [{"introduced": "0"}, {"fixed": "6.99.0"}],
                                    }
                                ],
                            }
                        ],
                    },
                ]
            },
        )

    transport = httpx.MockTransport(handler)

    # Default enable_live_osv=False must NEVER call network transport
    disabled_provider = LiveOSVCVEProvider(enable_live_osv=False, transport=transport)
    disabled_advs = asyncio.run(disabled_provider.aquery_by_product("sequelize", "sequelize"))
    assert calls == 0
    assert any(a.cve_id == "CVE-2023-22578" for a in disabled_advs)

    # Enabled live provider queries transport and filters out CWE-1333
    live_provider = LiveOSVCVEProvider(enable_live_osv=True, transport=transport)
    req = _make_cve_request(
        [make_technology_record("sequelize", "6.19.0", TechnologyCategory.FRAMEWORK)]
    )
    res = asyncio.run(aextract_cve_candidates(req, provider=live_provider))
    assert calls == 1
    assert [c.cve_id for c in res.cve_candidates] == ["CVE-2023-22578"]


def test_live_osv_provider_falls_back_to_cache_on_http_503_and_network_error() -> None:
    def error_503_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, text="Service Unavailable")

    def network_error_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("offline", request=request)

    req = _make_cve_request(
        [make_technology_record("sequelize", "6.19.0", TechnologyCategory.FRAMEWORK)]
    )

    p503 = LiveOSVCVEProvider(
        enable_live_osv=True, transport=httpx.MockTransport(error_503_handler)
    )
    res_503 = asyncio.run(aextract_cve_candidates(req, provider=p503))
    assert any(c.cve_id == "CVE-2023-22578" for c in res_503.cve_candidates)
    assert len(p503.warnings) >= 1

    pnet = LiveOSVCVEProvider(
        enable_live_osv=True, transport=httpx.MockTransport(network_error_handler)
    )
    res_net = asyncio.run(aextract_cve_candidates(req, provider=pnet))
    assert any(c.cve_id == "CVE-2023-22578" for c in res_net.cve_candidates)
    assert len(pnet.warnings) >= 1
