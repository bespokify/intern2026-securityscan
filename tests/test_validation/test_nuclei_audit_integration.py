"""Integration tests for opt-in allowlisted Nuclei safe CVE/exposure validation."""

from __future__ import annotations

import asyncio
import hashlib
import json
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx

from mcp_servers.websec_tools.errors import ToolError, envelope
from websecuritycheck.__main__ import build_parser, main
from websecuritycheck.analysis.cve.repo_audit import DependencyCveRecord
from websecuritycheck.checks.nuclei_audit import (
    NucleiAuditResult,
    run_allowlisted_nuclei_audit,
)
from websecuritycheck.predeploy import build_predeploy_report, run_predeploy_sdk_checklist
from websecuritycheck.results.predeploy import PreDeployScanReport
from websecuritycheck.vertical.injection import InjectionReport


def _write_allowlist(tmp_path: Path, *, tamper_cve_file: bool = False) -> Path:
    cve_file = tmp_path / "geoserver-cve-2024-36401-safe-version.yaml"
    cve_text = "id: geoserver-cve-2024-36401-safe-version\nhttp:\n  - method: GET\n"
    cve_file.write_text(cve_text, encoding="utf-8")
    cve_sha = hashlib.sha256(cve_text.encode("utf-8")).hexdigest()

    exp_file = tmp_path / "exposed-openapi-swagger.yaml"
    exp_text = "id: exposed-openapi-swagger\nhttp:\n  - method: GET\n"
    exp_file.write_text(exp_text, encoding="utf-8")
    exp_sha = hashlib.sha256(exp_text.encode("utf-8")).hexdigest()

    (tmp_path / "allowlist.json").write_text(
        json.dumps(
            {
                "schema_version": "0.2.0",
                "templates": {
                    "tpl-geoserver-cve-2024-36401-safe-version": {
                        "template_id": "geoserver-cve-2024-36401-safe-version",
                        "file": cve_file.name,
                        "sha256": cve_sha,
                        "cve_ids": ["CVE-2024-36401"],
                        "tags": ["safe", "http", "cve"],
                    },
                    "tpl-exposed-openapi-swagger": {
                        "template_id": "exposed-openapi-swagger",
                        "file": exp_file.name,
                        "sha256": exp_sha,
                        "cve_ids": [],
                        "tags": ["safe", "http", "exposure"],
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    if tamper_cve_file:
        cve_file.write_text(cve_text + "# tampered\n", encoding="utf-8")
    return tmp_path


def _sample_geoserver_cve() -> DependencyCveRecord:
    return DependencyCveRecord(
        cve_id="CVE-2024-36401",
        package_name="geoserver",
        package_version="2.24.0",
        ecosystem="Maven",
        manifest_file="pom.xml",
        affected_range="<2.25.2",
        injection_subtype="CODE_INJECTION",
        cwe_id="CWE-94",
        cvss_score=9.8,
        severity="CRITICAL",
        confidence="HIGH",
        is_exact_version=True,
        summary="GeoServer XPath expression evaluation",
        advisory_source="OSV (CVE-2024-36401)",
        provider_name="cached_osv_a05",
        is_deploy_blocker=True,
    )


def test_nuclei_audit_confirms_matching_cve_and_exposure_templates(tmp_path: Path) -> None:
    allowlist_root = _write_allowlist(tmp_path)

    async def fake_check(url: str, template_paths, **kwargs):
        names = {Path(p).name for p in template_paths}
        findings = []
        executed = []
        matched = []
        if "geoserver-cve-2024-36401-safe-version.yaml" in names:
            executed.append("geoserver-cve-2024-36401-safe-version")
            matched.append("geoserver-cve-2024-36401-safe-version")
            findings.append(
                {
                    "template_id": "geoserver-cve-2024-36401-safe-version",
                    "cve_ids": ["CVE-2024-36401"],
                    "matcher_name": "version-match",
                    "matched_at": f"{url}/geoserver/web/",
                    "redacted_evidence_summary": "Matched GeoServer 2.24.0 token=secret_xyz",
                }
            )
        if "exposed-openapi-swagger.yaml" in names:
            executed.append("exposed-openapi-swagger")
            matched.append("exposed-openapi-swagger")
            findings.append(
                {
                    "template_id": "exposed-openapi-swagger",
                    "cve_ids": [],
                    "matcher_name": "openapi-json",
                    "matched_at": f"{url}/openapi.json",
                    "redacted_evidence_summary": "Public OpenAPI schema exposed",
                }
            )
        return envelope(
            "matched",
            {
                "executed_template_ids": executed,
                "matched_template_ids": matched,
                "matcher_names": [f["matcher_name"] for f in findings],
                "findings": findings,
                "target_stable": True,
                "auth_failure_detected": False,
                "rate_limited": False,
                "waf_or_filter_detected": False,
                "artifact_manifests": [
                    {
                        "artifact_ref": "art-nuclei-1",
                        "artifact_type": "TOOL_RAW_OUTPUT",
                        "sha256_hash": "a" * 64,
                        "media_type": "application/json",
                        "size_bytes": 128,
                    }
                ],
            },
        )

    res = asyncio.run(
        run_allowlisted_nuclei_audit(
            "https://staging.app.test",
            authorized_scope=["https://staging.app.test"],
            cve_findings=[_sample_geoserver_cve()],
            allowlist_root=allowlist_root,
            check_fn=fake_check,
        )
    )

    assert isinstance(res, NucleiAuditResult)
    assert not res.errors
    assert len(res.confirmed_findings) == 2
    assert all(f.source == "NUCLEI_SAFE_CHECK" for f in res.confirmed_findings)
    assert any(f.category == "KNOWN_CVE" for f in res.confirmed_findings)

    report = build_predeploy_report(
        target_url="https://staging.app.test",
        confirmed_findings=res.confirmed_findings,
    )
    assert report.gate_decision == "BLOCK"
    assert report.exit_code == 2
    assert any("CVE_NUCLEI_CONFIRMED" in u.source_layers for u in report.findings)
    assert "secret_xyz" not in report.to_json()


def test_nuclei_audit_rejects_tampered_template_sha256_fail_closed(tmp_path: Path) -> None:
    allowlist_root = _write_allowlist(tmp_path, tamper_cve_file=True)

    async def should_not_confirm(url: str, template_paths, **kwargs):
        return envelope("not_matched", {"executed_template_ids": [], "findings": []})

    res = asyncio.run(
        run_allowlisted_nuclei_audit(
            "https://staging.app.test",
            authorized_scope=["https://staging.app.test"],
            cve_findings=[_sample_geoserver_cve()],
            allowlist_root=allowlist_root,
            check_fn=should_not_confirm,
        )
    )
    assert res.confirmed_findings == ()
    assert res.errors


def test_nuclei_audit_surfaces_tool_unavailable_without_crashing_audit(tmp_path: Path) -> None:
    allowlist_root = _write_allowlist(tmp_path)
    repo = tmp_path / "app"
    repo.mkdir()
    (repo / "requirements.txt").write_text("PyYAML==5.1\n", encoding="utf-8")

    async def missing_nuclei(url: str, template_paths, **kwargs):
        raise ToolError("E_TOOL_UNAVAILABLE", "nuclei binary not found on PATH")

    def clean_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404)

    async def wrapped_nuclei(*a, **kw):
        return await run_allowlisted_nuclei_audit(
            *a,
            allowlist_root=allowlist_root,
            check_fn=missing_nuclei,
            **kw,
        )

    with patch(
        "websecuritycheck.checks.nuclei_audit.run_allowlisted_nuclei_audit",
        new=wrapped_nuclei,
    ):
        report = asyncio.run(
            run_predeploy_sdk_checklist(
                "https://staging.app.test",
                source_dir=repo,
                authorized_scope=["https://staging.app.test"],
                transport=httpx.MockTransport(clean_handler),
                with_nuclei=True,
            )
        )

    assert any(c.cve_id == "CVE-2020-14343" for c in report.cve_findings)
    assert any("nuclei" in e.lower() for e in report.operational_errors)


def test_cli_audit_and_full_forward_with_nuclei_flag(tmp_path: Path) -> None:
    parser = build_parser()
    assert (
        parser.parse_args(
            ["audit", "--target", "http://127.0.0.1:4101", "--source", str(tmp_path)]
        ).with_nuclei
        is False
    )
    assert (
        parser.parse_args(
            [
                "audit",
                "--target",
                "http://127.0.0.1:4101",
                "--source",
                str(tmp_path),
                "--with-nuclei",
            ]
        ).with_nuclei
        is True
    )

    fake_audit = PreDeployScanReport(target_url="http://127.0.0.1:4101")
    fake_scan = InjectionReport(
        status="issues_found",
        target="http://127.0.0.1:4101",
        findings=[],
        not_validated=[],
        trace=[],
    )
    mock_audit = AsyncMock(return_value=fake_audit)

    with (
        patch("websecuritycheck.predeploy.run_predeploy_sdk_checklist", new=mock_audit),
        patch("websecuritycheck.InjectionScanner.scan", return_value=fake_scan),
    ):
        assert (
            main(
                [
                    "audit",
                    "--target",
                    "http://127.0.0.1:4101",
                    "--source",
                    str(tmp_path),
                    "--with-nuclei",
                ]
            )
            == 0
        )
        assert mock_audit.await_args is not None
        assert mock_audit.await_args.kwargs["with_nuclei"] is True

        mock_audit.reset_mock()
        assert (
            main(
                [
                    "full",
                    "--target",
                    "http://127.0.0.1:4101",
                    "--source",
                    str(tmp_path),
                    "--with-nuclei",
                    "--deterministic",
                ]
            )
            == 0
        )
        assert mock_audit.await_args is not None
        assert mock_audit.await_args.kwargs["with_nuclei"] is True
