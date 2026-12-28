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


def test_nuclei_audit_important_review_fixes(tmp_path: Path) -> None:
    # 1. Missing allowlist.json fails closed with errors (not silent warnings)
    missing_dir = tmp_path / "missing-allowlist"
    missing_dir.mkdir()
    missing_res = asyncio.run(
        run_allowlisted_nuclei_audit(
            "https://staging.app.test",
            authorized_scope=["https://staging.app.test"],
            allowlist_root=missing_dir,
        )
    )
    assert missing_res.errors

    # 2. Blank file entry in allowlist.json fails closed (never falls back to disk allowlist)
    blank_dir = tmp_path / "blank-file"
    blank_dir.mkdir()
    (blank_dir / "allowlist.json").write_text(
        json.dumps(
            {
                "schema_version": "0.2.0",
                "templates": {
                    "tpl-exposed-openapi-swagger": {
                        "template_id": "exposed-openapi-swagger",
                        "file": "",
                        "sha256": "0" * 64,
                        "tags": ["safe", "exposure"],
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    called = False

    async def should_never_run(*a, **kw):
        nonlocal called
        called = True
        return envelope("not_matched", {"executed_template_ids": [], "findings": []})

    blank_res = asyncio.run(
        run_allowlisted_nuclei_audit(
            "https://staging.app.test",
            authorized_scope=["https://staging.app.test"],
            allowlist_root=blank_dir,
            check_fn=should_never_run,
        )
    )
    assert not called
    assert blank_res.errors

    # 3. Float timeout_seconds (15.5) coerces cleanly without Pydantic ValidationError
    # 4. MEDIUM exposure finding is NOT is_deploy_blocker=True
    # 5. Two distinct CVEs confirmed on the exact same URL do NOT collide in UnifiedFinding
    multi_dir = tmp_path / "multi"
    multi_dir.mkdir()
    shas: dict[str, str] = {}
    for name in ("cve1.yaml", "cve2.yaml", "exp.yaml"):
        body = f"id: {name[:-5]}\nhttp:\n  - method: GET\n"
        (multi_dir / name).write_text(body, encoding="utf-8", newline="\n")
        shas[name] = hashlib.sha256(body.encode("utf-8")).hexdigest()

    (multi_dir / "allowlist.json").write_text(
        json.dumps(
            {
                "schema_version": "0.2.0",
                "templates": {
                    "tpl-cve-1": {
                        "template_id": "cve1",
                        "file": "cve1.yaml",
                        "sha256": shas["cve1.yaml"],
                        "cve_ids": ["CVE-2024-0001"],
                        "tags": ["safe", "cve"],
                    },
                    "tpl-cve-2": {
                        "template_id": "cve2",
                        "file": "cve2.yaml",
                        "sha256": shas["cve2.yaml"],
                        "cve_ids": ["CVE-2024-0002"],
                        "tags": ["safe", "cve"],
                    },
                    "tpl-exp": {
                        "template_id": "exp",
                        "file": "exp.yaml",
                        "sha256": shas["exp.yaml"],
                        "cve_ids": [],
                        "tags": ["safe", "exposure"],
                    },
                },
            }
        ),
        encoding="utf-8",
    )

    async def multi_check(url: str, template_paths, **kwargs):
        fname = Path(template_paths[0]).name
        tid = fname[:-5]
        cves = (
            ["CVE-2024-0001"]
            if tid == "cve1"
            else (["CVE-2024-0002"] if tid == "cve2" else [])
        )
        return envelope(
            "matched",
            {
                "executed_template_ids": [tid],
                "matched_template_ids": [tid],
                "matcher_names": ["m1"],
                "findings": [
                    {
                        "template_id": tid,
                        "cve_ids": cves,
                        "matcher_name": "m1",
                        "matched_at": url,
                        "redacted_evidence_summary": f"Matched {tid}",
                    }
                ],
                "target_stable": True,
                "auth_failure_detected": False,
                "rate_limited": False,
                "waf_or_filter_detected": False,
                "artifact_manifests": [
                    {
                        "artifact_ref": f"art-{tid}",
                        "artifact_type": "TOOL_RAW_OUTPUT",
                        "sha256_hash": "b" * 64,
                        "media_type": "application/json",
                        "size_bytes": 64,
                    }
                ],
            },
        )

    c1 = _sample_geoserver_cve().model_copy(update={"cve_id": "CVE-2024-0001"})
    c2 = _sample_geoserver_cve().model_copy(update={"cve_id": "CVE-2024-0002"})
    multi_res = asyncio.run(
        run_allowlisted_nuclei_audit(
            "https://staging.app.test",
            authorized_scope=["https://staging.app.test"],
            cve_findings=[c1, c2],
            allowlist_root=multi_dir,
            timeout_seconds=15.5,
            check_fn=multi_check,
        )
    )
    assert not multi_res.errors
    assert len(multi_res.confirmed_findings) == 3

    report = build_predeploy_report(
        target_url="https://staging.app.test",
        confirmed_findings=multi_res.confirmed_findings,
    )
    assert len(report.findings) == 3
    medium_items = [f for f in report.findings if f.severity == "MEDIUM"]
    assert len(medium_items) == 1
    assert medium_items[0].is_deploy_blocker is False


def test_predeploy_surfaces_cve_warnings_without_failing_exit_code(tmp_path: Path) -> None:
    repo = tmp_path / "broken-pkg"
    repo.mkdir()
    (repo / "package.json").write_text("{not-json", encoding="utf-8")

    def clean_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404)

    report = asyncio.run(
        run_predeploy_sdk_checklist(
            "https://staging.app.test",
            source_dir=repo,
            authorized_scope=["https://staging.app.test"],
            transport=httpx.MockTransport(clean_handler),
        )
    )
    assert report.exit_code == 0
    assert report.warnings


def test_nuclei_audit_propagates_cve_severity_cwe_and_guards_nonfinite_timeout(
    tmp_path: Path,
) -> None:
    allowlist_root = _write_allowlist(tmp_path)

    async def fake_check(url: str, template_paths, **kwargs):
        if Path(template_paths[0]).name != "geoserver-cve-2024-36401-safe-version.yaml":
            return envelope("not_matched", {"executed_template_ids": [], "findings": []})
        return envelope(
            "matched",
            {
                "executed_template_ids": ["geoserver-cve-2024-36401-safe-version"],
                "matched_template_ids": ["geoserver-cve-2024-36401-safe-version"],
                "matcher_names": ["version-match"],
                "findings": [
                    {
                        "template_id": "geoserver-cve-2024-36401-safe-version",
                        "cve_ids": ["CVE-2024-36401"],
                        "matcher_name": "version-match",
                        "matched_at": f"{url}/geoserver/web/",
                        "redacted_evidence_summary": "Matched GeoServer 2.24.0",
                    }
                ],
                "target_stable": True,
                "auth_failure_detected": False,
                "rate_limited": False,
                "waf_or_filter_detected": False,
                "artifact_manifests": [
                    {
                        "artifact_ref": "art-geo-1",
                        "artifact_type": "TOOL_RAW_OUTPUT",
                        "sha256_hash": "c" * 64,
                        "media_type": "application/json",
                        "size_bytes": 64,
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
            timeout_seconds=float("nan"),
            check_fn=fake_check,
        )
    )
    geo_hits = [f for f in res.confirmed_findings if f.category == "KNOWN_CVE"]
    assert len(geo_hits) == 1
    assert geo_hits[0].severity == "CRITICAL"
    assert geo_hits[0].cwe == "CWE-94"
