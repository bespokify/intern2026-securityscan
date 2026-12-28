"""Tests for mapping DependencyCveRecord into UnifiedFinding, SARIF, HTML, and deploy gate."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from pathlib import Path

from websecuritycheck.analysis.cve.repo_audit import DependencyCveRecord
from websecuritycheck.predeploy import build_predeploy_report
from websecuritycheck.results.predeploy import DeployGatePolicy, PreDeployScanReport
from websecuritycheck.results.unified import map_cve_to_unified


def _sample_cve(
    *,
    cve_id: str = "CVE-2022-29078",
    package_name: str = "ejs",
    package_version: str = "3.1.6",
    severity: str = "CRITICAL",
    confidence: str = "HIGH",
    cvss_score: float | None = 9.8,
    is_deploy_blocker: bool = True,
    summary: str = "Server-side template injection in ejs",
    advisory_url: str | None = "https://osv.dev/vulnerability/GHSA-phwq-j96m-2c2q",
) -> DependencyCveRecord:
    return DependencyCveRecord(
        cve_id=cve_id,
        package_name=package_name,
        package_version=package_version,
        ecosystem="npm",
        manifest_file="package-lock.json",
        affected_range=">=2.0.0, <3.1.7",
        injection_subtype="CODE_INJECTION",
        cwe_id="CWE-94",
        cvss_score=cvss_score,
        severity=severity,  # type: ignore[arg-type]
        confidence=confidence,  # type: ignore[arg-type]
        is_exact_version=True,
        summary=summary,
        advisory_source="OSV (GHSA-phwq-j96m-2c2q)",
        advisory_url=advisory_url,
        provider_name="cached_osv_a05",
        is_deploy_blocker=is_deploy_blocker,
    )


def test_map_cve_to_unified_sets_owasp_a03_cwe_and_deterministic_id() -> None:
    rec = _sample_cve()
    uf = map_cve_to_unified(rec)

    assert uf.source_layers == ("CVE_DEPENDENCY",)
    assert uf.owasp_category == "OWASP A03:2025 Software Supply Chain Failures"
    assert uf.category == "KNOWN_CVE"
    assert uf.rule_id == "CVE:CVE-2022-29078"
    assert uf.cwe_id == "CWE-94"
    assert uf.severity == "CRITICAL"
    assert uf.confidence == "HIGH"
    assert uf.file_path == "package-lock.json"
    assert "package-lock.json" in uf.location
    assert "ejs@3.1.6" in uf.location
    assert uf.finding_id.startswith("UF-")
    assert uf.finding_id == map_cve_to_unified(rec).finding_id
    assert uf.is_deploy_blocker is True


def test_predeploy_report_cve_gate_policy_blocks_only_critical_by_default() -> None:
    high_report = PreDeployScanReport(
        target_url="http://localhost:4101",
        cve_findings=[
            _sample_cve(
                cve_id="CVE-2023-0001",
                severity="HIGH",
                cvss_score=7.5,
                is_deploy_blocker=False,
            )
        ],
    )
    assert high_report.gate_decision == "WARN"
    assert high_report.exit_code == 0

    crit_report = PreDeployScanReport(
        target_url="http://localhost:4101",
        cve_findings=[_sample_cve(severity="CRITICAL", is_deploy_blocker=True)],
    )
    assert crit_report.gate_decision == "BLOCK"
    assert crit_report.exit_code == 2

    non_blocking_policy = DeployGatePolicy(fail_on_critical_cve=False)
    relaxed = PreDeployScanReport(
        target_url="http://localhost:4101",
        cve_findings=[_sample_cve(severity="CRITICAL", is_deploy_blocker=True)],
        gate_policy=non_blocking_policy,
    )
    assert relaxed.gate_decision == "WARN"
    assert relaxed.exit_code == 0


def test_predeploy_report_redacts_cve_fields_and_renders_sarif_and_html() -> None:
    secret_tok = "tok_secret_leak_998877"
    rec = _sample_cve(
        summary=f"Vulnerable dependency Advisory token={secret_tok}",
        advisory_url=f"https://advisory.example/cve?token={secret_tok}",
    )
    report = PreDeployScanReport(
        target_url="http://localhost:4101",
        cve_findings=[rec],
    )

    json_text = report.to_json()
    sarif_text = report.to_sarif_json()
    html_text = report.to_html()

    for doc in (json_text, sarif_text, html_text):
        assert "CVE-2022-29078" in doc
        assert "CVE_DEPENDENCY" in doc
        assert secret_tok not in doc

    sarif_obj = json.loads(sarif_text)
    assert sarif_obj["runs"][0]["results"][0]["ruleId"] == "CVE:CVE-2022-29078"

    scripts = re.findall(r"<script[^>]*>(.*?)</script>", html_text, flags=re.S | re.I)
    assert len(scripts) == 1
    digest = base64.b64encode(hashlib.sha256(scripts[0].encode("utf-8")).digest()).decode("ascii")
    assert f"script-src 'sha256-{digest}'" in html_text


def test_cve_finding_supports_baseline_and_websecignore_filtering(tmp_path: Path) -> None:
    cve_known_crit = _sample_cve(
        cve_id="CVE-2022-29078", severity="CRITICAL", is_deploy_blocker=True
    )
    cve_known_high = _sample_cve(
        cve_id="CVE-2023-22578",
        package_name="sequelize",
        package_version="6.18.0",
        severity="HIGH",
        cvss_score=7.5,
        is_deploy_blocker=False,
    )
    cve_new = _sample_cve(cve_id="CVE-2020-14343", package_name="pyyaml", package_version="5.1")
    known_crit_id = map_cve_to_unified(cve_known_crit).finding_id

    # Tier-aware baseline (as produced by load_baseline_entries on previous report JSON)
    baseline_report = build_predeploy_report(
        target_url="http://localhost:4101",
        cve_findings=[cve_known_crit, cve_new],
        baseline_ids={known_crit_id: "CONFIRMED"},
    )
    assert baseline_report.baseline_filtered_count == 1
    assert len(baseline_report.findings) == 1
    assert baseline_report.findings[0].rule_id == "CVE:CVE-2020-14343"

    # .websecignore suppresses non-blocker CVE by manifest path while protecting blockers
    (tmp_path / ".websecignore").write_text("package-lock.json\n", encoding="utf-8")
    ignored_report = build_predeploy_report(
        target_url="http://localhost:4101",
        cve_findings=[cve_known_high, cve_known_crit],
        source_dir=tmp_path,
    )
    assert ignored_report.suppressed_count == 1
    assert len(ignored_report.findings) == 1
    assert ignored_report.findings[0].rule_id == "CVE:CVE-2022-29078"


def test_deploy_gate_policy_fail_on_cve_severities_blocks_high_when_configured() -> None:
    high_exact = _sample_cve(
        cve_id="CVE-2023-22578",
        package_name="sequelize",
        package_version="6.18.0",
        severity="HIGH",
        confidence="HIGH",
        cvss_score=7.5,
        is_deploy_blocker=False,
    )
    strict_policy = DeployGatePolicy(
        fail_on_critical_cve=True,
        fail_on_cve_severities=("CRITICAL", "HIGH"),
    )
    report = PreDeployScanReport(
        target_url="http://localhost:4101",
        cve_findings=[high_exact],
        gate_policy=strict_policy,
        warnings=["Live OSV fell back to cache token=secret_warn_777"],
    )
    assert report.gate_decision == "BLOCK"
    assert report.exit_code == 2

    html_doc = report.to_html()
    sarif_doc = report.to_sarif_json()
    assert "Audit Warnings" in html_doc
    assert "Live OSV fell back to cache" in html_doc
    assert "secret_warn_777" not in html_doc
    assert "secret_warn_777" not in sarif_doc
    sarif_obj = json.loads(sarif_doc)
    notifs = sarif_obj["runs"][0]["invocations"][0]["toolExecutionNotifications"]
    assert any(n["level"] == "warning" for n in notifs)
