"""Security hardening tests for predeploy gate, probes, redaction, and safe writes."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import ssl
import time
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx
import pytest

from _builders import draft, tool_step
from websecuritycheck.__main__ import _parse_headers
from websecuritycheck.analysis.misconfig.models import MisconfigAuditRecord
from websecuritycheck.checks.misconfig_audit import (
    _MAX_PROBE_BODY_BYTES,
    MisconfigProbeResult,
    run_misconfig_probes_detailed,
)
from websecuritycheck.policy.redaction import SENSITIVE_HEADER_NAMES
from websecuritycheck.predeploy import (
    _run_default_canary_for_predeploy,
    build_predeploy_report,
    run_predeploy_sdk_checklist,
    write_predeploy_artifacts,
)
from websecuritycheck.results.export import to_json, to_sarif, write_json, write_sarif
from websecuritycheck.results.filtering import (
    apply_ignore_rules,
    filter_baseline_findings,
    load_baseline_entries,
    load_baseline_finding_ids,
)
from websecuritycheck.results.models import CheckOutput, CheckResult, ErrorInfo
from websecuritycheck.results.predeploy import (
    ConfigFinding,
    ConfirmedFinding,
    PotentialFinding,
    PreDeployScanReport,
)
from websecuritycheck.results.unified import (
    UnifiedFinding,
    map_config_to_unified,
    map_confirmed_to_unified,
    map_misconfig_to_unified,
)
from websecuritycheck.validation.models import (
    PlanExecutionResult,
    SQLiProof,
    SQLiTechnique,
    ValidationOutcome,
)


def _sqli_unified(
    *,
    severity: str,
    confidence: str,
    is_deploy_blocker: bool,
    source_layers: tuple[str, ...],
) -> UnifiedFinding:
    return UnifiedFinding(
        finding_id="UF-abcdef123456",
        source_layers=source_layers,
        owasp_category="OWASP A05:2025 Injection",
        cwe_id="CWE-89",
        severity=severity,  # type: ignore[arg-type]
        confidence=confidence,  # type: ignore[arg-type]
        title="SQL Injection on /search",
        location="GET /search",
        evidence_excerpt="evidence",
        remediation="Use parameterized queries.",
        rule_id="SQL_INJECTION",
        category="SQL_INJECTION",
        endpoint="GET /search",
        parameter="q",
        is_deploy_blocker=is_deploy_blocker,
    )


# 1. Baseline blocker escalation protection ---------------------------------


def test_baseline_potential_does_not_suppress_confirmed_blocker(tmp_path: Path) -> None:
    potential = _sqli_unified(
        severity="LOW",
        confidence="LOW",
        is_deploy_blocker=False,
        source_layers=("CANARY",),
    )
    confirmed_m3 = PlanExecutionResult(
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
                redacted_payload_summary="UNION SQLi confirmed",
                verified=True,
            )
        ],
    )
    # Build matching finding_id via the real mapper so IDs match identically.
    report_unfiltered = build_predeploy_report(
        target_url="https://app.example.com",
        m3_results=[
            (
                confirmed_m3,
                {
                    "endpoint": "GET /search",
                    "category": "SQL_INJECTION",
                    "severity": "CRITICAL",
                    "parameter": "q",
                },
            )
        ],
    )
    fid = report_unfiltered.findings[0].finding_id
    assert report_unfiltered.findings[0].confidence == "CONFIRMED"
    assert report_unfiltered.findings[0].is_deploy_blocker is True

    # Case A: baseline JSON report with LOW/POTENTIAL entry
    baseline_report_path = tmp_path / "baseline-report.json"
    baseline_report_path.write_text(
        json.dumps(
            {
                "findings": [
                    {
                        "finding_id": fid,
                        "severity": "LOW",
                        "confidence": "LOW",
                        "is_deploy_blocker": False,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    entries_report = load_baseline_entries(baseline_report_path)
    assert entries_report[fid] == "POTENTIAL"
    report_a = build_predeploy_report(
        target_url="https://app.example.com",
        m3_results=[
            (
                confirmed_m3,
                {
                    "endpoint": "GET /search",
                    "category": "SQL_INJECTION",
                    "severity": "CRITICAL",
                    "parameter": "q",
                },
            )
        ],
        baseline_ids=entries_report,
    )
    assert len(report_a.findings) == 1
    assert report_a.baseline_filtered_count == 0
    assert report_a.gate_decision == "BLOCK"
    assert report_a.exit_code == 2

    # Case B: baseline finding_ids list (legacy string-only entries)
    baseline_ids_path = tmp_path / "baseline-ids.json"
    baseline_ids_path.write_text(json.dumps({"finding_ids": [fid]}), encoding="utf-8")
    entries_ids = load_baseline_entries(baseline_ids_path)
    assert entries_ids[fid] == "POTENTIAL"
    kept_set, filtered_set = filter_baseline_findings([report_unfiltered.findings[0]], {fid})
    assert len(kept_set) == 1
    assert filtered_set == 0

    # Non-blocker POTENTIAL entry IS filtered by legacy baseline
    kept_pot, filtered_pot = filter_baseline_findings([potential], {potential.finding_id})
    assert kept_pot == ()
    assert filtered_pot == 1

    # Case C: baseline explicitly recorded CONFIRMED -> DOES filter it
    baseline_confirmed_path = tmp_path / "baseline-confirmed.json"
    baseline_confirmed_path.write_text(
        json.dumps(
            {
                "findings": [
                    {
                        "finding_id": fid,
                        "severity": "CRITICAL",
                        "confidence": "CONFIRMED",
                        "is_deploy_blocker": True,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    entries_confirmed = load_baseline_entries(baseline_confirmed_path)
    assert entries_confirmed[fid] == "CONFIRMED"
    kept_c, filtered_c = filter_baseline_findings(
        [report_unfiltered.findings[0]], entries_confirmed
    )
    assert kept_c == ()
    assert filtered_c == 1


# 2. Fail-closed dynamic probes --------------------------------------------


def test_dynamic_probes_fail_closed_on_connect_and_tls_errors() -> None:
    def connect_fail(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("Connection refused to https://user:pass@app.local/?token=abc")

    res = asyncio.run(
        run_misconfig_probes_detailed(
            "https://app.local",
            authorized_scope=["https://app.local"],
            transport=httpx.MockTransport(connect_fail),
        )
    )
    assert isinstance(res, MisconfigProbeResult)
    assert res.probes_attempted > 0
    assert res.probes_succeeded == 0
    assert res.errors
    assert all("pass" not in err and "token=abc" not in err for err in res.errors)

    report = asyncio.run(
        run_predeploy_sdk_checklist(
            "https://app.local",
            authorized_scope=["https://app.local"],
            transport=httpx.MockTransport(connect_fail),
        )
    )
    assert report.operational_errors
    assert report.gate_decision != "PASS"
    assert report.exit_code != 0

    def tls_fail(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.env":
            raise httpx.ConnectError("tls handshake failed") from ssl.SSLError("verify failed")
        return httpx.Response(404)

    tls_res = asyncio.run(
        run_misconfig_probes_detailed(
            "https://app.local",
            authorized_scope=["https://app.local"],
            transport=httpx.MockTransport(tls_fail),
        )
    )
    assert tls_res.errors

    tls_report = asyncio.run(
        run_predeploy_sdk_checklist(
            "https://app.local",
            authorized_scope=["https://app.local"],
            transport=httpx.MockTransport(tls_fail),
        )
    )
    assert tls_report.operational_errors
    assert tls_report.gate_decision != "PASS"
    assert tls_report.exit_code != 0

    def nested_tls_fail(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.env":
            inner = ssl.SSLCertVerificationError("bad cert")
            mid = RuntimeError("wrapped transport failure")
            mid.__cause__ = inner
            outer = httpx.ConnectError("connection aborted")
            outer.__cause__ = mid
            raise outer
        return httpx.Response(404)

    nested_res = asyncio.run(
        run_misconfig_probes_detailed(
            "https://app.local",
            authorized_scope=["https://app.local"],
            transport=httpx.MockTransport(nested_tls_fail),
        )
    )
    assert nested_res.probes_succeeded > 0
    assert any("SSLError" in err for err in nested_res.errors)

    nested_report = asyncio.run(
        run_predeploy_sdk_checklist(
            "https://app.local",
            authorized_scope=["https://app.local"],
            transport=httpx.MockTransport(nested_tls_fail),
        )
    )
    assert any("TLS" in err or "SSLError" in err for err in nested_report.operational_errors)
    assert nested_report.gate_decision != "PASS"
    assert nested_report.exit_code != 0


# 3. Dynamic probe headers, cookies, URL building, streaming, .env, HEAD ---


def test_dynamic_probes_scrub_sensitive_headers_cookies_urls_stream_and_detect_variants() -> None:
    seen_headers: list[dict[str, str]] = []
    seen_cookies: list[str] = []
    seen_urls: list[str] = []

    class OversizedStream(httpx.AsyncByteStream):
        def __init__(self) -> None:
            self.chunks_yielded = 0
            self.bytes_yielded = 0

        async def __aiter__(self):
            for _ in range(100):
                chunk = b"A" * 16384  # 1.6 MiB total if uncapped
                self.chunks_yielded += 1
                self.bytes_yielded += len(chunk)
                yield chunk

    oversized_stream = OversizedStream()

    def handler(request: httpx.Request) -> httpx.Response:
        seen_headers.append({k.casefold(): v for k, v in request.headers.items()})
        seen_cookies.append(request.headers.get("cookie", ""))
        seen_urls.append(str(request.url))
        if request.url.path == "/api/.env":
            return httpx.Response(
                200,
                headers={"Content-Type": "text/plain"},
                text="DATABASE_URL=postgres://admin:supersecret@db/prod\n",
            )
        if request.url.path == "/api/.git/HEAD":
            return httpx.Response(
                200,
                headers={"Content-Type": "text/plain"},
                text="0123456789abcdef0123456789abcdef01234567\n",
            )
        if request.url.path == "/api/openapi.json":
            return httpx.Response(200, stream=oversized_stream, request=request)
        return httpx.Response(404, headers={"Set-Cookie": "leak_sid=from_server; Path=/"})

    headers = {name: f"secret-{name}" for name in SENSITIVE_HEADER_NAMES}
    headers["X-Safe-Trace"] = "trace-123"

    res = asyncio.run(
        run_misconfig_probes_detailed(
            "https://app.local/api?env=1#frag",
            authorized_scope=["https://app.local"],
            headers=headers,
            transport=httpx.MockTransport(handler),
        )
    )

    assert any(u == "https://app.local/api/.env" for u in seen_urls)
    assert not any("?env=1" in u for u in seen_urls)
    assert all(c == "" for c in seen_cookies)
    for hdrs in seen_headers:
        for sensitive in SENSITIVE_HEADER_NAMES:
            assert sensitive not in hdrs
        assert hdrs.get("x-safe-trace") == "trace-123"

    assert oversized_stream.bytes_yielded == _MAX_PROBE_BODY_BYTES
    assert oversized_stream.chunks_yielded == _MAX_PROBE_BODY_BYTES // 16384

    by_cat = {f.category: f for f in res.findings}
    assert "EXPOSED_ENV_FILE" in by_cat
    assert "supersecret" not in by_cat["EXPOSED_ENV_FILE"].evidence_excerpt
    assert "EXPOSED_GIT_HEAD" in by_cat
    assert "0123456789abcdef0123456789abcdef01234567" in by_cat["EXPOSED_GIT_HEAD"].evidence_excerpt


def test_dynamic_probes_strip_target_url_userinfo_and_basic_auth() -> None:
    from types import SimpleNamespace

    from websecuritycheck.checks.misconfig_audit import _build_probe_url

    assert _build_probe_url("https://user:pass@app.local/api", "/.env") == (
        "https://app.local/api/.env"
    )
    assert _build_probe_url("https://u@p@app.local:8443/api?x=1", "/.env") == (
        "https://app.local:8443/api/.env"
    )

    seen_urls: list[str] = []
    seen_auth: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_urls.append(str(request.url))
        seen_auth.append(request.headers.get("authorization"))
        return httpx.Response(404)

    # First, scope_guard itself refuses userinfo URLs against a credential-free scope.
    with pytest.raises(ValueError, match="outside authorized_scope"):
        asyncio.run(
            run_misconfig_probes_detailed(
                "https://user:pass@app.local/api",
                authorized_scope=["https://app.local"],
                transport=httpx.MockTransport(handler),
            )
        )

    # Second, even if scope_guard permits the call, _build_probe_url strips userinfo so
    # httpx never transmits Basic Auth or user:pass@ on unauthenticated probes.
    with patch(
        "websecuritycheck.checks.misconfig_audit.in_scope",
        return_value=SimpleNamespace(allowed=True),
    ):
        asyncio.run(
            run_misconfig_probes_detailed(
                "https://user:pass@app.local/api",
                authorized_scope=["https://app.local"],
                transport=httpx.MockTransport(handler),
            )
        )

    assert "https://app.local/api/.env" in seen_urls
    assert all("user:pass@" not in u for u in seen_urls)
    assert all(auth is None for auth in seen_auth)


# 4. Redacted exports & CSP ------------------------------------------------


def test_predeploy_exports_redact_all_fields_and_html_has_csp_and_counts() -> None:
    secret_url = "https://user:pass@app.example.com/?api_key=SECRET123"
    report = PreDeployScanReport(
        target_url=secret_url,
        findings=(
            UnifiedFinding(
                finding_id="UF-SEC-001",
                source_layers=("CANARY",),
                owasp_category="OWASP A05:2025 Injection",
                cwe_id="CWE-89",
                severity="HIGH",
                confidence="MEDIUM",
                title=f"Leak at {secret_url}",
                location=secret_url,
                evidence_excerpt=f"Observed {secret_url}",
                remediation="Rotate keys.",
                rule_id="SQL_INJECTION",
                category="SQL_INJECTION",
                endpoint=secret_url,
                parameter="api_key=SECRET123",
            ),
        ),
        confirmed_vulnerabilities=[
            ConfirmedFinding(
                finding_id="CNF-1",
                category="SQL_INJECTION",
                endpoint=secret_url,
                parameter="api_key=SECRET123",
                proof_summary=f"Proof from {secret_url}",
            )
        ],
        potential_findings=[
            PotentialFinding(
                finding_id="POT-1",
                category="XSS",
                source="BLACKBOX_CANARY",
                endpoint=secret_url,
                rationale=f"Seen at {secret_url}",
            )
        ],
        config_findings=[
            ConfigFinding(
                check="headers",
                severity="LOW",
                title=f"Header issue {secret_url}",
                detail=f"Detail {secret_url}",
            )
        ],
        operational_errors=[f"Failed fetching {secret_url}"],
        suppressed_count=3,
        baseline_filtered_count=2,
    )

    json_text = report.to_json()
    sarif_text = report.to_sarif_json()
    html_text = report.to_html()

    for blob in (json_text, sarif_text, html_text):
        assert "SECRET123" not in blob
        assert "user:pass" not in blob

    import base64
    import re

    from websecuritycheck.results.report_ui import REPORT_CSP_META

    assert REPORT_CSP_META in html_text
    scripts = re.findall(r"<script[^>]*>(.*?)</script>", html_text, flags=re.S | re.I)
    assert len(scripts) == 1
    digest = base64.b64encode(hashlib.sha256(scripts[0].encode("utf-8")).digest()).decode("ascii")
    assert f"script-src 'sha256-{digest}'" in html_text
    script_src = re.search(r"script-src ([^;\"]+)", html_text)
    assert script_src is not None and "unsafe-inline" not in script_src.group(1)
    assert "3" in html_text and "Suppressed" in html_text
    assert "2" in html_text and "Baseline Filtered" in html_text


def test_results_export_redacts_target_evidence_and_error_message() -> None:
    secret_url = "https://user:pass@app.example.com/?api_key=SECRET123"
    res = CheckResult.build(
        check="headers",
        target=secret_url,
        output=CheckOutput(
            findings=[
                draft(
                    title="Missing header",
                    location="Content-Security-Policy",
                    evidence=f"Response from {secret_url} with Bearer eyJhbGciOiJIUzI1NiJ9",
                )
            ]
        ),
        errors=[
            ErrorInfo(
                kind="tool",
                message=f"Probe failed for {secret_url}",
                code="E_HTTP",
            )
        ],
        trace=[
            tool_step(
                summary=f"Called {secret_url} with Bearer eyJhbGciOiJIUzI1NiJ9"
            )
        ],
        run_id="r-sec",
    )

    json_single = to_json(res)
    json_list = to_json([res])
    sarif_text = json.dumps(to_sarif(res))

    for blob in (json_single, json_list, sarif_text):
        assert "SECRET123" not in blob
        assert "user:pass" not in blob
        assert "eyJhbGciOiJIUzI1NiJ9" not in blob


def test_results_export_redacts_trace_step_summary_and_detail() -> None:
    from websecuritycheck.results.models import TraceStep

    secret_url = "https://user:pass@app.example.com/?api_key=TRACESECRET99"
    res = CheckResult.build(
        check="headers",
        target="https://app.example.com",
        output=CheckOutput(findings=[draft()]),
        errors=[],
        trace=[
            TraceStep(
                id="s1",
                kind="tool_call",
                name="probe_http",
                status="ok",
                summary=f"Fetched {secret_url} Authorization: Bearer trace_tok_888",
                detail=f"Detail {secret_url} Bearer trace_tok_888",
            )
        ],
        run_id="r-trace-sec",
    )

    json_text = to_json(res)
    sarif_text = json.dumps(to_sarif(res))
    for blob in (json_text, sarif_text):
        assert "TRACESECRET99" not in blob
        assert "user:pass" not in blob
        assert "trace_tok_888" not in blob


# 5. Blocker suppression guard ---------------------------------------------


def test_ignore_rules_cannot_suppress_blockers_by_default(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (tmp_path / ".websecignore").write_text("src/\n", encoding="utf-8")
    (src / "secrets.py").write_text(
        "API_KEY = 'redacted'  # websec: ignore[*]\n"
        "DEBUG = True  # websec: ignore[DEBUG_MODE_ENABLED]\n",
        encoding="utf-8",
    )

    secret_blocker = UnifiedFinding(
        finding_id="UF-SEC-BLK",
        source_layers=("SECRETS",),
        owasp_category="OWASP A02:2025 Security Misconfiguration / Secrets",
        cwe_id="CWE-798",
        severity="CRITICAL",
        confidence="HIGH",
        title="Hardcoded Secret",
        location="src/secrets.py:1",
        evidence_excerpt="preview=sk_****1234",
        remediation="Remove secret.",
        rule_id="SECRET:generic",
        category="SECRETS",
        file_path="src/secrets.py",
        line=1,
        is_deploy_blocker=True,
    )
    misconfig_blocker = UnifiedFinding(
        finding_id="UF-MIS-BLK",
        source_layers=("MISCONFIG_STATIC",),
        owasp_category="OWASP A02:2025 Security Misconfiguration",
        cwe_id="CWE-489",
        severity="HIGH",
        confidence="HIGH",
        title="Debug mode enabled",
        location="src/secrets.py:2",
        evidence_excerpt="DEBUG = True",
        remediation="Disable debug.",
        rule_id="DEBUG_MODE_ENABLED",
        category="DEBUG_MODE_ENABLED",
        file_path="src/secrets.py",
        line=2,
        is_deploy_blocker=True,
    )

    kept_default, sup_default = apply_ignore_rules(
        [secret_blocker, misconfig_blocker],
        source_dir=tmp_path,
    )
    assert len(kept_default) == 2
    assert sup_default == 0

    kept_override, sup_override = apply_ignore_rules(
        [secret_blocker, misconfig_blocker],
        source_dir=tmp_path,
        allow_blocker_suppression=True,
    )
    assert kept_override == ()
    assert sup_override == 2


# 6. Baseline/ignore validation & linear-time glob -------------------------


def test_baseline_rejects_empty_dict_and_whitespace_finding_ids(tmp_path: Path) -> None:
    empty_obj = tmp_path / "empty.json"
    empty_obj.write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError):
        load_baseline_finding_ids(empty_obj)
    with pytest.raises(ValueError):
        load_baseline_entries(empty_obj)

    ws_id = tmp_path / "ws.json"
    ws_id.write_text(json.dumps({"finding_ids": ["   "]}), encoding="utf-8")
    with pytest.raises(ValueError):
        load_baseline_finding_ids(ws_id)
    with pytest.raises(ValueError):
        load_baseline_entries(ws_id)

    ws_finding = tmp_path / "ws_finding.json"
    ws_finding.write_text(json.dumps({"findings": [{"finding_id": "  "}]}), encoding="utf-8")
    with pytest.raises(ValueError):
        load_baseline_entries(ws_finding)


def test_apply_ignore_rules_linear_time_glob_and_file_size_cap(tmp_path: Path) -> None:
    # Oversized source file must not be read into cache / must fail closed
    big_file = tmp_path / "big.py"
    big_file.write_text("# websec: ignore[*]\n" + ("x" * (600 * 1024)), encoding="utf-8")

    pathological_finding = UnifiedFinding(
        finding_id="UF-GLOB",
        source_layers=("M2_SAST",),
        owasp_category="OWASP A05:2025 Injection",
        cwe_id="CWE-89",
        severity="MEDIUM",
        confidence="MEDIUM",
        title="Candidate",
        location="a" * 35 + ":1",
        evidence_excerpt="candidate",
        remediation="Fix.",
        rule_id="SQL_INJECTION",
        category="SQL_INJECTION",
        file_path="a" * 35,
        line=1,
        is_deploy_blocker=False,
    )
    big_finding = pathological_finding.model_copy(
        update={"finding_id": "UF-BIG", "file_path": "big.py", "location": "big.py:1"}
    )

    t0 = time.perf_counter()
    kept, suppressed = apply_ignore_rules(
        [pathological_finding, big_finding],
        source_dir=tmp_path,
        ignore_patterns=["*a*a*a*a*a*a*a*b"],
    )
    elapsed = time.perf_counter() - t0
    assert elapsed < 0.1
    assert len(kept) == 2
    assert suppressed == 0


# 7. Safe artifact writes --------------------------------------------------


def test_write_predeploy_artifacts_rejects_traversal_stem_and_symlinks(tmp_path: Path) -> None:
    report = PreDeployScanReport(target_url="https://app.example.com")
    with pytest.raises(ValueError, match="stem"):
        write_predeploy_artifacts(report, output_dir=tmp_path, stem="../escape")

    with pytest.raises(ValueError, match="stem"):
        write_predeploy_artifacts(report, output_dir=tmp_path, stem="bad..name")

    victim = tmp_path / "victim.txt"
    victim.write_text("KEEP", encoding="utf-8")
    link_path = tmp_path / "predeploy-report.json"

    def _create_or_mock_symlink(target: Path, link: Path) -> bool:
        try:
            os.symlink(target, link)
            return True
        except (OSError, NotImplementedError):
            return False

    if _create_or_mock_symlink(victim, link_path):
        with pytest.raises(ValueError, match="symlink"):
            write_predeploy_artifacts(report, output_dir=tmp_path)
        assert victim.read_text(encoding="utf-8") == "KEEP"
    else:
        with (
            patch.object(Path, "is_symlink", return_value=True),
            pytest.raises(ValueError, match="symlink"),
        ):
            write_predeploy_artifacts(report, output_dir=tmp_path)


def test_results_export_refuses_symlinks(tmp_path: Path) -> None:
    res = CheckResult.build(
        check="headers",
        target="https://example.com",
        output=CheckOutput(findings=[draft()]),
        errors=[],
        trace=[tool_step()],
    )
    victim = tmp_path / "victim.txt"
    victim.write_text("KEEP", encoding="utf-8")
    json_dest = tmp_path / "out.json"
    sarif_dest = tmp_path / "out.sarif"

    try:
        os.symlink(victim, json_dest)
        os.symlink(victim, sarif_dest)
        created = True
    except (OSError, NotImplementedError):
        created = False

    if created:
        with pytest.raises(ValueError, match="symlink"):
            write_json(res, json_dest)
        with pytest.raises(ValueError, match="symlink"):
            write_sarif(res, sarif_dest)
        assert victim.read_text(encoding="utf-8") == "KEEP"
    else:
        with patch.object(Path, "is_symlink", return_value=True):
            with pytest.raises(ValueError, match="symlink"):
                write_json(res, json_dest)
            with pytest.raises(ValueError, match="symlink"):
                write_sarif(res, sarif_dest)


# 8. Malformed URL & CWE preservation --------------------------------------


def test_mappers_handle_malformed_url_and_preserve_explicit_cwe() -> None:
    cfg = ConfigFinding(check="headers", severity="LOW", title="Missing HSTS", detail="none")
    uf_cfg = map_config_to_unified(cfg, target_url="http://[invalid")
    assert uf_cfg.endpoint

    mis = MisconfigAuditRecord(
        audit_id="MIS-MAL",
        category="EXPOSED_ENV_FILE",
        severity="HIGH",
        source="DYNAMIC_PROBE",
        title="Exposed .env",
        target_or_file="http://[invalid",
        evidence_excerpt="DATABASE_URL",
        is_deploy_blocker=True,
    )
    uf_mis = map_misconfig_to_unified(mis)
    assert uf_mis.endpoint

    cnf = ConfirmedFinding(
        finding_id="CNF-CRLF",
        category="CRLF_INJECTION",
        cwe="CWE-113",
        severity="HIGH",
        endpoint="GET /redirect",
        parameter="next",
        proof_summary="Injected Set-Cookie header",
    )
    uf_cnf = map_confirmed_to_unified(cnf)
    assert uf_cnf.cwe_id == "CWE-113"


# 9. CLI --header hygiene & canonical scope_signature_hash -----------------


def test_cli_header_parse_error_does_not_echo_secret() -> None:
    with pytest.raises(SystemExit) as exc_info:
        _parse_headers(["Authorization Bearer secret123"])
    msg = str(exc_info.value)
    assert "secret123" not in msg
    assert "Authorization Bearer" not in msg


def test_predeploy_computes_real_canonical_scope_signature_hash() -> None:
    from types import SimpleNamespace

    from websecuritycheck.domain import AssessmentConfig
    from websecuritycheck.domain.analysis_models import Module2AnalysisRequest
    from websecuritycheck.domain.models import Id, TargetModel

    captured: list[AssessmentConfig] = []

    async def fake_collect(assessment, _steps, **_kwargs):  # type: ignore[no-untyped-def]
        captured.append(assessment)
        dummy_model = TargetModel(
            target_id=Id("TGT-001"),
            assessment_id=assessment.assessment_id,
            last_updated=datetime.now(UTC),
            scope_rules=assessment,
            endpoints=[],
        )
        return SimpleNamespace(request=Module2AnalysisRequest(target_model=dummy_model))

    with patch(
        "websecuritycheck.pipeline.collect_m1_with_diagnostics",
        new=AsyncMock(side_effect=fake_collect),
    ):
        asyncio.run(
            _run_default_canary_for_predeploy(
                "http://127.0.0.1:4101",
                authorized_scope=["http://127.0.0.1:4102", "http://127.0.0.1:4101"],
            )
        )

    assert len(captured) == 1
    sig = captured[0].scope_approval.scope_signature_hash
    assert sig is not None
    assert sig != "0" * 64
    expected_payload = json.dumps(
        {
            "approved_by": "websecuritycheck predeploy",
            "authorized_scope": ["http://127.0.0.1:4101", "http://127.0.0.1:4102"],
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    assert sig == hashlib.sha256(expected_payload.encode("utf-8")).hexdigest()


def test_predeploy_redacts_secret_findings_and_blocks_junction_and_bad_baseline(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from types import SimpleNamespace

    from websecuritycheck.analysis.secrets.models import SecretFindingRecord
    from websecuritycheck.results.export import _assert_not_symlink, safe_write_text
    from websecuritycheck.results.filtering import has_inline_ignore, load_websecignore
    from websecuritycheck.results.render_injection_html import (
        render_injection_pdf,
        write_injection_report,
    )

    # 1. secret_findings defensively redacted in _redacted_dump()
    report = PreDeployScanReport(
        target_url="https://app.example.com",
        secret_findings=[
            SecretFindingRecord(
                secret_id="SEC-1",
                detector_id="generic",
                file_path="cfg.py?api_key=pathsecret",
                line=1,
                masked_preview="Bearer previewsecret",
                entropy=4.2,
                redacted_context_lines=("password=ctxsecret",),
                severity="HIGH",
            )
        ],
    )
    dumped = report.to_json()
    for leaked in ("pathsecret", "previewsecret", "ctxsecret"):
        assert leaked not in dumped

    # 2. Ancestor junction check before mkdir + O_NONBLOCK flag passed in _assert_not_symlink
    nested_dir = tmp_path / "parent_junc" / "sub"
    monkeypatch.setattr(
        Path,
        "is_junction",
        lambda self: self.name == "parent_junc",
        raising=False,
    )
    with pytest.raises(ValueError, match=r"symlink|junction"):
        safe_write_text(nested_dir / "out.txt", "data")
    assert not nested_dir.exists()
    with pytest.raises(ValueError, match=r"symlink|junction"):
        write_predeploy_artifacts(report, output_dir=nested_dir)
    monkeypatch.undo()

    existing_file = tmp_path / "target.txt"
    existing_file.write_text("ok", encoding="utf-8")
    seen_flags: list[int] = []
    real_open = os.open

    def spy_open(path, flags, *args, **kwargs):
        if Path(path) == existing_file:
            seen_flags.append(flags)
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", spy_open)
    monkeypatch.setattr(os, "O_NOFOLLOW", 0x100, raising=False)
    monkeypatch.setattr(os, "O_NONBLOCK", 0x200, raising=False)
    _assert_not_symlink(existing_file)
    assert seen_flags and (seen_flags[0] & 0x200)
    monkeypatch.undo()

    # 3. load_websecignore rejects symlink/junction source_dir; _read_source_lines rejects
    #    intermediate junctions; filter_baseline_findings rejects bare str/bytes.
    src_dir = tmp_path / "src_repo"
    sub_dir = src_dir / "pkg"
    sub_dir.mkdir(parents=True)
    (src_dir / ".websecignore").write_text("*.py\n", encoding="utf-8")
    (sub_dir / "mod.py").write_text("x = 1  # websec: ignore[*]\n", encoding="utf-8")

    monkeypatch.setattr(
        Path,
        "is_junction",
        lambda self: self.name in {"src_repo", "pkg"},
        raising=False,
    )
    assert load_websecignore(src_dir) == ()
    assert has_inline_ignore(src_dir, "pkg/mod.py", 1, ["SQL_INJECTION"]) is False
    monkeypatch.undo()

    for bad_baseline in ("UF-1", "", b"UF-1", b""):
        with pytest.raises(TypeError):
            filter_baseline_findings([], bad_baseline)  # type: ignore[arg-type]

    # 4. write_injection_report unifies string outcome, redacts title, uses safe_write_text;
    #    render_injection_pdf closes browser even if new_context raises.
    html_path = tmp_path / "inj.html"
    html_out = write_injection_report(
        html_path,
        [
            {
                "category": "SQL_INJECTION",
                "result": SimpleNamespace(outcome="CONFIRMED", proofs=[]),
                "handoff": {},
            }
        ],
        target="https://app.example.com",
        title="Scan Bearer titlesecret99",
    )
    assert "titlesecret99" not in html_out
    assert '<div class="l">Confirmed vulnerable</div><div class="v">1</div>' in html_out
    assert html_path.read_text(encoding="utf-8") == html_out

    with (
        patch.object(Path, "is_symlink", return_value=True),
        pytest.raises(ValueError, match="symlink"),
    ):
        write_injection_report(html_path, [], target="https://app.example.com")

    closed: list[str] = []

    class _FakeBrowser:
        async def new_context(self, **_kw):
            raise RuntimeError("boom")

        async def close(self):
            closed.append("browser")

    class _FakePlaywright:
        def __init__(self):
            self.chromium = SimpleNamespace(launch=self._launch)

        async def _launch(self, **_kw):
            return _FakeBrowser()

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_a):
            return False

    fake_mod = SimpleNamespace(async_playwright=lambda: _FakePlaywright())
    with patch.dict("sys.modules", {"playwright.async_api": fake_mod}):
        assert asyncio.run(render_injection_pdf("<p>x</p>", tmp_path / "out.pdf")) is False
    assert closed == ["browser"]
