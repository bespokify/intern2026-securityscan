"""Unit tests for CLI `audit` (with deprecated `predeploy` alias) and `full` commands."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest

from websecuritycheck.__main__ import build_parser, main
from websecuritycheck.results.predeploy import PreDeployScanReport
from websecuritycheck.results.unified import UnifiedFinding
from websecuritycheck.vertical.injection import InjectionFinding, InjectionReport


def _sample_audit_report(
    *,
    target_url: str = "https://admin:pw@app.example.com/?token=tok123",
    blocker: bool = False,
    operational_errors: list[str] | None = None,
) -> PreDeployScanReport:
    findings: tuple[UnifiedFinding, ...] = ()
    if blocker:
        findings = (
            UnifiedFinding(
                finding_id="UF-BLK-1",
                source_layers=("SECRETS",),
                owasp_category="OWASP A02:2025 Security Misconfiguration / Secrets",
                cwe_id="CWE-798",
                severity="CRITICAL",
                confidence="HIGH",
                title="Hardcoded API Key",
                location="src/config.py:12",
                evidence_excerpt="preview=sk_****9999",
                remediation="Move secret to environment variable.",
                rule_id="SECRET:api_key",
                category="SECRETS",
                file_path="src/config.py",
                line=12,
                is_deploy_blocker=True,
            ),
        )
    return PreDeployScanReport(
        target_url=target_url,
        findings=findings,
        operational_errors=list(operational_errors or []),
    )


def _sample_scan_report(
    *,
    target: str = "https://admin:pw@app.example.com/?token=tok123",
    confirmed: bool = True,
) -> InjectionReport:
    verdict = "CONFIRMED" if confirmed else "NOT_CONFIRMED"
    findings = (
        [
            InjectionFinding(
                category="sqli",
                verdict=verdict,
                method="GET",
                path="/api/items",
                parameter="q",
                tool="sqlmap",
                sink_file="app.py",
                sink_line=18,
                sink_code="cursor.execute(f'SELECT * FROM items WHERE q={q}')",
                rationale="Boolean-based blind SQLi verified." if confirmed else "Not vulnerable.",
            ),
        ]
        if confirmed
        else []
    )
    return InjectionReport(
        status="confirmed_vulnerable" if confirmed else "issues_found",
        target=target,
        findings=findings,
        not_validated=[],
        trace=["M1 recon completed", "M2 taint completed", "M3 validation completed"],
    )


def test_cli_audit_command_and_predeploy_alias_stem_and_warning(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    parser = build_parser()
    parsed_audit = parser.parse_args(
        ["audit", "--target", "http://127.0.0.1:4101", "--source", "."]
    )
    assert parsed_audit.command == "audit"

    parsed_legacy = parser.parse_args(
        ["predeploy", "--target", "http://127.0.0.1:4101", "--source", "."]
    )
    assert parsed_legacy.command == "predeploy"

    out_audit = tmp_path / "audit-out"
    out_legacy = tmp_path / "legacy-out"
    fake_report = _sample_audit_report()

    with patch(
        "websecuritycheck.predeploy.run_predeploy_sdk_checklist",
        new=AsyncMock(return_value=fake_report),
    ):
        rc_audit = main(
            ["audit", "--target", "http://127.0.0.1:4101", "--output-dir", str(out_audit)]
        )
        captured_audit = capsys.readouterr()
        assert rc_audit == 0
        assert "deprecated" not in captured_audit.err.lower()
        assert (out_audit / "audit-report.json").is_file()
        assert (out_audit / "audit-report.sarif.json").is_file()
        assert (out_audit / "audit-report.html").is_file()

        rc_legacy = main(
            ["predeploy", "--target", "http://127.0.0.1:4101", "--output-dir", str(out_legacy)]
        )
        captured_legacy = capsys.readouterr()
        assert rc_legacy == 0
        assert "deprecated" in captured_legacy.err.lower()
        assert "audit" in captured_legacy.err.lower()
        assert "deprecated" not in captured_legacy.out.lower()
        assert (out_legacy / "predeploy-report.json").is_file()
        assert (out_legacy / "predeploy-report.sarif.json").is_file()
        assert (out_legacy / "predeploy-report.html").is_file()


def test_cli_full_runs_audit_without_canary_and_scan_writes_all_artifacts(
    tmp_path: Path,
) -> None:
    out_dir = tmp_path / "full-out"
    audit_report = _sample_audit_report(blocker=False)
    scan_report = _sample_scan_report(confirmed=True)

    mock_audit = AsyncMock(return_value=audit_report)
    with (
        patch("websecuritycheck.predeploy.run_predeploy_sdk_checklist", new=mock_audit),
        patch("websecuritycheck.InjectionScanner.scan", return_value=scan_report) as mock_scan,
    ):
        rc = main(
            [
                "full",
                "--target",
                "https://admin:pw@app.example.com/?token=tok123",
                "--source",
                ".",
                "--categories",
                "sqli,xss",
                "--header",
                "Authorization: Bearer secret-hdr-val",
                "--output-dir",
                str(out_dir),
                "--no-pdf",
            ]
        )

    assert rc == 2
    assert mock_audit.await_count == 1
    assert mock_audit.await_args is not None
    assert mock_audit.await_args.kwargs["with_canary"] is False
    assert mock_scan.call_count == 1
    assert mock_scan.call_args.kwargs["categories"] == ["sqli", "xss"]

    for fname in (
        "audit-report.json",
        "audit-report.sarif.json",
        "audit-report.html",
        "scan-report.json",
        "scan-report.html",
        "full-summary.json",
    ):
        assert (out_dir / fname).is_file(), f"Missing full output artifact: {fname}"

    raw_summary = (out_dir / "full-summary.json").read_text(encoding="utf-8")
    assert "tok123" not in raw_summary
    assert "admin:pw" not in raw_summary
    assert "secret-hdr-val" not in raw_summary
    summary = json.loads(raw_summary)
    assert summary["report_type"] == "full_security_summary"
    assert summary["exit_code"] == 2
    assert summary["audit"]["gate_decision"] == "PASS"
    assert summary["scan"]["confirmed_count"] == 1
    assert summary["artifacts"]["audit_html"] == "audit-report.html"
    assert summary["artifacts"]["scan_html"] == "scan-report.html"


@pytest.mark.parametrize(
    ("audit_blocker", "audit_ops_err", "scan_confirmed", "expected_rc"),
    [
        (False, False, False, 0),
        (True, False, False, 2),
        (False, False, True, 2),
        (False, True, True, 1),
    ],
)
def test_cli_full_exit_code_matrix(
    audit_blocker: bool,
    audit_ops_err: bool,
    scan_confirmed: bool,
    expected_rc: int,
) -> None:
    audit_report = _sample_audit_report(
        blocker=audit_blocker,
        operational_errors=["Timeout reaching target"] if audit_ops_err else None,
    )
    scan_report = _sample_scan_report(confirmed=scan_confirmed)

    with (
        patch(
            "websecuritycheck.predeploy.run_predeploy_sdk_checklist",
            new=AsyncMock(return_value=audit_report),
        ),
        patch("websecuritycheck.InjectionScanner.scan", return_value=scan_report),
    ):
        rc = main(
            [
                "full",
                "--target",
                "http://127.0.0.1:4101",
                "--source",
                ".",
                "--no-pdf",
            ]
        )
    assert rc == expected_rc


def test_cli_full_survives_scan_exception_redacts_error_and_keeps_audit_artifacts(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out_dir = tmp_path / "partial-out"
    audit_report = _sample_audit_report(blocker=False)
    leaked_secret = "sk-secret-99999999999999"

    with (
        patch(
            "websecuritycheck.predeploy.run_predeploy_sdk_checklist",
            new=AsyncMock(return_value=audit_report),
        ),
        patch(
            "websecuritycheck.InjectionScanner.scan",
            side_effect=RuntimeError(f"boom Authorization: Bearer {leaked_secret}"),
        ),
    ):
        rc = main(
            [
                "full",
                "--target",
                "http://127.0.0.1:4101",
                "--source",
                ".",
                "--output-dir",
                str(out_dir),
                "--no-pdf",
            ]
        )

    captured = capsys.readouterr()
    assert rc == 1
    assert leaked_secret not in captured.err
    assert leaked_secret not in captured.out
    assert (out_dir / "audit-report.html").is_file()
    assert (out_dir / "full-summary.json").is_file()
    raw_summary = (out_dir / "full-summary.json").read_text(encoding="utf-8")
    assert leaked_secret not in raw_summary
    summary = json.loads(raw_summary)
    assert summary["exit_code"] == 1
    assert summary["scan"]["status"] == "error"
    assert summary["scan"]["error"]


def test_cli_full_rejects_symlink_summary_destination(tmp_path: Path) -> None:
    out_dir = tmp_path / "sym-out"
    out_dir.mkdir()
    summary_dest = out_dir / "full-summary.json"
    audit_report = _sample_audit_report(blocker=False)
    scan_report = _sample_scan_report(confirmed=False)

    orig_is_symlink = Path.is_symlink

    def fake_is_symlink(self: Path) -> bool:
        if self == summary_dest:
            return True
        return orig_is_symlink(self)

    with (
        patch(
            "websecuritycheck.predeploy.run_predeploy_sdk_checklist",
            new=AsyncMock(return_value=audit_report),
        ),
        patch("websecuritycheck.InjectionScanner.scan", return_value=scan_report),
        patch.object(Path, "is_symlink", fake_is_symlink),
        pytest.raises(ValueError, match="symlink"),
    ):
        main(
            [
                "full",
                "--target",
                "http://127.0.0.1:4101",
                "--source",
                ".",
                "--output-dir",
                str(out_dir),
                "--no-pdf",
            ]
        )


def test_cli_full_audit_raises_but_scan_succeeds_writes_scan_artifacts_and_returns_1(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out_dir = tmp_path / "audit-fail-out"
    scan_report = _sample_scan_report(confirmed=True)
    secret_url = "https://admin:pw@app.test/?cookie=sess999&private_key=pk999"

    with (
        patch(
            "websecuritycheck.predeploy.run_predeploy_sdk_checklist",
            new=AsyncMock(side_effect=RuntimeError(f"audit boom at {secret_url}")),
        ),
        patch("websecuritycheck.InjectionScanner.scan", return_value=scan_report),
    ):
        rc = main(
            [
                "full",
                "--target",
                "http://127.0.0.1:4101",
                "--source",
                ".",
                "--output-dir",
                str(out_dir),
                "--no-pdf",
            ]
        )

    captured = capsys.readouterr()
    assert rc == 1
    assert "sess999" not in captured.err
    assert "pk999" not in captured.err
    assert (out_dir / "scan-report.html").is_file()
    assert (out_dir / "scan-report.json").is_file()
    raw = (out_dir / "full-summary.json").read_text(encoding="utf-8")
    assert "sess999" not in raw and "pk999" not in raw
    data = json.loads(raw)
    assert data["audit"]["status"] == "error"
    assert data["scan"]["confirmed_count"] == 1


def test_cli_full_audit_blocker_and_scan_raises_returns_1(tmp_path: Path) -> None:
    audit_report = _sample_audit_report(blocker=True)
    with (
        patch(
            "websecuritycheck.predeploy.run_predeploy_sdk_checklist",
            new=AsyncMock(return_value=audit_report),
        ),
        patch("websecuritycheck.InjectionScanner.scan", side_effect=RuntimeError("scan boom")),
    ):
        rc = main(["full", "--target", "http://127.0.0.1:4101", "--source", ".", "--no-pdf"])
    assert rc == 1


def test_cli_full_fails_fast_when_output_dir_is_file_or_symlink(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    blocker_file = tmp_path / "not-a-dir"
    blocker_file.write_text("occupied", encoding="utf-8")
    mock_audit = AsyncMock(return_value=_sample_audit_report())

    with (
        patch("websecuritycheck.predeploy.run_predeploy_sdk_checklist", new=mock_audit),
        patch("websecuritycheck.InjectionScanner.scan") as mock_scan,
    ):
        rc_file = main(
            [
                "full",
                "--target",
                "http://127.0.0.1:4101",
                "--source",
                ".",
                "--output-dir",
                str(blocker_file),
                "--no-pdf",
            ]
        )
    assert rc_file == 1
    assert mock_audit.await_count == 0
    assert mock_scan.call_count == 0
    assert "output-dir" in capsys.readouterr().err.lower()

    sym_dir = tmp_path / "sym-dir"
    orig_is_symlink = Path.is_symlink

    def fake_dir_symlink(self: Path) -> bool:
        return True if self == sym_dir else orig_is_symlink(self)

    with (
        patch("websecuritycheck.predeploy.run_predeploy_sdk_checklist", new=mock_audit),
        patch("websecuritycheck.InjectionScanner.scan") as mock_scan2,
        patch.object(Path, "is_symlink", fake_dir_symlink),
    ):
        rc_sym = main(
            [
                "full",
                "--target",
                "http://127.0.0.1:4101",
                "--source",
                ".",
                "--output-dir",
                str(sym_dir),
                "--no-pdf",
            ]
        )
    assert rc_sym == 1
    assert mock_audit.await_count == 0
    assert mock_scan2.call_count == 0


def test_cli_full_invalid_header_fails_before_running_stages() -> None:
    mock_audit = AsyncMock(return_value=_sample_audit_report())
    with (
        patch("websecuritycheck.predeploy.run_predeploy_sdk_checklist", new=mock_audit),
        patch("websecuritycheck.InjectionScanner.scan") as mock_scan,
        pytest.raises(SystemExit),
    ):
        main(
            [
                "full",
                "--target",
                "http://127.0.0.1:4101",
                "--source",
                ".",
                "--header",
                "malformed-header-no-colon",
            ]
        )
    assert mock_audit.await_count == 0
    assert mock_scan.call_count == 0


def test_cli_scan_redacts_trace_and_path_on_stdout_and_full_redacts_inline_secrets(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    scan_report = _sample_scan_report(confirmed=True)
    scan_report.trace = [
        "M1 recon on https://admin:pw@app.test/api?token=tok123&cookie=sess999"
    ]
    scan_report.findings = [
        InjectionFinding(
            category="sqli",
            verdict="CONFIRMED",
            method="GET",
            path="/api/items?token=tok123&private_key=pk999",
            parameter="q",
            tool="sqlmap",
            sink_file="app.py",
            sink_line=18,
            sink_code=None,
            rationale="SQLi",
        )
    ]

    with patch("websecuritycheck.InjectionScanner.scan", return_value=scan_report):
        rc = main(["scan", "--target", "https://admin:pw@app.test/?token=tok123", "--source", "."])
    out = capsys.readouterr().out
    assert rc == 0
    for leaked in ("admin:pw", "tok123", "sess999", "pk999"):
        assert leaked not in out, f"Leaked secret in scan stdout: {leaked}"

    audit_report = _sample_audit_report(
        operational_errors=["Probe error https://app.test/?cookie=sess999&private_key=pk999"]
    )
    out_dir = tmp_path / "full-redact"
    with (
        patch(
            "websecuritycheck.predeploy.run_predeploy_sdk_checklist",
            new=AsyncMock(return_value=audit_report),
        ),
        patch("websecuritycheck.InjectionScanner.scan", return_value=scan_report),
    ):
        main(
            [
                "full",
                "--target",
                "https://admin:pw@app.test/?token=tok123",
                "--source",
                ".",
                "--output-dir",
                str(out_dir),
                "--no-pdf",
            ]
        )
    raw = (out_dir / "full-summary.json").read_text(encoding="utf-8")
    for leaked in ("admin:pw", "tok123", "sess999", "pk999"):
        assert leaked not in raw, f"Leaked secret in full-summary.json: {leaked}"


@pytest.mark.parametrize("pdf_ok", [True, False])
def test_cli_full_pdf_output_branch(tmp_path: Path, pdf_ok: bool) -> None:
    out_dir = tmp_path / f"pdf-{pdf_ok}"
    audit_report = _sample_audit_report(blocker=False)
    scan_report = _sample_scan_report(confirmed=False)

    with (
        patch(
            "websecuritycheck.predeploy.run_predeploy_sdk_checklist",
            new=AsyncMock(return_value=audit_report),
        ),
        patch("websecuritycheck.InjectionScanner.scan", return_value=scan_report),
        patch.object(InjectionReport, "render_pdf", return_value=pdf_ok) as mock_pdf,
    ):
        rc = main(
            [
                "full",
                "--target",
                "http://127.0.0.1:4101",
                "--source",
                ".",
                "--output-dir",
                str(out_dir),
            ]
        )
    assert rc == 0
    assert mock_pdf.call_count == 1
    summary = json.loads((out_dir / "full-summary.json").read_text(encoding="utf-8"))
    if pdf_ok:
        assert summary["artifacts"]["scan_pdf"] == "scan-report.pdf"
    else:
        assert "scan_pdf" not in summary["artifacts"]


def test_cli_rejects_empty_scope_argument() -> None:
    with pytest.raises(SystemExit):
        main(["audit", "--target", "http://127.0.0.1:4101", "--scope", "   "])
    with pytest.raises(SystemExit):
        main(["full", "--target", "http://127.0.0.1:4101", "--source", ".", "--scope", ""])


def test_injection_scanner_enables_multi_source_recon_and_source_route_seeding(
    tmp_path: Path,
) -> None:
    from types import SimpleNamespace

    from websecuritycheck.pipeline import ReconProfile
    from websecuritycheck.vertical.injection import InjectionScanner

    fake_request = SimpleNamespace(target_model=SimpleNamespace(endpoints=[]))
    fake_collected = SimpleNamespace(request=fake_request)
    fake_envelope = SimpleNamespace(
        output=SimpleNamespace(sink_candidates=[]),
        correlation=SimpleNamespace(records=[]),
    )
    fake_gen = SimpleNamespace(hypotheses=[])

    with (
        patch(
            "websecuritycheck.vertical.injection.build_multi_source_recon_steps",
            return_value=[],
        ) as mock_steps,
        patch(
            "websecuritycheck.vertical.injection.collect_m1_with_diagnostics",
            new=AsyncMock(return_value=fake_collected),
        ) as mock_m1,
        patch(
            "websecuritycheck.vertical.injection.run_module2",
            new=AsyncMock(return_value=fake_envelope),
        ) as mock_m2,
        patch(
            "websecuritycheck.vertical.injection.generate_hypotheses",
            return_value=fake_gen,
        ),
    ):
        scanner = InjectionScanner(deterministic=True)
        scanner.scan(
            target="http://127.0.0.1:3000",
            source=tmp_path,
            categories=["sqli"],
        )

    assert mock_steps.call_count == 1
    steps_kw = mock_steps.call_args.kwargs
    assert steps_kw["profile"] == ReconProfile.STANDARD
    assert steps_kw["include_openapi"] is True
    assert steps_kw["include_html_spider"] is True
    assert steps_kw["include_js_bundles"] is True
    assert steps_kw["include_graphql"] is True

    assert mock_m1.await_args is not None
    assert mock_m1.await_args.kwargs.get("include_source_routes") is True

    assert mock_m2.await_args is not None
    assert mock_m2.await_args.kwargs.get("include_source_routes") is True


def test_cli_full_login_url_bootstraps_once_and_shares_headers_with_audit_and_scan(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from websecuritycheck.recon.auth_bootstrap import AuthBootstrapResult

    out_dir = tmp_path / "auth-full-out"
    audit_report = _sample_audit_report(blocker=False)
    scan_report = _sample_scan_report(confirmed=True)
    mock_login = AsyncMock(
        return_value=AuthBootstrapResult(headers={"Authorization": "Bearer jwt-tok-123"})
    )
    mock_audit = AsyncMock(return_value=audit_report)

    with (
        patch("websecuritycheck.recon.auth_bootstrap.bootstrap_credential_login", new=mock_login),
        patch("websecuritycheck.predeploy.run_predeploy_sdk_checklist", new=mock_audit),
        patch("websecuritycheck.InjectionScanner.scan", return_value=scan_report) as mock_scan,
    ):
        rc = main(
            [
                "full",
                "--target",
                "http://127.0.0.1:3000",
                "--source",
                ".",
                "--login-url",
                "/rest/user/login",
                "--auth-user",
                "u@app.test",
                "--auth-pass",
                "SecretPw99!",
                "--output-dir",
                str(out_dir),
                "--no-pdf",
            ]
        )

    captured = capsys.readouterr()
    assert rc == 2
    assert mock_login.await_count == 1
    assert mock_audit.await_args is not None
    assert mock_audit.await_args.kwargs["auth_headers"] == {"Authorization": "Bearer jwt-tok-123"}
    assert mock_audit.await_args.kwargs["auth_config_path"] is None
    assert mock_scan.call_args.kwargs["auth"] == {"Authorization": "Bearer jwt-tok-123"}
    raw_summary = (out_dir / "full-summary.json").read_text(encoding="utf-8")
    for leaked in ("SecretPw99!", "jwt-tok-123"):
        assert leaked not in captured.out
        assert leaked not in captured.err
        assert leaked not in raw_summary


def test_cli_scan_supports_env_credentials_and_auth_config(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from websecuritycheck.recon.auth_bootstrap import AuthBootstrapResult

    parser = build_parser()
    parsed = parser.parse_args(
        ["scan", "--target", "http://127.0.0.1:3000", "--source", ".", "--auth-config", "auth.yaml"]
    )
    assert parsed.auth_config == "auth.yaml"

    monkeypatch.setenv("WEBSEC_AUTH_USER", "alice")
    monkeypatch.setenv("WEBSEC_AUTH_PASS", "EnvPw99!")
    mock_login = AsyncMock(
        return_value=AuthBootstrapResult(headers={"Cookie": "sessionid=env_sess"})
    )
    with (
        patch("websecuritycheck.recon.auth_bootstrap.bootstrap_credential_login", new=mock_login),
        patch(
            "websecuritycheck.InjectionScanner.scan",
            return_value=_sample_scan_report(confirmed=True),
        ) as mock_scan,
    ):
        rc = main(
            [
                "scan",
                "--target",
                "http://127.0.0.1:3000",
                "--source",
                ".",
                "--login-url",
                "/login",
            ]
        )
    assert rc == 0
    assert mock_login.await_args is not None
    assert mock_login.await_args.kwargs["username"] == "alice"
    assert mock_login.await_args.kwargs["password"] == "EnvPw99!"
    assert mock_scan.call_args.kwargs["auth"] == {"Cookie": "sessionid=env_sess"}


def test_cli_auth_flags_validation_rejects_conflicts_and_missing_login_url(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("WEBSEC_AUTH_USER", raising=False)
    monkeypatch.delenv("WEBSEC_AUTH_PASS", raising=False)

    with pytest.raises(SystemExit):
        main(
            [
                "full",
                "--target",
                "http://127.0.0.1:3000",
                "--source",
                ".",
                "--auth-config",
                "auth.yaml",
                "--login-url",
                "/login",
                "--auth-user",
                "alice",
                "--auth-pass",
                "pw",
            ]
        )
    with pytest.raises(SystemExit):
        main(
            [
                "scan",
                "--target",
                "http://127.0.0.1:3000",
                "--source",
                ".",
                "--auth-user",
                "alice",
                "--auth-pass",
                "pw",
            ]
        )
    with pytest.raises(SystemExit):
        main(
            [
                "audit",
                "--target",
                "http://127.0.0.1:3000",
                "--login-url",
                "/login",
            ]
        )


def test_cli_auth_bootstrap_failure_returns_error_and_redacts_password(
    capsys: pytest.CaptureFixture[str],
) -> None:
    from websecuritycheck.recon.auth_bootstrap import AuthBootstrapError

    mock_audit = AsyncMock(return_value=_sample_audit_report())
    with (
        patch(
            "websecuritycheck.recon.auth_bootstrap.bootstrap_credential_login",
            new=AsyncMock(side_effect=AuthBootstrapError("JSON API login rejected with HTTP 401")),
        ),
        patch("websecuritycheck.predeploy.run_predeploy_sdk_checklist", new=mock_audit),
        patch("websecuritycheck.InjectionScanner.scan") as mock_scan,
    ):
        rc_full = main(
            [
                "full",
                "--target",
                "http://127.0.0.1:3000",
                "--source",
                ".",
                "--login-url",
                "/rest/user/login",
                "--auth-user",
                "alice@app.test",
                "--auth-pass",
                "TopSecretPw777!",
            ]
        )
        err_full = capsys.readouterr().err
        rc_scan = main(
            [
                "scan",
                "--target",
                "http://127.0.0.1:3000",
                "--source",
                ".",
                "--login-url",
                "/rest/user/login",
                "--auth-user",
                "alice@app.test",
                "--auth-pass",
                "TopSecretPw777!",
            ]
        )
        err_scan = capsys.readouterr().err

    assert rc_full == 1
    assert rc_scan == 2
    assert mock_audit.await_count == 0
    assert mock_scan.call_count == 0
    assert "TopSecretPw777!" not in err_full
    assert "TopSecretPw777!" not in err_scan


def test_injection_scanner_enables_browser_policy_and_rest_methods(tmp_path: Path) -> None:
    from types import SimpleNamespace

    from websecuritycheck.vertical.injection import InjectionScanner

    fake_request = SimpleNamespace(target_model=SimpleNamespace(endpoints=[]))
    fake_collected = SimpleNamespace(request=fake_request)
    fake_envelope = SimpleNamespace(
        output=SimpleNamespace(sink_candidates=[], inputs=[]),
        correlation=SimpleNamespace(records=[]),
    )
    fake_gen = SimpleNamespace(hypotheses=[])
    captured_policy: list[object] = []

    def fake_executor(*args, **kwargs):  # type: ignore[no-untyped-def]
        captured_policy.append(kwargs.get("policy"))
        return SimpleNamespace(execute_handoff=AsyncMock())

    with (
        patch(
            "websecuritycheck.vertical.injection.build_multi_source_recon_steps",
            return_value=[],
        ),
        patch(
            "websecuritycheck.vertical.injection.collect_m1_with_diagnostics",
            new=AsyncMock(return_value=fake_collected),
        ),
        patch(
            "websecuritycheck.vertical.injection.run_module2",
            new=AsyncMock(return_value=fake_envelope),
        ),
        patch("websecuritycheck.vertical.injection.generate_hypotheses", return_value=fake_gen),
        patch(
            "websecuritycheck.vertical.injection.ValidationPlanExecutor",
            side_effect=fake_executor,
        ),
    ):
        InjectionScanner(deterministic=True).scan(
            target="http://127.0.0.1:3000",
            source=tmp_path,
            categories=["sqli"],
        )

    assert len(captured_policy) == 1
    pol = captured_policy[0]
    assert pol.browser_policy.enabled is True  # type: ignore[attr-defined]
    assert pol.browser_policy.allow_javascript is True  # type: ignore[attr-defined]
    assert pol.max_risk_profile == "LOW"  # type: ignore[attr-defined]
    assert {"GET", "POST", "PUT", "PATCH"}.issubset(
        set(pol.http_policy.allowed_methods)  # type: ignore[attr-defined]
    )


def test_injection_scanner_runs_cmdi_via_safe_http_verify_without_tactic_planner(
    tmp_path: Path,
) -> None:
    from types import SimpleNamespace

    from websecuritycheck.domain.analysis_models import VulnerabilityCategory
    from websecuritycheck.validation.models import ValidationOutcome
    from websecuritycheck.vertical.injection import InjectionScanner

    ep = SimpleNamespace(endpoint_id="EP-1", method="POST", path="/app/ping", url="http://127.0.0.1:9090/app/ping")
    inp = SimpleNamespace(
        input_id="INP-1",
        endpoint_id="EP-1",
        parameter_name="address",
        location=SimpleNamespace(value="FORM"),
    )
    sink = SimpleNamespace(
        sink_id="SNK-1",
        kind=SimpleNamespace(value="OS_COMMAND"),
        file_path="routes/ping.js",
        start_line=14,
        code_window="exec('ping ' + req.body.address)",
        rule_id="websec.js.a05.cmd-injection",
    )
    hyp = SimpleNamespace(
        hypothesis_id="HYP-CMDI-1",
        vulnerability_category=VulnerabilityCategory.OS_COMMAND_INJECTION,
        target_endpoint_id="EP-1",
        input_ref="INP-1",
        sink_ref="SNK-1",
        rationale="Unsanitized address passed to exec()",
    )
    fake_request = SimpleNamespace(target_model=SimpleNamespace(endpoints=[ep]))
    fake_collected = SimpleNamespace(request=fake_request)
    fake_envelope = SimpleNamespace(
        output=SimpleNamespace(sink_candidates=[sink], inputs=[inp]),
        correlation=SimpleNamespace(records=[]),
    )
    fake_gen = SimpleNamespace(hypotheses=[hyp])
    exec_handoff = AsyncMock(
        return_value=SimpleNamespace(
            outcome=ValidationOutcome.CONFIRMED,
            proofs=[],
            stop_reason="VERIFIED_PROOF_FOUND",
        )
    )

    with (
        patch(
            "websecuritycheck.vertical.injection.build_multi_source_recon_steps",
            return_value=[],
        ),
        patch(
            "websecuritycheck.vertical.injection.collect_m1_with_diagnostics",
            new=AsyncMock(return_value=fake_collected),
        ),
        patch(
            "websecuritycheck.vertical.injection.run_module2",
            new=AsyncMock(return_value=fake_envelope),
        ),
        patch("websecuritycheck.vertical.injection.generate_hypotheses", return_value=fake_gen),
        patch(
            "websecuritycheck.vertical.injection.ValidationPlanExecutor",
            return_value=SimpleNamespace(execute_handoff=exec_handoff),
        ),
    ):
        report = InjectionScanner(deterministic=True).scan(
            target="http://127.0.0.1:9090",
            source=tmp_path,
            categories=["cmdi"],
        )

    assert exec_handoff.await_count == 1
    sent_handoff = exec_handoff.await_args.args[0]
    caps = [tc["capability_id"] for tc in sent_handoff["plan"]["test_cases"]]
    assert "SAFE_HTTP_VERIFY" in caps
    verify_tc = next(
        tc
        for tc in sent_handoff["plan"]["test_cases"]
        if tc["capability_id"] == "SAFE_HTTP_VERIFY"
    )
    assert verify_tc["capability_arguments"]["verify_mode"] == "CMD_ECHO_CANARY"
    assert verify_tc["max_requests"] <= 6
    assert len(report.findings) == 1
    assert report.findings[0].category == "OS Command Injection"
    assert report.findings[0].verdict == "CONFIRMED"
    assert "OS_COMMAND_INJECTION" not in report.out_of_scope


def test_synthesize_seed_raw_request_builds_json_and_form_bodies_generically() -> None:
    from types import SimpleNamespace

    from websecuritycheck.vertical.injection import _synthesize_seed_raw_request

    ep_json = SimpleNamespace(
        endpoint_id="EP-1", method="POST", path="/api/auth", url="http://app.test:3000/api/auth"
    )
    inputs_json = [
        SimpleNamespace(
            endpoint_id="EP-1",
            parameter_name="email",
            location=SimpleNamespace(value="JSON_BODY"),
        ),
        SimpleNamespace(
            endpoint_id="EP-1",
            parameter_name="password",
            location=SimpleNamespace(value="JSON_BODY"),
        ),
    ]
    raw_json = _synthesize_seed_raw_request(ep_json, inputs_json, "email", "JSON_BODY")
    assert raw_json is not None
    assert "POST /api/auth HTTP/1.1" in raw_json
    assert "Content-Type: application/json" in raw_json
    body_json = json.loads(raw_json.split("\r\n\r\n", 1)[1])
    assert "email" in body_json and "password" in body_json
    assert "@" in body_json["email"]

    ep_form = SimpleNamespace(
        endpoint_id="EP-2", method="POST", path="/form", url="http://app.test:8000/form"
    )
    inputs_form = [
        SimpleNamespace(
            endpoint_id="EP-2",
            parameter_name="username",
            location=SimpleNamespace(value="FORM"),
        ),
        SimpleNamespace(
            endpoint_id="EP-2",
            parameter_name="note",
            location=SimpleNamespace(value="FORM"),
        ),
    ]
    raw_form = _synthesize_seed_raw_request(ep_form, inputs_form, "username", "FORM")
    assert raw_form is not None
    assert "Content-Type: application/x-www-form-urlencoded" in raw_form
    assert "username=" in raw_form and "note=" in raw_form

    ep_get = SimpleNamespace(endpoint_id="EP-3", method="GET", path="/search", url="http://app.test/search")
    assert _synthesize_seed_raw_request(ep_get, [], "q", "QUERY") is None


def test_normalize_sqli_handoff_consolidates_split_low_budget_cases() -> None:
    from websecuritycheck.vertical.injection import _normalize_sqli_handoff

    handoff = {
        "plan": {
            "execution_limits": {"aggregate_max_requests": 200},
            "test_cases": [
                {"test_case_id": "TC-001", "capability_id": "HTTP_REQUEST", "max_requests": 10},
                {
                    "test_case_id": "TC-002",
                    "capability_id": "SQLI_DETECTION",
                    "max_requests": 50,
                    "capability_arguments": {"techniques": ["ERROR"], "dbms_hint": "SQLite"},
                },
                {
                    "test_case_id": "TC-003",
                    "capability_id": "SQLI_DETECTION",
                    "max_requests": 50,
                    "capability_arguments": {"techniques": ["BOOLEAN"]},
                },
                {
                    "test_case_id": "TC-004",
                    "capability_id": "SQLI_DETECTION",
                    "max_requests": 50,
                    "capability_arguments": {"techniques": ["UNION"]},
                },
                {
                    "test_case_id": "TC-005",
                    "capability_id": "SQLI_DETECTION",
                    "max_requests": 40,
                    "capability_arguments": {"techniques": ["TIME"]},
                },
            ],
        },
        "resolved_target": {},
    }
    normalized = _normalize_sqli_handoff(handoff)
    tcs = normalized["plan"]["test_cases"]
    assert len(tcs) == 2
    assert tcs[0]["capability_id"] == "HTTP_REQUEST"
    assert tcs[1]["capability_id"] == "SQLI_DETECTION"
    assert tcs[1]["max_requests"] == 100
    assert tcs[1]["capability_arguments"]["techniques"] == ["ERROR", "BOOLEAN", "UNION"]
    assert tcs[1]["capability_arguments"]["dbms_hint"] == "SQLite"
    assert normalized["plan"]["execution_limits"]["aggregate_max_requests"] == 120


def test_cli_default_categories_include_cmdi() -> None:
    parser = build_parser()
    scan_args = parser.parse_args(["scan", "--target", "http://127.0.0.1:3000", "--source", "."])
    full_args = parser.parse_args(["full", "--target", "http://127.0.0.1:3000", "--source", "."])
    assert "cmdi" in scan_args.categories.split(",")
    assert "cmdi" in full_args.categories.split(",")






def test_cli_audit_and_full_parse_and_forward_live_osv_flag(tmp_path: Path) -> None:
    parser = build_parser()
    parsed_default = parser.parse_args(
        ["audit", "--target", "http://127.0.0.1:4101", "--source", str(tmp_path)]
    )
    assert parsed_default.live_osv is False

    parsed_live = parser.parse_args(
        ["audit", "--target", "http://127.0.0.1:4101", "--source", str(tmp_path), "--live-osv"]
    )
    assert parsed_live.live_osv is True

    fake_audit = _sample_audit_report().model_copy(
        update={"warnings": ["OSV fallback warning token=secret_full_warn"]}
    )
    fake_scan = _sample_scan_report(confirmed=False)
    mock_audit = AsyncMock(return_value=fake_audit)
    out_dir = tmp_path / "full-out"

    with (
        patch("websecuritycheck.predeploy.run_predeploy_sdk_checklist", new=mock_audit),
        patch("websecuritycheck.InjectionScanner.scan", return_value=fake_scan),
    ):
        rc_audit = main(
            [
                "audit",
                "--target",
                "http://127.0.0.1:4101",
                "--source",
                str(tmp_path),
                "--live-osv",
            ]
        )
        assert rc_audit == 0
        assert mock_audit.await_args is not None
        assert mock_audit.await_args.kwargs["live_osv"] is True

        mock_audit.reset_mock()
        rc_full = main(
            [
                "full",
                "--target",
                "http://127.0.0.1:4101",
                "--source",
                str(tmp_path),
                "--live-osv",
                "--deterministic",
                "--output-dir",
                str(out_dir),
                "--no-pdf",
            ]
        )
        assert rc_full == 0
        assert mock_audit.await_args is not None
        assert mock_audit.await_args.kwargs["live_osv"] is True

    summary = json.loads((out_dir / "full-summary.json").read_text(encoding="utf-8"))
    assert "cve_findings_count" in summary["audit"]
    assert summary["audit"]["cve_findings_count"] == 0
    assert "warnings" in summary["audit"]
    assert len(summary["audit"]["warnings"]) == 1
    assert "secret_full_warn" not in summary["audit"]["warnings"][0]
