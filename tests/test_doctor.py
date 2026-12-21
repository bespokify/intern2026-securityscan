"""Unit tests for ``python -m websecuritycheck doctor`` environment diagnostics."""

from __future__ import annotations

import json
from pathlib import Path

from websecuritycheck import __main__ as cli_main
from websecuritycheck.doctor import DoctorReport, ToolCheckResult, run_doctor


def _fake_all_present_runner(argv: list[str], timeout_seconds: float) -> tuple[int, str, str]:
    exe = Path(argv[0]).name.lower()
    if "opengrep" in exe:
        return 0, "2.1.0\n", ""
    if "sqlmap" in exe:
        return 0, "1.10.12#stable\n", ""
    if "dalfox" in exe:
        return 0, "v3.3.0\n", ""
    if "nuclei" in exe:
        return 0, "", "[INF] Nuclei Engine Version: v3.3.9\n"
    return 1, "", "unknown"


def _valid_pkg_version(pkg: str) -> str:
    return {
        "pydantic": "2.14.0",
        "httpx": "0.29.0",
        "pyyaml": "6.0.4",
        "mcp": "2.1.0",
        "cryptography": "46.0.0",
        "tree-sitter": "0.27.0",
        "tree-sitter-javascript": "0.25.0",
        "tree-sitter-typescript": "0.23.2",
        "playwright": "1.52.0",
        "strands-agents": "1.69.0",
        "openai": "1.50.0",
    }.get(pkg, "99.0.0")


def test_doctor_reports_all_ok_for_valid_v3_and_v2_dalfox(tmp_path: Path) -> None:
    fake_bins = {
        "opengrep": str(tmp_path / "opengrep"),
        "sqlmap": str(tmp_path / "sqlmap"),
        "dalfox": str(tmp_path / "dalfox"),
        "nuclei": str(tmp_path / "nuclei"),
    }
    for p in fake_bins.values():
        Path(p).write_text("", encoding="utf-8")

    fake_chromium = tmp_path / "chrome"
    fake_chromium.write_text("", encoding="utf-8")

    report = run_doctor(
        env={},
        which_fn=lambda name: fake_bins.get(name),
        version_runner=_fake_all_present_runner,
        package_checker=_valid_pkg_version,
        chromium_locator=lambda: str(fake_chromium),
    )
    assert isinstance(report, DoctorReport)
    assert report.all_required_ok is True
    by_name = {c.name: c for c in report.checks}
    assert by_name["opengrep"].status == "OK"
    assert by_name["sqlmap"].status == "OK"
    assert by_name["dalfox"].status == "OK"
    assert by_name["dalfox"].version == "3.3.0"
    assert by_name["nuclei"].status == "OK"
    assert by_name["nuclei"].version == "3.3.9"
    assert by_name["playwright-chromium"].status == "OK"

    # Also accepts Dalfox v2.13.1 cleanly (used in pinned Docker image)
    def _v2_dalfox_runner(argv: list[str], timeout_seconds: float) -> tuple[int, str, str]:
        if "dalfox" in Path(argv[0]).name.lower():
            if argv[1:] == ["--version"]:
                return 2, "", "unknown flag: --version"
            return 0, "v2.13.1\n", ""
        return _fake_all_present_runner(argv, timeout_seconds)

    report_v2 = run_doctor(
        env={},
        which_fn=lambda name: fake_bins.get(name),
        version_runner=_v2_dalfox_runner,
        package_checker=_valid_pkg_version,
        chromium_locator=lambda: str(fake_chromium),
    )
    assert report_v2.all_required_ok is True
    by_name_v2 = {c.name: c for c in report_v2.checks}
    assert by_name_v2["dalfox"].status == "OK"
    assert by_name_v2["dalfox"].version == "2.13.1"


def test_doctor_reports_missing_binaries_and_install_hints(tmp_path: Path) -> None:
    report = run_doctor(
        env={},
        which_fn=lambda _name: None,
        version_runner=_fake_all_present_runner,
        package_checker=_valid_pkg_version,
        chromium_locator=lambda: None,
    )
    assert report.all_required_ok is False
    by_name = {c.name: c for c in report.checks}
    for bin_name in ("opengrep", "sqlmap", "dalfox", "nuclei", "playwright-chromium"):
        assert by_name[bin_name].status == "MISSING"
        assert by_name[bin_name].install_hint
    table = report.format_table()
    assert "MISSING" in table
    assert "nuclei" in table


def test_doctor_detects_version_mismatch_and_handles_runner_errors(tmp_path: Path) -> None:
    fake_bins = {
        "opengrep": str(tmp_path / "opengrep"),
        "sqlmap": str(tmp_path / "sqlmap"),
        "dalfox": str(tmp_path / "dalfox"),
        "nuclei": str(tmp_path / "nuclei"),
    }
    for p in fake_bins.values():
        Path(p).write_text("", encoding="utf-8")

    def _bad_runner(argv: list[str], timeout_seconds: float) -> tuple[int, str, str]:
        exe = Path(argv[0]).name.lower()
        if "nuclei" in exe:
            return 0, "Nuclei Engine Version: v2.9.15\n", ""
        if "sqlmap" in exe:
            raise TimeoutError("timed out")
        if "opengrep" in exe:
            raise OSError("cannot execute binary")
        # Non-zero exit code with x.y digits in stderr must NOT be treated as OK!
        return 2, "", "error: failed to start runtime 3.3.0\n"

    report = run_doctor(
        env={},
        which_fn=lambda name: fake_bins.get(name),
        version_runner=_bad_runner,
        package_checker=lambda pkg: "1.10.0" if pkg == "pydantic" else _valid_pkg_version(pkg),
        chromium_locator=lambda: str(tmp_path / "missing-chrome"),
    )
    assert report.all_required_ok is False
    by_name = {c.name: c for c in report.checks}
    assert by_name["pydantic"].status == "VERSION_MISMATCH"
    assert by_name["nuclei"].status == "VERSION_MISMATCH"
    assert by_name["sqlmap"].status == "ERROR"
    assert by_name["opengrep"].status == "ERROR"
    assert by_name["dalfox"].status == "ERROR"


def test_doctor_cli_json_and_strict_exit_codes(monkeypatch, capsys) -> None:
    sample_ok_with_optional_missing = DoctorReport(
        checks=(
            ToolCheckResult(
                name="python",
                kind="python",
                required=True,
                status="OK",
                version="3.12.5",
                path="/usr/bin/python3",
                install_hint=None,
            ),
            ToolCheckResult(
                name="openai",
                kind="package",
                required=False,
                status="MISSING",
                version=None,
                path=None,
                install_hint="pip install openai",
            ),
        )
    )
    monkeypatch.setattr(
        "websecuritycheck.doctor.run_doctor",
        lambda **kwargs: sample_ok_with_optional_missing,
    )

    rc_json = cli_main.main(["doctor", "--json"])
    assert rc_json == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["all_required_ok"] is True
    assert len(payload["checks"]) == 2

    rc_strict = cli_main.main(["doctor", "--strict"])
    assert rc_strict == 1
    out_strict = capsys.readouterr().out
    assert "MISSING" in out_strict
