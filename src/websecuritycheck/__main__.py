"""Command-line entry point: ``python -m websecuritycheck <command>``.

Supported subcommands:
- ``audit`` (deprecated alias: ``predeploy``) — fast deterministic security
  posture audit (secrets, auth guards, static & dynamic misconfigurations,
  optional Canary A05 triage, SARIF 2.1.0, and CI gate exit codes).
- ``scan`` — active A05 injection verification vertical (:class:`InjectionScanner`)
  that sends payloads inside ``--scope`` and verifies exploitability with PoC.
- ``full`` — runs both ``audit`` (without redundant Canary) and ``scan`` in a
  single pass, writing redacted reports and ``full-summary.json``.
- ``doctor`` — verifies Python, packages, external security binaries, and
  Playwright Chromium.

Heavy imports (the full M1->M3 pipeline) are deferred into each command so
``--help`` stays instant.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from websecuritycheck.results.unified_mappers import (
    _safe_redact_url,
    redact_endpoint,
    redact_inline_text,
)


def _parse_headers(values: list[str] | None) -> dict[str, str]:
    headers: dict[str, str] = {}
    for raw in values or []:
        if ":" not in raw:
            raise SystemExit("--header must be formatted as 'Name: value'")
        name, _, value = raw.partition(":")
        clean_name = name.strip()
        if not clean_name:
            raise SystemExit("--header name must not be empty")
        headers[clean_name] = value.strip()
    return headers


def _parse_scope(values: list[str] | None) -> list[str] | None:
    if not values:
        return None
    from websecuritycheck.policy.scope_guard import normalize_scope

    cleaned: list[str] = []
    for raw in values:
        entry = raw.strip()
        if not entry:
            raise SystemExit("--scope must not be empty")
        cleaned.append(entry)
    try:
        normalize_scope(cleaned)
    except ValueError as exc:
        raise SystemExit(
            f"invalid --scope: {redact_inline_text(str(exc), max_chars=240)}"
        ) from None
    return cleaned


def _add_auth_args(subparser: argparse.ArgumentParser) -> None:
    subparser.add_argument(
        "--auth-config",
        dest="auth_config",
        help="path to auth.yaml for automated login (json_api, html_form, storage_state)",
    )
    subparser.add_argument(
        "--login-url",
        dest="login_url",
        help="in-scope login path or URL for automatic username/password auth bootstrap",
    )
    subparser.add_argument(
        "--auth-user",
        dest="auth_user",
        help="login username or email (or set WEBSEC_AUTH_USER env var)",
    )
    subparser.add_argument(
        "--auth-pass",
        dest="auth_pass",
        help="login password (prefer WEBSEC_AUTH_PASS env var to keep out of shell history)",
    )
    subparser.add_argument(
        "--auth-mode",
        dest="auth_mode",
        choices=("auto", "json_api", "html_form"),
        default="auto",
        help="credential login strategy (default: auto)",
    )
    subparser.add_argument(
        "--auth-user-field",
        dest="auth_user_field",
        help="override login username field name (default: 'email' if '@' in user else 'username')",
    )
    subparser.add_argument(
        "--auth-pass-field",
        dest="auth_pass_field",
        default="password",
        help="override login password field name (default: password)",
    )
    subparser.add_argument(
        "--auth-token-path",
        dest="auth_token_path",
        help="dot-path to token in JSON login response (default: auto-detect common paths)",
    )
    subparser.add_argument(
        "--auth-header-name",
        dest="auth_header_name",
        default="Authorization",
        help="outbound header name for extracted token (default: Authorization)",
    )
    subparser.add_argument(
        "--auth-header-prefix",
        dest="auth_header_prefix",
        default="Bearer ",
        help="prefix prepended to extracted token (default: 'Bearer ')",
    )


def _resolve_cli_auth_headers(
    args: argparse.Namespace,
    *,
    scope: list[str] | None,
    explicit_headers: dict[str, str],
    bootstrap_auth_config: bool,
) -> tuple[dict[str, str], str | None]:
    """Validate auth flags and bootstrap login headers once when requested."""
    import asyncio

    from websecuritycheck.recon.auth_bootstrap import (
        AuthSessionManager,
        bootstrap_credential_login,
        load_auth_config,
    )

    auth_config = getattr(args, "auth_config", None)
    login_url = getattr(args, "login_url", None)
    auth_user = getattr(args, "auth_user", None)
    auth_pass = getattr(args, "auth_pass", None)

    if auth_config and login_url:
        raise SystemExit("Cannot combine --auth-config with --login-url")
    if (auth_user or auth_pass) and not login_url:
        raise SystemExit("--login-url is required when using --auth-user/--auth-pass")

    effective_scope = scope or [args.target]
    if login_url:
        username = (auth_user if auth_user is not None else os.environ.get("WEBSEC_AUTH_USER", ""))
        password = (auth_pass if auth_pass is not None else os.environ.get("WEBSEC_AUTH_PASS", ""))
        if not username.strip() or not password:
            raise SystemExit(
                "--login-url requires --auth-user/WEBSEC_AUTH_USER and "
                "--auth-pass/WEBSEC_AUTH_PASS"
            )
        bootstrapped = asyncio.run(
            bootstrap_credential_login(
                target_url=args.target,
                login_url=login_url,
                username=username.strip(),
                password=password,
                authorized_scope=effective_scope,
                mode=getattr(args, "auth_mode", "auto"),
                user_field=getattr(args, "auth_user_field", None),
                pass_field=getattr(args, "auth_pass_field", "password"),
                token_path=getattr(args, "auth_token_path", None),
                header_name=getattr(args, "auth_header_name", "Authorization"),
                header_prefix=getattr(args, "auth_header_prefix", "Bearer "),
            )
        )
        return ({**bootstrapped.headers, **explicit_headers}, None)

    if auth_config and bootstrap_auth_config:
        cfg = load_auth_config(auth_config)
        mgr = AuthSessionManager(
            cfg,
            target_url=args.target,
            authorized_scope=effective_scope,
        )
        bootstrapped = asyncio.run(mgr.bootstrap())
        return ({**bootstrapped.headers, **explicit_headers}, None)

    return (dict(explicit_headers), auth_config or None)


def _cmd_scan(args: argparse.Namespace) -> int:
    from websecuritycheck import InjectionScanner
    from websecuritycheck.recon.auth_bootstrap import AuthBootstrapError

    explicit_headers = _parse_headers(args.header)
    scope = _parse_scope(args.scope)
    try:
        headers, _ = _resolve_cli_auth_headers(
            args,
            scope=scope,
            explicit_headers=explicit_headers,
            bootstrap_auth_config=True,
        )
    except AuthBootstrapError as exc:
        print(
            f"auth failed: {redact_inline_text(str(exc), max_chars=490)}",
            file=sys.stderr,
        )
        return 2

    categories = (
        [c.strip() for c in args.categories.split(",") if c.strip()]
        if args.categories
        else None
    )
    scanner = InjectionScanner(
        model=args.model,
        scope=scope,
        deterministic=args.deterministic,
        env_file=args.env_file,
    )
    try:
        report = scanner.scan(
            target=args.target,
            source=args.source,
            auth=headers,
            categories=categories,
            scope=scope,
            approved_by=args.approved_by,
        )
    except Exception as exc:  # surface a clean message, not a traceback
        print(
            f"scan failed: {type(exc).__name__}: {redact_inline_text(str(exc), max_chars=490)}",
            file=sys.stderr,
        )
        return 2

    print(f"status: {report.status}")
    for line in report.trace:
        print(f"  - {redact_inline_text(str(line), max_chars=490)}")
    if report.findings:
        print("findings:")
        for f in report.findings:
            loc = f"{f.sink_file}:{f.sink_line}" if f.sink_file else "-"
            safe_path = redact_endpoint(str(f.path)) if f.path else "-"
            safe_param = (
                redact_inline_text(str(f.parameter), max_chars=120)
                if f.parameter is not None
                else "-"
            )
            print(
                f"  [{f.verdict}] {f.category} {f.method} {safe_path} "
                f"param={safe_param} ({f.tool}) {loc}"
            )
    if report.not_validated:
        print("not validated (manual review):")
        for nv in report.not_validated:
            safe_path = redact_endpoint(str(nv.path)) if nv.path else "-"
            safe_param = (
                redact_inline_text(str(nv.parameter), max_chars=120)
                if nv.parameter is not None
                else "-"
            )
            print(f"  [{nv.status}] {nv.category} {safe_path} param={safe_param}")

    if args.json_out:
        json_path = Path(args.json_out)
        report.write_json(json_path)
        print(f"json: {json_path}")

    if args.report:
        report_path = Path(args.report)
        report.render_html(report_path, title=args.title)
        print(f"html: {report_path}")
        if not args.no_pdf:
            pdf_path = report_path.with_suffix(".pdf")
            ok = report.render_pdf(pdf_path)
            print(f"pdf: {pdf_path}" if ok else "pdf: FAILED")

    return 0 if (report.findings or report.not_validated) else 1


def _cmd_audit(args: argparse.Namespace) -> int:
    import asyncio

    from websecuritycheck.predeploy import run_predeploy_sdk_checklist, write_predeploy_artifacts
    from websecuritycheck.recon.auth_bootstrap import AuthBootstrapError

    explicit_headers = _parse_headers(args.header)
    scope = _parse_scope(args.scope)
    is_legacy = args.command == "predeploy"
    if is_legacy:
        print(
            "warning: 'predeploy' is deprecated; use 'audit' instead.",
            file=sys.stderr,
        )

    try:
        headers, auth_config_path = _resolve_cli_auth_headers(
            args,
            scope=scope,
            explicit_headers=explicit_headers,
            bootstrap_auth_config=False,
        )
    except AuthBootstrapError as exc:
        print(
            f"auth failed: {redact_inline_text(str(exc), max_chars=490)}",
            file=sys.stderr,
        )
        return 1

    report = asyncio.run(
        run_predeploy_sdk_checklist(
            args.target,
            source_dir=args.source or None,
            authorized_scope=scope,
            auth_headers=headers or None,
            auth_config_path=auth_config_path,
            with_canary=bool(args.with_canary),
            live_osv=bool(args.live_osv),
            with_nuclei=bool(args.with_nuclei),
            baseline_path=args.baseline or None,
        )
    )
    print(
        f"findings={len(report.findings)} cves={len(report.cve_findings)} "
        f"suppressed={report.suppressed_count} "
        f"baseline_filtered={report.baseline_filtered_count} "
        f"gate={report.gate_decision} exit_code={report.exit_code}"
    )
    for warn in report.warnings:
        print(f"warning: {redact_inline_text(warn, max_chars=490)}", file=sys.stderr)
    for err in report.operational_errors:
        print(f"error: {redact_inline_text(err, max_chars=490)}", file=sys.stderr)
    if args.output_dir:
        stem = "predeploy-report" if is_legacy else "audit-report"
        paths = write_predeploy_artifacts(report, output_dir=args.output_dir, stem=stem)
        for kind, path in paths.items():
            print(f"{kind}: {path}")
    return report.exit_code


_cmd_predeploy = _cmd_audit


def _cmd_full(args: argparse.Namespace) -> int:
    import asyncio
    import json
    from datetime import UTC, datetime

    from websecuritycheck import InjectionScanner
    from websecuritycheck.predeploy import run_predeploy_sdk_checklist, write_predeploy_artifacts
    from websecuritycheck.recon.auth_bootstrap import AuthBootstrapError
    from websecuritycheck.results.export import (
        _assert_not_symlink,
        _assert_safe_directory,
        safe_write_text,
    )

    explicit_headers = _parse_headers(args.header)
    scope = _parse_scope(args.scope)
    categories = (
        [c.strip() for c in args.categories.split(",") if c.strip()]
        if args.categories
        else None
    )

    out_dir: Path | None = None
    if args.output_dir:
        out_dir = Path(args.output_dir)
        try:
            _assert_safe_directory(out_dir)
            if out_dir.exists() and not out_dir.is_dir():
                raise ValueError(f"--output-dir exists and is not a directory: {out_dir}")
        except ValueError as exc:
            print(
                f"invalid --output-dir: {redact_inline_text(str(exc), max_chars=490)}",
                file=sys.stderr,
            )
            return 1

    try:
        headers, auth_config_path = _resolve_cli_auth_headers(
            args,
            scope=scope,
            explicit_headers=explicit_headers,
            bootstrap_auth_config=True,
        )
    except AuthBootstrapError as exc:
        print(
            f"auth failed: {redact_inline_text(str(exc), max_chars=490)}",
            file=sys.stderr,
        )
        return 1

    audit_report = None
    audit_error: str | None = None
    try:
        audit_report = asyncio.run(
            run_predeploy_sdk_checklist(
                args.target,
                source_dir=args.source or None,
                authorized_scope=scope,
                auth_headers=headers or None,
                auth_config_path=auth_config_path,
                with_canary=False,
                live_osv=bool(args.live_osv),
                with_nuclei=bool(args.with_nuclei),
                baseline_path=args.baseline or None,
            )
        )
    except Exception as exc:
        audit_error = redact_inline_text(f"{type(exc).__name__}: {exc}", max_chars=490)
        print(f"audit failed: {audit_error}", file=sys.stderr)

    scan_report = None
    scan_error: str | None = None
    try:
        scanner = InjectionScanner(
            model=args.model,
            scope=scope,
            deterministic=args.deterministic,
            env_file=args.env_file,
        )
        scan_report = scanner.scan(
            target=args.target,
            source=args.source,
            auth=headers,
            categories=categories,
            scope=scope,
            approved_by=args.approved_by,
        )
    except Exception as exc:
        scan_error = redact_inline_text(f"{type(exc).__name__}: {exc}", max_chars=490)
        print(f"scan failed: {scan_error}", file=sys.stderr)

    confirmed_count = (
        sum(1 for f in scan_report.findings if f.verdict == "CONFIRMED")
        if scan_report is not None
        else 0
    )
    has_operational_error = (
        audit_error is not None
        or scan_error is not None
        or (audit_report is not None and audit_report.exit_code == 1)
    )
    has_blocking_finding = (
        (audit_report is not None and audit_report.exit_code == 2)
        or confirmed_count > 0
    )
    if has_operational_error:
        exit_code = 1
    elif has_blocking_finding:
        exit_code = 2
    else:
        exit_code = 0

    audit_gate = audit_report.gate_decision if audit_report is not None else "ERROR"
    scan_status = scan_report.status if scan_report is not None else "error"
    print(
        f"full: audit_gate={audit_gate} scan_status={scan_status} "
        f"scan_confirmed={confirmed_count} exit_code={exit_code}"
    )
    if audit_report is not None:
        for warn in audit_report.warnings:
            print(f"warning: {redact_inline_text(warn, max_chars=490)}", file=sys.stderr)
    if scan_report is not None and getattr(scan_report, "llm_usage", None) is not None:
        usage = scan_report.llm_usage
        cost_str = (
            f"${usage.estimated_cost_usd:.4f}"
            if usage.estimated_cost_usd is not None
            else "unknown"
        )
        print(
            f"llm_usage: model={usage.model} calls={usage.calls} "
            f"tokens={usage.total_tokens} (in={usage.input_tokens}, out={usage.output_tokens}) "
            f"est_cost={cost_str}"
        )

    if out_dir is not None:
        _assert_safe_directory(out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        _assert_safe_directory(out_dir)

        artifacts: dict[str, str] = {}
        if audit_report is not None:
            audit_paths = write_predeploy_artifacts(
                audit_report, output_dir=out_dir, stem="audit-report"
            )
            artifacts["audit_json"] = audit_paths["json"].name
            artifacts["audit_sarif"] = audit_paths["sarif"].name
            artifacts["audit_html"] = audit_paths["html"].name
            for kind, path in audit_paths.items():
                print(f"audit_{kind}: {path}")

        if scan_report is not None:
            scan_json = out_dir / "scan-report.json"
            scan_html = out_dir / "scan-report.html"
            scan_report.write_json(scan_json)
            scan_report.render_html(scan_html, title=args.title)
            artifacts["scan_json"] = scan_json.name
            artifacts["scan_html"] = scan_html.name
            print(f"scan_json: {scan_json}")
            print(f"scan_html: {scan_html}")
            if not args.no_pdf:
                scan_pdf = out_dir / "scan-report.pdf"
                if scan_report.render_pdf(scan_pdf):
                    artifacts["scan_pdf"] = scan_pdf.name
                    print(f"scan_pdf: {scan_pdf}")
                else:
                    print("scan_pdf: FAILED")

        summary_path = out_dir / "full-summary.json"
        _assert_not_symlink(summary_path)
        summary = {
            "report_type": "full_security_summary",
            "generated_at": datetime.now(UTC).isoformat(),
            "target_url": _safe_redact_url(args.target),
            "exit_code": exit_code,
            "audit": (
                {
                    "gate_decision": audit_report.gate_decision,
                    "exit_code": audit_report.exit_code,
                    "findings_count": len(audit_report.findings),
                    "cve_findings_count": len(audit_report.cve_findings),
                    "suppressed_count": audit_report.suppressed_count,
                    "baseline_filtered_count": audit_report.baseline_filtered_count,
                    "warnings": [
                        redact_inline_text(str(w), max_chars=490)
                        for w in audit_report.warnings
                    ],
                    "operational_errors": [
                        redact_inline_text(str(e), max_chars=490)
                        for e in audit_report.operational_errors
                    ],
                }
                if audit_report is not None
                else {"status": "error", "error": audit_error}
            ),
            "scan": (
                {
                    "status": scan_report.status,
                    "findings_count": len(scan_report.findings),
                    "confirmed_count": confirmed_count,
                    "not_validated_count": len(scan_report.not_validated),
                    "llm_usage": (
                        scan_report.llm_usage.to_dict()
                        if hasattr(getattr(scan_report, "llm_usage", None), "to_dict")
                        else None
                    ),
                }
                if scan_report is not None
                else {"status": "error", "error": scan_error}
            ),
            "artifacts": artifacts,
        }
        safe_write_text(
            summary_path,
            json.dumps(summary, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        print(f"summary: {summary_path}")

    return exit_code


def _cmd_doctor(args: argparse.Namespace) -> int:
    import json

    from websecuritycheck.doctor import run_doctor

    report = run_doctor()
    if args.as_json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(report.format_table())
    if args.strict:
        return 0 if report.all_ok else 1
    return 0 if report.all_required_ok else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="websecuritycheck",
        description="WebSecurityCheck — agentic web-security checks.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser(
        "scan",
        help="run the A05 injection vertical against a target (active traffic)",
        description=_cmd_scan.__doc__ or "run the injection vertical",
    )
    scan.add_argument("--target", required=True, help="base URL of the running app")
    scan.add_argument(
        "--source",
        required=True,
        help="path to the source repo (white-box; read locally by opengrep)",
    )
    scan.add_argument(
        "--categories",
        default="sqli,xss,code,ssti,crlf,nosql,cmdi",
        help="comma list: sqli,xss,code,ssti,crlf,nosql,cmdi (default: all)",
    )
    scan.add_argument(
        "--header",
        action="append",
        metavar="'Name: value'",
        help="auth/request header; repeatable",
    )
    scan.add_argument(
        "--scope",
        action="append",
        metavar="URL",
        help="authorized scope entry; repeatable (default: --target)",
    )
    _add_auth_args(scan)
    scan.add_argument(
        "--model",
        default="openai:gpt-4o",
        help="provider:model for the LLM planner (default: openai:gpt-4o)",
    )
    scan.add_argument(
        "--deterministic",
        action="store_true",
        help="skip the LLM planner (SQLi will not derive injection hints)",
    )
    scan.add_argument(
        "--approved-by",
        default="websecuritycheck cli",
        dest="approved_by",
        help="name recorded in the scope approval",
    )
    scan.add_argument(
        "--env-file",
        default=".env",
        dest="env_file",
        help="dotenv file for OPENAI_API_KEY (default: .env; empty to skip)",
    )
    scan.add_argument("--report", help="write an HTML report to this path")
    scan.add_argument(
        "--json",
        dest="json_out",
        help="write a redacted structured JSON report to this path",
    )
    scan.add_argument(
        "--title",
        default="A05 Injection — live verdict",
        help="report title",
    )
    scan.add_argument(
        "--no-pdf", action="store_true", help="skip PDF rendering when --report is set"
    )
    scan.set_defaults(func=_cmd_scan)

    audit = sub.add_parser(
        "audit",
        aliases=["predeploy"],
        help="run fast deterministic security audit (secrets, auth guards, misconfigs, CVEs)",
    )
    audit.add_argument("--target", required=True, help="base URL of the staging/local app")
    audit.add_argument("--source", help="optional path to local source repository")
    audit.add_argument(
        "--header",
        action="append",
        metavar="'Name: value'",
        help="auth/request header; repeatable",
    )
    audit.add_argument(
        "--scope",
        action="append",
        metavar="URL",
        help="authorized scope entry; repeatable (default: --target)",
    )
    _add_auth_args(audit)
    audit.add_argument(
        "--with-canary",
        action="store_true",
        dest="with_canary",
        help="also run M1 recon + A05 Canary triage and merge into UnifiedFinding report",
    )
    audit.add_argument(
        "--live-osv",
        action="store_true",
        dest="live_osv",
        help="query live api.osv.dev for dependency CVEs (default: offline OSV cache, $0.00)",
    )
    audit.add_argument(
        "--with-nuclei",
        action="store_true",
        dest="with_nuclei",
        help="also run SHA-256-allowlisted GET-only Nuclei CVE/exposure checks against target",
    )
    audit.add_argument(
        "--baseline",
        help="path to previous JSON report to filter out already-known finding_ids",
    )
    audit.add_argument(
        "--output-dir",
        dest="output_dir",
        help="write JSON, SARIF 2.1.0, and HTML reports into this directory",
    )
    audit.set_defaults(func=_cmd_audit)

    full = sub.add_parser(
        "full",
        help="run complete security assessment (audit + active A05 injection scan)",
    )
    full.add_argument("--target", required=True, help="base URL of the running app")
    full.add_argument(
        "--source",
        required=True,
        help="path to local source repository (read locally by opengrep and static checks)",
    )
    full.add_argument(
        "--categories",
        default="sqli,xss,code,ssti,crlf,nosql,cmdi",
        help="comma list for active scan: sqli,xss,code,ssti,crlf,nosql,cmdi (default: all)",
    )
    full.add_argument(
        "--header",
        action="append",
        metavar="'Name: value'",
        help="auth/request header; repeatable",
    )
    full.add_argument(
        "--scope",
        action="append",
        metavar="URL",
        help="authorized scope entry; repeatable (default: --target)",
    )
    _add_auth_args(full)
    full.add_argument(
        "--baseline",
        help="path to previous audit JSON report to filter out already-known finding_ids",
    )
    full.add_argument(
        "--live-osv",
        action="store_true",
        dest="live_osv",
        help="query live api.osv.dev for dependency CVEs (default: offline OSV cache, $0.00)",
    )
    full.add_argument(
        "--with-nuclei",
        action="store_true",
        dest="with_nuclei",
        help="also run SHA-256-allowlisted GET-only Nuclei CVE/exposure checks during audit",
    )
    full.add_argument(
        "--model",
        default="openai:gpt-4o",
        help="provider:model for the LLM planner (default: openai:gpt-4o)",
    )
    full.add_argument(
        "--deterministic",
        action="store_true",
        help="skip the LLM planner during active injection scan",
    )
    full.add_argument(
        "--approved-by",
        default="websecuritycheck cli",
        dest="approved_by",
        help="name recorded in the scope approval",
    )
    full.add_argument(
        "--env-file",
        default=".env",
        dest="env_file",
        help="dotenv file for OPENAI_API_KEY (default: .env; empty to skip)",
    )
    full.add_argument(
        "--title",
        default="A05 Injection — live verdict",
        help="report title for the active scan HTML report",
    )
    full.add_argument(
        "--no-pdf",
        action="store_true",
        help="skip PDF rendering for scan-report.html when --output-dir is set",
    )
    full.add_argument(
        "--output-dir",
        dest="output_dir",
        help="write audit reports, scan reports, and full-summary.json into this directory",
    )
    full.set_defaults(func=_cmd_full)

    doctor = sub.add_parser(
        "doctor",
        help="check Python, packages, external security binaries, and Playwright Chromium",
    )
    doctor.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="emit machine-readable JSON output",
    )
    doctor.add_argument(
        "--strict",
        action="store_true",
        help="exit non-zero if any check (including optional LLM dependencies) is not OK",
    )
    doctor.set_defaults(func=_cmd_doctor)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
