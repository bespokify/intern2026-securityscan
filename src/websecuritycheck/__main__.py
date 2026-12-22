"""Command-line entry point: ``python -m websecuritycheck <command>``.

Today one command, ``scan`` — the active A05 injection vertical, a thin wrapper
over :class:`websecuritycheck.InjectionScanner`:

    python -m websecuritycheck scan \
        --target http://localhost:4101 \
        --source test-targets/a05-labs/express-lab \
        --header "Authorization: Bearer lab-demo-token" \
        --categories sqli,xss \
        --report out.html

``scan`` sends active payloads (sqlmap / dalfox). It runs only inside the
authorized scope (``--scope``, defaulting to ``--target``); the scan is
white-box when ``--source`` is given — opengrep reads that tree locally and it
never leaves the machine.

Heavy imports (the full M1->M3 pipeline) are deferred into each command so
``--help`` stays instant.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from websecuritycheck.policy.redaction import redact_text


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


def _cmd_scan(args: argparse.Namespace) -> int:
    from websecuritycheck import InjectionScanner

    categories = (
        [c.strip() for c in args.categories.split(",") if c.strip()]
        if args.categories
        else None
    )
    scanner = InjectionScanner(
        model=args.model,
        scope=args.scope or None,
        deterministic=args.deterministic,
        env_file=args.env_file,
    )
    try:
        report = scanner.scan(
            target=args.target,
            source=args.source,
            auth=_parse_headers(args.header),
            categories=categories,
            scope=args.scope or None,
            approved_by=args.approved_by,
        )
    except Exception as exc:  # surface a clean message, not a traceback
        print(
            f"scan failed: {type(exc).__name__}: {redact_text(str(exc), max_chars=490)}",
            file=sys.stderr,
        )
        return 2

    print(f"status: {report.status}")
    for line in report.trace:
        print(f"  - {line}")
    if report.findings:
        print("findings:")
        for f in report.findings:
            loc = f"{f.sink_file}:{f.sink_line}" if f.sink_file else "-"
            print(
                f"  [{f.verdict}] {f.category} {f.method} {f.path} "
                f"param={f.parameter} ({f.tool}) {loc}"
            )
    if report.not_validated:
        print("not validated (manual review):")
        for nv in report.not_validated:
            print(f"  [{nv.status}] {nv.category} {nv.path} param={nv.parameter}")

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


def _cmd_predeploy(args: argparse.Namespace) -> int:
    import asyncio

    from websecuritycheck.predeploy import run_predeploy_sdk_checklist, write_predeploy_artifacts

    report = asyncio.run(
        run_predeploy_sdk_checklist(
            args.target,
            source_dir=args.source or None,
            authorized_scope=args.scope or None,
            auth_headers=_parse_headers(args.header) or None,
            auth_config_path=args.auth_config or None,
            with_canary=bool(args.with_canary),
            baseline_path=args.baseline or None,
        )
    )
    print(
        f"findings={len(report.findings)} suppressed={report.suppressed_count} "
        f"baseline_filtered={report.baseline_filtered_count} "
        f"gate={report.gate_decision} exit_code={report.exit_code}"
    )
    for err in report.operational_errors:
        print(f"error: {redact_text(err, max_chars=490)}", file=sys.stderr)
    if args.output_dir:
        paths = write_predeploy_artifacts(report, output_dir=args.output_dir)
        for kind, path in paths.items():
            print(f"{kind}: {path}")
    return report.exit_code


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
        default="sqli,xss,code,ssti,crlf,nosql",
        help="comma list: sqli,xss,code,ssti,crlf,nosql (default: all)",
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

    predeploy = sub.add_parser(
        "predeploy",
        help="run deterministic pre-deploy checklist (secrets, auth-guard, misconfig)",
    )
    predeploy.add_argument("--target", required=True, help="base URL of the staging/local app")
    predeploy.add_argument("--source", help="optional path to local source repository")
    predeploy.add_argument(
        "--header",
        action="append",
        metavar="'Name: value'",
        help="auth/request header; repeatable",
    )
    predeploy.add_argument(
        "--scope",
        action="append",
        metavar="URL",
        help="authorized scope entry; repeatable (default: --target)",
    )
    predeploy.add_argument(
        "--auth-config",
        dest="auth_config",
        help="path to auth.yaml for automated login (json_api, html_form, storage_state)",
    )
    predeploy.add_argument(
        "--with-canary",
        action="store_true",
        dest="with_canary",
        help="also run M1 recon + A05 Canary triage and merge into UnifiedFinding report",
    )
    predeploy.add_argument(
        "--baseline",
        help="path to previous JSON report to filter out already-known finding_ids",
    )
    predeploy.add_argument(
        "--output-dir",
        dest="output_dir",
        help="write JSON, SARIF 2.1.0, and HTML reports into this directory",
    )
    predeploy.set_defaults(func=_cmd_predeploy)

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
