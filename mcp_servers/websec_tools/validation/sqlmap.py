"""Constrained, non-destructive SQLMap detection tool for Layer 6.

Strictly enforces LOW risk profile (--risk=1, --batch) and blocks all data
exfiltration, enumeration, OS shell, file R/W, and WAF tamper flags.
"""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit

from ..errors import ToolError, envelope
from ..probes import _validate_target
from ._common import (
    MAX_OUTPUT_BYTES,
    Runner,
    compute_per_request_timeout,
    header_get_ci,
    header_set_ci,
    resolve_executable,
    run_subprocess,
    validate_cookie_map,
    validate_header_map,
    validate_parameter_name,
    validate_timeout_seconds,
    write_ephemeral_file,
)
from ._common import (
    format_cookie_header as _format_cookie_header,
)
from ._common import (
    header_get_ci as _header_get_ci,
)
from ._common import (
    header_set_ci as _header_set_ci,
)
from ._common import (
    split_raw_request as _split_raw_request,
)
from ._common import (
    validate_cookie_map as _validate_cookie_map,
)
from ._common import (
    validate_header_map as _validate_header_map,
)
from .sqlmap_parser import (
    MAX_FINDINGS as MAX_FINDINGS,
)
from .sqlmap_parser import (
    SQLMapExecutionData as SQLMapExecutionData,
)
from .sqlmap_parser import (
    SQLMapFinding as SQLMapFinding,
)
from .sqlmap_parser import (
    _classify_sqlmap_type as _classify_sqlmap_type,
)
from .sqlmap_parser import (
    _parse_finding_blocks as _parse_finding_blocks,
)
from .sqlmap_parser import (
    _read_session_logs as _read_session_logs,
)
from .sqlmap_parser import (
    parse_sqlmap_output as parse_sqlmap_output,
)
from .sqlmap_request import (
    ALLOWED_LOCATIONS as ALLOWED_LOCATIONS,
)
from .sqlmap_request import (
    ALLOWED_TECHNIQUE_CODES as ALLOWED_TECHNIQUE_CODES,
)
from .sqlmap_request import (
    BUILTIN_LEVEL3_HEADERS as BUILTIN_LEVEL3_HEADERS,
)
from .sqlmap_request import (
    CODE_TO_TECHNIQUE_NAME as CODE_TO_TECHNIQUE_NAME,
)
from .sqlmap_request import (
    MAX_INJECTION_HINT_LENGTH as MAX_INJECTION_HINT_LENGTH,
)
from .sqlmap_request import (
    MAX_UNION_COLUMNS as MAX_UNION_COLUMNS,
)
from .sqlmap_request import (
    MIN_UNION_COLUMNS as MIN_UNION_COLUMNS,
)
from .sqlmap_request import (
    TECHNIQUE_NAME_TO_CODE as TECHNIQUE_NAME_TO_CODE,
)
from .sqlmap_request import (
    ProbeCallable as ProbeCallable,
)
from .sqlmap_request import (
    _assert_matching_host as _assert_matching_host,
)
from .sqlmap_request import (
    _assert_origin_form_target as _assert_origin_form_target,
)
from .sqlmap_request import (
    _build_request_and_profile as _build_request_and_profile,
)
from .sqlmap_request import (
    _default_form_preflight_probe as _default_form_preflight_probe,
)
from .sqlmap_request import (
    _ensure_form_body as _ensure_form_body,
)
from .sqlmap_request import (
    _ensure_json_body as _ensure_json_body,
)
from .sqlmap_request import (
    _ensure_query_param as _ensure_query_param,
)
from .sqlmap_request import (
    _extract_csrf_cookie_value as _extract_csrf_cookie_value,
)
from .sqlmap_request import (
    _FormPreflightParser as _FormPreflightParser,
)
from .sqlmap_request import (
    _inject_json_marker as _inject_json_marker,
)
from .sqlmap_request import (
    _normalize_techniques as _normalize_techniques,
)
from .sqlmap_request import (
    _preflight_form_context as _preflight_form_context,
)
from .sqlmap_request import (
    _reject_unexpected_markers as _reject_unexpected_markers,
)
from .sqlmap_request import (
    _validate_dbms_hint as _validate_dbms_hint,
)
from .sqlmap_request import (
    _validate_injection_affix as _validate_injection_affix,
)
from .sqlmap_request import (
    _validate_union_columns as _validate_union_columns,
)

__all__ = [
    "ALLOWED_LOCATIONS",
    "ALLOWED_METHODS",
    "ALLOWED_TECHNIQUE_CODES",
    "BUILTIN_LEVEL3_HEADERS",
    "CODE_TO_TECHNIQUE_NAME",
    "DEFAULT_PER_REQUEST_TIMEOUT",
    "DEFAULT_SQLMAP_PATH",
    "DEFAULT_TIMEOUT_SECONDS",
    "FORBIDDEN_FLAGS",
    "MAX_FINDINGS",
    "MAX_INJECTION_HINT_LENGTH",
    "MAX_PER_REQUEST_TIMEOUT",
    "MAX_TIMEOUT_SECONDS",
    "MAX_UNION_COLUMNS",
    "MIN_PER_REQUEST_TIMEOUT",
    "MIN_TIMEOUT_SECONDS",
    "MIN_UNION_COLUMNS",
    "TECHNIQUE_NAME_TO_CODE",
    "ProbeCallable",
    "SQLMapExecutionData",
    "SQLMapFinding",
    "_FormPreflightParser",
    "_assert_matching_host",
    "_assert_origin_form_target",
    "_assert_safe_argv",
    "_build_request_and_profile",
    "_classify_sqlmap_type",
    "_default_form_preflight_probe",
    "_default_runner",
    "_ensure_form_body",
    "_ensure_json_body",
    "_ensure_query_param",
    "_extract_csrf_cookie_value",
    "_format_cookie_header",
    "_header_get_ci",
    "_header_set_ci",
    "_inject_json_marker",
    "_normalize_techniques",
    "_parse_finding_blocks",
    "_preflight_form_context",
    "_read_session_logs",
    "_reject_unexpected_markers",
    "_resolve_executable",
    "_split_raw_request",
    "_validate_cookie_map",
    "_validate_dbms_hint",
    "_validate_header_map",
    "_validate_injection_affix",
    "_validate_parameter_name",
    "_validate_union_columns",
    "detect_sqli",
    "parse_sqlmap_output",
]

DEFAULT_SQLMAP_PATH = "sqlmap"
DEFAULT_TIMEOUT_SECONDS = 120.0
MIN_TIMEOUT_SECONDS = 5.0
MAX_TIMEOUT_SECONDS = 300.0
DEFAULT_PER_REQUEST_TIMEOUT = 10
MIN_PER_REQUEST_TIMEOUT = 2
MAX_PER_REQUEST_TIMEOUT = 30

ALLOWED_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE"})

FORBIDDEN_FLAGS = frozenset(
    {
        "--dump",
        "--dump-all",
        "--dbs",
        "--tables",
        "--columns",
        "--schema",
        "--count",
        "--search",
        "--passwords",
        "--users",
        "--roles",
        "--privileges",
        "--os-shell",
        "--os-pwn",
        "--os-cmd",
        "--os-bof",
        "--os-smbrelay",
        "--priv-esc",
        "--file-read",
        "--file-write",
        "--file-dest",
        "--sql-shell",
        "--sql-query",
        "--sql-file",
        "--tamper",
        "--crawl",
        "--forms",
        "--wizard",
        "--update",
        "--eval",
        "--udf-inject",
        "--shared-lib",
        "--reg-read",
        "--reg-add",
        "--reg-del",
    }
)
_FORBIDDEN_FLAG_PREFIXES = (
    "--dump",
    "--os-",
    "--file-",
    "--sql-",
    "--tamper",
    "--eval",
    "--reg-",
)
_RISK_FLAG_MAP = {
    "LOW": "--risk=1",
    "MEDIUM": "--risk=2",
}


def _resolve_executable(executable: str | None) -> str:
    return resolve_executable(
        executable,
        env_var="WEBSEC_SQLMAP_PATH",
        default=DEFAULT_SQLMAP_PATH,
        label="SQLMap",
    )


def _validate_parameter_name(parameter_name: str) -> str:
    return validate_parameter_name(parameter_name)


def _assert_safe_argv(argv: list[str], *, risk_profile: str = "LOW") -> None:
    """Enforce hard safety guardrails on the constructed SQLMap CLI arguments."""
    expected_risk_flag = _RISK_FLAG_MAP.get(risk_profile)
    if expected_risk_flag is None:
        raise ToolError("E_INVALID_ARGUMENT", f"unsupported risk_profile {risk_profile!r}")

    if (
        "--batch" not in argv
        or expected_risk_flag not in argv
        or "--flush-session" not in argv
        or "--ignore-proxy" not in argv
        or "--answers=follow=N" not in argv
    ):
        raise ToolError(
            "E_INVALID_ARGUMENT",
            f"SQLMap argv must enforce --batch, {expected_risk_flag}, --flush-session, "
            "--ignore-proxy, and --answers=follow=N",
        )

    tech_args = [arg for arg in argv if arg.startswith("--technique=")]
    if len(tech_args) != 1:
        raise ToolError(
            "E_INVALID_ARGUMENT",
            "SQLMap argv must contain exactly one --technique flag",
        )
    tech_codes = tech_args[0].split("=", 1)[1]
    if not tech_codes or any(code not in ALLOWED_TECHNIQUE_CODES for code in tech_codes):
        raise ToolError("E_INVALID_ARGUMENT", "SQLMap argv contains forbidden SQLi techniques")

    for arg in argv:
        lowered = arg.casefold()
        has_forbidden_prefix = any(
            lowered.startswith(prefix) for prefix in _FORBIDDEN_FLAG_PREFIXES
        )
        if lowered in FORBIDDEN_FLAGS or has_forbidden_prefix:
            raise ToolError("E_INVALID_ARGUMENT", f"forbidden SQLMap flag {arg!r}")
        if lowered.startswith("--risk=") and lowered != expected_risk_flag:
            raise ToolError("E_INVALID_ARGUMENT", f"only {expected_risk_flag} is permitted")
        if lowered.startswith("--level=") and lowered not in {
            "--level=1",
            "--level=2",
            "--level=3",
        }:
            raise ToolError("E_INVALID_ARGUMENT", "SQLMap level above 3 is forbidden")
        if lowered.startswith("--prefix="):
            _validate_injection_affix(arg.split("=", 1)[1], field_name="injection_prefix")
        if lowered.startswith("--suffix="):
            _validate_injection_affix(arg.split("=", 1)[1], field_name="injection_suffix")
        if lowered.startswith("--union-cols="):
            raw_cols = arg.split("=", 1)[1]
            if not raw_cols.isdigit():
                raise ToolError("E_INVALID_ARGUMENT", "invalid --union-cols value")
            _validate_union_columns(int(raw_cols))


async def _default_runner(argv: list[str], timeout: float) -> tuple[int, bytes, bytes]:
    return await run_subprocess(argv, timeout, tool_label="SQLMap", use_pty_stdin=True)


async def detect_sqli(
    target: str,
    parameter_name: str,
    parameter_location: str = "QUERY",
    method: str = "GET",
    techniques: list[str] | None = None,
    dbms_hint: str | None = None,
    injection_prefix: str | None = None,
    injection_suffix: str | None = None,
    union_columns: int | None = None,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    risk_profile: str = "LOW",
    headers: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
    body: str | None = None,
    sample_value: str = "1",
    raw_request: str | None = None,
    *,
    boundary_level: int | None = None,
    runner: Runner | None = None,
    probe_fn: ProbeCallable | None = None,
    executable: str | None = None,
) -> dict[str, Any]:
    """Run constrained, non-destructive SQLMap detection on one candidate parameter."""

    _validate_target(target)
    normalized_method = method.strip().upper()
    if normalized_method not in ALLOWED_METHODS:
        raise ToolError("E_INVALID_ARGUMENT", f"HTTP method {method!r} is not allowed")

    normalized_location = parameter_location.strip().upper()
    if normalized_location not in ALLOWED_LOCATIONS:
        raise ToolError(
            "E_UNSUPPORTED_INPUT",
            f"parameter_location {parameter_location!r} is unsupported for SQLMap",
        )

    normalized_risk = risk_profile.strip().upper()
    if normalized_risk not in _RISK_FLAG_MAP:
        raise ToolError(
            "E_INVALID_ARGUMENT",
            "Only risk_profile=LOW or risk_profile=MEDIUM is permitted",
        )

    safe_param = _validate_parameter_name(parameter_name)
    requested_techniques, technique_codes = _normalize_techniques(techniques)
    safe_dbms = _validate_dbms_hint(dbms_hint)
    safe_prefix = _validate_injection_affix(injection_prefix, field_name="injection_prefix")
    safe_suffix = _validate_injection_affix(injection_suffix, field_name="injection_suffix")
    safe_union_cols = _validate_union_columns(union_columns)
    validated_timeout = validate_timeout_seconds(
        timeout_seconds, min_s=MIN_TIMEOUT_SECONDS, max_s=MAX_TIMEOUT_SECONDS
    )

    safe_headers = validate_header_map(headers)
    safe_cookies = validate_cookie_map(cookies)
    if any(ch in sample_value for ch in "\r\n\x00"):
        raise ToolError("E_INVALID_ARGUMENT", "sample_value contains forbidden characters")

    if boundary_level is not None and (
        isinstance(boundary_level, bool)
        or not isinstance(boundary_level, int)
        or boundary_level not in {1, 2, 3}
    ):
        raise ToolError("E_INVALID_ARGUMENT", "boundary_level must be 1, 2, or 3")

    effective_body = body
    if normalized_method in {"POST", "PUT", "PATCH"} and normalized_location == "FORM":
        csrf_tok = _extract_csrf_cookie_value(safe_headers, safe_cookies)
        if csrf_tok and header_get_ci(safe_headers, "X-CSRFToken") is None:
            header_set_ci(safe_headers, "X-CSRFToken", csrf_tok)
        if not raw_request and (runner is None or probe_fn is not None):
            preflight_body = await _preflight_form_context(
                target,
                safe_param,
                safe_headers,
                safe_cookies,
                probe_fn=probe_fn or _default_form_preflight_probe,
            )
            if preflight_body and not effective_body:
                effective_body = preflight_body
            elif preflight_body and effective_body:
                existing_pairs = parse_qsl(effective_body, keep_blank_values=True)
                existing_keys = {k for k, _ in existing_pairs}
                extra_pairs = [
                    (k, v)
                    for k, v in parse_qsl(preflight_body, keep_blank_values=True)
                    if k not in existing_keys
                ]
                if extra_pairs:
                    effective_body = urlencode([*existing_pairs, *extra_pairs])

    exe = _resolve_executable(executable)
    raw_http, level, p_flag = _build_request_and_profile(
        target=target,
        method=normalized_method,
        parameter_name=safe_param,
        parameter_location=normalized_location,
        headers=safe_headers,
        cookies=safe_cookies,
        body=effective_body,
        sample_value=sample_value,
        raw_request=raw_request,
    )
    if boundary_level is not None:
        level = max(level, boundary_level)

    per_req_timeout = compute_per_request_timeout(
        validated_timeout,
        default=DEFAULT_PER_REQUEST_TIMEOUT,
        min_s=5 if "T" in technique_codes else MIN_PER_REQUEST_TIMEOUT,
        max_s=MAX_PER_REQUEST_TIMEOUT,
    )

    with tempfile.TemporaryDirectory(prefix="websec-sqlmap-") as tmp_dir:
        tmp_path = Path(tmp_dir)
        req_file = write_ephemeral_file(tmp_path, "request.http", raw_http)
        out_dir = tmp_path / "out"
        out_dir.mkdir(parents=True, exist_ok=True)

        argv = [
            exe,
            "-r",
            str(req_file),
            "--batch",
            "--ignore-proxy",
            "--answers=follow=N",
            _RISK_FLAG_MAP[normalized_risk],
            f"--level={level}",
            f"--technique={technique_codes}",
            f"--timeout={per_req_timeout}",
            "--retries=1",
            "--threads=1",
            "--flush-session",
            f"--output-dir={out_dir}",
        ]
        if "T" in technique_codes:
            argv.append("--time-sec=2")
        if urlsplit(target).scheme == "https":
            argv.append("--force-ssl")
        if p_flag is not None:
            argv.extend(["-p", p_flag])
        if safe_dbms is not None:
            argv.append(f"--dbms={safe_dbms}")
        if safe_prefix is not None:
            argv.append(f"--prefix={safe_prefix}")
        if safe_suffix is not None:
            argv.append(f"--suffix={safe_suffix}")
        if safe_union_cols is not None:
            argv.append(f"--union-cols={safe_union_cols}")

        _assert_safe_argv(argv, risk_profile=normalized_risk)

        try:
            returncode, stdout_bytes, stderr_bytes = await (runner or _default_runner)(
                argv, float(timeout_seconds)
            )
        except ToolError:
            raise
        except TimeoutError as exc:
            raise ToolError("E_TIMEOUT", "SQLMap execution timed out") from exc
        except OSError as exc:
            raise ToolError("E_TOOL_UNAVAILABLE", "SQLMap executable could not be started") from exc
        except Exception as exc:
            raise ToolError("E_TOOL_FAILED", "SQLMap execution failed") from exc

        if len(stdout_bytes) > MAX_OUTPUT_BYTES or len(stderr_bytes) > MAX_OUTPUT_BYTES:
            raise ToolError("E_TOOL_FAILED", "SQLMap output exceeded the size limit")

        stdout_text = stdout_bytes.decode("utf-8", errors="replace")
        stderr_text = stderr_bytes.decode("utf-8", errors="replace")
        session_log_text = _read_session_logs(out_dir)

        if returncode != 0 and not stdout_text.strip() and not session_log_text.strip():
            raise ToolError("E_TOOL_FAILED", f"SQLMap exited with code {returncode}")

        parsed = parse_sqlmap_output(
            stdout_text=stdout_text,
            stderr_text=stderr_text,
            session_log_text=session_log_text,
            target=target,
            method=normalized_method,
            parameter_name=safe_param,
            parameter_location=normalized_location,
            requested_techniques=requested_techniques,
            level_used=level,
        )
        if returncode != 0 and not parsed.findings:
            parsed.warnings.append(f"SQLMap exited cleanly/partially with code {returncode}")

    summary = (
        f"SQLMap confirmed {len(parsed.findings)} SQLi finding(s) on parameter "
        f"'{safe_param}' ({normalized_location})"
        if parsed.findings
        else f"SQLMap completed without confirmed SQLi on parameter "
        f"'{safe_param}' ({normalized_location})"
    )
    return envelope(summary, parsed.model_dump(mode="json"), len(parsed.findings) >= MAX_FINDINGS)
