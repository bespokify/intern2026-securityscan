"""Constrained, non-destructive SQLMap detection tool for Layer 6.

Strictly enforces LOW risk profile (--risk=1, --batch) and blocks all data
exfiltration, enumeration, OS shell, file R/W, and WAF tamper flags.
"""

from __future__ import annotations

import json
import re
import tempfile
from collections.abc import Awaitable, Callable, Sequence
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit

import httpx
from pydantic import BaseModel, ConfigDict, Field

from .._urls import same_origin
from ..errors import ToolError, envelope
from ..probes import _validate_target
from ._common import (
    MAX_OUTPUT_BYTES,
    Runner,
    build_redacted_manifest,
    compute_per_request_timeout,
    format_cookie_header,
    header_get_ci,
    header_set_ci,
    redact_sensitive_text,
    redact_url_secrets,
    resolve_executable,
    run_subprocess,
    set_form_param,
    set_query_param,
    split_raw_request,
    validate_cookie_header,
    validate_cookie_map,
    validate_header_map,
    validate_parameter_name,
    validate_timeout_seconds,
    write_ephemeral_file,
)

DEFAULT_SQLMAP_PATH = "sqlmap"
DEFAULT_TIMEOUT_SECONDS = 120.0
MIN_TIMEOUT_SECONDS = 5.0
MAX_TIMEOUT_SECONDS = 300.0
DEFAULT_PER_REQUEST_TIMEOUT = 10
MIN_PER_REQUEST_TIMEOUT = 2
MAX_PER_REQUEST_TIMEOUT = 30
MAX_FINDINGS = 20
MAX_INJECTION_HINT_LENGTH = 64
MIN_UNION_COLUMNS = 1
MAX_UNION_COLUMNS = 20
_MAX_PREFLIGHT_BYTES = 256_000
_CLI_FLAG_LIKE_RE = re.compile(r"^\s*-+[A-Za-z]")

ALLOWED_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE"})
ALLOWED_LOCATIONS = frozenset({"QUERY", "FORM", "JSON_BODY", "COOKIE", "HEADER"})
TECHNIQUE_NAME_TO_CODE = {
    "ERROR": "E",
    "BOOLEAN": "B",
    "UNION": "U",
    "TIME": "T",
}
CODE_TO_TECHNIQUE_NAME = {value: key for key, value in TECHNIQUE_NAME_TO_CODE.items()}
ALLOWED_TECHNIQUE_CODES = frozenset(TECHNIQUE_NAME_TO_CODE.values())
BUILTIN_LEVEL3_HEADERS = frozenset({"user-agent", "referer"})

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
_DBMS_HINT_RE = re.compile(r"^[A-Za-z0-9 _.-]{1,40}$")
_PARAMETER_HEADER_RE = re.compile(r"^Parameter:\s*(.+?)\s*(?:\(([^)]+)\))?\s*$")
_DBMS_LINE_RE = re.compile(r"(?im)^back-end DBMS:\s*(.+)$")


class SQLMapFinding(BaseModel):
    """Structured SQLMap detection record for one confirmed SQLi vector."""

    model_config = ConfigDict(extra="forbid")

    parameter_name: str
    location_label: str | None = None
    technique: str
    sqlmap_type: str
    title: str
    redacted_payload_summary: str | None = None
    dbms_identified: str | None = None


class SQLMapExecutionData(BaseModel):
    """Machine-readable result returned by Layer 6 ``detect_sqli``."""

    model_config = ConfigDict(extra="forbid")

    tool: str = "sqlmap"
    target: str
    method: str
    parameter_name: str
    parameter_location: str
    requested_techniques: list[str]
    findings: list[SQLMapFinding] = Field(default_factory=list)
    dbms_identified: str | None = None
    heuristic_signal_detected: bool = False
    server_error_detected: bool = False
    level_used: int = 1
    target_stable: bool = True
    auth_failure_detected: bool = False
    rate_limited: bool = False
    waf_or_filter_detected: bool = False
    warnings: list[str] = Field(default_factory=list)
    artifact_manifests: list[dict[str, Any]] = Field(default_factory=list)


def _resolve_executable(executable: str | None) -> str:
    return resolve_executable(
        executable,
        env_var="WEBSEC_SQLMAP_PATH",
        default=DEFAULT_SQLMAP_PATH,
        label="SQLMap",
    )


def _validate_parameter_name(parameter_name: str) -> str:
    return validate_parameter_name(parameter_name)


def _normalize_techniques(techniques: Sequence[str] | None) -> tuple[list[str], str]:
    items = list(techniques) if techniques is not None else ["ERROR", "BOOLEAN", "UNION"]
    if not items:
        raise ToolError("E_INVALID_ARGUMENT", "techniques must contain at least one technique")
    normalized_names: list[str] = []
    codes: list[str] = []
    for item in items:
        if not isinstance(item, str):
            raise ToolError("E_INVALID_ARGUMENT", "technique entries must be strings")
        token = item.strip().upper()
        if token in {"S", "STACKED", "Q", "INLINE"}:
            raise ToolError("E_INVALID_ARGUMENT", f"technique {token!r} is forbidden in v0.1")
        code = TECHNIQUE_NAME_TO_CODE.get(token)
        if code is None and token in ALLOWED_TECHNIQUE_CODES:
            code = token
            token = CODE_TO_TECHNIQUE_NAME[code]
        if code is None:
            raise ToolError("E_INVALID_ARGUMENT", f"unsupported SQLi technique {item!r}")
        if code not in codes:
            codes.append(code)
            normalized_names.append(token)
    return normalized_names, "".join(codes)


def _validate_dbms_hint(dbms_hint: str | None) -> str | None:
    if dbms_hint is None or dbms_hint == "":
        return None
    cleaned = dbms_hint.strip()
    if (
        not cleaned
        or cleaned.startswith("-")
        or not _DBMS_HINT_RE.fullmatch(cleaned)
    ):
        raise ToolError("E_INVALID_ARGUMENT", "dbms_hint is invalid")
    return cleaned


def _validate_injection_affix(value: str | None, *, field_name: str) -> str | None:
    if value is None or value == "":
        return None
    if not isinstance(value, str):
        raise ToolError("E_INVALID_ARGUMENT", f"{field_name} must be a string")
    if len(value) > MAX_INJECTION_HINT_LENGTH:
        raise ToolError(
            "E_INVALID_ARGUMENT",
            f"{field_name} must be at most {MAX_INJECTION_HINT_LENGTH} characters",
        )
    if any(ord(ch) < 32 or ch == "\x7f" for ch in value):
        raise ToolError(
            "E_INVALID_ARGUMENT", f"{field_name} contains forbidden control characters"
        )
    if _CLI_FLAG_LIKE_RE.match(value):
        raise ToolError(
            "E_INVALID_ARGUMENT",
            f"{field_name} must not look like a CLI flag",
        )
    return value


def _validate_union_columns(union_columns: int | None) -> int | None:
    if union_columns is None:
        return None
    if (
        isinstance(union_columns, bool)
        or not isinstance(union_columns, int)
        or not (MIN_UNION_COLUMNS <= union_columns <= MAX_UNION_COLUMNS)
    ):
        raise ToolError(
            "E_INVALID_ARGUMENT",
            f"union_columns must be an integer between {MIN_UNION_COLUMNS} and {MAX_UNION_COLUMNS}",
        )
    return union_columns


_validate_header_map = validate_header_map
_validate_cookie_map = validate_cookie_map
_header_get_ci = header_get_ci
_header_set_ci = header_set_ci


def _inject_json_marker(
    payload: Any, path_parts: list[str], fallback_value: str
) -> tuple[Any, bool]:
    if not path_parts:
        return payload, False
    key = path_parts[0]
    if isinstance(payload, dict):
        updated = dict(payload)
        if len(path_parts) == 1:
            current = updated.get(key, fallback_value)
            marker_base = "" if current is None else str(current)
            if "*" not in marker_base:
                updated[key] = f"{marker_base}*" if marker_base else "*"
            return updated, True
        if key in updated and isinstance(updated[key], dict):
            child, ok = _inject_json_marker(updated[key], path_parts[1:], fallback_value)
            if ok:
                updated[key] = child
                return updated, True
        return updated, False
    return payload, False


def _ensure_json_body(
    body: str | None,
    parameter_name: str,
    sample_value: str,
) -> tuple[str, bool]:
    """Ensure JSON body includes the target parameter and mark nested paths with `*`."""

    parsed: Any
    if body and body.strip():
        try:
            parsed = json.loads(body)
        except json.JSONDecodeError as exc:
            raise ToolError(
                "E_INVALID_ARGUMENT", "JSON_BODY requires valid JSON body content"
            ) from exc
        if not isinstance(parsed, dict):
            raise ToolError("E_INVALID_ARGUMENT", "JSON_BODY root value must be a JSON object")
    else:
        parsed = {}

    uses_marker = "." in parameter_name
    if uses_marker:
        parts = [part for part in parameter_name.split(".") if part]
        if not parts:
            raise ToolError("E_INVALID_ARGUMENT", "nested JSON parameter_name is invalid")
        cursor: dict[str, Any] = parsed
        for part in parts[:-1]:
            if part not in cursor or not isinstance(cursor[part], dict):
                cursor[part] = {}
            cursor = cursor[part]
        parsed, marked = _inject_json_marker(parsed, parts, sample_value)
        return json.dumps(parsed, separators=(",", ":")), marked

    if parameter_name not in parsed:
        parsed[parameter_name] = sample_value
    return json.dumps(parsed, separators=(",", ":")), False


def _ensure_query_param(url: str, parameter_name: str, sample_value: str) -> str:
    return set_query_param(url, parameter_name, sample_value, overwrite=False)


def _ensure_form_body(body: str | None, parameter_name: str, sample_value: str) -> str:
    return set_form_param(body, parameter_name, sample_value, overwrite=False)


_format_cookie_header = format_cookie_header
_split_raw_request = split_raw_request


def _assert_matching_host(host_value: str, expected_netloc: str) -> None:
    if host_value.strip().casefold() != expected_netloc.casefold():
        raise ToolError("E_INVALID_ARGUMENT", "Host header does not match target origin")


def _assert_origin_form_target(raw_target: str) -> None:
    if (
        not raw_target.startswith("/")
        or raw_target.startswith("//")
        or "://" in raw_target
        or any(ord(ch) <= 32 or ord(ch) == 127 for ch in raw_target)
    ):
        raise ToolError("E_INVALID_ARGUMENT", "raw_request target must be origin-form")


def _reject_unexpected_markers(
    *,
    req_path: str,
    req_body: str,
    headers: dict[str, str],
    cookies: dict[str, str],
    sample_value: str,
) -> None:
    if "*" in req_path or "*" in req_body or "*" in sample_value:
        raise ToolError(
            "E_INVALID_ARGUMENT",
            "unexpected '*' injection marker outside target parameter slot",
        )
    for name, value in headers.items():
        if "*" in name or "*" in value:
            raise ToolError(
                "E_INVALID_ARGUMENT",
                "unexpected '*' injection marker in HTTP headers",
            )
    for name, value in cookies.items():
        if "*" in name or "*" in value:
            raise ToolError(
                "E_INVALID_ARGUMENT",
                "unexpected '*' injection marker in cookies",
            )


def _build_request_and_profile(
    *,
    target: str,
    method: str,
    parameter_name: str,
    parameter_location: str,
    headers: dict[str, str],
    cookies: dict[str, str],
    body: str | None,
    sample_value: str,
    raw_request: str | None,
) -> tuple[str, int, str | None]:
    """Build RFC 7230 HTTP request text, safe SQLMap --level, and optional `-p` parameter."""

    split = urlsplit(target)
    merged_headers = validate_header_map(headers)
    merged_cookies = validate_cookie_map(cookies)
    req_path = f"{split.path or '/'}{f'?{split.query}' if split.query else ''}"
    req_body = body or ""

    caller_host = _header_get_ci(merged_headers, "Host")
    if caller_host is not None:
        _assert_matching_host(caller_host, split.netloc)

    if raw_request:
        _raw_method, raw_target, raw_headers, raw_body = _split_raw_request(raw_request)
        if raw_target:
            _assert_origin_form_target(raw_target)
        validated_raw_headers = validate_header_map(raw_headers)
        raw_host = _header_get_ci(validated_raw_headers, "Host")
        if raw_host is not None:
            _assert_matching_host(raw_host, split.netloc)
        raw_cookie = _header_get_ci(validated_raw_headers, "Cookie")
        if raw_cookie is not None:
            validate_cookie_header(raw_cookie)
        if not req_body and raw_body:
            req_body = raw_body
        if raw_target and split.query == "" and "?" in raw_target:
            req_path = raw_target
        for h_name, h_val in validated_raw_headers.items():
            if _header_get_ci(merged_headers, h_name) is None:
                merged_headers[h_name] = h_val

    merged_cookie_hdr = _header_get_ci(merged_headers, "Cookie")
    if merged_cookie_hdr is not None:
        validate_cookie_header(merged_cookie_hdr)

    _reject_unexpected_markers(
        req_path=req_path,
        req_body=req_body,
        headers=merged_headers,
        cookies=merged_cookies,
        sample_value=sample_value,
    )

    if _header_get_ci(merged_headers, "Host") is None:
        _header_set_ci(merged_headers, "Host", split.netloc)

    level = 1
    p_flag: str | None = parameter_name

    if parameter_location == "QUERY":
        updated_url = _ensure_query_param(target, parameter_name, sample_value)
        u_split = urlsplit(updated_url)
        req_path = f"{u_split.path or '/'}{f'?{u_split.query}' if u_split.query else ''}"
    elif parameter_location == "FORM":
        req_body = _ensure_form_body(req_body, parameter_name, sample_value)
        if _header_get_ci(merged_headers, "Content-Type") is None:
            _header_set_ci(merged_headers, "Content-Type", "application/x-www-form-urlencoded")
    elif parameter_location == "JSON_BODY":
        req_body, used_marker = _ensure_json_body(req_body, parameter_name, sample_value)
        if _header_get_ci(merged_headers, "Content-Type") is None:
            _header_set_ci(merged_headers, "Content-Type", "application/json")
        if used_marker:
            p_flag = None
    elif parameter_location == "COOKIE":
        merged_cookies.setdefault(parameter_name, sample_value)
        level = 2
    elif parameter_location == "HEADER":
        existing_value = _header_get_ci(merged_headers, parameter_name) or sample_value
        if parameter_name.casefold() in BUILTIN_LEVEL3_HEADERS:
            _header_set_ci(merged_headers, parameter_name, existing_value)
            level = 3
        else:
            marked = existing_value if "*" in existing_value else f"{existing_value}*"
            _header_set_ci(merged_headers, parameter_name, marked)
            level = 1
            p_flag = None

    if merged_cookies:
        existing_cookie_hdr = _header_get_ci(merged_headers, "Cookie")
        _header_set_ci(
            merged_headers,
            "Cookie",
            _format_cookie_header(existing_cookie_hdr, merged_cookies),
        )

    if req_body:
        _header_set_ci(merged_headers, "Content-Length", str(len(req_body.encode("utf-8"))))

    lines = [f"{method} {req_path} HTTP/1.1"]
    for h_name, h_val in merged_headers.items():
        lines.append(f"{h_name}: {h_val}")
    raw_http = "\r\n".join(lines) + "\r\n\r\n" + req_body
    return raw_http, level, p_flag


_RISK_FLAG_MAP = {
    "LOW": "--risk=1",
    "MEDIUM": "--risk=2",
}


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


def _classify_sqlmap_type(sqlmap_type: str) -> str | None:
    lowered = sqlmap_type.casefold()
    if "error" in lowered:
        return "ERROR"
    if "boolean" in lowered:
        return "BOOLEAN"
    if "union" in lowered:
        return "UNION"
    if "time-based" in lowered or "time" in lowered:
        return "TIME"
    return None


def _parse_finding_blocks(combined_text: str, default_param: str) -> list[SQLMapFinding]:
    findings: list[SQLMapFinding] = []
    seen_keys: set[tuple[str, str, str]] = set()
    dbms_match = _DBMS_LINE_RE.search(combined_text)
    detected_dbms = dbms_match.group(1).strip() if dbms_match else None

    current_param = default_param
    current_loc: str | None = None
    block: dict[str, str] = {}

    def _flush_block() -> None:
        if not block or "Type" not in block or "Title" not in block:
            return
        technique = _classify_sqlmap_type(block["Type"])
        if technique is None:
            return
        key = (current_param, technique, block["Title"])
        if key in seen_keys:
            return
        seen_keys.add(key)
        raw_payload = block.get("Payload")
        findings.append(
            SQLMapFinding(
                parameter_name=current_param,
                location_label=current_loc,
                technique=technique,
                sqlmap_type=block["Type"],
                title=block["Title"],
                redacted_payload_summary=(
                    redact_sensitive_text(raw_payload)[:512] if raw_payload else None
                ),
                dbms_identified=detected_dbms,
            )
        )

    for raw_line in combined_text.splitlines():
        stripped = raw_line.strip()
        if not stripped:
            _flush_block()
            block = {}
            continue
        param_match = _PARAMETER_HEADER_RE.match(stripped)
        if param_match:
            _flush_block()
            block = {}
            current_param = param_match.group(1).strip().strip("'\"")
            current_loc = param_match.group(2).strip() if param_match.group(2) else None
            continue
        if stripped.startswith(("Type:", "Title:", "Payload:")):
            field_name, _, field_value = stripped.partition(":")
            if field_name == "Type" and "Type" in block:
                _flush_block()
                block = {}
            block[field_name] = field_value.strip()

    _flush_block()
    return findings[:MAX_FINDINGS]


def parse_sqlmap_output(
    *,
    stdout_text: str,
    stderr_text: str,
    session_log_text: str,
    target: str,
    method: str,
    parameter_name: str,
    parameter_location: str,
    requested_techniques: list[str],
    level_used: int = 1,
) -> SQLMapExecutionData:
    """Parse SQLMap stdout, stderr, and session logs into structured, redacted output."""

    safe_target = redact_url_secrets(target)
    combined = "\n".join(part for part in (stdout_text, session_log_text) if part)
    lowered_all = "\n".join(part for part in (combined, stderr_text) if part).casefold()

    findings = _parse_finding_blocks(combined, parameter_name)
    dbms_match = _DBMS_LINE_RE.search(combined)
    dbms_identified = dbms_match.group(1).strip() if dbms_match else None

    heuristic = bool(
        re.search(r"heuristic \(basic\) test shows that .* might be injectable", lowered_all)
        or "sql error" in lowered_all
    )
    unstable_warning_matched = (
        "target url content is not stable" in lowered_all
        or "target url is not stable" in lowered_all
        or "responses are not consistent" in lowered_all
    )
    # Concrete non-TIME SQLMap proofs with an explicit Payload remain usable even
    # when dynamic CSRF tokens emit an earlier instability warning (always logged below).
    has_payloaded_non_time_finding = any(
        f.technique != "TIME" and bool((f.redacted_payload_summary or "").strip())
        for f in findings
    )
    target_stable = has_payloaded_non_time_finding or not unstable_warning_matched
    waf_detected = bool(
        "waf/ips identified" in lowered_all
        or "heuristics detected web application firewall" in lowered_all
        or re.search(
            r"(?<!checking if the )(?:target is|appears to be) protected by some kind of waf/ips",
            lowered_all,
        )
    )
    rate_limited = bool(
        "http error codes detected during run:\n429" in lowered_all
        or re.search(
            r"\b429\s*\(too many requests\)|\bhttp\s+error\s+429\b|\brate[\s_-]*limit",
            lowered_all,
        )
    )
    auth_failure = bool(
        re.search(
            r"\b401\s*\(unauthorized\)|\bhttp\s+error\s+401\b|"
            r"session expired|authentication required",
            lowered_all,
        )
    )
    server_error = bool(
        "http error codes detected during run:\n500" in lowered_all
        or re.search(
            r"\b500\s*\(internal server error\)|\bhttp\s+error\s+500\b",
            lowered_all,
        )
    )

    warnings: list[str] = []
    if unstable_warning_matched or not target_stable:
        warnings.append("SQLMap reported unstable target responses")
    if waf_detected:
        warnings.append("SQLMap detected WAF/IPS filtering signals")
    if rate_limited:
        warnings.append("SQLMap observed HTTP 429 / rate-limiting signals")
    if auth_failure:
        warnings.append("SQLMap observed HTTP 401 / authentication failure signals")
    if server_error:
        warnings.append("SQLMap observed HTTP 500 server error signals")

    manifest = build_redacted_manifest(
        prefix="sqlmap-output",
        raw_text="\n".join(
            section
            for section in (
                f"[STDOUT]\n{stdout_text}" if stdout_text else "",
                f"[SESSION_LOG]\n{session_log_text}" if session_log_text else "",
                f"[STDERR]\n{stderr_text}" if stderr_text else "",
            )
            if section
        ),
        metadata={
            "tool": "sqlmap",
            "target": safe_target,
            "method": method,
            "parameter_name": parameter_name,
            "parameter_location": parameter_location,
        },
    )

    return SQLMapExecutionData(
        target=safe_target,
        method=method,
        parameter_name=parameter_name,
        parameter_location=parameter_location,
        requested_techniques=requested_techniques,
        findings=findings,
        dbms_identified=dbms_identified,
        heuristic_signal_detected=heuristic,
        server_error_detected=server_error,
        level_used=level_used,
        target_stable=target_stable,
        auth_failure_detected=auth_failure,
        rate_limited=rate_limited,
        waf_or_filter_detected=waf_detected,
        warnings=warnings,
        artifact_manifests=[manifest],
    )


async def _default_runner(argv: list[str], timeout: float) -> tuple[int, bytes, bytes]:
    return await run_subprocess(argv, timeout, tool_label="SQLMap", use_pty_stdin=True)


def _read_session_logs(output_dir: Path) -> str:
    chunks: list[str] = []
    total = 0
    for log_path in sorted(output_dir.rglob("log")):
        if not log_path.is_file():
            continue
        text = log_path.read_text(encoding="utf-8", errors="replace")
        remaining = MAX_OUTPUT_BYTES - total
        if remaining <= 0:
            break
        chunks.append(text[:remaining])
        total += len(chunks[-1])
    return "\n".join(chunks)


ProbeCallable = Callable[..., Awaitable[dict[str, Any]]]


class _FormPreflightParser(HTMLParser):
    """Extract same-origin HTML forms (hidden + visible inputs) for POST CSRF seeding."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[dict[str, Any]] = []
        self._cur: dict[str, Any] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        amap = {k.lower(): (v or "") for k, v in attrs}
        if tag_l == "form":
            self._cur = {
                "method": (amap.get("method") or "GET").strip().upper(),
                "action": amap.get("action", "").strip(),
                "hidden": {},
                "inputs": [],
            }
        elif tag_l in {"input", "textarea", "select"} and self._cur is not None:
            name = amap.get("name", "").strip()
            if not name:
                return
            itype = amap.get("type", "text").strip().lower()
            if itype in {"submit", "button", "reset", "image"}:
                return
            if itype == "hidden":
                self._cur["hidden"][name] = amap.get("value", "")
            elif name not in self._cur["inputs"]:
                self._cur["inputs"].append(name)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form" and self._cur is not None:
            self.forms.append(self._cur)
            self._cur = None


def _extract_csrf_cookie_value(headers: dict[str, str], cookies: dict[str, str]) -> str | None:
    if cookies.get("csrftoken"):
        return cookies["csrftoken"]
    cookie_hdr = _header_get_ci(headers, "Cookie") or ""
    for part in cookie_hdr.split(";"):
        name, sep, val = part.strip().partition("=")
        if sep and name.strip() == "csrftoken" and val.strip():
            return val.strip()
    return None


async def _default_form_preflight_probe(
    url: str,
    *,
    method: str = "GET",
    timeout_seconds: float = 10.0,
    headers: dict[str, str] | None = None,
    body: str | None = None,
) -> dict[str, Any]:
    """Bounded, no-redirect GET probe streaming up to 256KB HTML for CSRF/form discovery."""
    _ = (method, body)
    async with (
        httpx.AsyncClient(follow_redirects=False, timeout=timeout_seconds) as client,
        client.stream("GET", url, headers=headers or {}) as resp,
    ):
        chunks: list[bytes] = []
        total = 0
        async for chunk in resp.aiter_bytes():
            remaining = _MAX_PREFLIGHT_BYTES - total
            if remaining <= 0:
                break
            piece = chunk[:remaining]
            chunks.append(piece)
            total += len(piece)
            if total >= _MAX_PREFLIGHT_BYTES:
                break
        encoding = resp.encoding or "utf-8"
        text = b"".join(chunks).decode(encoding, errors="replace")
        return {
            "data": {
                "url": url,
                "final_url": str(resp.url),
                "status": resp.status_code,
                "response_body_text": text,
            }
        }


async def _preflight_form_context(
    target: str,
    parameter_name: str,
    headers: dict[str, str],
    cookies: dict[str, str],
    *,
    probe_fn: ProbeCallable,
) -> str | None:
    """Perform 1 bounded same-origin GET to seed hidden CSRF & sibling POST form fields."""
    req_headers = dict(headers)
    if cookies:
        existing_cookie = _header_get_ci(req_headers, "Cookie")
        _header_set_ci(req_headers, "Cookie", _format_cookie_header(existing_cookie, cookies))
    try:
        res = await probe_fn(target, method="GET", headers=req_headers or None)
    except Exception:
        return None
    data = res.get("data") or {}
    status_code = int(data.get("status") or 0)
    if status_code >= 400 or status_code in {301, 302, 303, 307, 308}:
        return None
    final_url = str(data.get("final_url") or data.get("url") or target)
    if not same_origin(target, final_url):
        return None
    body_text = str(data.get("response_body_text") or "")
    if not body_text:
        return None

    parser = _FormPreflightParser()
    parser.feed(body_text[:256_000])
    parser.close()

    matching_forms: list[dict[str, Any]] = []
    for form in parser.forms:
        action = form["action"]
        resolved_action = urljoin(final_url, action) if action else final_url
        if not same_origin(target, resolved_action):
            continue
        if parameter_name in form["inputs"] or parameter_name in form["hidden"]:
            matching_forms.append(form)
    if not matching_forms:
        return None
    selected = next(
        (f for f in matching_forms if f.get("method") in {"POST", "PUT", "PATCH"}),
        matching_forms[0],
    )

    pairs: list[tuple[str, str]] = []
    for k, v in selected["hidden"].items():
        if k != parameter_name:
            pairs.append((k, v))
    for k in selected["inputs"]:
        if k != parameter_name:
            pairs.append((k, "wsc1"))
    return urlencode(pairs) if pairs else None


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

    safe_headers = _validate_header_map(headers)
    safe_cookies = _validate_cookie_map(cookies)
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
        if csrf_tok and _header_get_ci(safe_headers, "X-CSRFToken") is None:
            _header_set_ci(safe_headers, "X-CSRFToken", csrf_tok)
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
