"""Constrained, non-destructive Dalfox XSS detection tool for Layer 6.

Strictly enforces LOW risk profile, disables external/blind OOB callbacks and
parameter mining, isolates credentials in ephemeral 0o600 config files, and
redacts sensitive data from all persisted artifacts.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
from collections.abc import Awaitable, Callable, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

from pydantic import BaseModel, ConfigDict, Field

from .. import probes
from ..errors import ToolError, envelope
from ..probes import _validate_target
from ._common import (
    ALLOWED_XSS_METHODS,
    MAX_OUTPUT_BYTES,
    Runner,
    assert_no_forbidden_flags,
    build_redacted_manifest,
    compute_per_request_timeout,
    detect_runtime_signals,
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
    validate_cookie_map,
    validate_header_map,
    validate_int_range,
    validate_parameter_name,
    validate_timeout_seconds,
    write_ephemeral_file,
)

DEFAULT_DALFOX_PATH = "dalfox"
DEFAULT_TIMEOUT_SECONDS = 120.0
MIN_TIMEOUT_SECONDS = 5.0
MAX_TIMEOUT_SECONDS = 300.0
DEFAULT_PER_REQUEST_TIMEOUT = 10
MIN_PER_REQUEST_TIMEOUT = 2
MAX_PER_REQUEST_TIMEOUT = 30
MAX_FINDINGS = 20
TIGHT_BUDGET_THRESHOLD = 50
MIN_PACING_DELAY_MS = 25
MAX_PACING_DELAY_MS = 250

ALLOWED_LOCATIONS = frozenset({"QUERY", "FORM", "HEADER"})
VALID_REFLECTION_CONTEXTS = frozenset(
    {"HTML_TEXT", "HTML_ATTR", "SCRIPT_STRING", "URL_ATTR", "STYLE", "UNKNOWN"}
)

FORBIDDEN_FLAGS = frozenset(
    {
        "-b",
        "--blind",
        "--mining-dict",
        "--mining-dict-word",
        "--mining-dom",
        "--remote-payloads",
        "--remote-wordlists",
        "--sxss",
        "--proxy",
        "--custom-payload",
        "--follow-redirects",
        "-h",
        "--header",
        "-c",
        "--cookie",
        "--config",
        "-o",
        "--output",
    }
)
_FORBIDDEN_FLAG_PREFIXES = (
    "-b=",
    "--blind=",
    "--blind-oob",
    "--follow-redirects=",
    "--mining-dict",
    "--mining-dom",
    "--remote-",
    "--sxss",
    "--proxy=",
    "--custom-payload=",
    "-h=",
    "--header=",
    "-c=",
    "--cookie=",
    "--config=",
    "-o=",
    "--output=",
)

_SENSITIVE_FORM_KEY_RE = re.compile(
    r"(?i)(?:password|passwd|pwd|token|secret|api[_-]?key|csrf|xsrf|"
    r"session(?:[_-]?id|id)?|authorization|cookie)"
)
_DALFOX_VERSION_RE = re.compile(r"\b(?:dalfox\s+v?|v)?(\d+)\.\d+", re.IGNORECASE)
_DALFOX_VERSION_CACHE: dict[tuple[str, int | None], int] = {}

_DANGEROUS_XSS_CHARS = ("<", ">", '"', "'", "`")
_CONTEXT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("SCRIPT_STRING", re.compile(r"injs|script|javascript", re.IGNORECASE)),
    ("URL_ATTR", re.compile(r"inurl|href|src|action|formaction", re.IGNORECASE)),
    ("STYLE", re.compile(r"instyle|style", re.IGNORECASE)),
    ("HTML_ATTR", re.compile(r"inattr|attr", re.IGNORECASE)),
    ("HTML_TEXT", re.compile(r"inhtml|html", re.IGNORECASE)),
)

ProbeCallable = Callable[..., Awaitable[dict[str, Any]]]


class DalfoxFinding(BaseModel):
    """Structured Dalfox XSS finding record for one parameter/context."""

    model_config = ConfigDict(extra="forbid")

    finding_type: str  # "V" (Verified), "R" (Reflected), "G" (Grep)
    parameter_name: str
    inject_type: str = ""
    reflection_context: str = "UNKNOWN"
    method: str = "GET"
    redacted_payload_summary: str | None = None
    unencoded_chars: list[str] = Field(default_factory=list)
    evidence_snippet: str | None = None
    cwe: str | None = None
    severity: str | None = None
    executable_poc: bool = False


class DalfoxExecutionData(BaseModel):
    """Machine-readable result returned by Layer 6 ``detect_xss``."""

    model_config = ConfigDict(extra="forbid")

    tool: str = "dalfox"
    target: str
    method: str
    parameter_name: str
    parameter_location: str
    findings: list[DalfoxFinding] = Field(default_factory=list)
    reflection_detected: bool = False
    reflection_contexts: list[str] = Field(default_factory=list)
    unencoded_chars: list[str] = Field(default_factory=list)
    csp_observed: bool | None = None
    target_stable: bool = True
    auth_failure_detected: bool = False
    rate_limited: bool = False
    waf_or_filter_detected: bool = False
    warnings: list[str] = Field(default_factory=list)
    artifact_manifests: list[dict[str, Any]] = Field(default_factory=list)


def _assert_safe_argv(
    argv: list[str],
    *,
    _internal_output_file: Path | None = None,
    _internal_config_file: Path | None = None,
) -> None:
    """Enforce hard safety guardrails on constructed Dalfox CLI arguments."""
    if "--skip-mining-all" not in argv and "--skip-mining" not in argv:
        raise ToolError(
            "E_INVALID_ARGUMENT",
            "Dalfox argv must enforce --skip-mining-all (v2) or --skip-mining (v3)",
        )
    if "--format=json" not in argv and "--format" not in argv:
        raise ToolError("E_INVALID_ARGUMENT", "Dalfox argv must enforce JSON output format")
    checked_argv: list[str] = []
    used_out = False
    used_cfg = False
    idx = 0
    while idx < len(argv):
        arg = argv[idx]
        if (
            _internal_output_file is not None
            and not used_out
            and arg == "-o"
            and idx + 1 < len(argv)
            and argv[idx + 1] == str(_internal_output_file)
        ):
            used_out = True
            idx += 2
            continue
        if (
            _internal_config_file is not None
            and not used_cfg
            and arg == "--config"
            and idx + 1 < len(argv)
            and argv[idx + 1] == str(_internal_config_file)
        ):
            used_cfg = True
            idx += 2
            continue
        checked_argv.append(arg)
        idx += 1
    assert_no_forbidden_flags(
        checked_argv,
        forbidden_flags=FORBIDDEN_FLAGS,
        forbidden_prefixes=_FORBIDDEN_FLAG_PREFIXES,
        tool_label="Dalfox",
    )


async def _detect_dalfox_major_version(exe: str) -> int:
    """Detect Dalfox major version, cached by resolved binary path and mtime_ns."""
    resolved_bin = shutil.which(exe) or exe
    try:
        mtime_ns: int | None = os.stat(resolved_bin).st_mtime_ns
    except OSError:
        mtime_ns = None
    cache_key = (resolved_bin, mtime_ns)
    cached = _DALFOX_VERSION_CACHE.get(cache_key)
    if cached is not None:
        return cached
    try:
        rc, out_b, err_b = await run_subprocess([exe, "--version"], 3.0, tool_label="Dalfox")
    except ToolError:
        return 2
    combined = (out_b + b"\n" + err_b).decode("utf-8", errors="replace")
    match = _DALFOX_VERSION_RE.search(combined)
    major = int(match.group(1)) if (rc == 0 and match) else 2
    if mtime_ns is not None:
        _DALFOX_VERSION_CACHE[cache_key] = major
    return major


def _classify_reflection_context(inject_type: str, evidence: str, payload: str) -> str:
    if inject_type:
        for ctx, pattern in _CONTEXT_PATTERNS:
            if pattern.search(inject_type):
                return ctx
    combined = f"{evidence} {payload}"
    for ctx, pattern in _CONTEXT_PATTERNS:
        if pattern.search(combined):
            return ctx
    if any(ch in payload for ch in ("<", ">")):
        return "HTML_TEXT"
    return "UNKNOWN"


def _extract_unencoded_chars(
    payload: str,
    evidence: str,
    *,
    allowed_chars: Sequence[str] | None = None,
) -> list[str]:
    allowed_set = {str(ch) for ch in (allowed_chars or ())}
    evidence_has_chars = any(ch in evidence for ch in _DANGEROUS_XSS_CHARS)
    return [
        ch
        for ch in _DANGEROUS_XSS_CHARS
        if ch in allowed_set or ch in evidence or (not evidence_has_chars and ch in payload)
    ]


def _classify_html_context(body: str, marker: str) -> str:
    idx = body.find(marker)
    if idx < 0:
        return "UNKNOWN"
    prefix = body[max(0, idx - 256) : idx]
    lowered_prefix = prefix.casefold()
    last_script_open = lowered_prefix.rfind("<script")
    last_script_close = lowered_prefix.rfind("</script")
    if last_script_open > last_script_close:
        return "SCRIPT_STRING"
    last_style_open = lowered_prefix.rfind("<style")
    last_style_close = lowered_prefix.rfind("</style")
    if last_style_open > last_style_close:
        return "STYLE"
    last_lt = prefix.rfind("<")
    last_gt = prefix.rfind(">")
    if last_lt > last_gt:
        attr_fragment = prefix[last_lt:].casefold()
        if re.search(r"\b(?:href|src|action|formaction)\s*=", attr_fragment):
            return "URL_ATTR"
        return "HTML_ATTR"
    return "HTML_TEXT"


def _parse_json_records(raw_text: str) -> list[dict[str, Any]]:
    stripped = raw_text.strip()
    if not stripped:
        return []
    try:
        parsed = json.loads(stripped)
        if isinstance(parsed, list):
            return [item for item in parsed if isinstance(item, dict)]
        if isinstance(parsed, dict):
            for key in ("results", "findings", "pocs"):
                if key in parsed and isinstance(parsed[key], list):
                    return [item for item in parsed[key] if isinstance(item, dict)]
            targets = parsed.get("targets")
            if isinstance(targets, list):
                collected: list[dict[str, Any]] = []
                for tgt in targets:
                    if not isinstance(tgt, dict):
                        continue
                    for key in ("pocs", "findings", "results"):
                        sub = tgt.get(key)
                        if isinstance(sub, list):
                            collected.extend(item for item in sub if isinstance(item, dict))
                return collected
            if "meta" in parsed and "type" not in parsed and "finding_type" not in parsed:
                return []
            return [parsed]
    except json.JSONDecodeError:
        pass

    records: list[dict[str, Any]] = []
    for line in stripped.splitlines():
        candidate = line.strip().rstrip(",")
        if not candidate or candidate in {"[", "]"}:
            continue
        try:
            obj = json.loads(candidate)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            records.append(obj)
    return records


def parse_dalfox_output(
    *,
    json_output_text: str,
    stdout_text: str,
    stderr_text: str,
    target: str,
    method: str,
    parameter_name: str,
    parameter_location: str,
    csp_observed: bool | None = None,
    probe_reflected: bool = False,
    probe_context: str | None = None,
    probe_unencoded_chars: list[str] | None = None,
    probe_log_text: str = "",
) -> DalfoxExecutionData:
    """Parse Dalfox JSON output and probe observations into structured, redacted data."""
    safe_target = redact_url_secrets(target)
    safe_probe_log = redact_sensitive_text(probe_log_text) if probe_log_text else ""
    records = _parse_json_records(json_output_text) or _parse_json_records(stdout_text)
    raw_logs = "\n".join(
        part for part in (stdout_text, stderr_text, safe_probe_log) if part
    )

    findings: list[DalfoxFinding] = []
    seen_keys: set[tuple[str, str, str, str]] = set()
    contexts: list[str] = []
    unencoded: list[str] = []

    def _add_context(ctx: str) -> None:
        if ctx in VALID_REFLECTION_CONTEXTS and ctx not in contexts:
            contexts.append(ctx)

    def _add_chars(chars: list[str]) -> None:
        for ch in chars:
            if ch in _DANGEROUS_XSS_CHARS and ch not in unencoded:
                unencoded.append(ch)

    for rec in records:
        rec_type = str(rec.get("type") or rec.get("finding_type") or "R").strip().upper()[:1]
        if rec_type not in {"V", "R", "G"}:
            rec_type = "R"
        param = (
            str(rec.get("param") or rec.get("parameter") or parameter_name).strip()
            or parameter_name
        )
        inject_type = str(rec.get("inject_type") or "").strip()
        payload = str(rec.get("payload") or "").strip()
        evidence = str(rec.get("evidence") or rec.get("message_str") or "").strip()
        ctx = _classify_reflection_context(inject_type, evidence, payload)
        filter_obj = rec.get("filter")
        allowed_chars = (
            filter_obj.get("allowed")
            if isinstance(filter_obj, dict) and isinstance(filter_obj.get("allowed"), list)
            else None
        )
        chars = _extract_unencoded_chars(payload, evidence, allowed_chars=allowed_chars)
        key = (rec_type, param, ctx, payload[:120])
        if key in seen_keys:
            continue
        seen_keys.add(key)

        _add_context(ctx)
        _add_chars(chars)
        executable = rec_type == "V" or (
            rec_type == "R" and ctx in {"HTML_TEXT", "HTML_ATTR", "SCRIPT_STRING"} and bool(chars)
        )
        findings.append(
            DalfoxFinding(
                finding_type=rec_type,
                parameter_name=param,
                inject_type=inject_type,
                reflection_context=ctx,
                method=str(rec.get("method") or method).upper(),
                redacted_payload_summary=redact_sensitive_text(payload)[:512] if payload else None,
                unencoded_chars=chars,
                evidence_snippet=redact_sensitive_text(evidence)[:512] if evidence else None,
                cwe=str(rec.get("cwe")) if rec.get("cwe") else "CWE-79",
                severity=str(rec.get("severity")) if rec.get("severity") else None,
                executable_poc=executable,
            )
        )

    if probe_reflected and probe_context:
        _add_context(probe_context)
    if probe_unencoded_chars:
        _add_chars(probe_unencoded_chars)

    reflection_detected = bool(findings) or probe_reflected
    if not contexts and reflection_detected:
        contexts.append("UNKNOWN")

    signals = detect_runtime_signals(raw_logs)
    waf_detected = signals["waf_detected"]
    rate_limited = signals["rate_limited"]
    auth_failure = signals["auth_failure"]
    target_stable = not signals["unstable"]

    warnings: list[str] = []
    if waf_detected:
        warnings.append("Dalfox observed WAF/filter blocking signals")
    if rate_limited:
        warnings.append("Dalfox observed HTTP 429 / rate-limiting signals")
    if auth_failure:
        warnings.append("Dalfox observed HTTP 401 / authentication failure signals")

    raw_sections = "\n".join(
        section
        for section in (
            f"[PROBE]\n{safe_probe_log}" if safe_probe_log else "",
            f"[JSON_OUTPUT]\n{json_output_text}" if json_output_text else "",
            f"[STDOUT]\n{stdout_text}" if stdout_text else "",
            f"[STDERR]\n{stderr_text}" if stderr_text else "",
        )
        if section
    )
    manifest = build_redacted_manifest(
        prefix="dalfox-output",
        raw_text=raw_sections or f"dalfox completed on {safe_target}",
        metadata={
            "tool": "dalfox",
            "target": safe_target,
            "method": method,
            "parameter_name": parameter_name,
            "parameter_location": parameter_location,
        },
    )

    return DalfoxExecutionData(
        target=safe_target,
        method=method,
        parameter_name=parameter_name,
        parameter_location=parameter_location,
        findings=findings[:MAX_FINDINGS],
        reflection_detected=reflection_detected,
        reflection_contexts=contexts,
        unencoded_chars=unencoded,
        csp_observed=csp_observed,
        target_stable=target_stable,
        auth_failure_detected=auth_failure,
        rate_limited=rate_limited,
        waf_or_filter_detected=waf_detected,
        warnings=warnings,
        artifact_manifests=[manifest],
    )


def _validate_form_data_for_cli(req_body: str) -> None:
    if not req_body:
        return
    if any(ch in req_body for ch in "\r\n\x00"):
        raise ToolError("E_INVALID_ARGUMENT", "FORM body contains forbidden control characters")
    if req_body.lstrip().startswith("-"):
        raise ToolError("E_INVALID_ARGUMENT", "FORM body must not look like a CLI flag")
    normalized_body = req_body.replace(";", "&")
    for key, _value in parse_qsl(normalized_body, keep_blank_values=True):
        if _SENSITIVE_FORM_KEY_RE.search(key):
            raise ToolError(
                "E_INVALID_ARGUMENT",
                "sensitive form credential fields must not be passed via Dalfox CLI --data argv",
            )


_CSRF_COOKIE_TO_HEADER: dict[str, str] = {
    "csrftoken": "X-CSRFToken",
    "xsrf-token": "X-XSRF-TOKEN",
}


def _extract_csrf_cookie_headers(
    headers: dict[str, str],
    cookies: dict[str, str],
) -> dict[str, str]:
    """Extract standard CSRF companion headers from Cookie header / cookie map."""
    found: dict[str, str] = {}
    cookie_header = header_get_ci(headers, "Cookie") or ""
    for part in cookie_header.split(";"):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        k_low = k.strip().casefold()
        h_name = _CSRF_COOKIE_TO_HEADER.get(k_low)
        val = unquote(v.strip()) if k_low == "xsrf-token" else v.strip()
        if h_name and val and not any(ch in val for ch in "\r\n\x00"):
            found[h_name] = val
    for k, v in cookies.items():
        k_low = k.strip().casefold()
        h_name = _CSRF_COOKIE_TO_HEADER.get(k_low)
        raw_val = str(v or "").strip()
        val = unquote(raw_val) if k_low == "xsrf-token" else raw_val
        if h_name and val and not any(ch in val for ch in "\r\n\x00"):
            found[h_name] = val
    return found


def _prepare_request_inputs(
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
) -> tuple[str, dict[str, str], dict[str, str], str]:
    merged_headers = {k: v for k, v in headers.items() if k.casefold() != "host"}
    merged_cookies = dict(cookies)
    req_body = body or ""
    scan_url = target

    if raw_request:
        _rm, _rt, raw_headers, raw_body = split_raw_request(raw_request)
        if not req_body and raw_body:
            req_body = raw_body
        for h_name, h_val in raw_headers.items():
            if h_name.casefold() == "host":
                continue
            if header_get_ci(merged_headers, h_name) is None:
                merged_headers[h_name] = h_val

    if parameter_location == "QUERY":
        scan_url = set_query_param(target, parameter_name, sample_value)
    elif parameter_location == "FORM":
        req_body = set_form_param(req_body, parameter_name, sample_value)
        if header_get_ci(merged_headers, "Content-Type") is None:
            header_set_ci(merged_headers, "Content-Type", "application/x-www-form-urlencoded")

    if merged_cookies:
        existing_cookie = header_get_ci(merged_headers, "Cookie")
        header_set_ci(
            merged_headers,
            "Cookie",
            format_cookie_header(existing_cookie, merged_cookies),
        )

    if method in {"POST", "PUT", "PATCH"}:
        for h_name, h_val in _extract_csrf_cookie_headers(merged_headers, merged_cookies).items():
            if header_get_ci(merged_headers, h_name) is None:
                header_set_ci(merged_headers, h_name, h_val)

    return scan_url, merged_headers, merged_cookies, req_body


def _build_dalfox_config(
    headers: dict[str, str], *, major_version: int = 2
) -> dict[str, Any]:
    config: dict[str, Any] = {}
    header_list: list[str] = []
    cookie_val: str | None = None
    for name, value in headers.items():
        lowered = name.casefold()
        if lowered == "host":
            continue
        if lowered == "cookie":
            cookie_val = value
        else:
            header_list.append(f"{name}: {value}")
    if major_version >= 3:
        # Dalfox v3 loads cookies via --cookie-from-raw (ephemeral 0o600 file);
        # non-cookie headers go in the ephemeral JSON config.
        if header_list:
            config["headers"] = header_list
    else:
        if header_list:
            config["header"] = header_list
        if cookie_val:
            config["cookie"] = cookie_val
    return config


async def _run_canary_and_header_probes(
    *,
    probe_fn: ProbeCallable,
    scan_url: str,
    method: str,
    parameter_name: str,
    parameter_location: str,
    headers: dict[str, str],
    body: str,
    sample_value: str,
) -> tuple[bool | None, bool, str | None, list[str], list[DalfoxFinding], str]:
    """Run 1 benign canary probe (and bounded header reflection check for HEADER)."""
    canary = f"{sample_value}wscx"
    probe_url = scan_url
    probe_headers = dict(headers)
    probe_body = body or None

    if parameter_location == "QUERY":
        probe_url = set_query_param(scan_url, parameter_name, canary, overwrite=True)
    elif parameter_location == "FORM":
        probe_body = set_form_param(body, parameter_name, canary, overwrite=True)
    elif parameter_location == "HEADER":
        header_set_ci(probe_headers, parameter_name, canary)

    res = await probe_fn(
        probe_url,
        method=method,
        headers=probe_headers or None,
        body=probe_body,
    )
    data = res.get("data") or {}
    resp_headers = {
        str(k).casefold(): str(v) for k, v in (data.get("response_headers") or {}).items()
    }
    csp_observed = (
        "content-security-policy" in resp_headers
        or "content-security-policy-report-only" in resp_headers
    )
    resp_body = str(data.get("response_body_text") or "")
    status = data.get("status")
    safe_probe_url = redact_url_secrets(probe_url)
    probe_log = redact_sensitive_text(
        f"Canary probe {method} {safe_probe_url} -> status={status}, csp_observed={csp_observed}"
    )

    reflected = canary in resp_body
    ctx = _classify_html_context(resp_body, canary) if reflected else None
    unencoded_chars: list[str] = []
    findings: list[DalfoxFinding] = []

    if parameter_location == "HEADER" and reflected:
        probe_payload = f'{canary}<>"\''
        probe_headers_2 = dict(headers)
        header_set_ci(probe_headers_2, parameter_name, probe_payload)
        res2 = await probe_fn(
            scan_url,
            method=method,
            headers=probe_headers_2 or None,
            body=probe_body,
        )
        data2 = res2.get("data") or {}
        resp_body_2 = str(data2.get("response_body_text") or "")
        probe_log += f"\nHeader reflection probe -> status={data2.get('status')}"
        if canary in resp_body_2:
            idx = resp_body_2.find(canary)
            window = resp_body_2[idx : idx + len(probe_payload) + 32]
            unencoded_chars = [ch for ch in ("<", ">", '"', "'") if ch in window]
            executable = bool(
                ctx in {"HTML_TEXT", "HTML_ATTR", "SCRIPT_STRING"} and unencoded_chars
            )
            findings.append(
                DalfoxFinding(
                    finding_type="R" if executable else "G",
                    parameter_name=parameter_name,
                    inject_type=f"header-{ctx or 'UNKNOWN'}",
                    reflection_context=ctx or "UNKNOWN",
                    method=method,
                    redacted_payload_summary=redact_sensitive_text(probe_payload),
                    unencoded_chars=unencoded_chars,
                    evidence_snippet=redact_sensitive_text(window)[:256],
                    cwe="CWE-79",
                    severity="Medium" if executable else "Low",
                    executable_poc=executable,
                )
            )

    return csp_observed, reflected, ctx, unencoded_chars, findings, probe_log


def _compute_dalfox_pacing(
    validated_budget: int, validated_timeout: float
) -> tuple[float, int]:
    """Compute bounded Dalfox timeout and pacing delay from budget and timeout.

    Standard scan budgets (>= 50 requests) run with zero artificial sleep because
    Dalfox already executes serially (--worker=1 / --workers=1); dividing
    ``effective_timeout / budget`` previously injected >1s/req delays that
    caused Dalfox v2 to self-timeout on normal 100-request plans. Tight budgets
    (< 50 requests) apply a small bounded delay derived solely from the budget
    deficit so pacing stays independent of long timeouts.
    """
    effective_timeout = min(validated_timeout, max(5.0, float(validated_budget) * 2.0))
    if validated_budget < TIGHT_BUDGET_THRESHOLD:
        delay_ms = min(
            MAX_PACING_DELAY_MS,
            max(MIN_PACING_DELAY_MS, (TIGHT_BUDGET_THRESHOLD - validated_budget) * 5),
        )
    else:
        delay_ms = 0
    return effective_timeout, delay_ms


async def detect_xss(
    target: str,
    parameter_name: str,
    parameter_location: str = "QUERY",
    method: str = "GET",
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    risk_profile: str = "LOW",
    headers: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
    body: str | None = None,
    sample_value: str = "wscprobe",
    raw_request: str | None = None,
    *,
    max_requests: int = 150,
    runner: Runner | None = None,
    probe_fn: ProbeCallable | None = None,
    executable: str | None = None,
    dalfox_major_version: int | None = None,
) -> dict[str, Any]:
    """Run constrained, non-destructive Dalfox XSS detection on one parameter."""
    _validate_target(target)
    normalized_method = method.strip().upper()
    if normalized_method not in ALLOWED_XSS_METHODS:
        raise ToolError("E_INVALID_ARGUMENT", f"HTTP method {method!r} is not allowed for XSS")

    normalized_location = parameter_location.strip().upper()
    if normalized_location not in ALLOWED_LOCATIONS:
        raise ToolError(
            "E_UNSUPPORTED_INPUT",
            f"parameter_location {parameter_location!r} is unsupported for Dalfox",
        )

    if risk_profile != "LOW":
        raise ToolError("E_INVALID_ARGUMENT", "Only risk_profile=LOW is permitted in v0.1")

    safe_param = validate_parameter_name(parameter_name)
    validated_timeout = validate_timeout_seconds(
        timeout_seconds, min_s=MIN_TIMEOUT_SECONDS, max_s=MAX_TIMEOUT_SECONDS
    )
    validated_budget = validate_int_range(max_requests, name="max_requests", min_v=1, max_v=500)

    safe_headers = {
        name: value
        for name, value in validate_header_map(headers).items()
        if name.casefold() != "host"
    }
    safe_cookies = validate_cookie_map(cookies)
    if any(ch in sample_value for ch in "\r\n\x00"):
        raise ToolError("E_INVALID_ARGUMENT", "sample_value contains forbidden characters")

    if normalized_location == "FORM" and body:
        _validate_form_data_for_cli(body)

    scan_url, merged_headers, _merged_cookies, req_body = _prepare_request_inputs(
        target=target,
        method=normalized_method,
        parameter_name=safe_param,
        parameter_location=normalized_location,
        headers=safe_headers,
        cookies=safe_cookies,
        body=body,
        sample_value=sample_value,
        raw_request=raw_request,
    )
    if normalized_location == "FORM" and req_body:
        _validate_form_data_for_cli(req_body)

    active_probe = probe_fn or probes.probe_http
    (
        csp_observed,
        probe_reflected,
        probe_context,
        probe_unencoded,
        header_findings,
        probe_log,
    ) = await _run_canary_and_header_probes(
        probe_fn=active_probe,
        scan_url=scan_url,
        method=normalized_method,
        parameter_name=safe_param,
        parameter_location=normalized_location,
        headers=merged_headers,
        body=req_body,
        sample_value=sample_value,
    )

    # For HEADER location, Dalfox v2 `-p` only targets query/form params;
    # bounded header probe handles it deterministically without running a full URL spray.
    if normalized_location == "HEADER" and runner is None and executable is None:
        parsed = parse_dalfox_output(
            json_output_text="",
            stdout_text="",
            stderr_text="",
            target=target,
            method=normalized_method,
            parameter_name=safe_param,
            parameter_location=normalized_location,
            csp_observed=csp_observed,
            probe_reflected=probe_reflected,
            probe_context=probe_context,
            probe_unencoded_chars=probe_unencoded,
            probe_log_text=probe_log,
        )
        if header_findings:
            parsed.findings = header_findings[:MAX_FINDINGS]
        summary = (
            f"Dalfox header probe found {len(parsed.findings)} XSS candidate(s) on "
            f"'{safe_param}' (HEADER)"
            if parsed.findings
            else f"Dalfox completed without XSS PoC on '{safe_param}' (HEADER)"
        )
        return envelope(
            summary, parsed.model_dump(mode="json"), len(parsed.findings) >= MAX_FINDINGS
        )

    exe = resolve_executable(
        executable,
        env_var="WEBSEC_DALFOX_PATH",
        default=DEFAULT_DALFOX_PATH,
        label="Dalfox",
    )
    effective_timeout, delay_ms = _compute_dalfox_pacing(validated_budget, validated_timeout)
    per_req_timeout = compute_per_request_timeout(
        effective_timeout,
        default=DEFAULT_PER_REQUEST_TIMEOUT,
        min_s=MIN_PER_REQUEST_TIMEOUT,
        max_s=MAX_PER_REQUEST_TIMEOUT,
    )
    if dalfox_major_version is not None:
        major_version = dalfox_major_version
    elif runner is None:
        major_version = await _detect_dalfox_major_version(exe)
    else:
        major_version = 2

    with tempfile.TemporaryDirectory(prefix="websec-dalfox-") as tmp_dir:
        tmp_path = Path(tmp_dir)
        out_file = tmp_path / "dalfox.json"
        if major_version >= 3:
            scan_timeout = max(
                5, min(int(effective_timeout) - 5, validated_budget * per_req_timeout)
            )
            argv = [
                exe,
                "scan",
                scan_url,
                "--silence",
                "--no-color",
                "--skip-mining",
                "--skip-ast-analysis",
                "--only-poc=v,r",
                "--format=json",
                "-o",
                str(out_file),
                "--workers=1",
                f"--timeout={per_req_timeout}",
                f"--scan-timeout={scan_timeout}",
                "-p",
                safe_param,
            ]
        else:
            argv = [
                exe,
                "url",
                scan_url,
                "--silence",
                "--no-color",
                "--skip-mining-all",
                "--only-poc=v,r",
                "--format=json",
                "-o",
                str(out_file),
                "--worker=1",
                f"--timeout={per_req_timeout}",
                "-p",
                safe_param,
            ]
        if delay_ms > 0:
            argv.append(f"--delay={delay_ms}")
        if normalized_method != "GET":
            argv.extend(["--method", normalized_method])
        if normalized_location == "FORM" and req_body:
            argv.extend(["--data", req_body])

        cfg_file: Path | None = None
        config_payload = _build_dalfox_config(merged_headers, major_version=major_version)
        if config_payload:
            cfg_file = write_ephemeral_file(
                tmp_path, "dalfox_config.json", json.dumps(config_payload)
            )
            argv.extend(["--config", str(cfg_file)])

        if major_version >= 3:
            cookie_hdr = header_get_ci(merged_headers, "Cookie")
            if cookie_hdr:
                netloc = urlsplit(target).netloc
                if any(ch in netloc for ch in "\r\n\x00"):
                    raise ToolError("E_INVALID_ARGUMENT", "target host is invalid")
                raw_cookie_text = (
                    f"GET / HTTP/1.1\r\nHost: {netloc}\r\nCookie: {cookie_hdr}\r\n\r\n"
                )
                cookie_file = write_ephemeral_file(
                    tmp_path, "dalfox_cookie.raw", raw_cookie_text
                )
                argv.extend(["--cookie-from-raw", str(cookie_file)])

        _assert_safe_argv(
            argv,
            _internal_output_file=out_file,
            _internal_config_file=cfg_file,
        )

        returncode, stdout_bytes, stderr_bytes = await (runner or _default_dalfox_runner)(
            argv, effective_timeout
        )
        if len(stdout_bytes) > MAX_OUTPUT_BYTES or len(stderr_bytes) > MAX_OUTPUT_BYTES:
            raise ToolError("E_TOOL_FAILED", "Dalfox output exceeded the size limit")

        stdout_text = stdout_bytes.decode("utf-8", errors="replace")
        stderr_text = stderr_bytes.decode("utf-8", errors="replace")
        json_output_text = (
            out_file.read_text(encoding="utf-8", errors="replace") if out_file.is_file() else ""
        )

        if returncode != 0 and not json_output_text.strip() and not stdout_text.strip():
            stderr_summary = redact_sensitive_text(stderr_text).strip().replace("\n", " ")[:200]
            detail = f": {stderr_summary}" if stderr_summary else ""
            raise ToolError("E_TOOL_FAILED", f"Dalfox exited with code {returncode}{detail}")

        parsed = parse_dalfox_output(
            json_output_text=json_output_text,
            stdout_text=stdout_text,
            stderr_text=stderr_text,
            target=target,
            method=normalized_method,
            parameter_name=safe_param,
            parameter_location=normalized_location,
            csp_observed=csp_observed,
            probe_reflected=probe_reflected,
            probe_context=probe_context,
            probe_unencoded_chars=probe_unencoded,
            probe_log_text=probe_log,
        )
        if header_findings and not parsed.findings:
            parsed.findings = header_findings[:MAX_FINDINGS]
        if returncode != 0 and not parsed.findings:
            parsed.warnings.append(f"Dalfox exited with code {returncode}")

    summary = (
        f"Dalfox detected {len(parsed.findings)} XSS candidate(s) on parameter "
        f"'{safe_param}' ({normalized_location})"
        if parsed.findings
        else f"Dalfox completed without XSS PoC on parameter "
        f"'{safe_param}' ({normalized_location})"
    )
    return envelope(summary, parsed.model_dump(mode="json"), len(parsed.findings) >= MAX_FINDINGS)


async def _default_dalfox_runner(argv: list[str], timeout: float) -> tuple[int, bytes, bytes]:
    return await run_subprocess(argv, timeout, tool_label="Dalfox")
