"""Structured stdout, session-log, and signal parsers for Layer 6 SQLMap."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from ._common import (
    MAX_OUTPUT_BYTES,
    build_redacted_manifest,
    detect_runtime_signals,
    redact_sensitive_text,
    redact_url_secrets,
)

MAX_FINDINGS = 20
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
    raw_all = "\n".join(part for part in (combined, stderr_text) if part)
    lowered_all = raw_all.casefold()

    findings = _parse_finding_blocks(combined, parameter_name)
    dbms_match = _DBMS_LINE_RE.search(combined)
    dbms_identified = dbms_match.group(1).strip() if dbms_match else None

    heuristic = bool(
        re.search(r"heuristic \(basic\) test shows that .* might be injectable", lowered_all)
        or "sql error" in lowered_all
    )
    signals = detect_runtime_signals(raw_all, sqlmap_mode=True)
    unstable_warning_matched = signals["unstable"]
    # Concrete non-TIME SQLMap proofs with an explicit Payload remain usable even
    # when dynamic CSRF tokens emit an earlier instability warning (always logged below).
    has_payloaded_non_time_finding = any(
        f.technique != "TIME" and bool((f.redacted_payload_summary or "").strip())
        for f in findings
    )
    target_stable = has_payloaded_non_time_finding or not unstable_warning_matched
    waf_detected = signals["waf_detected"]
    rate_limited = signals["rate_limited"]
    auth_failure = signals["auth_failure"]
    server_error = signals["server_error"]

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
