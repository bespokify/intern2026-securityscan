"""Constrained, offline-allowlisted Nuclei CVE verification tool for Layer 6.

Strictly enforces LOW risk profile, offline allowlist template containment,
static YAML safety inspection (forbidding interactsh/OOB, DoS, fuzzing,
headless/code/network protocols), ephemeral 0o600 config for credentials,
and redacted artifact manifests.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field

from ..errors import ToolError, envelope
from ..probes import _validate_target
from ._common import (
    MAX_OUTPUT_BYTES,
    Runner,
    assert_no_forbidden_flags,
    build_redacted_manifest,
    compute_per_request_timeout,
    merge_headers_and_cookies,
    redact_sensitive_text,
    redact_url_secrets,
    resolve_executable,
    run_subprocess,
    validate_cookie_map,
    validate_header_map,
    validate_int_range,
    validate_timeout_seconds,
    write_ephemeral_file,
)

DEFAULT_NUCLEI_PATH = "nuclei"
DEFAULT_TIMEOUT_SECONDS = 60.0
MIN_TIMEOUT_SECONDS = 5.0
MAX_TIMEOUT_SECONDS = 300.0
DEFAULT_MAX_REQUESTS = 50
MIN_MAX_REQUESTS = 1
MAX_MAX_REQUESTS = 200
DEFAULT_PER_REQUEST_TIMEOUT = 10
MIN_PER_REQUEST_TIMEOUT = 2
MAX_PER_REQUEST_TIMEOUT = 30
MAX_FINDINGS = 50
MAX_TEMPLATES_PER_RUN = 20

_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_TEMPLATE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,127}$")
_SHA256_HEX_RE = re.compile(r"^[a-f0-9]{64}$")
_OOB_YAML_RE = re.compile(r"interactsh|\boast\.", re.IGNORECASE)
_REPO_DEFAULT_TEMPLATES_DIR = Path(__file__).resolve().parents[3] / "config" / "nuclei_templates"

ALLOWED_PROTOCOL_KEYS = frozenset({"http", "requests"})
FORBIDDEN_PROTOCOL_KEYS = frozenset(
    {
        "headless",
        "code",
        "javascript",
        "dns",
        "network",
        "tcp",
        "ssl",
        "websocket",
        "file",
        "whois",
        "workflows",
    }
)
FORBIDDEN_TAGS = frozenset(
    {
        "dos",
        "fuzz",
        "fuzzing",
        "intrusive",
        "bruteforce",
        "brute-force",
        "destructive",
        "oob",
        "interactsh",
        "xss-blind",
    }
)

FORBIDDEN_FLAGS = frozenset(
    {
        "-iserver",
        "-itoken",
        "-iurl",
        "-turl",
        "-ut",
        "-update-templates",
        "-up",
        "-update",
        "-headless",
        "-code",
        "-dast",
        "-fuzz",
        "-severity",
        "-s",
        "-tags",
        "-automatic-scan",
        "-as",
        "-new-templates",
        "-nt",
        "-proxy",
        "-p",
        "-l",
        "-list",
        "-templates-dir",
        "-w",
        "-workflows",
        "-h",
        "-header",
    }
)
_FORBIDDEN_FLAG_PREFIXES = (
    "-iserver=",
    "-itoken=",
    "-iurl=",
    "-turl=",
    "-severity=",
    "-tags=",
    "-proxy=",
    "-header=",
    "-h=",
    "--headless",
    "--code",
    "--dast",
    "--fuzz",
    "--update",
)


class NucleiFinding(BaseModel):
    """Structured finding record parsed from Nuclei JSONL output."""

    model_config = ConfigDict(extra="forbid")

    template_id: str
    template_name: str | None = None
    matcher_name: str | None = None
    matcher_status: bool = True
    matched_at: str | None = None
    severity: str | None = None
    cve_ids: list[str] = Field(default_factory=list)
    extracted_results: list[str] = Field(default_factory=list)
    redacted_request_snippet: str | None = None
    redacted_response_snippet: str | None = None
    redacted_evidence_summary: str | None = None


class NucleiExecutionData(BaseModel):
    """Machine-readable result returned by Layer 6 ``check_cve_nuclei``."""

    model_config = ConfigDict(extra="forbid")

    tool: str = "nuclei"
    target: str
    cve_id: str | None = None
    technology_name: str | None = None
    technology_version: str | None = None
    executed_template_ids: list[str] = Field(default_factory=list)
    matched_template_ids: list[str] = Field(default_factory=list)
    matcher_names: list[str] = Field(default_factory=list)
    findings: list[NucleiFinding] = Field(default_factory=list)
    target_stable: bool = True
    auth_failure_detected: bool = False
    rate_limited: bool = False
    waf_or_filter_detected: bool = False
    warnings: list[str] = Field(default_factory=list)
    artifact_manifests: list[dict[str, Any]] = Field(default_factory=list)


def resolve_templates_root(allowlist_root: str | Path | None = None) -> Path:
    """Resolve the trusted local directory containing offline-approved templates."""
    raw = (
        allowlist_root
        if allowlist_root is not None
        else (os.getenv("WEBSEC_NUCLEI_TEMPLATES_DIR") or _REPO_DEFAULT_TEMPLATES_DIR)
    )
    if isinstance(raw, str) and ("\x00" in raw or not raw.strip()):
        raise ToolError("E_INVALID_ARGUMENT", "Nuclei templates directory configuration is invalid")
    root = Path(raw).expanduser().resolve()
    if not root.is_dir():
        raise ToolError(
            "E_UNSUPPORTED_INPUT",
            "Offline Nuclei template allowlist directory does not exist",
        )
    return root


def _extract_tags(info_section: Any) -> set[str]:
    if not isinstance(info_section, dict):
        return set()
    raw_tags = info_section.get("tags")
    if isinstance(raw_tags, str):
        return {tag.strip().casefold() for tag in raw_tags.split(",") if tag.strip()}
    if isinstance(raw_tags, list):
        return {str(tag).strip().casefold() for tag in raw_tags if str(tag).strip()}
    return set()


def verify_template_sha256(resolved_path: Path, allowlist_root: Path) -> bytes:
    """Fail-closed normalized-LF SHA-256 verification against allowlist.json.

    Returns the normalized-LF bytes verified against the pinned SHA-256 digest so
    callers parse the exact bytes that passed integrity verification.
    """
    root_resolved = allowlist_root.resolve()
    index_file = root_resolved / "allowlist.json"
    if not index_file.is_file():
        raise ToolError(
            "E_POLICY_BLOCKED",
            "Offline Nuclei allowlist.json is missing",
        )
    try:
        payload = json.loads(index_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ToolError(
            "E_POLICY_BLOCKED",
            "Offline Nuclei allowlist.json is malformed",
        ) from exc

    entries = payload.get("templates") if isinstance(payload, dict) else None
    if not isinstance(entries, dict):
        raise ToolError(
            "E_POLICY_BLOCKED",
            "Offline Nuclei allowlist.json must contain a templates mapping",
        )

    expected_sha: str | None = None
    for meta in entries.values():
        if not isinstance(meta, dict) or not isinstance(meta.get("file"), str):
            continue
        try:
            resolved_entry = (root_resolved / meta["file"]).resolve()
        except OSError:
            continue
        if not resolved_entry.is_relative_to(root_resolved):
            continue
        if resolved_entry != resolved_path:
            continue
        sha = meta.get("sha256")
        if not isinstance(sha, str) or not _SHA256_HEX_RE.fullmatch(sha.strip().lower()):
            raise ToolError(
                "E_POLICY_BLOCKED",
                "Allowlisted Nuclei template SHA-256 format is invalid",
            )
        expected_sha = sha.strip().lower()
        break

    if expected_sha is None:
        raise ToolError(
            "E_POLICY_BLOCKED",
            "Template is not pinned in allowlist.json",
        )

    try:
        normalized_bytes = resolved_path.read_bytes().replace(b"\r\n", b"\n")
    except OSError as exc:
        raise ToolError(
            "E_POLICY_BLOCKED",
            "Allowlisted template could not be read for integrity verification",
        ) from exc

    actual_sha = hashlib.sha256(normalized_bytes).hexdigest()
    if not hmac.compare_digest(actual_sha, expected_sha):
        raise ToolError(
            "E_POLICY_BLOCKED",
            "Allowlisted template SHA-256 digest mismatch",
        )
    return normalized_bytes


def _is_truthy_flag(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().casefold() in {"true", "yes", "1"}
    return bool(value)


def _validate_http_request_blocks(parsed: dict[str, Any]) -> None:
    """Enforce GET-only, no raw requests, and no cross-host redirects."""
    if any(
        str(k).casefold() == "redirects" and _is_truthy_flag(v)
        for k, v in parsed.items()
    ):
        raise ToolError(
            "E_INVALID_ARGUMENT",
            "template cross-host redirects are forbidden; use host-redirects instead",
        )
    total_blocks = 0
    for key, value in parsed.items():
        if str(key).casefold() not in ALLOWED_PROTOCOL_KEYS:
            continue
        if not isinstance(value, list) or not value:
            raise ToolError(
                "E_INVALID_ARGUMENT",
                "template HTTP request block must be a non-empty list",
            )
        for req in value:
            if not isinstance(req, dict):
                raise ToolError(
                    "E_INVALID_ARGUMENT",
                    "template HTTP request entries must be mappings",
                )
            lowered_map = {str(rk).casefold(): rv for rk, rv in req.items()}
            if "raw" in lowered_map:
                raise ToolError(
                    "E_INVALID_ARGUMENT",
                    "template raw HTTP requests are forbidden",
                )
            if "redirects" in lowered_map and _is_truthy_flag(lowered_map["redirects"]):
                raise ToolError(
                    "E_INVALID_ARGUMENT",
                    "template cross-host redirects are forbidden; use host-redirects instead",
                )
            method = lowered_map.get("method")
            if not isinstance(method, str) or method.strip().upper() != "GET":
                raise ToolError(
                    "E_INVALID_ARGUMENT",
                    "allowlisted Nuclei templates must use method GET only",
                )
            total_blocks += 1
    if total_blocks == 0:
        raise ToolError(
            "E_INVALID_ARGUMENT",
            "template must define at least one safe GET HTTP check",
        )


def validate_allowlisted_template(
    template_path: str | Path,
    *,
    allowlist_root: Path,
) -> tuple[str, Path]:
    """Validate containment, SHA-256 pinning, and static YAML safety."""
    root_resolved = allowlist_root.resolve()
    raw_str = str(template_path)
    if (
        not raw_str.strip()
        or "\x00" in raw_str
        or raw_str.startswith(("http://", "https://", "ftp://", "-"))
    ):
        raise ToolError("E_INVALID_ARGUMENT", "template path must be a safe local file path")

    candidate = Path(raw_str)
    if not candidate.is_absolute():
        candidate = root_resolved / candidate
    try:
        resolved = candidate.resolve(strict=True)
    except OSError as exc:
        raise ToolError("E_UNSUPPORTED_INPUT", "allowlisted template file does not exist") from exc

    if not resolved.is_relative_to(root_resolved):
        raise ToolError(
            "E_INVALID_ARGUMENT",
            "template file escapes the offline allowlist directory",
        )
    if not resolved.is_file() or resolved.suffix.lower() not in {".yaml", ".yml"}:
        raise ToolError("E_INVALID_ARGUMENT", "allowlisted template must be a YAML file")

    normalized_bytes = verify_template_sha256(resolved, root_resolved)
    raw_text = normalized_bytes.decode("utf-8", errors="replace")
    if _OOB_YAML_RE.search(raw_text):
        raise ToolError(
            "E_INVALID_ARGUMENT",
            "template using interactsh/OOB callbacks is forbidden in v0.1",
        )

    try:
        parsed = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        raise ToolError("E_INVALID_ARGUMENT", "allowlisted template is not valid YAML") from exc

    if not isinstance(parsed, dict):
        raise ToolError("E_INVALID_ARGUMENT", "allowlisted template root must be a YAML mapping")

    template_id = parsed.get("id")
    if not isinstance(template_id, str) or not _TEMPLATE_ID_RE.fullmatch(template_id):
        raise ToolError(
            "E_INVALID_ARGUMENT",
            "allowlisted template id must match ^[a-z0-9][a-z0-9._-]{0,127}$",
        )

    keys = {str(k).casefold() for k in parsed}
    forbidden_proto = keys & FORBIDDEN_PROTOCOL_KEYS
    if forbidden_proto:
        raise ToolError(
            "E_INVALID_ARGUMENT",
            f"template uses forbidden protocol(s): {', '.join(sorted(forbidden_proto))}",
        )
    if not (keys & ALLOWED_PROTOCOL_KEYS):
        raise ToolError(
            "E_INVALID_ARGUMENT",
            "template must use safe HTTP protocol checks only",
        )

    tags = _extract_tags(parsed.get("info"))
    bad_tags = tags & FORBIDDEN_TAGS
    if bad_tags:
        raise ToolError(
            "E_INVALID_ARGUMENT",
            f"template carries forbidden tag(s): {', '.join(sorted(bad_tags))}",
        )

    _validate_http_request_blocks(parsed)
    return template_id, resolved


def _assert_safe_argv(argv: list[str]) -> None:
    """Enforce hard safety guardrails on constructed Nuclei v3 CLI arguments."""
    required = ("-ni", "-duc", "-jsonl", "-u", "-t")
    for flag in required:
        if flag not in argv:
            raise ToolError(
                "E_INVALID_ARGUMENT",
                f"Nuclei argv must enforce required safety flag {flag!r}",
            )
    assert_no_forbidden_flags(
        argv,
        forbidden_flags=FORBIDDEN_FLAGS,
        forbidden_prefixes=_FORBIDDEN_FLAG_PREFIXES,
        tool_label="Nuclei",
    )


def _build_nuclei_config(headers: dict[str, str]) -> str | None:
    filtered = {name: value for name, value in headers.items() if name.casefold() != "host"}
    if not filtered:
        return None
    header_lines = [f"{name}: {value}" for name, value in filtered.items()]
    return yaml.safe_dump({"header": header_lines}, sort_keys=True)


def _parse_jsonl_records(text: str) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict):
            records.append(parsed)
    return records


def parse_nuclei_output(
    *,
    jsonl_output_text: str,
    stdout_text: str,
    stderr_text: str,
    target: str,
    executed_template_ids: list[str],
    cve_id: str | None = None,
    technology_name: str | None = None,
    technology_version: str | None = None,
) -> NucleiExecutionData:
    """Parse Nuclei JSONL output into structured, redacted findings and manifests."""
    safe_target = redact_url_secrets(target)
    records = _parse_jsonl_records(jsonl_output_text) or _parse_jsonl_records(stdout_text)
    lowered_logs = "\n".join(part for part in (stdout_text, stderr_text) if part).casefold()

    findings: list[NucleiFinding] = []
    matched_template_ids: list[str] = []
    matcher_names: list[str] = []
    http_exchanges: list[str] = []

    for rec in records:
        if rec.get("matcher-status") is False:
            continue
        tpl_id = str(rec.get("template-id") or rec.get("templateID") or "").strip()
        if not tpl_id:
            continue
        info = rec.get("info") if isinstance(rec.get("info"), dict) else {}
        classification = (
            info.get("classification") if isinstance(info.get("classification"), dict) else {}
        )
        raw_cves = classification.get("cve-id")
        if isinstance(raw_cves, str):
            cve_ids = [raw_cves.strip()] if raw_cves.strip() else []
        elif isinstance(raw_cves, list):
            cve_ids = [str(c).strip() for c in raw_cves if str(c).strip()]
        else:
            cve_ids = []

        matcher_name = str(rec.get("matcher-name") or "").strip() or None
        matched_at_raw = str(rec.get("matched-at") or rec.get("host") or "").strip() or None
        matched_at = redact_url_secrets(matched_at_raw) if matched_at_raw else None
        extracted = [
            redact_sensitive_text(str(item))
            for item in (rec.get("extracted-results") or [])
            if str(item)
        ]
        req_raw = str(rec.get("request") or "").strip()
        resp_raw = str(rec.get("response") or "").strip()
        redacted_req = redact_sensitive_text(req_raw)[:1024] if req_raw else None
        redacted_resp = redact_sensitive_text(resp_raw)[:1024] if resp_raw else None
        if redacted_req or redacted_resp:
            http_exchanges.append(
                f"=== {tpl_id} ===\n[REQUEST]\n{redacted_req or ''}\n"
                f"[RESPONSE]\n{redacted_resp or ''}"
            )

        summary_parts = [f"template={tpl_id}"]
        if matcher_name:
            summary_parts.append(f"matcher={matcher_name}")
        if matched_at:
            summary_parts.append(f"matched_at={matched_at}")
        evidence_summary = redact_sensitive_text(", ".join(summary_parts))

        if tpl_id not in matched_template_ids:
            matched_template_ids.append(tpl_id)
        if matcher_name and matcher_name not in matcher_names:
            matcher_names.append(matcher_name)

        if len(findings) < MAX_FINDINGS:
            findings.append(
                NucleiFinding(
                    template_id=tpl_id,
                    template_name=str(info.get("name")).strip() if info.get("name") else None,
                    matcher_name=matcher_name,
                    matcher_status=True,
                    matched_at=matched_at,
                    severity=str(info.get("severity")).strip() if info.get("severity") else None,
                    cve_ids=cve_ids,
                    extracted_results=extracted[:20],
                    redacted_request_snippet=redacted_req,
                    redacted_response_snippet=redacted_resp,
                    redacted_evidence_summary=evidence_summary,
                )
            )

    waf_detected = bool(
        re.search(r"\b(?:waf|cloudflare|mod_security|blocked by waf|403 forbidden)\b", lowered_logs)
    )
    rate_limited = bool(
        re.search(r"\b429\b|\btoo many requests\b|\brate[\s_-]*limit", lowered_logs)
    )
    auth_failure = bool(
        re.search(r"\b401\b|\bunauthorized\b|authentication required|session expired", lowered_logs)
    )
    target_stable = "connection reset" not in lowered_logs and "unstable" not in lowered_logs

    warnings: list[str] = []
    if waf_detected:
        warnings.append("Nuclei observed WAF/filter blocking signals")
    if rate_limited:
        warnings.append("Nuclei observed HTTP 429 / rate-limiting signals")
    if auth_failure:
        warnings.append("Nuclei observed HTTP 401 / authentication failure signals")

    raw_log = "\n\n".join(
        section
        for section in (
            f"[JSONL]\n{jsonl_output_text.strip()}" if jsonl_output_text.strip() else "",
            f"[STDOUT]\n{stdout_text.strip()}" if stdout_text.strip() else "",
            f"[STDERR]\n{stderr_text.strip()}" if stderr_text.strip() else "",
        )
        if section
    )
    manifests = [
        build_redacted_manifest(
            prefix="nuclei-output",
            raw_text=raw_log or f"Nuclei executed templates: {', '.join(executed_template_ids)}",
            artifact_type="TOOL_RAW_OUTPUT",
            media_type="text/plain",
            metadata={
                "tool": "nuclei",
                "target": safe_target,
                "executed_template_ids": executed_template_ids,
                "cve_id": cve_id,
            },
        )
    ]
    if http_exchanges:
        manifests.append(
            build_redacted_manifest(
                prefix="nuclei-http",
                raw_text="\n\n".join(http_exchanges)[:8192],
                artifact_type="HTTP_RAW_EXCHANGE",
                media_type="text/plain",
                metadata={
                    "tool": "nuclei",
                    "target": safe_target,
                    "matched_template_ids": matched_template_ids,
                },
            )
        )

    return NucleiExecutionData(
        target=safe_target,
        cve_id=cve_id,
        technology_name=technology_name,
        technology_version=technology_version,
        executed_template_ids=executed_template_ids,
        matched_template_ids=matched_template_ids,
        matcher_names=matcher_names,
        findings=findings,
        target_stable=target_stable,
        auth_failure_detected=auth_failure,
        rate_limited=rate_limited,
        waf_or_filter_detected=waf_detected,
        warnings=warnings,
        artifact_manifests=manifests,
    )


async def _default_nuclei_runner(argv: list[str], timeout: float) -> tuple[int, bytes, bytes]:
    return await run_subprocess(argv, timeout, tool_label="Nuclei")


async def check_cve_nuclei(
    target: str,
    template_paths: Sequence[str | Path],
    *,
    cve_id: str | None = None,
    technology_name: str | None = None,
    technology_version: str | None = None,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    max_requests: int = DEFAULT_MAX_REQUESTS,
    risk_profile: str = "LOW",
    headers: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
    allowlist_root: str | Path | None = None,
    runner: Runner | None = None,
    executable: str | None = None,
) -> dict[str, Any]:
    """Run constrained offline-allowlisted Nuclei v3 template verification."""
    _validate_target(target)
    if risk_profile != "LOW":
        raise ToolError("E_INVALID_ARGUMENT", "Only risk_profile=LOW is permitted in v0.1")

    if cve_id is not None:
        cleaned_cve = cve_id.strip().upper()
        if cleaned_cve and not _CVE_ID_RE.fullmatch(cleaned_cve):
            raise ToolError("E_INVALID_ARGUMENT", f"cve_id {cve_id!r} is not a valid CVE ID")
        cve_id = cleaned_cve or None

    validated_timeout = validate_timeout_seconds(
        timeout_seconds, min_s=MIN_TIMEOUT_SECONDS, max_s=MAX_TIMEOUT_SECONDS
    )
    validated_budget = validate_int_range(
        max_requests, name="max_requests", min_v=MIN_MAX_REQUESTS, max_v=MAX_MAX_REQUESTS
    )

    if not template_paths:
        raise ToolError(
            "E_UNSUPPORTED_INPUT",
            "At least one offline-allowlisted template is required",
        )
    if len(template_paths) > MAX_TEMPLATES_PER_RUN:
        raise ToolError(
            "E_INVALID_ARGUMENT",
            f"At most {MAX_TEMPLATES_PER_RUN} templates may run per invocation",
        )

    root = resolve_templates_root(allowlist_root)
    validated_templates: list[tuple[str, Path]] = []
    seen_paths: set[Path] = set()
    for raw_tpl in template_paths:
        tpl_id, resolved_path = validate_allowlisted_template(raw_tpl, allowlist_root=root)
        if resolved_path not in seen_paths:
            seen_paths.add(resolved_path)
            validated_templates.append((tpl_id, resolved_path))

    safe_headers = {
        name: value
        for name, value in validate_header_map(headers).items()
        if name.casefold() != "host"
    }
    safe_cookies = validate_cookie_map(cookies)
    merged_headers = merge_headers_and_cookies(safe_headers, safe_cookies)

    exe = resolve_executable(
        executable,
        env_var="WEBSEC_NUCLEI_PATH",
        default=DEFAULT_NUCLEI_PATH,
        label="Nuclei",
    )
    per_req_timeout = compute_per_request_timeout(
        validated_timeout,
        default=DEFAULT_PER_REQUEST_TIMEOUT,
        min_s=MIN_PER_REQUEST_TIMEOUT,
        max_s=MAX_PER_REQUEST_TIMEOUT,
    )
    rate_limit = max(1, min(20, validated_budget))

    with tempfile.TemporaryDirectory(prefix="websec-nuclei-") as tmp_dir:
        tmp_path = Path(tmp_dir)
        out_file = tmp_path / "nuclei.jsonl"
        argv = [
            exe,
            "-u",
            target,
            "-jsonl",
            "-o",
            str(out_file),
            "-irr",
            "-silent",
            "-nc",
            "-ni",
            "-duc",
            "-c",
            "1",
            "-bs",
            "1",
            "-rl",
            str(rate_limit),
            "-timeout",
            str(per_req_timeout),
            "-retries",
            "1",
            "-mhe",
            "5",
        ]
        for _tpl_id, tpl_path in validated_templates:
            argv.extend(["-t", str(tpl_path)])

        config_yaml = _build_nuclei_config(merged_headers)
        if config_yaml:
            cfg_file = write_ephemeral_file(tmp_path, "nuclei_config.yaml", config_yaml)
            argv.extend(["-config", str(cfg_file)])

        _assert_safe_argv(argv)

        returncode, stdout_bytes, stderr_bytes = await (runner or _default_nuclei_runner)(
            argv, validated_timeout
        )
        if len(stdout_bytes) > MAX_OUTPUT_BYTES or len(stderr_bytes) > MAX_OUTPUT_BYTES:
            raise ToolError("E_TOOL_FAILED", "Nuclei output exceeded the size limit")

        stdout_text = stdout_bytes.decode("utf-8", errors="replace")
        stderr_text = stderr_bytes.decode("utf-8", errors="replace")
        jsonl_text = (
            out_file.read_text(encoding="utf-8", errors="replace") if out_file.is_file() else ""
        )

        if returncode != 0 and not jsonl_text.strip() and not stdout_text.strip():
            raise ToolError("E_TOOL_FAILED", f"Nuclei exited with code {returncode}")

        executed_ids = [tpl_id for tpl_id, _ in validated_templates]
        parsed = parse_nuclei_output(
            jsonl_output_text=jsonl_text,
            stdout_text=stdout_text,
            stderr_text=stderr_text,
            target=target,
            executed_template_ids=executed_ids,
            cve_id=cve_id,
            technology_name=technology_name,
            technology_version=technology_version,
        )
        if returncode != 0 and not parsed.findings:
            parsed.warnings.append(f"Nuclei exited with code {returncode}")

    summary = (
        f"Nuclei matched {len(parsed.matched_template_ids)} allowlisted template(s) on target"
        if parsed.matched_template_ids
        else "Nuclei completed allowlisted check without matches"
    )
    return envelope(summary, parsed.model_dump(mode="json"), len(parsed.findings) >= MAX_FINDINGS)
