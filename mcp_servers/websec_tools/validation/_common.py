"""Shared validation helpers for Layer 6 SQLi, XSS, browser, and CVE tools."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import os
import re
from collections.abc import Awaitable, Callable, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from ..errors import ToolError

ALLOWED_XSS_METHODS = frozenset({"GET", "POST"})
MAX_PARAM_LENGTH = 256
MAX_OUTPUT_BYTES = 2 * 1024 * 1024

_PARAM_SAFE_RE = re.compile(r"^[A-Za-z0-9_.\[\]-]{1,256}$")
_SENSITIVE_HEADER_RE = re.compile(
    r"(?im)^((?:proxy-)?authorization|cookie|set-cookie|x-api-key|x-auth-token|x-csrf-token)"
    r"(\s*:\s*)(.+)$"
)
_ESCAPED_SENSITIVE_HEADER_RE = re.compile(
    r"(?i)((?:proxy-)?authorization|cookie|set-cookie|x-api-key|x-auth-token|x-csrf-token)"
    r"(\s*:\s*)((?:(?!\\r|\\n|\"|\r|\n).)+)"
)
_BEARER_RE = re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{6,}")
_SENSITIVE_KV_RE = re.compile(
    r"(?i)(\b(?:password|passwd|secret|token|api_key|apikey|access_token|refresh_token|"
    r"sessionid|session_id)\b\s*[:=]\s*)([\"']?)([^&\s,;\"'\r\n]+)\2"
)

Runner = Callable[[list[str], float], Awaitable[tuple[int, bytes, bytes]]]


def redact_sensitive_text(text: str) -> str:
    """Redact credentials, cookies, tokens, and secrets from text before persistence."""
    redacted = _SENSITIVE_HEADER_RE.sub(r"\1\2[REDACTED]", text)
    redacted = _ESCAPED_SENSITIVE_HEADER_RE.sub(r"\1\2[REDACTED]", redacted)
    redacted = _BEARER_RE.sub(r"\1 [REDACTED]", redacted)
    redacted = _SENSITIVE_KV_RE.sub(r"\1\2[REDACTED]\2", redacted)
    return redacted


def resolve_executable(
    executable: str | None,
    *,
    env_var: str,
    default: str,
    label: str,
) -> str:
    """Resolve and validate an executable path from explicit arg or environment."""
    candidate = executable if executable is not None else os.getenv(env_var)
    if candidate is None or candidate == "":
        return default
    if (
        not isinstance(candidate, str)
        or not candidate.strip()
        or "\x00" in candidate
        or any(ord(ch) < 32 for ch in candidate)
        or candidate.startswith("-")
    ):
        raise ToolError("E_TOOL_UNAVAILABLE", f"{label} executable configuration is invalid")
    return os.path.expanduser(candidate) if candidate.startswith("~") else candidate


def validate_timeout_seconds(
    timeout_seconds: float,
    *,
    min_s: float,
    max_s: float,
) -> float:
    """Validate bounded execution timeout in seconds."""
    if (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, (int, float))
        or not min_s <= float(timeout_seconds) <= max_s
    ):
        raise ToolError(
            "E_INVALID_ARGUMENT",
            f"timeout_seconds must be between {min_s} and {max_s}",
        )
    return float(timeout_seconds)


def validate_int_range(value: int, *, name: str, min_v: int, max_v: int) -> int:
    """Validate bounded integer argument (rejecting booleans)."""
    if isinstance(value, bool) or not isinstance(value, int) or not min_v <= value <= max_v:
        raise ToolError("E_INVALID_ARGUMENT", f"{name} must be between {min_v} and {max_v}")
    return value


def compute_per_request_timeout(
    total_timeout: float,
    *,
    default: int = 10,
    min_s: int = 2,
    max_s: int = 30,
) -> int:
    """Derive bounded per-request timeout from total execution timeout."""
    return max(min_s, min(max_s, int(float(total_timeout) // 4) or default))


def validate_parameter_name(parameter_name: str) -> str:
    """Validate that parameter_name is safe and non-empty."""
    if (
        not isinstance(parameter_name, str)
        or not parameter_name
        or len(parameter_name) > MAX_PARAM_LENGTH
        or parameter_name.startswith("-")
        or not _PARAM_SAFE_RE.fullmatch(parameter_name)
    ):
        raise ToolError("E_INVALID_ARGUMENT", "parameter_name contains unsupported characters")
    return parameter_name


def validate_header_map(headers: dict[str, str] | None) -> dict[str, str]:
    """Validate HTTP header key-value pairs against CRLF/null injection."""
    cleaned: dict[str, str] = {}
    if not headers:
        return cleaned
    for name, value in headers.items():
        if not isinstance(name, str) or not isinstance(value, str):
            raise ToolError("E_INVALID_ARGUMENT", "headers must map strings to strings")
        if any(ch in name for ch in "\r\n\x00:") or not name.strip():
            raise ToolError("E_INVALID_ARGUMENT", "header name is invalid")
        if any(ch in value for ch in "\r\n\x00"):
            raise ToolError("E_INVALID_ARGUMENT", "header value contains forbidden characters")
        cleaned[name.strip()] = value
    return cleaned


def validate_cookie_map(cookies: dict[str, str] | None) -> dict[str, str]:
    """Validate cookie name-value pairs against delimiter/CRLF injection."""
    cleaned: dict[str, str] = {}
    if not cookies:
        return cleaned
    for name, value in cookies.items():
        if not isinstance(name, str) or not isinstance(value, str):
            raise ToolError("E_INVALID_ARGUMENT", "cookies must map strings to strings")
        if any(ch in name for ch in "\r\n\x00=;") or not name.strip():
            raise ToolError("E_INVALID_ARGUMENT", "cookie name is invalid")
        if any(ch in value for ch in "\r\n\x00;"):
            raise ToolError("E_INVALID_ARGUMENT", "cookie value contains forbidden characters")
        cleaned[name.strip()] = value
    return cleaned


def header_get_ci(headers: dict[str, str], target_name: str) -> str | None:
    """Case-insensitive lookup in an HTTP header dictionary."""
    wanted = target_name.casefold()
    for name, value in headers.items():
        if name.casefold() == wanted:
            return value
    return None


def header_set_ci(headers: dict[str, str], name: str, value: str) -> None:
    """Case-insensitive replacement in an HTTP header dictionary."""
    wanted = name.casefold()
    for existing in list(headers):
        if existing.casefold() == wanted:
            del headers[existing]
    headers[name] = value


def format_cookie_header(existing_cookie: str | None, cookies: dict[str, str]) -> str:
    """Merge an existing Cookie header string with a cookie dictionary."""
    merged: dict[str, str] = {}
    if existing_cookie:
        for chunk in existing_cookie.split(";"):
            if "=" in chunk:
                key, value = chunk.split("=", 1)
                merged[key.strip()] = value.strip()
    merged.update(cookies)
    return "; ".join(f"{key}={value}" for key, value in merged.items())


def merge_headers_and_cookies(
    headers: dict[str, str],
    cookies: dict[str, str],
) -> dict[str, str]:
    """Return a merged header map folding any cookies into the Cookie header."""
    merged = dict(headers)
    if cookies:
        existing_cookie = header_get_ci(merged, "Cookie")
        header_set_ci(merged, "Cookie", format_cookie_header(existing_cookie, cookies))
    return merged


def split_raw_request(raw_request: str) -> tuple[str, str, dict[str, str], str]:
    """Split an HTTP/1.1 raw request into method, target, headers, and body."""
    normalized = raw_request.replace("\r\n", "\n")
    head, _, body = normalized.partition("\n\n")
    lines = head.split("\n")
    if not lines or " " not in lines[0]:
        raise ToolError("E_INVALID_ARGUMENT", "raw_request is not a valid HTTP/1.1 request")
    parts = lines[0].split(" ")
    if len(parts) < 2:
        raise ToolError("E_INVALID_ARGUMENT", "raw_request request-line is invalid")
    req_method = parts[0].strip().upper()
    req_target = parts[1].strip()
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        if any(ch in key for ch in "\r\n\x00") or any(ch in value for ch in "\r\n\x00"):
            raise ToolError("E_INVALID_ARGUMENT", "raw_request contains invalid header characters")
        headers[key.strip()] = value.strip()
    return req_method, req_target, headers, body


def set_query_param(url: str, parameter_name: str, value: str, *, overwrite: bool = False) -> str:
    """Ensure or replace a query parameter on a URL."""
    split = urlsplit(url)
    pairs = parse_qsl(split.query, keep_blank_values=True)
    if overwrite:
        updated = [(k, value if k == parameter_name else v) for k, v in pairs]
        if not any(k == parameter_name for k, _ in pairs):
            updated.append((parameter_name, value))
        pairs = updated
    elif not any(k == parameter_name for k, _ in pairs):
        pairs.append((parameter_name, value))
    return urlunsplit((split.scheme, split.netloc, split.path or "/", urlencode(pairs), ""))


def set_form_param(
    body: str | None,
    parameter_name: str,
    value: str,
    *,
    overwrite: bool = False,
) -> str:
    """Ensure or replace a form parameter in an application/x-www-form-urlencoded body."""
    pairs = parse_qsl(body or "", keep_blank_values=True)
    if overwrite:
        updated = [(k, value if k == parameter_name else v) for k, v in pairs]
        if not any(k == parameter_name for k, _ in pairs):
            updated.append((parameter_name, value))
        pairs = updated
    elif not any(k == parameter_name for k, _ in pairs):
        pairs.append((parameter_name, value))
    return urlencode(pairs)


def assert_no_forbidden_flags(
    argv: Sequence[str],
    *,
    forbidden_flags: frozenset[str],
    forbidden_prefixes: tuple[str, ...],
    tool_label: str,
    forbid_credentials_in_argv: bool = True,
) -> None:
    """Verify CLI argv contains no forbidden flags or inline credentials."""
    for arg in argv:
        lowered = arg.casefold()
        if lowered in forbidden_flags or any(
            lowered.startswith(prefix) for prefix in forbidden_prefixes
        ):
            raise ToolError("E_INVALID_ARGUMENT", f"forbidden {tool_label} flag {arg!r}")
        if forbid_credentials_in_argv and (
            lowered.startswith(("authorization:", "cookie:")) or "bearer " in lowered
        ):
            raise ToolError(
                "E_INVALID_ARGUMENT",
                f"credentials must not be embedded directly in {tool_label} argv",
            )


def write_ephemeral_file(path: Path, content: str) -> Path:
    """Write a temporary file with restricted 0o600 permissions (best-effort)."""
    path.write_text(content, encoding="utf-8")
    with contextlib.suppress(OSError):
        os.chmod(path, 0o600)
    return path


def build_redacted_manifest(
    *,
    prefix: str,
    raw_text: str,
    metadata: dict[str, Any],
    artifact_type: str = "TOOL_RAW_OUTPUT",
    media_type: str = "text/plain",
    truncated: bool = False,
) -> dict[str, Any]:
    """Redact sensitive tokens and build a canonical ArtifactManifest dict."""
    redacted = redact_sensitive_text(raw_text)
    raw_bytes = redacted.encode("utf-8", errors="replace")
    digest = hashlib.sha256(raw_bytes).hexdigest()
    return {
        "artifact_ref": f"{prefix}-{digest[:16]}",
        "artifact_type": artifact_type,
        "content": redacted,
        "sha256_hash": digest,
        "size_bytes": len(raw_bytes),
        "media_type": media_type,
        "redaction_applied": True,
        "truncated": truncated,
        "metadata": metadata,
    }


async def run_subprocess(
    argv: list[str],
    timeout: float,
    *,
    tool_label: str,
    use_pty_stdin: bool = False,
) -> tuple[int, bytes, bytes]:
    """Execute a bounded subprocess without shell interpolation.

    Always isolates child stdin from the parent process (defaulting to ``DEVNULL``)
    so subprocesses never inherit pipe/heredoc/MCP-stdio descriptors. When
    ``use_pty_stdin=True`` on POSIX hosts, attaches a temporary PTY slave to child
    stdin so CLI tools that inspect ``isatty()`` (such as SQLMap) do not exit early.
    """
    master_fd: int | None = None
    slave_fd: int | None = None
    stdin_arg: int = asyncio.subprocess.DEVNULL
    if use_pty_stdin and hasattr(os, "openpty"):
        master_fd, slave_fd = os.openpty()
        stdin_arg = slave_fd

    try:
        try:
            process = await asyncio.create_subprocess_exec(
                *argv,
                stdin=stdin_arg,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except FileNotFoundError as exc:
            raise ToolError(
                "E_TOOL_UNAVAILABLE", f"{tool_label} executable is not available"
            ) from exc
        except OSError as exc:
            raise ToolError(
                "E_TOOL_UNAVAILABLE", f"{tool_label} executable could not be started"
            ) from exc
        finally:
            if slave_fd is not None:
                with contextlib.suppress(OSError):
                    os.close(slave_fd)
                slave_fd = None

        try:
            stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=timeout)
        except TimeoutError as exc:
            with contextlib.suppress(ProcessLookupError):
                process.kill()
            await process.communicate()
            raise ToolError("E_TIMEOUT", f"{tool_label} execution timed out") from exc
        except asyncio.CancelledError:
            with contextlib.suppress(ProcessLookupError):
                process.kill()
            await process.communicate()
            raise
        return process.returncode or 0, stdout, stderr
    finally:
        if slave_fd is not None:
            with contextlib.suppress(OSError):
                os.close(slave_fd)
        if master_fd is not None:
            with contextlib.suppress(OSError):
                os.close(master_fd)
