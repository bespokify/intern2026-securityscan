"""Shared validation helpers for Layer 6 SQLi, XSS, browser, and CVE tools."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import os
import re
import signal
from collections.abc import Awaitable, Callable, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from ..errors import ToolError

ALLOWED_XSS_METHODS = frozenset({"GET", "POST"})
MAX_PARAM_LENGTH = 256
MAX_OUTPUT_BYTES = 2 * 1024 * 1024

_ALLOWED_ENV_KEYS = (
    "PATH",
    "HOME",
    "USERPROFILE",
    "TEMP",
    "TMP",
    "TMPDIR",
    "LANG",
    "LC_ALL",
)
_WINDOWS_EXTRA_ENV_KEYS = ("SYSTEMROOT", "COMSPEC")

_SENSITIVE_KEY_ALT = (
    r"password|passwd|pwd|secret|client[_-]?secret|secret[_-]?key|private[_-]?key|"
    r"token|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|"
    r"csrf(?:middleware)?token|csrf|xsrf(?:[_-]?token)?|api[_-]?key|apikey|"
    r"session(?:[_-]?id|id)?|sid|jwt|sig|signature|"
    r"(?:proxy-)?authorization|cookie|set-cookie|"
    r"x-api-key|x-auth-token|x-csrftoken|x-csrf-token|x-xsrf-token"
)
_SENSITIVE_QUERY_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "client_secret",
        "secret_key",
        "private_key",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "auth_token",
        "csrf",
        "csrftoken",
        "csrfmiddlewaretoken",
        "xsrf",
        "xsrf_token",
        "api_key",
        "apikey",
        "session",
        "sessionid",
        "session_id",
        "sid",
        "jwt",
        "auth",
        "sig",
        "signature",
        "x_api_key",
        "x_auth_token",
        "x_csrftoken",
        "x_csrf_token",
        "x_xsrf_token",
    }
)

_PARAM_SAFE_RE = re.compile(r"^[A-Za-z0-9_.\[\]-]{1,256}$")
_SENSITIVE_HEADER_RE = re.compile(
    r"(?im)^((?:proxy-)?authorization|cookie|set-cookie|x-api-key|x-auth-token|"
    r"x-csrftoken|x-csrf-token|x-xsrf-token)"
    r"(\s*:\s*)(.+)$"
)
_ESCAPED_SENSITIVE_HEADER_RE = re.compile(
    r"(?i)((?:proxy-)?authorization|cookie|set-cookie|x-api-key|x-auth-token|"
    r"x-csrftoken|x-csrf-token|x-xsrf-token)"
    r"(\s*:\s*)((?:(?!\\r|\\n|\"|\r|\n).)+)"
)
_URL_USERINFO_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*://)([^\s/@\"'<>]+)@")
_BEARER_RE = re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{6,}")
_JWT_RE = re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*")
_SENSITIVE_JSON_KV_RE = re.compile(
    rf'(?i)(["\'](?:{_SENSITIVE_KEY_ALT})["\']\s*:\s*)(?:"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\')'
)
_SENSITIVE_KV_RE = re.compile(
    rf"(?i)((?<![A-Za-z0-9])(?:{_SENSITIVE_KEY_ALT})(?![A-Za-z0-9])\s*[:=]\s*)"
    r"([\"']?)([^&\s,;\"'\r\n]+)\2"
)

_GENERIC_WAF_RE = re.compile(r"\b(?:waf|cloudflare|mod_security|blocked by waf|403 forbidden)\b")
_GENERIC_RATE_LIMIT_RE = re.compile(r"\b429\b|\btoo many requests\b|\brate[\s_-]*limit")
_GENERIC_AUTH_FAILURE_RE = re.compile(
    r"\b401\b|\bunauthorized\b|authentication required|session expired"
)
_SQLMAP_WAF_RE = re.compile(
    r"(?<!checking if the )(?:target is|appears to be) protected by some kind of waf/ips"
)
_SQLMAP_RATE_LIMIT_RE = re.compile(
    r"\b429\s*\(too many requests\)|\bhttp\s+error\s+429\b|\brate[\s_-]*limit"
)
_SQLMAP_AUTH_FAILURE_RE = re.compile(
    r"\b401\s*\(unauthorized\)|\bhttp\s+error\s+401\b|session expired|authentication required"
)
_SQLMAP_SERVER_ERROR_RE = re.compile(
    r"\b500\s*\(internal server error\)|\bhttp\s+error\s+500\b"
)

Runner = Callable[[list[str], float], Awaitable[tuple[int, bytes, bytes]]]


def detect_runtime_signals(text: str, *, sqlmap_mode: bool = False) -> dict[str, bool]:
    """Detect WAF, HTTP 429 rate-limit, 401 auth-failure, 500, and stability signals in tool logs.

    When ``sqlmap_mode=True``, tighter patterns are used to avoid false positives on
    SQLMap's own probe announcements and embedded payload numbers.
    """
    lowered = text.casefold()
    if sqlmap_mode:
        waf_detected = bool(
            "waf/ips identified" in lowered
            or "heuristics detected web application firewall" in lowered
            or _SQLMAP_WAF_RE.search(lowered)
        )
        rate_limited = bool(
            "http error codes detected during run:\n429" in lowered
            or _SQLMAP_RATE_LIMIT_RE.search(lowered)
        )
        auth_failure = bool(_SQLMAP_AUTH_FAILURE_RE.search(lowered))
        server_error = bool(
            "http error codes detected during run:\n500" in lowered
            or _SQLMAP_SERVER_ERROR_RE.search(lowered)
        )
        unstable = (
            "target url content is not stable" in lowered
            or "target url is not stable" in lowered
            or "responses are not consistent" in lowered
        )
        return {
            "waf_detected": waf_detected,
            "rate_limited": rate_limited,
            "auth_failure": auth_failure,
            "server_error": server_error,
            "unstable": unstable,
        }

    return {
        "waf_detected": bool(_GENERIC_WAF_RE.search(lowered)),
        "rate_limited": bool(_GENERIC_RATE_LIMIT_RE.search(lowered)),
        "auth_failure": bool(_GENERIC_AUTH_FAILURE_RE.search(lowered)),
        "server_error": False,
        "unstable": "connection reset" in lowered or "unstable" in lowered,
    }


def redact_sensitive_text(text: str) -> str:
    """Redact credentials, cookies, tokens, JWTs, userinfo, and secrets before persistence."""
    redacted = _SENSITIVE_HEADER_RE.sub(r"\1\2[REDACTED]", text)
    redacted = _ESCAPED_SENSITIVE_HEADER_RE.sub(r"\1\2[REDACTED]", redacted)
    redacted = _URL_USERINFO_RE.sub(r"\1[REDACTED]@", redacted)
    redacted = _BEARER_RE.sub(r"\1 [REDACTED]", redacted)
    redacted = _JWT_RE.sub("[REDACTED]", redacted)
    redacted = _SENSITIVE_JSON_KV_RE.sub(r'\1"[REDACTED]"', redacted)
    redacted = _SENSITIVE_KV_RE.sub(r"\1\2[REDACTED]\2", redacted)
    return redacted


def redact_url_secrets(url: str) -> str:
    """Strip/redact URL userinfo and sensitive query parameters before persistence."""
    try:
        split = urlsplit(url)
    except ValueError:
        return redact_sensitive_text(url)
    netloc = split.netloc
    if "@" in netloc:
        netloc = f"[REDACTED]@{netloc.rsplit('@', 1)[1]}"
    query = split.query
    if query:
        pairs = parse_qsl(query, keep_blank_values=True)
        redacted_pairs = [
            (
                key,
                "[REDACTED]"
                if key.casefold().replace("-", "_") in _SENSITIVE_QUERY_KEYS
                else value,
            )
            for key, value in pairs
        ]
        query = urlencode(redacted_pairs, safe="[]")
    rebuilt = urlunsplit((split.scheme, netloc, split.path, query, split.fragment))
    return redact_sensitive_text(rebuilt)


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


def validate_cookie_header(cookie_header: str) -> dict[str, str]:
    """Parse and validate an HTTP Cookie header string against injection/delimiters."""
    if any(ch in cookie_header for ch in "\r\n\x00"):
        raise ToolError("E_INVALID_ARGUMENT", "Cookie header contains forbidden characters")
    parsed: dict[str, str] = {}
    if not cookie_header.strip():
        return parsed
    for chunk in cookie_header.split(";"):
        part = chunk.strip()
        if not part:
            continue
        if "=" not in part:
            raise ToolError("E_INVALID_ARGUMENT", "Cookie header entry is invalid")
        name, value = part.split("=", 1)
        if any(ch in name for ch in "\r\n\x00=; \t") or not name.strip():
            raise ToolError("E_INVALID_ARGUMENT", "cookie name is invalid")
        if any(ch in value for ch in "\r\n\x00;"):
            raise ToolError("E_INVALID_ARGUMENT", "cookie value contains forbidden characters")
        parsed[name.strip()] = value.strip()
    return parsed


def split_raw_request(raw_request: str) -> tuple[str, str, dict[str, str], str]:
    """Split and strictly validate an HTTP/1.1 raw request into components."""
    normalized = raw_request.replace("\r\n", "\n")
    head, _, body = normalized.partition("\n\n")
    lines = head.split("\n")
    if not lines or " " not in lines[0] or any(ch in lines[0] for ch in "\r\n\x00"):
        raise ToolError("E_INVALID_ARGUMENT", "raw_request is not a valid HTTP/1.1 request")
    parts = lines[0].split(" ")
    if len(parts) < 2:
        raise ToolError("E_INVALID_ARGUMENT", "raw_request request-line is invalid")
    req_method = parts[0].strip().upper()
    req_target = parts[1].strip()
    if not req_method or not req_target:
        raise ToolError("E_INVALID_ARGUMENT", "raw_request request-line is invalid")
    headers: dict[str, str] = {}
    seen_headers: set[str] = set()
    for line in lines[1:]:
        if line == "":
            continue
        if ":" not in line:
            raise ToolError("E_INVALID_ARGUMENT", "raw_request contains malformed header line")
        key, value = line.split(":", 1)
        if (
            not key
            or key != key.strip()
            or any(ord(ch) <= 32 or ord(ch) == 127 or ch == ":" for ch in key)
        ):
            raise ToolError("E_INVALID_ARGUMENT", "raw_request header name is invalid")
        if any(ch in value for ch in "\r\n\x00"):
            raise ToolError("E_INVALID_ARGUMENT", "raw_request contains invalid header characters")
        lowered_key = key.casefold()
        if lowered_key in seen_headers:
            raise ToolError("E_INVALID_ARGUMENT", "raw_request contains duplicate header")
        seen_headers.add(lowered_key)
        headers[key] = value.strip()
    return req_method, req_target, validate_header_map(headers), body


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


def write_ephemeral_file(directory: Path, filename: str, content: str) -> Path:
    """Atomically create a temporary file with 0o600 permissions (no TOCTOU chmod)."""
    if (
        not isinstance(filename, str)
        or not filename
        or filename in {".", ".."}
        or "/" in filename
        or "\\" in filename
        or "\x00" in filename
    ):
        raise ToolError("E_INVALID_ARGUMENT", "ephemeral filename is invalid")
    target = Path(directory) / filename
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_BINARY", 0)
    )
    fd = os.open(target, flags, 0o600)
    try:
        stream = os.fdopen(fd, "wb")
    except Exception:
        with contextlib.suppress(OSError):
            os.close(fd)
        raise
    with stream:
        stream.write(content.encode("utf-8"))
    return target


def build_sanitized_subprocess_env() -> dict[str, str]:
    """Build a minimal allowlisted environment for Layer 6 child processes."""
    allowed = (
        _ALLOWED_ENV_KEYS + _WINDOWS_EXTRA_ENV_KEYS if os.name == "nt" else _ALLOWED_ENV_KEYS
    )
    return {key: os.environ[key] for key in allowed if key in os.environ}


def _kill_process_tree(process: asyncio.subprocess.Process) -> None:
    if os.name != "nt" and hasattr(os, "killpg") and hasattr(signal, "SIGKILL"):
        pid = getattr(process, "pid", None)
        if isinstance(pid, int) and pid > 0:
            with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                os.killpg(pid, signal.SIGKILL)
                return
    with contextlib.suppress(ProcessLookupError, OSError):
        process.kill()


async def _read_stream_capped(
    stream: asyncio.StreamReader | None,
    limit: int,
    *,
    tool_label: str,
) -> bytes:
    if stream is None:
        return b""
    chunks: list[bytes] = []
    total = 0
    chunk_size = max(1, min(65536, limit + 1))
    while True:
        chunk = await stream.read(chunk_size)
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise ToolError("E_TOOL_FAILED", f"{tool_label} output exceeded the size limit")
        chunks.append(chunk)
    return b"".join(chunks)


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
    max_output_bytes: int = MAX_OUTPUT_BYTES,
) -> tuple[int, bytes, bytes]:
    """Execute a bounded subprocess without shell interpolation or env leakage.

    Isolates child stdin from the parent process (defaulting to ``DEVNULL``),
    sanitizes child environment variables via ``build_sanitized_subprocess_env``,
    streams stdout/stderr under a strict byte cap, and kills the POSIX process
    group on timeout, overflow, or cancellation.
    """
    master_fd: int | None = None
    slave_fd: int | None = None
    stdin_arg: int = asyncio.subprocess.DEVNULL
    if use_pty_stdin and hasattr(os, "openpty"):
        master_fd, slave_fd = os.openpty()
        stdin_arg = slave_fd

    exec_kwargs: dict[str, Any] = {
        "stdin": stdin_arg,
        "stdout": asyncio.subprocess.PIPE,
        "stderr": asyncio.subprocess.PIPE,
        "env": build_sanitized_subprocess_env(),
    }
    if os.name != "nt":
        exec_kwargs["start_new_session"] = True

    try:
        try:
            process = await asyncio.create_subprocess_exec(*argv, **exec_kwargs)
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

        stdout_task = asyncio.create_task(
            _read_stream_capped(process.stdout, max_output_bytes, tool_label=tool_label)
        )
        stderr_task = asyncio.create_task(
            _read_stream_capped(process.stderr, max_output_bytes, tool_label=tool_label)
        )
        wait_task = asyncio.create_task(process.wait())
        tasks = (stdout_task, stderr_task, wait_task)

        async def _abort_and_reap(*, cancel_wait_immediately: bool = False) -> None:
            _kill_process_tree(process)
            for task in (stdout_task, stderr_task):
                if not task.done():
                    task.cancel()
            if cancel_wait_immediately:
                if not wait_task.done():
                    wait_task.cancel()
            else:
                with contextlib.suppress(Exception, TimeoutError):
                    await asyncio.wait_for(asyncio.shield(wait_task), timeout=2.0)
                if not wait_task.done():
                    wait_task.cancel()
            transport = getattr(process, "_transport", None)
            if transport is not None:
                with contextlib.suppress(Exception):
                    transport.close()
            await asyncio.gather(*tasks, return_exceptions=True)

        try:
            done, pending = await asyncio.wait_for(
                asyncio.wait(tasks, return_when=asyncio.FIRST_EXCEPTION),
                timeout=timeout,
            )
            for task in done:
                exc = task.exception()
                if exc is not None:
                    raise exc
            if pending:
                await asyncio.wait_for(asyncio.gather(*pending), timeout=timeout)
        except TimeoutError as exc:
            await _abort_and_reap()
            raise ToolError("E_TIMEOUT", f"{tool_label} execution timed out") from exc
        except asyncio.CancelledError:
            await _abort_and_reap(cancel_wait_immediately=True)
            raise
        except BaseException:
            await _abort_and_reap()
            raise

        return process.returncode or 0, stdout_task.result(), stderr_task.result()
    finally:
        if slave_fd is not None:
            with contextlib.suppress(OSError):
                os.close(slave_fd)
        if master_fd is not None:
            with contextlib.suppress(OSError):
                os.close(master_fd)
