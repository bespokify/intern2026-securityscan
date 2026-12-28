"""Centralized secret/credential redaction helpers shared across M1, M2, Canary, M3, and AI."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

SENSITIVE_HEADER_NAMES: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-access-token",
        "x-csrftoken",
        "x-csrf-token",
        "x-xsrf-token",
    }
)

_SENSITIVE_KEY_TOKENS: tuple[str, ...] = (
    "token",
    "secret",
    "auth",
    "cookie",
    "session",
    "api-key",
    "api_key",
    "apikey",
    "password",
    "passwd",
    "jwt",
    "private_key",
)

_BEARER_TOKEN_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*")
_BASIC_AUTH_RE = re.compile(r"(?i)\bBasic\s+[A-Za-z0-9+/=]{6,}")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b")
_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]+-----[\s\S]*?(?:-----END [A-Z0-9 ]+-----|$)"
)
_URL_USERINFO_RE = re.compile(r"(https?://)([^/\s?#]+)@")
_JSON_SECRET_RE = re.compile(
    r"(?i)"
    r'("(?:password|passwd|secret|token|access_token|refresh_token|id_token|auth_token|'
    r'api_secret|api[-_]?key|apikey|x-api-key|connect\.sid|'
    r'x-csrftoken|x-csrf-token|x-xsrf-token|csrf(?:middleware)?token|xsrf[-_]?token|'
    r'client_secret|authorization|private[-_]?key|cookie|session_?id|jwt)"\s*:\s*)'
    r'"(?:\\.|[^"\\])*"'
)
_COOKIE_KV_RE = re.compile(
    r"(?i)(?:^|(?<=[\s?&;,#]))"
    r"([A-Za-z0-9_.-]*(?:session|session_id|sessionid|sid|jwt|token|auth|api[-_]?key|apikey|secret|password|passwd))"
    r"=([^\s;,&\"']+)"
)
_HEADER_LINE_RE = re.compile(
    r"(?im)^((?:proxy-)?authorization|cookie|set-cookie|x-api-key|x-auth-token|"
    r"x-access-token|x-csrftoken|x-csrf-token|x-xsrf-token)"
    r"(\s*:\s*)([^\r\n]+)"
)
_ALREADY_REDACTED_AUTH_RE = re.compile(r"(?i)^(?:Bearer|Basic)\s+\[REDACTED\]$")
_ALREADY_REDACTED_AUTH_PREFIX_RE = re.compile(r"(?i)^(?:Bearer|Basic)\s+\[REDACTED\]\s+(.*)$")
_SAFE_REDACTED_TOKEN_RE = re.compile(
    r"^(?:\[REDACTED(?:_[A-Z]+)?\]|"
    r"https?://\[REDACTED\]@[^\s?#]+(?:\?(?:[^=&\s]+=\[REDACTED\]&?)+)?)$"
)


def _scrub_header_line(match: re.Match[str]) -> str:
    name, sep, value = match.group(1), match.group(2), match.group(3)
    if name.casefold() in {"authorization", "proxy-authorization"}:
        stripped = value.strip()
        if _ALREADY_REDACTED_AUTH_RE.fullmatch(stripped):
            return match.group(0)
        prefix_match = _ALREADY_REDACTED_AUTH_PREFIX_RE.match(stripped)
        if prefix_match is not None:
            trailing = prefix_match.group(1).split()
            if trailing and all(_SAFE_REDACTED_TOKEN_RE.fullmatch(tok) for tok in trailing):
                return match.group(0)
    return f"{name}{sep}[REDACTED]"


def is_sensitive_key(name: str) -> bool:
    """Return True if a header, query parameter, or JSON key name likely holds a secret."""
    low = name.casefold().strip()
    return (
        low in SENSITIVE_HEADER_NAMES
        or low == "sid"
        or low.endswith((".sid", "_sid", "-sid", "sessionid"))
        or any(tok in low for tok in _SENSITIVE_KEY_TOKENS)
    )


def redact_text(text: str, *, max_chars: int = 500) -> str:
    """Scrub bearer/Basic tokens, JWTs, PEM blocks, URL userinfo, headers, and secret k/v pairs."""
    if not text:
        return ""
    cleaned = _PEM_BLOCK_RE.sub("[REDACTED_PEM]", text)
    cleaned = _BEARER_TOKEN_RE.sub("Bearer [REDACTED]", cleaned)
    cleaned = _BASIC_AUTH_RE.sub("Basic [REDACTED]", cleaned)
    cleaned = _JWT_RE.sub("[REDACTED_JWT]", cleaned)
    cleaned = _URL_USERINFO_RE.sub(r"\1[REDACTED]@", cleaned)
    cleaned = _JSON_SECRET_RE.sub(r'\1"[REDACTED]"', cleaned)
    cleaned = _COOKIE_KV_RE.sub(r"\1=[REDACTED]", cleaned)
    cleaned = _HEADER_LINE_RE.sub(_scrub_header_line, cleaned)
    if len(cleaned) > max_chars:
        return cleaned[:max_chars] + "...[truncated]"
    return cleaned


def redact_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """Return a copy of HTTP headers with credential/session values replaced by [REDACTED]."""
    out: dict[str, str] = {}
    for k, v in headers.items():
        key = str(k)
        val = str(v)
        if is_sensitive_key(key):
            out[key] = "[REDACTED]"
        else:
            out[key] = redact_text(val, max_chars=300)
    return out


def redact_url(url: str) -> str:
    """Scrub userinfo and sensitive query parameter values from a URL."""
    if not url:
        return ""
    try:
        parts = urlsplit(url)
        netloc = parts.netloc
        if "@" in netloc:
            _, host_part = netloc.rsplit("@", 1)
            netloc = f"[REDACTED]@{host_part}"
        query = parts.query
        if query:
            redacted_pairs: list[tuple[str, str]] = []
            for k, v in parse_qsl(query, keep_blank_values=True):
                redacted_pairs.append((k, "[REDACTED]" if is_sensitive_key(k) else v))
            query = urlencode(redacted_pairs, safe="[]")
        fragment = parts.fragment
        if fragment:
            if "=" in fragment:
                if fragment.startswith("/") and "?" in fragment:
                    frag_path, frag_query = fragment.split("?", 1)
                    redacted_frag_pairs = [
                        (
                            k,
                            "[REDACTED]"
                            if is_sensitive_key(k)
                            else redact_text(v, max_chars=max(len(v), 500)),
                        )
                        for k, v in parse_qsl(frag_query, keep_blank_values=True)
                    ]
                    fragment = f"{frag_path}?{urlencode(redacted_frag_pairs, safe='[]')}"
                else:
                    redacted_frag_pairs = [
                        (
                            k,
                            "[REDACTED]"
                            if is_sensitive_key(k)
                            else redact_text(v, max_chars=max(len(v), 500)),
                        )
                        for k, v in parse_qsl(fragment, keep_blank_values=True)
                    ]
                    fragment = (
                        urlencode(redacted_frag_pairs, safe="[]")
                        if redacted_frag_pairs
                        else redact_text(fragment, max_chars=max(len(fragment), 500))
                    )
            else:
                fragment = redact_text(fragment, max_chars=max(len(fragment), 500))
        return urlunsplit((parts.scheme, netloc, parts.path, query, fragment))
    except ValueError:
        return redact_text(url, max_chars=max(len(url), 500))


def redact_json(value: Any, *, max_str_chars: int = 300) -> Any:
    """Recursively mask sensitive keys and scrub secret tokens in JSON-like structures."""
    if isinstance(value, Mapping):
        return {
            str(k): (
                "[REDACTED]"
                if is_sensitive_key(str(k))
                else redact_json(v, max_str_chars=max_str_chars)
            )
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [redact_json(item, max_str_chars=max_str_chars) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_json(item, max_str_chars=max_str_chars) for item in value)
    if isinstance(value, str):
        return redact_text(value, max_chars=max_str_chars)
    return value


__all__ = [
    "SENSITIVE_HEADER_NAMES",
    "is_sensitive_key",
    "redact_headers",
    "redact_json",
    "redact_text",
    "redact_url",
]
