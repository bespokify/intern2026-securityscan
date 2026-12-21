"""Request building, parameter validation, and CSRF form preflight for Layer 6 SQLMap."""

from __future__ import annotations

import json
import re
from collections.abc import Awaitable, Callable, Sequence
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urlencode, urljoin, urlsplit

import httpx

from .._urls import same_origin
from ..errors import ToolError
from ._common import (
    format_cookie_header,
    header_get_ci,
    header_set_ci,
    set_form_param,
    set_query_param,
    split_raw_request,
    validate_cookie_header,
    validate_cookie_map,
    validate_header_map,
)

MAX_INJECTION_HINT_LENGTH = 64
MIN_UNION_COLUMNS = 1
MAX_UNION_COLUMNS = 20
_MAX_PREFLIGHT_BYTES = 256_000
_CLI_FLAG_LIKE_RE = re.compile(r"^\s*-+[A-Za-z]")
_DBMS_HINT_RE = re.compile(r"^[A-Za-z0-9 _.-]{1,40}$")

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

ProbeCallable = Callable[..., Awaitable[dict[str, Any]]]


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
    if not cleaned or cleaned.startswith("-") or not _DBMS_HINT_RE.fullmatch(cleaned):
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

    if "." in parameter_name:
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

    caller_host = header_get_ci(merged_headers, "Host")
    if caller_host is not None:
        _assert_matching_host(caller_host, split.netloc)

    if raw_request:
        _raw_method, raw_target, raw_headers, raw_body = split_raw_request(raw_request)
        if raw_target:
            _assert_origin_form_target(raw_target)
        validated_raw_headers = validate_header_map(raw_headers)
        raw_host = header_get_ci(validated_raw_headers, "Host")
        if raw_host is not None:
            _assert_matching_host(raw_host, split.netloc)
        raw_cookie = header_get_ci(validated_raw_headers, "Cookie")
        if raw_cookie is not None:
            validate_cookie_header(raw_cookie)
        if not req_body and raw_body:
            req_body = raw_body
        if raw_target and split.query == "" and "?" in raw_target:
            req_path = raw_target
        for h_name, h_val in validated_raw_headers.items():
            if header_get_ci(merged_headers, h_name) is None:
                merged_headers[h_name] = h_val

    merged_cookie_hdr = header_get_ci(merged_headers, "Cookie")
    if merged_cookie_hdr is not None:
        validate_cookie_header(merged_cookie_hdr)

    _reject_unexpected_markers(
        req_path=req_path,
        req_body=req_body,
        headers=merged_headers,
        cookies=merged_cookies,
        sample_value=sample_value,
    )

    if header_get_ci(merged_headers, "Host") is None:
        header_set_ci(merged_headers, "Host", split.netloc)

    level = 1
    p_flag: str | None = parameter_name

    if parameter_location == "QUERY":
        updated_url = _ensure_query_param(target, parameter_name, sample_value)
        u_split = urlsplit(updated_url)
        req_path = f"{u_split.path or '/'}{f'?{u_split.query}' if u_split.query else ''}"
    elif parameter_location == "FORM":
        req_body = _ensure_form_body(req_body, parameter_name, sample_value)
        if header_get_ci(merged_headers, "Content-Type") is None:
            header_set_ci(merged_headers, "Content-Type", "application/x-www-form-urlencoded")
    elif parameter_location == "JSON_BODY":
        req_body, used_marker = _ensure_json_body(req_body, parameter_name, sample_value)
        if header_get_ci(merged_headers, "Content-Type") is None:
            header_set_ci(merged_headers, "Content-Type", "application/json")
        if used_marker:
            p_flag = None
    elif parameter_location == "COOKIE":
        merged_cookies.setdefault(parameter_name, sample_value)
        level = 2
    elif parameter_location == "HEADER":
        existing_value = header_get_ci(merged_headers, parameter_name) or sample_value
        if parameter_name.casefold() in BUILTIN_LEVEL3_HEADERS:
            header_set_ci(merged_headers, parameter_name, existing_value)
            level = 3
        else:
            marked = existing_value if "*" in existing_value else f"{existing_value}*"
            header_set_ci(merged_headers, parameter_name, marked)
            level = 1
            p_flag = None

    if merged_cookies:
        existing_cookie_hdr = header_get_ci(merged_headers, "Cookie")
        header_set_ci(
            merged_headers,
            "Cookie",
            format_cookie_header(existing_cookie_hdr, merged_cookies),
        )

    if req_body:
        header_set_ci(merged_headers, "Content-Length", str(len(req_body.encode("utf-8"))))

    lines = [f"{method} {req_path} HTTP/1.1"]
    for h_name, h_val in merged_headers.items():
        lines.append(f"{h_name}: {h_val}")
    raw_http = "\r\n".join(lines) + "\r\n\r\n" + req_body
    return raw_http, level, p_flag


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
    cookie_hdr = header_get_ci(headers, "Cookie") or ""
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
        existing_cookie = header_get_ci(req_headers, "Cookie")
        header_set_ci(req_headers, "Cookie", format_cookie_header(existing_cookie, cookies))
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
    parser.feed(body_text[:_MAX_PREFLIGHT_BYTES])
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
