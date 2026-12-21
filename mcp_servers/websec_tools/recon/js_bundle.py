"""Bounded same-origin JavaScript bundle endpoint and parameter extractor (Layer 6)."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from functools import lru_cache
from html.parser import HTMLParser
from typing import Any
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit

import httpx

from .._headers import validate_http_headers
from .._http import read_bounded_stream
from .._urls import normalize_path, origin_identity, same_origin
from ..errors import ToolError, envelope, safe_message
from ..probes import _validate_target

DEFAULT_MAX_FILES = 15
DEFAULT_MAX_BYTES_PER_FILE = 2_000_000
DEFAULT_MAX_TOTAL_BYTES = 10_000_000
DEFAULT_TIMEOUT_SECONDS = 15.0
MAX_OBJECT_SCAN_CHARS = 4096

_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
_STATIC_ASSET_SUFFIXES = (
    ".js",
    ".mjs",
    ".cjs",
    ".css",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".webp",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".otf",
    ".map",
    ".mp4",
    ".webm",
    ".mp3",
    ".pdf",
    ".zip",
)

_TEMPLATE_EXPR_RE = re.compile(r"\$\{[^}]*\}")
_LEADING_HOST_TEMPLATE_RE = re.compile(r"^\$\{[^}]{1,80}\}(?=/)")
_IDENT_RE = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$-]{0,63}$")
_PARAM_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")

# Explicit HTTP client call starters (allow minified receiver e.g. `e.http.post(r+"/rest/...", n)`)
_CLIENT_METHOD_RE = re.compile(
    r"\b(?:axios|(?:[A-Za-z_$][A-Za-z0-9_$]{0,31}\.)?(?:http|httpClient|api|client))\."
    r"(get|post|put|patch|delete|head|options)\s*(?:<[^>]{1,120}>)?\s*\(\s*"
    r"(?:[A-Za-z0-9_$.]{1,64}\s*\+\s*)?"
    r"(?P<quote>['\"`])(?P<url>[^'\"`\r\n]{1,512})(?P=quote)",
    re.IGNORECASE,
)
_FORMGROUP_RE = re.compile(r"\bFormGroup\s*\(\s*\{")
_NEARBY_FORMGROUP_WINDOW = 1500
_MAX_FORMGROUP_KEYS = 10
_JS_NON_PAYLOAD_KEYWORDS = frozenset(
    {"null", "undefined", "true", "false", "void", "this", "new", "typeof"}
)
_LEADING_IDENT_RE = re.compile(r"([A-Za-z_$][A-Za-z0-9_$]*)")
_GENERIC_JS_METHOD_NAMES = frozenset(
    {
        "get",
        "post",
        "put",
        "patch",
        "delete",
        "head",
        "options",
        "request",
        "fetch",
        "send",
        "call",
        "apply",
        "bind",
        "map",
        "filter",
        "reduce",
        "find",
        "push",
        "then",
        "catch",
        "next",
        "emit",
        "init",
        "load",
        "save",
        "test",
        "exec",
        "function",
        "with",
        "switch",
        "while",
        "foreach",
    }
)
_ENCLOSING_METHOD_RE = re.compile(
    r"(?<![A-Za-z0-9_$.])([A-Za-z_$][A-Za-z0-9_$]{0,31})\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\)\s*$"
)
_MAX_WRAPPER_CALL_SITES = 20
_MAX_WRAPPER_LOOKUPS = 50


@lru_cache(maxsize=128)
def _wrapper_call_regex(method_name: str) -> re.Pattern[str]:
    return re.compile(rf"\.{re.escape(method_name)}\s*\(\s*")


@lru_cache(maxsize=128)
def _wrapper_assign_regex(ref_expr: str) -> re.Pattern[str]:
    return re.compile(rf"(?<![A-Za-z0-9_$.]){re.escape(ref_expr)}\s*=\s*\{{")


def _find_enclosing_brace_open(text: str, pos: int, max_lookback: int = 240) -> int | None:
    """Walk backward from *pos* tracking brace balance to find the immediately enclosing '{'."""
    depth = 0
    floor = max(0, pos - max_lookback)
    for idx in range(pos - 1, floor - 1, -1):
        ch = text[idx]
        if ch == "}":
            depth += 1
        elif ch == "{":
            if depth == 0:
                return idx
            depth -= 1
    return None


def _infer_service_wrapper_body_keys(
    js_text: str,
    call_start: int,
    arg_ident: str,
    *,
    cache: dict[tuple[str, str], list[str]] | None = None,
) -> list[str]:
    """Infer JSON body keys from callers of a 1-hop JS service wrapper method."""
    brace_idx = _find_enclosing_brace_open(js_text, call_start, max_lookback=240)
    if brace_idx is None:
        return []
    header_slice = js_text[max(0, brace_idx - 120) : brace_idx]
    method_match = _ENCLOSING_METHOD_RE.search(header_slice)
    if method_match is None:
        return []
    method_name, param_name = method_match.group(1), method_match.group(2)
    if (
        len(method_name) < 4
        or param_name != arg_ident
        or method_name.casefold() in _GENERIC_JS_METHOD_NAMES
        or method_name in _JS_NON_PAYLOAD_KEYWORDS
    ):
        return []

    cache_key = (method_name, arg_ident)
    if cache is not None and cache_key in cache:
        return list(cache[cache_key])

    keys: list[str] = []
    call_re = _wrapper_call_regex(method_name)
    for idx, c_match in enumerate(call_re.finditer(js_text)):
        if idx >= _MAX_WRAPPER_CALL_SITES or len(keys) >= _MAX_FORMGROUP_KEYS:
            break
        arg_pos = c_match.end()
        if arg_pos >= len(js_text):
            continue
        if js_text[arg_pos] == "{":
            extracted = _extract_balanced(js_text, arg_pos, "{", "}")
            if extracted is not None:
                for k in _extract_object_keys(extracted[0]):
                    if k not in keys:
                        keys.append(k)
        else:
            ref_m = re.match(r"((?:this\.)?[A-Za-z_$][A-Za-z0-9_$]*)", js_text[arg_pos:])
            if ref_m is None:
                continue
            ref_expr = ref_m.group(1)
            if ref_expr in _JS_NON_PAYLOAD_KEYWORDS:
                continue
            assign_win = js_text[max(0, c_match.start() - 800) : c_match.start()]
            assign_matches = list(_wrapper_assign_regex(ref_expr).finditer(assign_win))
            if assign_matches:
                last_assign = assign_matches[-1]
                extracted = _extract_balanced(assign_win, last_assign.end() - 1, "{", "}")
                if extracted is not None:
                    for k in _extract_object_keys(extracted[0]):
                        if k not in keys:
                            keys.append(k)
    result = keys[:_MAX_FORMGROUP_KEYS]
    if cache is not None:
        cache[cache_key] = result
    return list(result)
_FETCH_CALL_RE = re.compile(
    r"\bfetch\s*\(\s*(?:[A-Za-z0-9_$.]{1,64}\s*\+\s*)?"
    r"(?P<quote>['\"`])(?P<url>[^'\"`\r\n]{1,512})(?P=quote)",
    re.IGNORECASE,
)
_FETCH_METHOD_RE = re.compile(
    r"\bmethod\s*:\s*['\"`](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)['\"`]",
    re.IGNORECASE,
)
_JSON_STRINGIFY_BODY_RE = re.compile(r"\bbody\s*:\s*JSON\.stringify\s*\(\s*\{")
_LITERAL_BODY_RE = re.compile(r"\b(?:body|data|params)\s*:\s*\{")

# Standalone quoted API path literals (relative or absolute)
_STANDALONE_API_RE = re.compile(
    r"(?P<quote>['\"`])(?P<url>"
    r"(?:https?://[^'\"`\s]{1,256})?"
    r"/(?:api|rest|v\d+|graphql|auth|profile|admin|users|products|search|login|register|"
    r"checkout|orders|feedback|basket|baskets|cards|addresses|complaints|recycles|"
    r"deluxe|wallet|security|2fa|whoami)"
    r"(?:/[^'\"`\s]{0,256})?(?:\?[^'\"`\s]{0,256})?"
    r")(?P=quote)",
    re.IGNORECASE,
)


class _ScriptSrcParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.script_srcs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "script":
            return
        for name, value in attrs:
            if name.lower() == "src" and value and value.strip():
                self.script_srcs.append(value.strip())
                break


def _canonical_origin(url: str) -> str:
    identity = origin_identity(url)
    if identity is None:
        return ""
    scheme, host, port = identity
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    is_default = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    netloc = host if is_default else f"{host}:{port}"
    return urlunsplit((scheme, netloc, "", "", ""))


def _extract_balanced(
    text: str, open_idx: int, open_ch: str, close_ch: str
) -> tuple[str, int] | None:
    """Extract balanced delimited text starting at `open_idx`, respecting strings."""
    if open_idx >= len(text) or text[open_idx] != open_ch:
        return None
    depth = 0
    in_quote: str | None = None
    escaped = False
    limit = min(len(text), open_idx + MAX_OBJECT_SCAN_CHARS)
    for idx in range(open_idx, limit):
        ch = text[idx]
        if in_quote is not None:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            continue
        if ch in {"'", '"', "`"}:
            in_quote = ch
        elif ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : idx], idx + 1
    return None


def _extract_object_keys(obj_inner: str) -> list[str]:
    """Extract top-level property keys from a JS object literal body."""
    keys: list[str] = []
    depth = 0
    in_quote: str | None = None
    escaped = False
    segments: list[str] = []
    start = 0
    for idx, ch in enumerate(obj_inner):
        if in_quote is not None:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            continue
        if ch in {"'", '"', "`"}:
            in_quote = ch
        elif ch in {"{", "[", "("}:
            depth += 1
        elif ch in {"}", "]", ")"}:
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            segments.append(obj_inner[start:idx])
            start = idx + 1
    segments.append(obj_inner[start:])

    for raw_seg in segments:
        seg = raw_seg.strip()
        if not seg or seg.startswith("..."):
            continue
        if ":" in seg:
            raw_key = seg.split(":", 1)[0].strip()
            if (
                len(raw_key) >= 2
                and raw_key[0] == raw_key[-1]
                and raw_key[0] in {"'", '"'}
            ):
                raw_key = raw_key[1:-1].strip()
            if _PARAM_NAME_RE.match(raw_key):
                keys.append(raw_key)
        elif _IDENT_RE.match(seg):
            keys.append(seg)
    return keys


def _normalize_extracted_url(raw_url: str, base_origin: str) -> tuple[str, list[str]] | None:
    candidate = _LEADING_HOST_TEMPLATE_RE.sub("", raw_url.strip())
    if not candidate:
        return None
    base_identity = origin_identity(base_origin)
    if base_identity is None:
        return None

    if candidate.startswith("//"):
        candidate = f"{base_identity[0]}:{candidate}"

    if candidate.startswith(("http://", "https://")):
        if not same_origin(candidate, base_origin):
            return None
        parsed = urlsplit(candidate)
        raw_path = parsed.path or "/"
        raw_query = parsed.query
    elif candidate.startswith("/"):
        without_frag = candidate.split("#", 1)[0]
        if "?" in without_frag:
            raw_path, raw_query = without_frag.split("?", 1)
        else:
            raw_path, raw_query = without_frag, ""
    else:
        return None

    # Replace JS template interpolations in paths with `{param}`
    cleaned_path = _TEMPLATE_EXPR_RE.sub("{param}", raw_path)
    if any(ch.isspace() for ch in cleaned_path):
        return None
    norm_path = normalize_path(cleaned_path)
    lower_path = norm_path.lower()
    if any(lower_path.endswith(suffix) for suffix in _STATIC_ASSET_SUFFIXES):
        return None

    query_params: list[str] = []
    if raw_query:
        cleaned_query = _TEMPLATE_EXPR_RE.sub("1", raw_query)
        for name, _value in parse_qsl(cleaned_query, keep_blank_values=True):
            name = name.strip()
            if name and _PARAM_NAME_RE.match(name):
                query_params.append(name)

    return norm_path, sorted(set(query_params))


def _skip_to_next_arg(text: str, pos: int) -> int | None:
    """Advance from after the URL literal to the start of the second call argument."""
    depth = 0
    in_quote: str | None = None
    escaped = False
    limit = min(len(text), pos + 512)
    for idx in range(pos, limit):
        ch = text[idx]
        if in_quote is not None:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            continue
        if ch in {"'", '"', "`"}:
            in_quote = ch
        elif ch in {"(", "[", "{"}:
            depth += 1
        elif ch in {")", "]", "}"}:
            if depth == 0:
                return None
            depth -= 1
        elif ch == "," and depth == 0:
            next_idx = idx + 1
            while next_idx < limit and text[next_idx].isspace():
                next_idx += 1
            return next_idx
    return None


def _span_overlaps(start: int, end: int, spans: list[tuple[int, int]]) -> bool:
    return any(not (end <= s or start >= e) for s, e in spans)


def extract_endpoints_from_js(js_text: str, *, base_origin: str) -> list[dict[str, Any]]:
    """Extract deduplicated same-origin API endpoints & parameters from JS source text."""
    if not js_text or origin_identity(base_origin) is None:
        return []

    merged: dict[tuple[str, str], dict[str, set[str]]] = {}
    consumed_spans: list[tuple[int, int]] = []
    wrapper_cache: dict[tuple[str, str], list[str]] = {}
    wrapper_lookups = 0

    def _record(
        method: str, path: str, query_params: Sequence[str], body_params: Sequence[str]
    ) -> None:
        method_upper = method.upper()
        if method_upper not in _HTTP_METHODS:
            return
        if path == "/" and not query_params and not body_params:
            return
        bucket = merged.setdefault(
            (method_upper, path),
            {"query_params": set(), "body_params": set()},
        )
        bucket["query_params"].update(query_params)
        bucket["body_params"].update(body_params)

    # 1. Explicit client method calls: axios.post(...), this.http.get(...), httpClient.delete(...)
    for match in _CLIENT_METHOD_RE.finditer(js_text):
        method = match.group(1).upper()
        normalized = _normalize_extracted_url(match.group("url"), base_origin)
        if normalized is None:
            consumed_spans.append((match.start("url"), match.end("url")))
            continue
        path, query_params = normalized
        body_params: list[str] = []
        consumed_spans.append((match.start("url"), match.end("url")))

        next_arg = _skip_to_next_arg(js_text, match.end())
        if next_arg is not None and next_arg < len(js_text) and js_text[next_arg] == "{":
            extracted = _extract_balanced(js_text, next_arg, "{", "}")
            if extracted is not None:
                obj_inner, _end_pos = extracted
                if method in {"POST", "PUT", "PATCH"}:
                    body_params.extend(_extract_object_keys(obj_inner))
                else:
                    # e.g. axios.get(url, { params: { foo: 1 } })
                    params_match = re.search(r"\bparams\s*:\s*\{", obj_inner)
                    if params_match is not None:
                        nested = _extract_balanced(obj_inner, params_match.end() - 1, "{", "}")
                        if nested is not None:
                            query_params = sorted(
                                set(query_params) | set(_extract_object_keys(nested[0]))
                            )
        elif (
            next_arg is not None
            and next_arg < len(js_text)
            and method in {"POST", "PUT", "PATCH"}
            and (js_text[next_arg].isalpha() or js_text[next_arg] in {"_", "$"})
        ):
            ident_m = _LEADING_IDENT_RE.match(js_text, next_arg)
            ident_tok = ident_m.group(1) if ident_m else ""
            if ident_tok and ident_tok not in _JS_NON_PAYLOAD_KEYWORDS:
                win_start = max(0, match.start() - _NEARBY_FORMGROUP_WINDOW)
                win_end = min(len(js_text), match.end() + _NEARBY_FORMGROUP_WINDOW)
                window = js_text[win_start:win_end]
                fg_matches = list(_FORMGROUP_RE.finditer(window))
                if fg_matches:
                    call_rel = match.start() - win_start
                    nearest = min(fg_matches, key=lambda m: abs(m.start() - call_rel))
                    extracted = _extract_balanced(window, nearest.end() - 1, "{", "}")
                    if extracted is not None:
                        body_params.extend(_extract_object_keys(extracted[0])[:_MAX_FORMGROUP_KEYS])
            if not body_params and wrapper_lookups < _MAX_WRAPPER_LOOKUPS:
                wrapper_lookups += 1
                body_params.extend(
                    _infer_service_wrapper_body_keys(
                        js_text, match.start(), ident_tok, cache=wrapper_cache
                    )
                )
        _record(method, path, query_params, body_params)

    # 2. fetch(url[, options]) calls
    for match in _FETCH_CALL_RE.finditer(js_text):
        normalized = _normalize_extracted_url(match.group("url"), base_origin)
        consumed_spans.append((match.start("url"), match.end("url")))
        if normalized is None:
            continue
        path, query_params = normalized
        method = "GET"
        body_params = []

        next_arg = _skip_to_next_arg(js_text, match.end())
        if next_arg is not None and next_arg < len(js_text) and js_text[next_arg] == "{":
            extracted = _extract_balanced(js_text, next_arg, "{", "}")
            if extracted is not None:
                opts_inner, _end_pos = extracted
                method_match = _FETCH_METHOD_RE.search(opts_inner)
                if method_match is not None:
                    method = method_match.group(1).upper()
                stringify_match = _JSON_STRINGIFY_BODY_RE.search(opts_inner)
                if stringify_match is not None:
                    body_obj = _extract_balanced(opts_inner, stringify_match.end() - 1, "{", "}")
                    if body_obj is not None:
                        body_params.extend(_extract_object_keys(body_obj[0]))
                else:
                    lit_match = _LITERAL_BODY_RE.search(opts_inner)
                    if lit_match is not None:
                        body_obj = _extract_balanced(opts_inner, lit_match.end() - 1, "{", "}")
                        if body_obj is not None:
                            body_params.extend(_extract_object_keys(body_obj[0]))
        _record(method, path, query_params, body_params)

    # 3. Standalone quoted API route literals (skipped if already consumed by explicit calls)
    for match in _STANDALONE_API_RE.finditer(js_text):
        if _span_overlaps(match.start("url"), match.end("url"), consumed_spans):
            continue
        normalized = _normalize_extracted_url(match.group("url"), base_origin)
        if normalized is None:
            continue
        path, query_params = normalized
        _record("GET", path, query_params, [])

    return [
        {
            "method": method,
            "path": path,
            "query_params": sorted(bucket["query_params"]),
            "body_params": sorted(bucket["body_params"]),
        }
        for (method, path), bucket in sorted(merged.items())
    ]


def _extract_script_srcs_from_html(html_text: str, base_url: str) -> list[str]:
    parser = _ScriptSrcParser()
    parser.feed(html_text)
    return [urljoin(base_url, src) for src in parser.script_srcs]


async def _read_bounded_stream(
    client: httpx.AsyncClient,
    url: str,
    *,
    headers: dict[str, str] | None,
    max_bytes: int,
) -> tuple[int, str, bytes, bool]:
    """Stream-download a single HTTP GET response up to `max_bytes`."""
    async with client.stream("GET", url, headers=headers) as response:
        status = response.status_code
        final_url = str(response.url)
        body_bytes, was_truncated = await read_bounded_stream(response, max_bytes)
    return status, final_url, body_bytes, was_truncated


async def extract_js_bundle_surface(
    target_url: str,
    *,
    script_urls: Sequence[str] | None = None,
    headers: Mapping[str, str] | None = None,
    max_files: int = DEFAULT_MAX_FILES,
    max_bytes_per_file: int = DEFAULT_MAX_BYTES_PER_FILE,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Fetch and parse bounded same-origin JS bundles to extract API endpoints and parameters."""
    _validate_target(target_url)
    validated_headers = validate_http_headers(headers, label="request headers")
    if max_files < 0:
        raise ToolError("E_INVALID_ARGUMENT", "max_files must be non-negative")
    if max_bytes_per_file <= 0 or max_total_bytes <= 0:
        raise ToolError("E_INVALID_ARGUMENT", "byte limits must be positive")
    if timeout_seconds <= 0:
        raise ToolError("E_INVALID_ARGUMENT", "timeout_seconds must be positive")

    origin = _canonical_origin(target_url)
    truncated = False
    warnings: list[str] = []
    scripts_scanned: list[str] = []
    merged_endpoints: dict[tuple[str, str], dict[str, set[str]]] = {}
    total_bytes_read = 0

    async with httpx.AsyncClient(
        timeout=timeout_seconds,
        follow_redirects=False,
        transport=transport,
    ) as client:
        candidate_urls: list[str] = []
        if script_urls is None:
            try:
                status, final_url, html_bytes, html_truncated = await _read_bounded_stream(
                    client,
                    target_url,
                    headers=validated_headers,
                    max_bytes=min(max_bytes_per_file, max_total_bytes),
                )
                if html_truncated:
                    truncated = True
                if 200 <= status < 300:
                    html_text = html_bytes.decode("utf-8", errors="replace")
                    candidate_urls = _extract_script_srcs_from_html(html_text, final_url)
                else:
                    warnings.append(f"target HTML returned HTTP {status}")
            except httpx.HTTPError as exc:
                warnings.append(f"target HTML fetch failed: {safe_message(exc)}")
        else:
            candidate_urls = [
                urljoin(target_url, str(raw)) for raw in script_urls if str(raw).strip()
            ]

        # Strict same-origin deduplication before issuing any script requests
        same_origin_scripts: list[str] = []
        seen_urls: set[str] = set()
        for candidate in candidate_urls:
            if not same_origin(candidate, target_url):
                continue
            if candidate in seen_urls:
                continue
            seen_urls.add(candidate)
            same_origin_scripts.append(candidate)

        if len(same_origin_scripts) > max_files:
            truncated = True
            same_origin_scripts = same_origin_scripts[:max_files]

        for script_url in same_origin_scripts:
            remaining_total = max_total_bytes - total_bytes_read
            if remaining_total <= 0:
                truncated = True
                break
            file_limit = min(max_bytes_per_file, remaining_total)
            try:
                status, _final_url, body_bytes, file_truncated = await _read_bounded_stream(
                    client,
                    script_url,
                    headers=validated_headers,
                    max_bytes=file_limit,
                )
            except httpx.HTTPError as exc:
                warnings.append(f"script fetch failed for {script_url}: {safe_message(exc)}")
                continue

            total_bytes_read += len(body_bytes)
            if file_truncated:
                truncated = True
            if status < 200 or status >= 300:
                warnings.append(f"script {script_url} returned HTTP {status}")
                continue

            scripts_scanned.append(script_url)
            js_text = body_bytes.decode("utf-8", errors="replace")
            for ep in extract_endpoints_from_js(js_text, base_origin=origin):
                key = (ep["method"], ep["path"])
                bucket = merged_endpoints.setdefault(
                    key,
                    {"query_params": set(), "body_params": set()},
                )
                bucket["query_params"].update(ep["query_params"])
                bucket["body_params"].update(ep["body_params"])

    endpoints = [
        {
            "method": method,
            "path": path,
            "query_params": sorted(bucket["query_params"]),
            "body_params": sorted(bucket["body_params"]),
        }
        for (method, path), bucket in sorted(merged_endpoints.items())
    ]

    manifest_payload = json.dumps(
        {
            "origin": origin,
            "scripts_scanned": scripts_scanned,
            "endpoint_count": len(endpoints),
            "truncated": truncated,
        },
        sort_keys=True,
    )
    digest = hashlib.sha256(manifest_payload.encode("utf-8")).hexdigest()[:16]
    artifact_manifests = [
        {
            "artifact_ref": f"js-bundle-surface-{digest}",
            "artifact_type": "TOOL_RAW_OUTPUT",
            "content": manifest_payload,
            "media_type": "application/json",
            "redaction_applied": True,
        }
    ]

    data: dict[str, Any] = {
        "origin": origin,
        "scripts_scanned": scripts_scanned,
        "endpoints": endpoints,
        "artifact_manifests": artifact_manifests,
    }
    if warnings:
        data["warnings"] = warnings

    return envelope(
        f"Extracted {len(endpoints)} endpoints from {len(scripts_scanned)} "
        f"same-origin JS bundle(s) on {origin}",
        data,
        truncated=truncated,
    )


__all__ = ["extract_endpoints_from_js", "extract_js_bundle_surface"]
