"""Bounded passive HTML link & form spider for M1 blackbox surface discovery."""

from __future__ import annotations

import re
from collections import deque
from collections.abc import Mapping
from html.parser import HTMLParser
from typing import Any
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit

import httpx

from websecuritycheck.policy.redaction import redact_url
from websecuritycheck.policy.scope_guard import in_scope, normalize_scope

from ..errors import envelope

_SKIP_PATH_TOKENS = (
    "/logout",
    "/signout",
    "/sign-out",
    "/delete",
    "/remove",
    "/destroy",
    "/reset",
    "/checkout",
)
_STATIC_EXTENSIONS = (
    ".css",
    ".js",
    ".mjs",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".woff",
    ".woff2",
    ".ttf",
    ".map",
    ".pdf",
    ".zip",
)
_MAX_HTML_BYTES = 512 * 1024
_MAX_REDIRECT_HOPS = 5
_ONCLICK_PATH_RE = re.compile(
    r"(?:location(?:\.href)?|window\.open)\s*\(?\s*=?\s*['\"]([^'\"\s<>]{1,128})['\"]"
)


_MARKDOWN_REL_LINK_RE = re.compile(r"\]\(\s*(/[A-Za-z0-9_./?=&%-]{1,160})\s*\)")
_IGNORED_TEXT_TAGS = frozenset({"script", "style", "noscript"})


class _LinkAndFormParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.forms: list[dict[str, Any]] = []
        self._current_form: dict[str, Any] | None = None
        self._ignored_text_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        if tag_l in _IGNORED_TEXT_TAGS:
            self._ignored_text_depth += 1
            return
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if tag_l in {"a", "li", "button", "div"}:
            href = attr_map.get("href", "").strip()
            if href and not href.startswith(("#", "javascript:", "mailto:", "tel:")):
                self.links.append(href)
            for attr_name in ("data-href", "data-url"):
                candidate = attr_map.get(attr_name, "").strip()
                if candidate and not candidate.startswith(("#", "javascript:", "mailto:", "tel:")):
                    self.links.append(candidate)
        if tag_l in {"a", "li", "button", "div"}:
            onclick = attr_map.get("onclick", "")
            for match in _ONCLICK_PATH_RE.findall(onclick):
                self.links.append(match)
        elif tag_l == "form":
            method = (attr_map.get("method") or "GET").strip().upper()
            if method not in {"GET", "POST"}:
                method = "GET"
            self._current_form = {
                "method": method,
                "action": attr_map.get("action", "").strip(),
                "inputs": [],
                "hidden_fields": {},
            }
        elif tag_l in {"input", "textarea", "select"} and self._current_form is not None:
            name = attr_map.get("name", "").strip()
            if not name:
                return
            input_type = attr_map.get("type", "text").strip().lower()
            if input_type in {"submit", "button", "reset", "image"}:
                return
            if input_type == "hidden":
                self._current_form["hidden_fields"][name] = attr_map.get("value", "")
            elif name not in self._current_form["inputs"]:
                self._current_form["inputs"].append(name)

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if tag_l in _IGNORED_TEXT_TAGS and self._ignored_text_depth > 0:
            self._ignored_text_depth -= 1
            return
        if tag_l == "form" and self._current_form is not None:
            self.forms.append(self._current_form)
            self._current_form = None

    def handle_data(self, data: str) -> None:
        if self._ignored_text_depth > 0 or not data or "](" not in data:
            return
        for raw_path in _MARKDOWN_REL_LINK_RE.findall(data):
            if raw_path.startswith("//"):
                continue
            self.links.append(raw_path)


def _normalize_crawl_url(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit(
        (parts.scheme.lower(), parts.netloc.lower(), parts.path or "/", parts.query, "")
    )


def _is_safe_crawl_target(url: str, scope_entries: Any) -> bool:
    parts = urlsplit(url)
    if parts.scheme.lower() not in {"http", "https"}:
        return False
    if not in_scope(url, scope_entries).allowed:
        return False
    path_low = (parts.path or "/").casefold()
    if any(tok in path_low for tok in _SKIP_PATH_TOKENS):
        return False
    return not path_low.endswith(_STATIC_EXTENSIONS)


async def crawl_html_surface(
    target: str,
    *,
    headers: Mapping[str, str] | None = None,
    max_pages: int = 25,
    max_depth: int = 2,
    timeout_seconds: float = 10.0,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Passively crawl same-origin HTML links and extract forms/query parameters."""
    root_parts = urlsplit(target)
    origin = f"{root_parts.scheme.lower()}://{root_parts.netloc.lower()}"
    scope_entries = normalize_scope([origin])

    start_url = _normalize_crawl_url(target)
    queue: deque[tuple[str, int]] = deque([(start_url, 0)])
    visited: set[str] = set()
    discovered_endpoints: dict[tuple[str, str], dict[str, Any]] = {}
    discovered_forms: list[dict[str, Any]] = []
    seen_forms: set[tuple[str, str, tuple[str, ...]]] = set()

    clean_headers: dict[str, str] = {}
    cookie_jar = httpx.Cookies()
    cookie_domain = root_parts.hostname or ""
    for k, v in (headers or {}).items():
        if k.casefold() == "cookie":
            for part in v.split(";"):
                name, sep, val = part.strip().partition("=")
                if sep and name.strip():
                    cookie_jar.set(name.strip(), val.strip(), domain=cookie_domain)
        else:
            clean_headers[k] = v

    client_kwargs: dict[str, Any] = {
        "timeout": float(timeout_seconds),
        "follow_redirects": False,
        "headers": clean_headers,
        "cookies": cookie_jar,
    }
    if transport is not None:
        client_kwargs["transport"] = transport

    async with httpx.AsyncClient(**client_kwargs) as client:
        while queue and len(visited) < max_pages:
            current_url, depth = queue.popleft()
            if current_url in visited or not _is_safe_crawl_target(current_url, scope_entries):
                continue
            visited.add(current_url)

            fetch_url = current_url
            resp: httpx.Response | None = None
            blocked_redirect = False
            for _ in range(_MAX_REDIRECT_HOPS + 1):
                try:
                    resp = await client.get(fetch_url)
                except httpx.HTTPError:
                    resp = None
                    break
                if resp.status_code in {301, 302, 303, 307, 308}:
                    location = resp.headers.get("location")
                    if not location:
                        break
                    next_loc = _normalize_crawl_url(urljoin(fetch_url, location))
                    if not _is_safe_crawl_target(next_loc, scope_entries):
                        blocked_redirect = True
                        break
                    fetch_url = next_loc
                    continue
                break

            if resp is None or blocked_redirect:
                continue

            final_url = _normalize_crawl_url(str(resp.url))
            if not in_scope(final_url, scope_entries).allowed:
                continue

            final_parts = urlsplit(final_url)
            q_params = sorted(
                {k for k, _ in parse_qsl(final_parts.query, keep_blank_values=True) if k}
            )
            ep_key = ("GET", final_parts.path or "/")
            base_ep_url = urlunsplit(
                (final_parts.scheme, final_parts.netloc, final_parts.path or "/", "", "")
            )
            if ep_key not in discovered_endpoints:
                discovered_endpoints[ep_key] = {
                    "method": "GET",
                    "url": base_ep_url,
                    "path": final_parts.path or "/",
                    "query_params": q_params,
                    "form_params": [],
                }
            elif q_params:
                existing = set(discovered_endpoints[ep_key]["query_params"])
                discovered_endpoints[ep_key]["query_params"] = sorted(existing | set(q_params))

            ctype = (resp.headers.get("content-type") or "").casefold()
            if "html" not in ctype:
                continue

            parser = _LinkAndFormParser()
            parser.feed(resp.text[:_MAX_HTML_BYTES])

            for raw_form in parser.forms:
                action_raw = raw_form["action"] or final_url
                action_url = _normalize_crawl_url(urljoin(final_url, action_raw))
                if not _is_safe_crawl_target(action_url, scope_entries):
                    continue
                act_parts = urlsplit(action_url)
                method = raw_form["method"]
                inputs = list(raw_form["inputs"])
                form_sig = (method, act_parts.path or "/", tuple(sorted(inputs)))
                if form_sig not in seen_forms:
                    seen_forms.add(form_sig)
                    discovered_forms.append(
                        {
                            "method": method,
                            "action_url": urlunsplit(
                                (act_parts.scheme, act_parts.netloc, act_parts.path or "/", "", "")
                            ),
                            "path": act_parts.path or "/",
                            "inputs": inputs,
                            "hidden_fields": dict(raw_form["hidden_fields"]),
                        }
                    )
                f_ep_key = (method, act_parts.path or "/")
                entry = discovered_endpoints.setdefault(
                    f_ep_key,
                    {
                        "method": method,
                        "url": urlunsplit(
                            (act_parts.scheme, act_parts.netloc, act_parts.path or "/", "", "")
                        ),
                        "path": act_parts.path or "/",
                        "query_params": [],
                        "form_params": [],
                    },
                )
                if method == "POST":
                    entry["form_params"] = sorted(set(entry["form_params"]) | set(inputs))
                else:
                    entry["query_params"] = sorted(set(entry["query_params"]) | set(inputs))
                    if depth < max_depth and action_url not in visited:
                        queue.append((action_url, depth + 1))

            if depth < max_depth:
                for raw_href in parser.links:
                    next_url = _normalize_crawl_url(urljoin(final_url, raw_href))
                    if next_url not in visited and _is_safe_crawl_target(next_url, scope_entries):
                        queue.append((next_url, depth + 1))

    data = {
        "target": redact_url(target),
        "pages_visited": len(visited),
        "endpoints": list(discovered_endpoints.values()),
        "forms": discovered_forms,
    }
    summary = (
        f"HTML spider visited {len(visited)} page(s), found "
        f"{len(discovered_endpoints)} endpoint(s) and {len(discovered_forms)} form(s)"
    )
    return envelope(summary, data, len(visited) >= max_pages)


__all__ = ["crawl_html_surface"]
