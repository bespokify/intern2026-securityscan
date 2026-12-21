"""Deterministic headless Playwright XSS execution verifier for Layer 6.

Implements ``BROWSER_INTERACTION`` strictly without LLM-driven action sequences:
same-origin network enforcement, init-script canary callback listeners,
CSP violation capture, and redacted DOM/trace artifacts.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import inspect
import json
import re
import time
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from pydantic import BaseModel, ConfigDict, Field

from .._browser_proxy import trusted_proxy as _trusted_proxy
from .._urls import same_origin as _same_origin
from ..errors import ToolError, envelope
from ..probes import _validate_target
from ._common import (
    ALLOWED_XSS_METHODS,
    build_redacted_manifest,
    merge_headers_and_cookies,
    redact_sensitive_text,
    redact_url_secrets,
    set_form_param,
    set_query_param,
    validate_cookie_map,
    validate_header_map,
    validate_parameter_name,
    validate_timeout_seconds,
)

ALLOWED_BROWSER_LOCATIONS = frozenset({"QUERY", "FORM", "DOM"})
DEFAULT_TIMEOUT_SECONDS = 30.0
MIN_TIMEOUT_SECONDS = 5.0
MAX_TIMEOUT_SECONDS = 120.0

_CANARY_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
_FORBIDDEN_PAYLOAD_RE = re.compile(
    r"https?://|//|\bfetch\s*\(|\bXMLHttpRequest\b|\bsendBeacon\b|\bWebSocket\b|"
    r"\bdocument\.location\b|\bwindow\.open\b",
    re.IGNORECASE,
)
_DIALOG_CALL_RE = re.compile(r"\b(?:alert|confirm|prompt|print)\s*\([^)]*\)")

_INIT_SCRIPT = """
(() => {
  window.__websecExecutions = [];
  window.__websecCspBlocked = false;
  window.__websecCspViolations = [];
  window.__websecCanary = (token, sink) => {
    try {
      window.__websecExecutions.push({
        token: String(token ?? ""),
        sink: String(sink || "script")
      });
    } catch (_err) {}
  };
  const recordDialog = (sink) => (msg) => {
    window.__websecCanary(msg, sink);
    return true;
  };
  try {
    window.alert = recordDialog("dialog_alert");
    window.confirm = recordDialog("dialog_confirm");
    window.prompt = recordDialog("dialog_prompt");
  } catch (_err) {}
  document.addEventListener("securitypolicyviolation", (event) => {
    window.__websecCspBlocked = true;
    try {
      window.__websecCspViolations.push({
        directive: String(event.violatedDirective || event.effectiveDirective || ""),
        blockedURI: String(event.blockedURI || "")
      });
    } catch (_err) {}
  });
})();
"""


class PlaywrightXssExecutionData(BaseModel):
    """Machine-readable result returned by Layer 6 ``verify_xss_browser``."""

    model_config = ConfigDict(extra="forbid")

    tool: str = "playwright"
    target: str
    method: str
    parameter_name: str
    parameter_location: str
    js_execution_confirmed: bool = False
    matched_canary_token: bool = False
    execution_sink: str | None = None
    csp_blocked: bool | None = None
    blocked_cross_origin_count: int = 0
    warnings: list[str] = Field(default_factory=list)
    artifact_manifests: list[dict[str, Any]] = Field(default_factory=list)


def _validate_canary_token(canary_token: str) -> str:
    if not isinstance(canary_token, str) or not _CANARY_TOKEN_RE.fullmatch(canary_token):
        raise ToolError(
            "E_INVALID_ARGUMENT",
            "canary_token must match ^[A-Za-z0-9_-]{8,64}$",
        )
    return canary_token


def _prepare_browser_payload(candidate_payload: str | None, canary_token: str) -> str:
    """Validate and bind a deterministic canary callback payload."""
    if candidate_payload is None or not candidate_payload.strip():
        return (
            f'<img src=x onerror="window.__websecCanary && '
            f"window.__websecCanary('{canary_token}','onerror_attr')\">"
        )

    cleaned = candidate_payload.strip()
    if len(cleaned) > 1024 or any(ch in cleaned for ch in "\r\n\x00"):
        raise ToolError("E_INVALID_ARGUMENT", "candidate_payload is invalid or exceeds limit")
    if _FORBIDDEN_PAYLOAD_RE.search(cleaned):
        raise ToolError(
            "E_INVALID_ARGUMENT",
            "candidate_payload must not reference external URLs or network APIs",
        )

    hook_expr = f"window.__websecCanary('{canary_token}','script_or_handler')"
    if _DIALOG_CALL_RE.search(cleaned):
        return _DIALOG_CALL_RE.sub(hook_expr, cleaned)
    if canary_token in cleaned:
        return cleaned
    return f"{cleaned}<img src=x onerror=\"{hook_expr}\">"


def _infer_sink_from_payload(payload: str) -> str:
    lowered = payload.casefold()
    if "onerror" in lowered:
        return "onerror_attr"
    if "onload" in lowered:
        return "onload_attr"
    if "<script" in lowered:
        return "script"
    return "dom_execution"


def _inject_dom_url_param(target: str, parameter_name: str, payload: str) -> str:
    """Inject payload into SPA hash-fragment query or existing query param for DOM flows."""
    parts = urlsplit(target)
    if parts.fragment:
        if "?" in parts.fragment:
            frag_path, frag_query = parts.fragment.split("?", 1)
            pairs = parse_qsl(frag_query, keep_blank_values=True)
            replaced = False
            new_pairs: list[tuple[str, str]] = []
            for key, value in pairs:
                if key == parameter_name and not replaced:
                    new_pairs.append((key, payload))
                    replaced = True
                else:
                    new_pairs.append((key, value))
            if not replaced:
                new_pairs.append((parameter_name, payload))
            new_fragment = f"{frag_path}?{urlencode(new_pairs, doseq=True)}"
            return urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, new_fragment))
        if f"{parameter_name}=" in parts.fragment:
            pairs = parse_qsl(parts.fragment, keep_blank_values=True)
            new_pairs = [
                (key, payload if key == parameter_name else value) for key, value in pairs
            ]
            new_fragment = urlencode(new_pairs, doseq=True)
            return urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, new_fragment))
    if parts.query and any(
        key == parameter_name for key, _ in parse_qsl(parts.query, keep_blank_values=True)
    ):
        return set_query_param(target, parameter_name, payload, overwrite=True)
    return target


async def _deliver_payload(
    page: Any,
    *,
    target: str,
    method: str,
    parameter_name: str,
    parameter_location: str,
    payload: str,
    body: str | None,
    deadline: float,
) -> None:
    def _remaining() -> float:
        return max(0.5, deadline - time.monotonic())

    if parameter_location == "QUERY":
        nav_url = set_query_param(target, parameter_name, payload, overwrite=True)
        await asyncio.wait_for(
            page.goto(nav_url, wait_until="domcontentloaded"),
            timeout=_remaining(),
        )
        return

    if parameter_location == "FORM":
        await asyncio.wait_for(
            page.goto(target, wait_until="domcontentloaded"),
            timeout=_remaining(),
        )
        submitted = False
        if hasattr(page, "evaluate"):
            try:
                submitted = bool(
                    await asyncio.wait_for(
                        page.evaluate(
                            """([param, value, reqMethod]) => {
                                const q = `[name="${CSS.escape(param)}"]`;
                                const field = document.querySelector(q);
                                if (field && field.form) {
                                    field.value = value;
                                    field.form.submit();
                                    return true;
                                }
                                return false;
                            }""",
                            [parameter_name, payload, method],
                        ),
                        timeout=_remaining(),
                    )
                )
            except TimeoutError:
                raise
            except Exception:
                submitted = False

        if submitted:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(page.wait_for_load_state("domcontentloaded"), timeout=3.0)
            return

        # Fallback: same-origin deterministic form submission to target
        encoded_body = set_form_param(body, parameter_name, payload, overwrite=True)
        await asyncio.wait_for(
            page.evaluate(
                """([actionUrl, formMethod, pairsQuery]) => {
                    const form = document.createElement("form");
                    form.method = formMethod;
                    form.action = actionUrl;
                    const params = new URLSearchParams(pairsQuery);
                    for (const [k, v] of params.entries()) {
                        const input = document.createElement("input");
                        input.type = "hidden";
                        input.name = k;
                        input.value = v;
                        form.appendChild(input);
                    }
                    document.body.appendChild(form);
                    form.submit();
                }""",
                [target, method, encoded_body],
            ),
            timeout=_remaining(),
        )
        with contextlib.suppress(Exception):
            await asyncio.wait_for(page.wait_for_load_state("domcontentloaded"), timeout=3.0)
        return

    # DOM location: inject SPA hash/query param when present, navigate, wait for SPA render,
    # and populate matching DOM input/textarea/select elements deterministically.
    dom_nav_url = _inject_dom_url_param(target, parameter_name, payload)
    await asyncio.wait_for(
        page.goto(dom_nav_url, wait_until="domcontentloaded"),
        timeout=_remaining(),
    )
    if hasattr(page, "wait_for_load_state"):
        with contextlib.suppress(Exception):
            await asyncio.wait_for(
                page.wait_for_load_state("networkidle"),
                timeout=min(5.0, _remaining()),
            )
    escaped_css_param = re.sub(r"([^\w-])", r"\\\1", parameter_name)
    selector = (
        f'input[name="{escaped_css_param}"], textarea[name="{escaped_css_param}"], '
        f'select[name="{escaped_css_param}"], #{escaped_css_param}'
    )
    filled = False
    if hasattr(page, "locator"):
        try:
            loc = page.locator(selector).first
            if await loc.count() > 0:
                await loc.fill(payload)
                filled = True
        except Exception:
            filled = False

    if not filled and hasattr(page, "evaluate"):
        await asyncio.wait_for(
            page.evaluate(
                """([param, value]) => {
                    const escaped = CSS.escape(param);
                    const el = document.querySelector(`[name="${escaped}"], #${escaped}`);
                    if (!el) return false;
                    el.value = value;
                    el.dispatchEvent(new Event("input", { bubbles: true }));
                    el.dispatchEvent(new Event("change", { bubbles: true }));
                    return true;
                }""",
                [parameter_name, payload],
            ),
            timeout=_remaining(),
        )

    if hasattr(page, "evaluate"):
        try:
            await asyncio.wait_for(
                page.evaluate(
                    """([param]) => {
                        const escaped = CSS.escape(param);
                        const el = document.querySelector(`[name="${escaped}"], #${escaped}`);
                        if (!el) return;
                        const form = el.form || el.closest("form");
                        if (!form) return;
                        const btn = form.querySelector(
                            'button[type="submit"], input[type="submit"], button'
                        );
                        if (btn) btn.click();
                    }""",
                    [parameter_name],
                ),
                timeout=_remaining(),
            )
        except TimeoutError:
            raise
        except Exception:
            pass


async def verify_xss_browser(
    target: str,
    parameter_name: str,
    parameter_location: str = "QUERY",
    method: str = "GET",
    canary_token: str = "",
    candidate_payload: str | None = None,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    headers: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
    body: str | None = None,
    *,
    playwright_factory: Callable[[], Awaitable[Any]] | None = None,
) -> dict[str, Any]:
    """Deterministically verify JS execution in headless Chromium via canary hook."""
    _validate_target(target)
    normalized_method = method.strip().upper()
    if normalized_method not in ALLOWED_XSS_METHODS:
        raise ToolError("E_INVALID_ARGUMENT", f"HTTP method {method!r} is not allowed")

    normalized_location = parameter_location.strip().upper()
    if normalized_location not in ALLOWED_BROWSER_LOCATIONS:
        raise ToolError(
            "E_UNSUPPORTED_INPUT",
            f"parameter_location {parameter_location!r} is unsupported for browser verification",
        )

    safe_param = validate_parameter_name(parameter_name)
    safe_token = _validate_canary_token(canary_token)
    validated_timeout = validate_timeout_seconds(
        timeout_seconds, min_s=MIN_TIMEOUT_SECONDS, max_s=MAX_TIMEOUT_SECONDS
    )

    safe_headers = validate_header_map(headers)
    safe_cookies = validate_cookie_map(cookies)
    payload = _prepare_browser_payload(candidate_payload, safe_token)

    playwright: Any = None
    browser: Any = None
    context: Any = None
    owns_playwright = False
    setup_done = False

    blocked_cross_origin: list[str] = []
    dialog_messages: list[str] = []
    console_messages: list[str] = []
    csp_header_present = False
    warnings: list[str] = []
    deadline = time.monotonic() + validated_timeout
    background_tasks: set[asyncio.Task[Any]] = set()

    def _remaining() -> float:
        return max(0.5, deadline - time.monotonic())

    async def _route_handler(route: Any) -> None:
        req = route.request
        if not _same_origin(target, req.url):
            blocked_cross_origin.append(redact_url_secrets(str(req.url)))
            await route.abort()
            return
        await route.continue_()

    async def _ws_route_handler(ws: Any) -> None:
        ws_url = str(getattr(ws, "url", "") or "")
        parsed_ws = urlsplit(ws_url)
        scheme = parsed_ws.scheme.lower()
        http_equiv = urlunsplit(
            (
                "https" if scheme == "wss" else "http",
                parsed_ws.netloc,
                parsed_ws.path,
                "",
                "",
            )
        )
        if scheme not in {"ws", "wss"} or not _same_origin(target, http_equiv):
            blocked_cross_origin.append(redact_url_secrets(ws_url))
            with contextlib.suppress(Exception):
                close_res = ws.close()
                if inspect.isawaitable(close_res):
                    await close_res
            return
        with contextlib.suppress(Exception):
            ws.connect_to_server()

    def _on_dialog(dialog: Any) -> None:
        dialog_messages.append(str(getattr(dialog, "message", "")))
        with contextlib.suppress(Exception):
            task = asyncio.create_task(dialog.dismiss())
            background_tasks.add(task)
            task.add_done_callback(background_tasks.discard)

    def _on_console(msg: Any) -> None:
        text = getattr(msg, "text", None)
        console_messages.append(str(text() if callable(text) else text or ""))

    async def _on_response(response: Any) -> None:
        nonlocal csp_header_present
        with contextlib.suppress(Exception):
            hdrs = await response.all_headers()
            if any(str(k).casefold() == "content-security-policy" for k in hdrs):
                csp_header_present = True

    try:
        if playwright_factory is not None:
            playwright = await playwright_factory()
            owns_playwright = False
        else:
            try:
                from playwright.async_api import async_playwright
            except ImportError as exc:
                raise ToolError("E_TOOL_UNAVAILABLE", "Playwright is not installed") from exc
            playwright = await async_playwright().start()
            owns_playwright = True

        browser = await playwright.chromium.launch(headless=True)
        proxy = _trusted_proxy()
        context_kwargs: dict[str, Any] = {
            "service_workers": "block",
            "accept_downloads": False,
        }
        if proxy:
            context_kwargs["proxy"] = proxy

        merged_headers = merge_headers_and_cookies(safe_headers, safe_cookies)
        if merged_headers:
            context_kwargs["extra_http_headers"] = merged_headers

        context = await browser.new_context(**context_kwargs)
        await context.add_init_script(_INIT_SCRIPT)
        page = await context.new_page()
        if hasattr(context, "route"):
            await context.route("**/*", _route_handler)
        else:
            await page.route("**/*", _route_handler)
        if hasattr(context, "route_web_socket"):
            with contextlib.suppress(Exception):
                await context.route_web_socket("**/*", _ws_route_handler)
        page.on("dialog", _on_dialog)
        page.on("console", _on_console)
        page.on("response", _on_response)
        setup_done = True

        await _deliver_payload(
            page,
            target=target,
            method=normalized_method,
            parameter_name=safe_param,
            parameter_location=normalized_location,
            payload=payload,
            body=body,
            deadline=deadline,
        )
        await asyncio.sleep(min(0.25, _remaining()))

        hook_state = await asyncio.wait_for(
            page.evaluate(
                """() => ({
                    executions: Array.isArray(window.__websecExecutions)
                        ? window.__websecExecutions
                        : [],
                    cspBlocked: Boolean(window.__websecCspBlocked),
                    cspViolations: Array.isArray(window.__websecCspViolations)
                        ? window.__websecCspViolations
                        : []
                })"""
            ),
            timeout=_remaining(),
        )
        dom_snapshot = await asyncio.wait_for(page.content(), timeout=_remaining())
    except TimeoutError as exc:
        raise ToolError("E_TIMEOUT", "Playwright XSS verification timed out") from exc
    except ToolError:
        raise
    except Exception as exc:
        if not setup_done:
            raise ToolError("E_TOOL_FAILED", "browser could not be started") from exc
        raise ToolError(
            "E_TOOL_FAILED",
            f"Playwright XSS verification failed: {redact_sensitive_text(str(exc))}",
        ) from exc
    finally:
        for task in list(background_tasks):
            if not task.done():
                task.cancel()
        if background_tasks:
            await asyncio.gather(*list(background_tasks), return_exceptions=True)
        if context is not None:
            with contextlib.suppress(Exception):
                await context.close()
        if browser is not None:
            with contextlib.suppress(Exception):
                await browser.close()
        if owns_playwright and playwright is not None:
            with contextlib.suppress(Exception):
                await playwright.stop()

    executions = list(hook_state.get("executions") or [])
    matched_exec = next((item for item in executions if item.get("token") == safe_token), None)
    matched_dialog = any(safe_token in msg for msg in dialog_messages)
    matched_console = any(safe_token in msg for msg in console_messages)

    matched_canary_token = bool(matched_exec is not None or matched_dialog or matched_console)
    js_execution_confirmed = matched_canary_token
    if (executions or dialog_messages) and not matched_canary_token:
        warnings.append("JS callback/dialog fired without matching expected canary_token")

    execution_sink: str | None = None
    if matched_canary_token:
        if matched_exec and matched_exec.get("sink"):
            sink_val = str(matched_exec["sink"])
            execution_sink = (
                _infer_sink_from_payload(payload)
                if sink_val == "script_or_handler"
                else sink_val
            )
        elif matched_dialog:
            execution_sink = "dialog"
        else:
            execution_sink = _infer_sink_from_payload(payload)

    csp_violations = list(hook_state.get("cspViolations") or [])
    csp_blocked: bool | None = None
    if not matched_canary_token and (bool(hook_state.get("cspBlocked")) or csp_violations):
        csp_blocked = True
    elif matched_canary_token or csp_header_present:
        csp_blocked = False

    if blocked_cross_origin:
        warnings.append(f"Aborted {len(blocked_cross_origin)} cross-origin browser request(s)")

    safe_target = redact_url_secrets(target)
    safe_warnings = [redact_sensitive_text(w) for w in warnings]
    trace_payload = {
        "target": redact_url_secrets(urlsplit(target)._replace(query="", fragment="").geturl()),
        "method": normalized_method,
        "parameter_name": safe_param,
        "parameter_location": normalized_location,
        "js_execution_confirmed": js_execution_confirmed,
        "matched_canary_token": matched_canary_token,
        "execution_sink": execution_sink,
        "csp_blocked": csp_blocked,
        "csp_violations": csp_violations,
        "blocked_cross_origin_count": len(blocked_cross_origin),
        "warnings": safe_warnings,
    }
    trace_manifest = build_redacted_manifest(
        prefix="browser-trace",
        raw_text=json.dumps(trace_payload, sort_keys=True),
        artifact_type="BROWSER_TRACE",
        media_type="application/json",
        metadata={
            "tool": "playwright",
            "parameter_name": safe_param,
            "parameter_location": normalized_location,
        },
    )
    dom_snippet = (dom_snapshot or "")[:8000]
    dom_digest = hashlib.sha256(dom_snippet.encode("utf-8", errors="replace")).hexdigest()[:16]
    dom_manifest = build_redacted_manifest(
        prefix="dom-snapshot",
        raw_text=dom_snippet,
        artifact_type="DOM_SNAPSHOT",
        media_type="text/html",
        truncated=len(dom_snapshot or "") > 8000,
        metadata={
            "tool": "playwright",
            "dom_digest": dom_digest,
            "parameter_name": safe_param,
        },
    )

    result = PlaywrightXssExecutionData(
        target=safe_target,
        method=normalized_method,
        parameter_name=safe_param,
        parameter_location=normalized_location,
        js_execution_confirmed=js_execution_confirmed,
        matched_canary_token=matched_canary_token,
        execution_sink=execution_sink,
        csp_blocked=csp_blocked,
        blocked_cross_origin_count=len(blocked_cross_origin),
        warnings=safe_warnings,
        artifact_manifests=[trace_manifest, dom_manifest],
    )
    summary = (
        f"Playwright confirmed canary execution on '{safe_param}' ({normalized_location})"
        if matched_canary_token
        else (
            f"Playwright did not observe canary execution on '{safe_param}' "
            f"({normalized_location})"
        )
    )
    return envelope(summary, result.model_dump(mode="json"), dom_manifest["truncated"])
