"""Bounded Playwright browser exploration for Layer 6."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import time
from collections.abc import Awaitable, Callable, Mapping
from pathlib import Path
from typing import Any

from .._browser_proxy import trusted_proxy as _trusted_proxy
from .._headers import validate_http_headers
from .._urls import canonical_origin
from ..errors import ToolError, envelope
from ..probes import _validate_target
from ..validation._common import redact_sensitive_text, redact_url_secrets
from .browser_bfs import (
    MAX_ACTIONS as MAX_ACTIONS,
)
from .browser_bfs import (
    MAX_DEPTH as MAX_DEPTH,
)
from .browser_bfs import (
    MAX_PAGES as MAX_PAGES,
)
from .browser_bfs import (
    MAX_REPRESENTATIVE_URLS_PER_SIGNATURE as MAX_REPRESENTATIVE_URLS_PER_SIGNATURE,
)
from .browser_bfs import (
    _action_kind as _action_kind,
)
from .browser_bfs import (
    _run_declarative_actions as _run_declarative_actions,
)
from .browser_bfs import (
    _run_deterministic_bfs as _run_deterministic_bfs,
)
from .browser_recorder import (
    MAX_DOM_INPUTS as MAX_DOM_INPUTS,
)
from .browser_recorder import (
    MAX_EVENTS as MAX_EVENTS,
)
from .browser_recorder import (
    MAX_FORMS as MAX_FORMS,
)
from .browser_recorder import (
    MAX_INTERACTIONS_PER_PAGE as MAX_INTERACTIONS_PER_PAGE,
)
from .browser_recorder import (
    BrowserActionResult as BrowserActionResult,
)
from .browser_recorder import (
    BrowserDomInput as BrowserDomInput,
)
from .browser_recorder import (
    BrowserForm as BrowserForm,
)
from .browser_recorder import (
    BrowserNetworkEvent as BrowserNetworkEvent,
)
from .browser_recorder import (
    BrowserReconResult as BrowserReconResult,
)
from .browser_recorder import (
    BrowserRedirect as BrowserRedirect,
)
from .browser_recorder import (
    _body_names as _body_names,
)
from .browser_recorder import (
    _header_names as _header_names,
)
from .browser_recorder import (
    _inspect_page_dom as _inspect_page_dom,
)
from .browser_recorder import (
    _NetworkRecorder as _NetworkRecorder,
)
from .browser_recorder import (
    _record_dom_findings as _record_dom_findings,
)
from .browser_recorder import (
    _settle_page as _settle_page,
)
from .browser_rules import (
    MAX_TEXT,
    GapRecorder,
    is_excluded,
)
from .browser_rules import (
    canonical_url_key as _canonical_url_key,
)
from .browser_rules import (
    classify_interactive_element as _classify_interactive_element,
)
from .browser_rules import (
    query_signature_key as _query_signature_key,
)
from .browser_rules import (
    url_origin as _origin,
)

__all__ = [
    "MAX_ACTIONS",
    "MAX_DEPTH",
    "MAX_DOM_INPUTS",
    "MAX_EVENTS",
    "MAX_FORMS",
    "MAX_INTERACTIONS_PER_PAGE",
    "MAX_PAGES",
    "MAX_REPRESENTATIVE_URLS_PER_SIGNATURE",
    "BrowserActionResult",
    "BrowserDomInput",
    "BrowserForm",
    "BrowserNetworkEvent",
    "BrowserReconResult",
    "BrowserRedirect",
    "_NetworkRecorder",
    "_action_kind",
    "_body_names",
    "_canonical_url_key",
    "_classify_interactive_element",
    "_header_names",
    "_inspect_page_dom",
    "_origin",
    "_query_signature_key",
    "_record_dom_findings",
    "_run_declarative_actions",
    "_run_deterministic_bfs",
    "_settle_page",
    "_split_cookie_header_for_playwright",
    "_trusted_proxy",
    "explore_browser",
]


def _split_cookie_header_for_playwright(
    target: str,
    headers: Mapping[str, str] | None,
) -> tuple[dict[str, str], list[dict[str, Any]]]:
    """Separate ``Cookie`` headers into origin-scoped Playwright ``add_cookies`` records."""
    if not headers:
        return {}, []
    origin = canonical_origin(target) or target
    clean_headers: dict[str, str] = {}
    pw_cookies: list[dict[str, Any]] = []
    is_https = origin.startswith("https://")
    for k, v in headers.items():
        if k.casefold() == "cookie":
            for part in v.split(";"):
                name, sep, val = part.strip().partition("=")
                if sep and name.strip():
                    entry: dict[str, Any] = {
                        "name": name.strip(),
                        "value": val.strip(),
                        "url": origin,
                    }
                    if is_https:
                        entry["secure"] = True
                    pw_cookies.append(entry)
        else:
            clean_headers[k] = v
    return clean_headers, pw_cookies


def _validate_explore_args(
    target: str,
    requested_actions: list[dict[str, Any]],
    auth_ref: str | None,
    excluded_scope: list[str],
    max_depth: int,
    max_pages: int,
    request_budget: int,
    max_interactions_per_page: int = MAX_INTERACTIONS_PER_PAGE,
    storage_state_path: str | None = None,
) -> None:
    _validate_target(target)
    if max_depth < 0:
        raise ToolError("E_INVALID_ARGUMENT", "max_depth must be non-negative")
    if max_pages < 1:
        raise ToolError("E_INVALID_ARGUMENT", "max_pages must be positive")
    if request_budget < 1:
        raise ToolError("E_INVALID_ARGUMENT", "request_budget must be positive")
    if max_interactions_per_page < 0:
        raise ToolError("E_INVALID_ARGUMENT", "max_interactions_per_page must be non-negative")
    if storage_state_path is not None and not Path(storage_state_path).is_file():
        raise ToolError(
            "E_INVALID_ARGUMENT",
            "storage_state_path does not exist",
        )
    if len(requested_actions) > MAX_ACTIONS:
        raise ToolError("E_INVALID_ARGUMENT", f"at most {MAX_ACTIONS} browser actions are allowed")
    if any("proxy" in action or "proxy_url" in action for action in requested_actions):
        raise ToolError("E_INVALID_ARGUMENT", "browser actions cannot configure a proxy")
    if auth_ref and ("=" in auth_ref or "://" in auth_ref):
        raise ToolError("E_INVALID_ARGUMENT", "auth_ref must be an opaque reference")
    if is_excluded(target, excluded_scope):
        raise ToolError("E_SCOPE", "target URL matches excluded_scope")


async def explore_browser(
    target: str,
    actions: list[dict[str, Any]] | None = None,
    auth_ref: str | None = None,
    *,
    excluded_scope: list[str] | None = None,
    max_depth: int = MAX_DEPTH,
    max_pages: int = MAX_PAGES,
    max_interactions_per_page: int = MAX_INTERACTIONS_PER_PAGE,
    request_budget: int = MAX_EVENTS,
    extra_headers: Mapping[str, str] | None = None,
    storage_state_path: str | None = None,
    playwright_factory: Callable[[], Awaitable[Any]] | None = None,
    timeout_seconds: float = 30.0,
) -> dict[str, Any]:
    """Run bounded deterministic or declarative, same-origin browser exploration."""
    requested_actions = actions or []
    excluded = list(excluded_scope or [])
    _validate_explore_args(
        target,
        requested_actions,
        auth_ref,
        excluded,
        max_depth,
        max_pages,
        request_budget,
        max_interactions_per_page=max_interactions_per_page,
        storage_state_path=storage_state_path,
    )
    validated_headers = validate_http_headers(extra_headers, label="extra_headers")
    proxy = _trusted_proxy()
    clean_headers, pw_cookies = _split_cookie_header_for_playwright(target, validated_headers)
    context_kwargs: dict[str, Any] = {
        "service_workers": "block",
        "accept_downloads": False,
    }
    if proxy:
        context_kwargs["proxy"] = proxy
    if clean_headers:
        context_kwargs["extra_http_headers"] = clean_headers
    if storage_state_path is not None:
        context_kwargs["storage_state"] = storage_state_path

    owns_playwright = False
    playwright: Any = None
    browser: Any = None
    context: Any = None
    page: Any = None
    launched = False
    recorder = _NetworkRecorder(target, excluded, request_budget)
    visited: list[str] = []
    warnings: list[str] = []
    gap_recorder = GapRecorder(warnings)
    collected_forms: dict[tuple[str, str, str, tuple[str, ...]], dict[str, Any]] = {}
    collected_dom_inputs: dict[tuple[str, str, str], dict[str, Any]] = {}
    result_actions: list[BrowserActionResult] = []
    deadline = time.monotonic() + timeout_seconds

    def _build_result(
        *, completed: bool, errors: list[str] | None = None
    ) -> BrowserReconResult:
        raw_final = getattr(page, "url", None) if page is not None else None
        redacted_gaps = [
            gap.model_copy(
                update={
                    "url": redact_url_secrets(gap.url),
                    "detail": redact_sensitive_text(gap.detail)[:MAX_TEXT]
                    if gap.detail is not None
                    else None,
                }
            )
            for gap in gap_recorder.gaps
        ]
        redacted_actions = [
            action.model_copy(
                update={
                    "url": redact_url_secrets(action.url) if action.url is not None else None,
                    "error": redact_sensitive_text(action.error)[:MAX_TEXT]
                    if action.error is not None
                    else None,
                }
            )
            for action in result_actions
        ]
        return BrowserReconResult(
            target=redact_url_secrets(target),
            final_url=redact_url_secrets(str(raw_final)) if raw_final is not None else None,
            visited_urls=sorted({redact_url_secrets(u) for u in visited}),
            actions=redacted_actions,
            network_events=[
                BrowserNetworkEvent.model_validate(item) for item in recorder.events[:MAX_EVENTS]
            ],
            forms=[
                BrowserForm.model_validate(item)
                for item in list(collected_forms.values())[:MAX_FORMS]
            ],
            dom_inputs=[
                BrowserDomInput.model_validate(item)
                for item in list(collected_dom_inputs.values())[:MAX_DOM_INPUTS]
            ],
            redirects=[
                BrowserRedirect.model_validate(item) for item in recorder.redirects[:MAX_EVENTS]
            ],
            recon_gaps=redacted_gaps,
            completed=completed,
            warnings=[redact_sensitive_text(w) for w in warnings],
            errors=[redact_sensitive_text(err)[:MAX_TEXT] for err in (errors or [])],
            truncated=(
                recorder.budget_exhausted
                or recorder.events_truncated
                or recorder.redirects_truncated
                or len(recorder.events) > MAX_EVENTS
            ),
        )

    try:
        if playwright_factory:
            playwright = await playwright_factory()
            owns_playwright = False
        else:
            try:
                from playwright.async_api import async_playwright
            except ImportError as exc:
                raise ToolError("E_TOOL_UNAVAILABLE", "Playwright is not installed") from exc
            playwright = await async_playwright().start()
            owns_playwright = True
        launch_timeout = min(timeout_seconds, 20.0)
        browser = await asyncio.wait_for(
            playwright.chromium.launch(headless=True),
            timeout=launch_timeout,
        )
        context = await browser.new_context(**context_kwargs)
        if pw_cookies and hasattr(context, "add_cookies"):
            await context.add_cookies(pw_cookies)
        page = await context.new_page()
        await recorder.attach(page, context=context)
        launched = True

        if requested_actions:
            await _run_declarative_actions(
                page,
                target,
                requested_actions,
                excluded,
                recorder,
                gap_recorder,
                collected_forms,
                collected_dom_inputs,
                visited,
                result_actions,
                deadline,
                max_interactions_per_page=max_interactions_per_page,
            )
        else:
            await _run_deterministic_bfs(
                page,
                target,
                auth_ref,
                excluded,
                max_depth,
                max_pages,
                recorder,
                gap_recorder,
                collected_forms,
                collected_dom_inputs,
                visited,
                result_actions,
                deadline,
                max_interactions_per_page=max_interactions_per_page,
            )
        result = _build_result(completed=True)
    except TimeoutError as exc:
        if not launched:
            raise ToolError("E_TIMEOUT", "browser launch timed out") from exc
        gap_recorder.add(
            url=str(getattr(page, "url", None) or target),
            reason="budget_or_limit_reached",
            status="stopped",
            dedup_key="timeout",
            detail="navigation or exploration timed out",
        )
        result = _build_result(completed=False, errors=["E_TIMEOUT"])
    except ToolError:
        raise
    except Exception as exc:
        if not launched:
            raise ToolError("E_TOOL_FAILED", "browser could not be started") from exc
        result = _build_result(completed=False, errors=[redact_sensitive_text(str(exc))[:MAX_TEXT]])
    finally:
        if context is not None:
            with contextlib.suppress(Exception):
                await context.close()
        if browser is not None:
            with contextlib.suppress(Exception):
                await browser.close()
        if owns_playwright and playwright is not None:
            with contextlib.suppress(Exception):
                await playwright.stop()

    trace_metadata = {
        "visited_url_count": len(result.visited_urls),
        "event_count": len(result.network_events),
        "action_count": len(result.actions),
        "form_count": len(result.forms),
        "dom_input_count": len(result.dom_inputs),
        "redirect_count": len(result.redirects),
        "gap_count": len(result.recon_gaps),
    }
    trace_digest = hashlib.sha256(json.dumps(trace_metadata, sort_keys=True).encode()).hexdigest()[
        :16
    ]
    result.artifact_manifests = [
        {
            "artifact_ref": f"browser-trace-{trace_digest}",
            "artifact_type": "BROWSER_TRACE",
            "media_type": "application/json",
            "redaction_applied": True,
            "truncated": result.truncated,
            "metadata": trace_metadata,
        }
    ]
    return envelope(
        f"Browser explored {len(result.visited_urls)} URLs from {redact_url_secrets(target)}",
        result.model_dump(mode="json"),
        result.truncated,
    )
