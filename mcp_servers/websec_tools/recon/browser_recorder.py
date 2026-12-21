"""Stateful Playwright network recorder, DOM snapshot helpers, and result models."""

from __future__ import annotations

import asyncio
import time
from pathlib import Path
from typing import Any
from urllib.parse import urljoin

from pydantic import BaseModel, ConfigDict, Field

from .._params import body_parameter_names, query_parameter_names
from .._urls import same_origin as _same_origin
from ..validation._common import redact_url_secrets
from .browser_rules import (
    MAX_TEXT,
    BrowserReconGap,
    GapRecorder,
    canonical_url_key,
    form_dedup_key,
    is_excluded,
    normalize_form_entry,
)

MAX_EVENTS = 1000
MAX_FORMS = 200
MAX_DOM_INPUTS = 200
MAX_INTERACTIONS_PER_PAGE = 8

_DOM_SNAPSHOT_SCRIPT = Path(__file__).with_name("browser_dom.js").read_text(encoding="utf-8")


class BrowserActionResult(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action_id: str
    kind: str
    status: str
    url: str | None = None
    error: str | None = None
    network_event_ids: list[str] = Field(default_factory=list)


class BrowserNetworkEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")
    event_id: str
    url: str
    method: str
    resource_type: str | None = None
    request_content_type: str | None = None
    response_status: int | None = None
    response_content_type: str | None = None
    query_parameter_names: list[str] = Field(default_factory=list)
    request_body_field_names: list[str] = Field(default_factory=list)
    redacted_headers: list[str] = Field(default_factory=list)
    blocked: bool = False
    blocked_reason: str | None = None
    action_id: str | None = None


class BrowserForm(BaseModel):
    model_config = ConfigDict(extra="forbid")
    page_url: str | None = None
    action: str | None = None
    method: str = "GET"
    enctype: str | None = None
    controls: list[dict[str, Any]] = Field(default_factory=list)


class BrowserDomInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    page_url: str
    name: str
    input_type: str | None = None
    required: bool = False
    disabled: bool = False


class BrowserRedirect(BaseModel):
    model_config = ConfigDict(extra="forbid")
    from_url: str
    to_url: str
    status: int | None = None
    followed: bool


class BrowserReconResult(BaseModel):
    model_config = ConfigDict(extra="forbid")
    target: str
    final_url: str | None = None
    visited_urls: list[str] = Field(default_factory=list)
    actions: list[BrowserActionResult] = Field(default_factory=list)
    network_events: list[BrowserNetworkEvent] = Field(default_factory=list)
    forms: list[BrowserForm] = Field(default_factory=list)
    dom_inputs: list[BrowserDomInput] = Field(default_factory=list)
    redirects: list[BrowserRedirect] = Field(default_factory=list)
    recon_gaps: list[BrowserReconGap] = Field(default_factory=list)
    artifact_manifests: list[dict[str, Any]] = Field(default_factory=list)
    completed: bool = False
    warnings: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    truncated: bool = False


def _header_names(headers: dict[str, str]) -> list[str]:
    return sorted(
        name.lower()
        for name in headers
        if name.lower() in {"authorization", "cookie", "set-cookie", "proxy-authorization"}
        or "token" in name.lower()
        or "secret" in name.lower()
    )


def _body_names(value: str | bytes | None, content_type: str | None) -> list[str]:
    return body_parameter_names(value, content_type, max_length=MAX_TEXT)


class _NetworkRecorder:
    """Stateful network interceptor, lifecycle tracker, and request_budget enforcer."""

    def __init__(self, target: str, excluded_scope: list[str], request_budget: int) -> None:
        self.target = target
        self.excluded_scope = excluded_scope
        self.request_budget = request_budget
        self.events: list[dict[str, Any]] = []
        self.redirects: list[dict[str, Any]] = []
        self.events_truncated = False
        self.redirects_truncated = False
        self.document_status_by_url: dict[str, int] = {}
        self.in_flight_requests: set[int] = set()
        self.dispatched_requests = 0
        self.budget_exhausted = False
        self.current_action: str | None = None

    def _append_event(self, event: dict[str, Any]) -> None:
        if len(self.events) >= MAX_EVENTS:
            self.events_truncated = True
            return
        self.events.append(event)

    def _append_redirect(self, redirect: dict[str, Any]) -> None:
        if len(self.redirects) >= MAX_EVENTS:
            self.redirects_truncated = True
            return
        self.redirects.append(redirect)

    async def attach(self, page: Any, context: Any | None = None) -> None:
        if context is not None and hasattr(context, "route"):
            await context.route("**/*", self.route_handler)
        else:
            await page.route("**/*", self.route_handler)
        page.on("request", self.on_request)
        page.on("response", self.response_handler)
        page.on("requestfinished", self.on_request_done)
        page.on("requestfailed", self.on_request_done)

    def on_request(self, request: Any) -> None:
        if _same_origin(self.target, request.url) and not is_excluded(
            request.url, self.excluded_scope
        ):
            self.in_flight_requests.add(id(request))

    def on_request_done(self, request: Any) -> None:
        self.in_flight_requests.discard(id(request))

    async def route_handler(self, route: Any) -> None:
        request = route.request
        safe_url = redact_url_secrets(str(request.url))
        if not _same_origin(self.target, request.url) or is_excluded(
            request.url, self.excluded_scope
        ):
            self.in_flight_requests.discard(id(request))
            self._append_event(
                {
                    "event_id": f"NET-{len(self.events) + 1:04d}",
                    "url": safe_url,
                    "method": request.method,
                    "resource_type": request.resource_type,
                    "blocked": True,
                    "blocked_reason": "out_of_scope",
                    "action_id": self.current_action,
                }
            )
            await route.abort()
            return
        if self.dispatched_requests >= self.request_budget:
            self.in_flight_requests.discard(id(request))
            self.budget_exhausted = True
            self._append_event(
                {
                    "event_id": f"NET-{len(self.events) + 1:04d}",
                    "url": safe_url,
                    "method": request.method,
                    "resource_type": request.resource_type,
                    "blocked": True,
                    "blocked_reason": "request_budget_exceeded",
                    "action_id": self.current_action,
                }
            )
            await route.abort()
            return
        self.dispatched_requests += 1
        headers = await request.all_headers()
        content_type = headers.get("content-type")
        self._append_event(
            {
                "event_id": f"NET-{len(self.events) + 1:04d}",
                "url": safe_url,
                "method": request.method,
                "resource_type": request.resource_type,
                "request_content_type": content_type,
                "query_parameter_names": query_parameter_names(request.url, max_length=MAX_TEXT),
                "request_body_field_names": _body_names(request.post_data, content_type),
                "redacted_headers": _header_names(headers),
                "blocked": False,
                "action_id": self.current_action,
            }
        )
        await route.continue_()

    async def response_handler(self, response: Any) -> None:
        headers = await response.all_headers()
        safe_resp_url = redact_url_secrets(str(response.url))
        if getattr(getattr(response, "request", None), "resource_type", None) == "document":
            self.document_status_by_url[safe_resp_url] = response.status
        else:
            self.document_status_by_url.setdefault(safe_resp_url, response.status)
        if 300 <= response.status < 400 and headers.get("location"):
            self._append_redirect(
                {
                    "from_url": safe_resp_url,
                    "to_url": redact_url_secrets(urljoin(response.url, headers["location"])),
                    "status": response.status,
                    "followed": True,
                }
            )
        for event in reversed(self.events):
            if event["url"] == safe_resp_url and event.get("response_status") is None:
                event["response_status"] = response.status
                event["response_content_type"] = headers.get("content-type")
                break

    def events_for_action(self, action_id: str) -> list[str]:
        return [item["event_id"] for item in self.events if item.get("action_id") == action_id]


async def _inspect_page_dom(page: Any, target: str) -> dict[str, Any]:
    current_url = str(getattr(page, "url", "") or target)
    if hasattr(page, "evaluate"):
        try:
            snapshot = await page.evaluate(_DOM_SNAPSHOT_SCRIPT)
            if isinstance(snapshot, dict):
                snapshot.setdefault("page_url", current_url)
                snapshot.setdefault("forms", [])
                snapshot.setdefault("dom_inputs", [])
                snapshot.setdefault("links", [])
                snapshot.setdefault("interactive", [])
                return snapshot
        except Exception:
            pass
    try:
        raw_forms = await page.locator("form").evaluate_all(
            """forms => forms.slice(0, 200).map(form => ({
                action: form.action || null,
                method: (form.method || 'GET').toUpperCase(),
                enctype: form.enctype || null,
                controls: Array.from(form.elements).slice(0, 100).map(control => ({
                    name: control.name || null,
                    type: control.type || null,
                    required: !!control.required,
                    disabled: !!control.disabled
                }))
            }))"""
        )
    except Exception:
        raw_forms = []
    return {
        "page_url": current_url,
        "forms": raw_forms if isinstance(raw_forms, list) else [],
        "dom_inputs": [],
        "links": [],
        "interactive": [],
        "has_captcha": False,
        "captcha_selector": None,
        "has_password_input": False,
    }


async def _settle_page(
    page: Any,
    in_flight_requests: set[int],
    *,
    max_wait_seconds: float = 0.5,
    poll_interval_seconds: float = 0.05,
) -> None:
    """Wait briefly until in-flight requests finish and interactive DOM stabilizes."""
    deadline = time.monotonic() + max_wait_seconds
    last_dom_count: int | None = None
    stable_ticks = 0
    while True:
        dom_count: int | None = None
        if hasattr(page, "evaluate"):
            try:
                count_val = await page.evaluate(
                    "() => document.querySelectorAll("
                    "'form, input, select, textarea, button, a[href], "
                    "[role=\"tab\"], [role=\"button\"], [role=\"menuitem\"]').length"
                )
                if isinstance(count_val, int):
                    dom_count = count_val
            except Exception:
                dom_count = None
        if dom_count is not None and dom_count == last_dom_count:
            stable_ticks += 1
        else:
            stable_ticks = 0
        last_dom_count = dom_count

        if not in_flight_requests and (dom_count is None or stable_ticks >= 1):
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        await asyncio.sleep(min(poll_interval_seconds, remaining))


def _record_dom_findings(
    snapshot: dict[str, Any],
    current_page_url: str,
    collected_forms: dict[tuple[str, str, str, tuple[str, ...]], dict[str, Any]],
    collected_dom_inputs: dict[tuple[str, str, str], dict[str, Any]],
    gap_recorder: GapRecorder,
) -> None:
    for raw_form in snapshot.get("forms") or []:
        if not isinstance(raw_form, dict) or len(collected_forms) >= MAX_FORMS:
            continue
        normalized_form = normalize_form_entry(raw_form, current_page_url)
        collected_forms.setdefault(form_dedup_key(normalized_form), normalized_form)

        method = normalized_form["method"]
        if method != "GET":
            gap_recorder.add(
                url=current_page_url,
                reason="workflow_input_required",
                status="skipped",
                dedup_key=(
                    f"{canonical_url_key(current_page_url)}|"
                    f"{normalized_form['action']}|{method}"
                ),
                element=f"form[action={normalized_form['action']}]",
                detail=f"{method} form extracted passively without auto-submission",
            )

    for raw_input in snapshot.get("dom_inputs") or []:
        if not isinstance(raw_input, dict) or len(collected_dom_inputs) >= MAX_DOM_INPUTS:
            continue
        name = str(raw_input.get("name") or "").strip()
        if not name or raw_input.get("disabled"):
            continue
        page_url = str(raw_input.get("page_url") or current_page_url)
        input_key = (canonical_url_key(page_url), name, str(raw_input.get("input_type") or ""))
        collected_dom_inputs.setdefault(
            input_key,
            {
                "page_url": page_url,
                "name": name,
                "input_type": raw_input.get("input_type"),
                "required": bool(raw_input.get("required")),
                "disabled": bool(raw_input.get("disabled")),
            },
        )
