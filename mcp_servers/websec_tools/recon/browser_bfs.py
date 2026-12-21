"""Declarative action runner and deterministic BFS loop for browser recon."""

from __future__ import annotations

import asyncio
import time
from collections import deque
from typing import Any
from urllib.parse import urljoin, urlsplit

from .._urls import same_origin as _same_origin
from ..errors import ToolError
from ..validation._common import redact_url_secrets
from .browser_recorder import (
    MAX_INTERACTIONS_PER_PAGE,
    BrowserActionResult,
    _inspect_page_dom,
    _NetworkRecorder,
    _record_dom_findings,
    _settle_page,
)
from .browser_rules import (
    MAX_TEXT,
    GapRecorder,
    canonical_url_key,
    classify_interactive_element,
    is_excluded,
    is_navigable_link,
    query_signature_key,
)

MAX_ACTIONS = 50
MAX_PAGES = 30
MAX_DEPTH = 3
MAX_REPRESENTATIVE_URLS_PER_SIGNATURE = 2

_AUTH_PATH_HINTS = ("/login", "/signin", "/auth")


def _action_kind(action: dict[str, Any]) -> str:
    kind = str(action.get("kind") or "").lower()
    if kind not in {"navigate", "click", "fill", "submit", "wait"}:
        raise ToolError("E_INVALID_ARGUMENT", f"unsupported browser action {kind!r}")
    return kind


async def _run_declarative_actions(
    page: Any,
    target: str,
    requested_actions: list[dict[str, Any]],
    excluded_scope: list[str],
    recorder: _NetworkRecorder,
    gap_recorder: GapRecorder,
    collected_forms: dict[tuple[str, str, str, tuple[str, ...]], dict[str, Any]],
    collected_dom_inputs: dict[tuple[str, str, str], dict[str, Any]],
    visited: list[str],
    result_actions: list[BrowserActionResult],
    deadline: float,
    max_interactions_per_page: int = MAX_INTERACTIONS_PER_PAGE,
) -> None:
    _ = max_interactions_per_page
    await asyncio.wait_for(
        page.goto(target, wait_until="domcontentloaded"),
        timeout=max(0.1, deadline - time.monotonic()),
    )
    visited.append(page.url)
    _record_dom_findings(
        await _inspect_page_dom(page, target),
        page.url,
        collected_forms,
        collected_dom_inputs,
        gap_recorder,
    )

    for index, action in enumerate(requested_actions):
        if recorder.budget_exhausted:
            gap_recorder.add(
                url=str(page.url or target),
                reason="budget_or_limit_reached",
                status="stopped",
                dedup_key="budget_or_limit_reached",
                detail=f"stopped after reaching request_budget={recorder.request_budget}",
            )
            break
        kind = _action_kind(action)
        action_id = str(action.get("action_id") or f"ACT-{index + 1:03d}")
        recorder.current_action = action_id
        try:
            selector = str(action.get("selector") or "")
            if kind == "navigate":
                destination = urljoin(page.url, str(action.get("url") or ""))
                if not _same_origin(target, destination) or is_excluded(
                    destination, excluded_scope
                ):
                    raise ToolError(
                        "E_SCOPE", "browser navigation is outside the initial origin"
                    )
                await asyncio.wait_for(
                    page.goto(destination, wait_until="domcontentloaded"),
                    timeout=max(0.1, deadline - time.monotonic()),
                )
            elif kind == "click":
                await page.locator(selector).click()
            elif kind == "fill":
                await page.locator(selector).fill(str(action.get("value") or ""))
            elif kind == "submit":
                await page.locator(selector).evaluate("element => element.submit()")
            elif kind == "wait":
                await page.locator(selector).wait_for(state="visible")
            visited.append(page.url)
            _record_dom_findings(
                await _inspect_page_dom(page, target),
                page.url,
                collected_forms,
                collected_dom_inputs,
                gap_recorder,
            )
            result_actions.append(
                BrowserActionResult(
                    action_id=action_id,
                    kind=kind,
                    status="completed",
                    url=page.url,
                    network_event_ids=recorder.events_for_action(action_id),
                )
            )
        except ToolError:
            raise
        except Exception as exc:
            result_actions.append(
                BrowserActionResult(
                    action_id=action_id,
                    kind=kind,
                    status="failed",
                    url=page.url,
                    error=str(exc)[:MAX_TEXT],
                )
            )


async def _run_deterministic_bfs(
    page: Any,
    target: str,
    auth_ref: str | None,
    excluded_scope: list[str],
    max_depth: int,
    max_pages: int,
    recorder: _NetworkRecorder,
    gap_recorder: GapRecorder,
    collected_forms: dict[tuple[str, str, str, tuple[str, ...]], dict[str, Any]],
    collected_dom_inputs: dict[tuple[str, str, str], dict[str, Any]],
    visited: list[str],
    result_actions: list[BrowserActionResult],
    deadline: float,
    max_interactions_per_page: int = MAX_INTERACTIONS_PER_PAGE,
) -> None:
    queue: deque[tuple[str, int]] = deque([(target, 0)])
    visited_url_keys: set[str] = set()
    enqueued_url_keys: set[str] = {canonical_url_key(target)}
    signature_counts: dict[tuple[Any, ...], int] = {}
    interacted_keys: set[tuple[str, str]] = set()
    action_counter = 0
    pages_visited = 0
    stopped_by_limit_detail: str | None = None

    def _enqueue_links(links: list[Any], next_depth: int) -> None:
        nonlocal stopped_by_limit_detail
        for link in links:
            if not isinstance(link, dict):
                continue
            candidate_url = str(link.get("url") or "")
            raw_href = str(link.get("raw_href") or candidate_url)
            link_label = f"{link.get('text') or ''} {link.get('aria_label') or ''}".strip()
            if not is_navigable_link(
                candidate_url, raw_href, target, excluded_scope, link_text=link_label
            ):
                continue
            canon = canonical_url_key(candidate_url)
            if canon in visited_url_keys or canon in enqueued_url_keys:
                continue
            if next_depth > max_depth:
                if stopped_by_limit_detail is None:
                    stopped_by_limit_detail = (
                        f"stopped following links deeper than max_depth={max_depth}"
                    )
                continue
            sig = query_signature_key(candidate_url)
            if signature_counts.get(sig, 0) >= MAX_REPRESENTATIVE_URLS_PER_SIGNATURE:
                continue
            enqueued_url_keys.add(canon)
            queue.append((candidate_url, next_depth))

    while queue:
        if recorder.budget_exhausted:
            stopped_by_limit_detail = (
                f"stopped after reaching request_budget={recorder.request_budget}"
            )
            break
        if pages_visited >= max_pages:
            stopped_by_limit_detail = (
                f"stopped with {len(queue)} queued URLs remaining at max_pages={max_pages}"
            )
            break
        if action_counter >= MAX_ACTIONS:
            stopped_by_limit_detail = f"stopped after reaching max_actions={MAX_ACTIONS}"
            break
        remaining_time = deadline - time.monotonic()
        if remaining_time <= 0:
            stopped_by_limit_detail = "stopped after reaching timeout_seconds"
            break

        url, depth = queue.popleft()
        canon_requested = canonical_url_key(url)
        sig = query_signature_key(url)
        if (
            canon_requested in visited_url_keys
            or signature_counts.get(sig, 0) >= MAX_REPRESENTATIVE_URLS_PER_SIGNATURE
        ):
            continue

        action_counter += 1
        nav_action_id = f"ACT-{action_counter:03d}"
        recorder.current_action = nav_action_id
        try:
            await asyncio.wait_for(
                page.goto(url, wait_until="domcontentloaded"),
                timeout=max(0.1, remaining_time),
            )
        except Exception as exc:
            result_actions.append(
                BrowserActionResult(
                    action_id=nav_action_id,
                    kind="navigate",
                    status="failed",
                    url=url,
                    error=str(exc)[:MAX_TEXT],
                    network_event_ids=recorder.events_for_action(nav_action_id),
                )
            )
            gap_recorder.add(
                url=url,
                reason="navigation_failed",
                status="failed",
                dedup_key=canon_requested,
                detail=str(exc)[:MAX_TEXT],
            )
            continue

        pages_visited += 1
        landed_url = str(page.url or url)
        visited.append(landed_url)
        canon_landed = canonical_url_key(landed_url)
        visited_url_keys.add(canon_requested)
        visited_url_keys.add(canon_landed)
        signature_counts[sig] = signature_counts.get(sig, 0) + 1
        landed_sig = query_signature_key(landed_url)
        if landed_sig != sig:
            signature_counts[landed_sig] = signature_counts.get(landed_sig, 0) + 1

        await _settle_page(
            page,
            recorder.in_flight_requests,
            max_wait_seconds=min(0.6, max(0.05, deadline - time.monotonic())),
        )
        result_actions.append(
            BrowserActionResult(
                action_id=nav_action_id,
                kind="navigate",
                status="completed",
                url=landed_url,
                network_event_ids=recorder.events_for_action(nav_action_id),
            )
        )

        snapshot = await _inspect_page_dom(page, target)
        _record_dom_findings(
            snapshot, landed_url, collected_forms, collected_dom_inputs, gap_recorder
        )

        doc_status = recorder.document_status_by_url.get(
            redact_url_secrets(landed_url)
        ) or recorder.document_status_by_url.get(redact_url_secrets(url))
        landed_path_lower = urlsplit(landed_url).path.lower()
        redirected_to_auth = (
            canon_landed != canon_requested
            and any(hint in landed_path_lower for hint in _AUTH_PATH_HINTS)
            and not auth_ref
        )
        if doc_status in {401, 403} or redirected_to_auth:
            gap_recorder.add(
                url=landed_url,
                reason="auth_required",
                status="blocked",
                dedup_key=canon_landed,
                detail=f"HTTP {doc_status or 'redirect'} auth barrier without active session",
            )
            continue

        if snapshot.get("has_password_input") and not auth_ref:
            gap_recorder.add(
                url=landed_url,
                reason="auth_required",
                status="blocked",
                dedup_key=canon_landed,
                element="input[type=password]",
                detail="login/password form encountered without auth context",
            )

        if snapshot.get("has_captcha"):
            gap_recorder.add(
                url=landed_url,
                reason="captcha_or_challenge_blocked",
                status="blocked",
                dedup_key=canon_landed,
                element=snapshot.get("captcha_selector"),
                detail="anti-bot challenge detected; stopping branch",
            )
            continue

        _enqueue_links(snapshot.get("links") or [], depth + 1)

        unclassified_selectors: list[str] = []
        page_interactions = 0
        while (
            not recorder.budget_exhausted
            and action_counter < MAX_ACTIONS
            and page_interactions < max_interactions_per_page
        ):
            if deadline - time.monotonic() <= 0:
                stopped_by_limit_detail = "stopped after reaching timeout_seconds"
                break
            candidates = sorted(
                list(snapshot.get("interactive") or []),
                key=lambda item: (
                    0 if classify_interactive_element(item)[0] == "allow_disclosure" else 1
                ),
            )
            progressed = False
            for el in candidates:
                if not isinstance(el, dict) or not el.get("selector"):
                    continue
                selector = str(el["selector"])
                el_sig = "|".join(
                    [
                        selector,
                        str(el.get("tag") or ""),
                        str(el.get("role") or ""),
                        str(el.get("text") or "")[:40],
                    ]
                )
                state_key = (canon_landed, el_sig)
                if state_key in interacted_keys:
                    continue

                disposition, _detail_code = classify_interactive_element(el)
                if disposition == "deny":
                    interacted_keys.add(state_key)
                    control_label = str(el.get("id") or el.get("text") or selector).strip()
                    gap_recorder.add(
                        url=landed_url,
                        reason="unsafe_interaction_skipped",
                        status="skipped",
                        dedup_key=f"{canon_landed}|{control_label.casefold()}",
                        element=selector,
                        detail=f"skipped state-changing or sensitive control: {control_label}",
                    )
                    continue
                if disposition == "skip_workflow":
                    interacted_keys.add(state_key)
                    if not el.get("in_non_get_form"):
                        gap_recorder.add(
                            url=landed_url,
                            reason="workflow_input_required",
                            status="skipped",
                            dedup_key=f"{canon_landed}|{selector}|required_input",
                            element=selector,
                            detail="skipped search/filter trigger with empty required input",
                        )
                    continue
                if disposition == "unclassified":
                    interacted_keys.add(state_key)
                    if selector not in unclassified_selectors:
                        unclassified_selectors.append(selector)
                    continue

                if (
                    action_counter >= MAX_ACTIONS
                    or page_interactions >= max_interactions_per_page
                    or recorder.budget_exhausted
                ):
                    break
                if deadline - time.monotonic() <= 0:
                    stopped_by_limit_detail = "stopped after reaching timeout_seconds"
                    break

                interacted_keys.add(state_key)
                action_counter += 1
                page_interactions += 1
                click_action_id = f"ACT-{action_counter:03d}"
                recorder.current_action = click_action_id
                try:
                    await asyncio.wait_for(
                        page.locator(selector).click(),
                        timeout=min(5.0, max(0.1, deadline - time.monotonic())),
                    )
                    await _settle_page(
                        page,
                        recorder.in_flight_requests,
                        max_wait_seconds=min(0.4, max(0.05, deadline - time.monotonic())),
                    )
                    result_actions.append(
                        BrowserActionResult(
                            action_id=click_action_id,
                            kind="click",
                            status="completed",
                            url=str(page.url or landed_url),
                            network_event_ids=recorder.events_for_action(click_action_id),
                        )
                    )
                except Exception as exc:
                    result_actions.append(
                        BrowserActionResult(
                            action_id=click_action_id,
                            kind="click",
                            status="failed",
                            url=str(page.url or landed_url),
                            error=str(exc)[:MAX_TEXT],
                            network_event_ids=recorder.events_for_action(click_action_id),
                        )
                    )
                    gap_recorder.add(
                        url=landed_url,
                        reason="interaction_failed",
                        status="failed",
                        dedup_key=f"{canon_landed}|{selector}",
                        element=selector,
                        detail=str(exc)[:MAX_TEXT],
                    )
                    continue

                current_url_after_click = str(page.url or landed_url)
                if current_url_after_click != landed_url and _same_origin(
                    target, current_url_after_click
                ):
                    visited.append(current_url_after_click)
                snapshot = await _inspect_page_dom(page, target)
                _record_dom_findings(
                    snapshot,
                    current_url_after_click,
                    collected_forms,
                    collected_dom_inputs,
                    gap_recorder,
                )
                _enqueue_links(snapshot.get("links") or [], depth + 1)
                progressed = True
                break

            if not progressed:
                break

        if unclassified_selectors:
            sample = ", ".join(unclassified_selectors[:3])
            gap_recorder.add(
                url=landed_url,
                reason="unclassified_interactive_elements",
                status="skipped",
                dedup_key=canon_landed,
                element=unclassified_selectors[0],
                detail=(
                    f"{len(unclassified_selectors)} unclassified interactive elements "
                    f"(sample: {sample})"
                ),
            )

    if recorder.budget_exhausted and stopped_by_limit_detail is None:
        stopped_by_limit_detail = (
            f"stopped after reaching request_budget={recorder.request_budget}"
        )
    if stopped_by_limit_detail:
        gap_recorder.add(
            url=str(page.url or target),
            reason="budget_or_limit_reached",
            status="stopped",
            dedup_key="budget_or_limit_reached",
            detail=stopped_by_limit_detail,
        )
