"""Lightweight self-contained HTML renderer for InjectionReport (no examples/ coupling)."""

from __future__ import annotations

import html
from pathlib import Path
from typing import Any

from websecuritycheck.results.export import safe_write_text
from websecuritycheck.results.render_html import REPORT_CSP_META
from websecuritycheck.results.unified_mappers import (
    _safe_redact_url,
    redact_endpoint,
    redact_inline_text,
)

_CSS = (
    "body{font-family:system-ui,sans-serif;margin:24px;color:#15181f;background:#f8fafc}"
    ".card{background:#fff;border:1px solid #e2e8f0;border-radius:8px;padding:16px;"
    "margin-bottom:16px}"
    "table{border-collapse:collapse;width:100%;background:#fff}"
    "th,td{border:1px solid #e2e8f0;padding:8px;text-align:left;font-size:13px;"
    "vertical-align:top}"
    "th{background:#f1f5f9}"
    "code,pre{background:#f1f5f9;padding:2px 4px;border-radius:4px;font-size:12px}"
    "pre{padding:8px;white-space:pre-wrap;word-break:break-word}"
    ".confirmed{color:#166534;font-weight:700}"
    ".inconclusive{color:#92400e;font-weight:700}"
)


def _esc(value: object, *, max_chars: int | None = None) -> str:
    text = "-" if value is None else str(value)
    if max_chars is not None:
        text = redact_inline_text(text, max_chars=max_chars)
    return html.escape(text, quote=True)


def _outcome_str(result: object) -> str:
    raw_outcome = getattr(result, "outcome", "")
    return str(getattr(raw_outcome, "value", raw_outcome))


def _render_finding_row(index: int, item: dict[str, Any]) -> str:
    handoff = item.get("handoff") or {}
    result = item.get("result")
    rt = handoff.get("resolved_target") or {}
    endpoint = rt.get("endpoint") or {}
    inp = rt.get("input") or {}
    sink = rt.get("sink") or {}

    category = item.get("category") or (handoff.get("hypothesis") or {}).get("category") or ""
    outcome = _outcome_str(result)
    verdict_cls = "confirmed" if outcome == "CONFIRMED" else (
        "inconclusive" if outcome == "INCONCLUSIVE" else ""
    )
    method = endpoint.get("method") or ""
    ep_url = redact_endpoint(str(endpoint.get("url") or ""))
    param = inp.get("parameter") or ""
    sink_ref = f"{sink.get('file') or ''}:{sink.get('line') or ''}".strip(":")
    proofs = list(getattr(result, "proofs", None) or [])
    verified_count = sum(1 for p in proofs if getattr(p, "verified", False))
    requests_used = int(getattr(result, "estimated_requests_budget_used", 0) or 0)
    rationale = item.get("rationale") or ""

    return (
        "<tr>"
        f"<td>{index:02d}</td>"
        f"<td><b>{_esc(category)}</b></td>"
        f"<td><span class='{verdict_cls}'>{_esc(outcome)}</span></td>"
        f"<td><code>{_esc(f'{method} {ep_url}'.strip())}</code></td>"
        f"<td><code>{_esc(param)}</code></td>"
        f"<td><code>{_esc(sink_ref)}</code></td>"
        f"<td>{verified_count} / {requests_used} req</td>"
        f"<td>{_esc(rationale, max_chars=490)}</td>"
        "</tr>"
    )


def _render_pending_row(index: int, item: dict[str, Any]) -> str:
    method = item.get("method") or ""
    path = redact_endpoint(str(item.get("path") or ""))
    sink_ref = f"{item.get('sink_file') or ''}:{item.get('sink_line') or ''}".strip(":")
    return (
        "<tr>"
        f"<td>R{index:02d}</td>"
        f"<td><b>{_esc(item.get('category'))}</b></td>"
        f"<td>{_esc(item.get('status') or 'NOT_VALIDATED')}</td>"
        f"<td><code>{_esc(f'{method} {path}'.strip())}</code></td>"
        f"<td><code>{_esc(item.get('parameter'))}</code></td>"
        f"<td><code>{_esc(sink_ref)}</code></td>"
        f"<td>{_esc(item.get('reason'), max_chars=490)}</td>"
        "</tr>"
    )


def write_injection_report(
    path: Path,
    findings: list[dict[str, Any]],
    *,
    pending: list[dict[str, Any]] | None = None,
    use_llm: bool = True,
    target: str,
    title: str = "A05 Injection — live verdict",
    generated: str = "",
) -> str:
    """Render a self-contained, CSP-protected HTML report and write it to ``path``."""
    pending_items = list(pending or [])
    safe_target = html.escape(_safe_redact_url(target), quote=True)
    safe_title = _esc(title, max_chars=240)
    safe_generated = _esc(generated) if generated else ""
    mode_label = "LLM-assisted" if use_llm else "Deterministic"

    confirmed = sum(1 for f in findings if _outcome_str(f.get("result")) == "CONFIRMED")
    finding_rows = "".join(_render_finding_row(i, f) for i, f in enumerate(findings, 1))
    pending_html = ""
    if pending_items:
        p_rows = "".join(_render_pending_row(i, p) for i, p in enumerate(pending_items, 1))
        pending_html = (
            "<h2>Needs Manual Review</h2>"
            "<table><thead><tr><th>#</th><th>Category</th><th>Status</th>"
            "<th>Endpoint</th><th>Parameter</th><th>Sink</th><th>Reason</th></tr></thead>"
            f"<tbody>{p_rows}</tbody></table>"
        )

    gen_meta = f" | <b>Generated:</b> {safe_generated}" if safe_generated else ""
    doc = (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        f"{REPORT_CSP_META}"
        f"<title>{safe_title}</title><style>{_CSS}</style></head><body>"
        f"<div class='card'><h1>{safe_title}</h1>"
        f"<p><b>Target:</b> <code>{safe_target}</code> | <b>Mode:</b> {mode_label} | "
        f"<b>Tested:</b> {len(findings)} | <b>Confirmed:</b> {confirmed} | "
        f"<b>Not Validated:</b> {len(pending_items)}{gen_meta}</p></div>"
        "<h2>Validated Findings</h2>"
        "<table><thead><tr><th>#</th><th>Category</th><th>Verdict</th>"
        "<th>Endpoint</th><th>Parameter</th><th>Sink</th><th>Proofs / Budget</th>"
        "<th>Rationale</th></tr></thead>"
        f"<tbody>{finding_rows or '<tr><td colspan=8>No validated findings.</td></tr>'}"
        "</tbody></table>"
        f"{pending_html}"
        "</body></html>"
    )
    safe_write_text(path, doc, encoding="utf-8")
    return doc


async def render_injection_pdf(html_text: str, pdf_path: Path) -> bool:
    """Render CSP-protected injection report HTML to PDF via headless Chromium."""
    try:
        from playwright.async_api import async_playwright
    except Exception:
        return False
    try:
        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=True)
            context = None
            try:
                context = await browser.new_context(java_script_enabled=False)
                page = await context.new_page()
                await page.set_content(html_text, wait_until="load")
                await page.emulate_media(media="print")
                await page.pdf(
                    path=str(pdf_path),
                    format="A4",
                    print_background=True,
                    margin={"top": "14px", "bottom": "14px", "left": "10px", "right": "10px"},
                )
            finally:
                if context is not None:
                    await context.close()
                await browser.close()
        return True
    except Exception:
        return False


__all__ = ["render_injection_pdf", "write_injection_report"]
