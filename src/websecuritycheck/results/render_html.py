"""HTML rendering for PreDeployScanReport with dark-hero dossier UX, CSP SHA-256, and redaction."""

from __future__ import annotations

import html
from typing import Any

from websecuritycheck.results.report_ui import (
    REPORT_BASE_CSS,
    REPORT_BRAND_LOGO_HTML,
    REPORT_CSP_META,
    REPORT_FAVICON_LINK_HTML,
    REPORT_THEME_TOGGLE_HTML,
    render_custom_select_html,
    render_distribution_pie_svg,
    render_interactive_script_tag,
    render_report_blobs_svg,
)
from websecuritycheck.results.unified_mappers import (
    _safe_redact_url,
    redact_endpoint,
    redact_inline_text,
)

_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")

_SEV_CSS_VAR: dict[str, str] = {
    "CRITICAL": "--sev-critical",
    "HIGH": "--sev-high",
    "MEDIUM": "--sev-medium",
    "LOW": "--sev-low",
    "INFO": "--sev-info",
}

_PREDEPLOY_EXTRA_CSS = """
.gate-pill{display:inline-flex;align-items:center;gap:8px;border-radius:999px;
  padding:6px 14px;font:800 11.5px/1 ui-monospace,monospace;letter-spacing:.08em;
  margin-bottom:16px;text-transform:uppercase}
.gate-pill.gate-block{background:#450a0a;border:1px solid #991b1b;color:#fecaca}
.gate-pill.gate-warn{background:#422006;border:1px solid #a16207;color:#fef08a}
.gate-pill.gate-pass{background:#052e16;border:1px solid #16a34a;color:#bbf7d0}
.gate-pill .exit{opacity:.8;font-weight:600}
.ops-err{background:var(--err-bg);border:1px solid var(--err-border);
  border-radius:10px;padding:12px 15px;margin:16px 0;color:var(--err);
  box-shadow:var(--shadow-sm)}
.ops-err ul{margin:6px 0 0;padding-left:18px;font-size:13px}
.ops-warn{background:var(--warn-bg,rgba(245,158,11,.1));
  border:1px solid var(--warn-border,rgba(245,158,11,.35));
  border-radius:10px;padding:12px 15px;margin:16px 0;color:var(--warn-ink,var(--ink));
  box-shadow:var(--shadow-sm)}
.ops-warn ul{margin:6px 0 0;padding-left:18px;font-size:13px}
.blocker-badge{display:inline-block;background:var(--err-bg);color:var(--err);
  border:1px solid var(--err-border);padding:2px 7px;border-radius:999px;
  font:700 9.5px/1.2 "JetBrains Mono",ui-monospace,monospace;
  text-transform:uppercase;margin-left:6px;white-space:nowrap}
.layer-pill{display:inline-block;background:var(--code);color:var(--mut);
  border-radius:5px;padding:2px 6px;margin:2px 3px 2px 0;white-space:nowrap;
  font:600 9.5px/1.3 "JetBrains Mono",ui-monospace,monospace}
table.sum td.sev-cell{text-align:left;white-space:nowrap;overflow-wrap:normal;word-break:normal}
table.sum td.sev-cell .blocker-badge{margin-left:0;margin-top:4px}
table.sum td.sev-cell .sev-stack{display:flex;flex-direction:column;align-items:flex-start}
table.sum td.conf-cell{white-space:nowrap;overflow-wrap:normal;word-break:normal}
table.sum td.layers-cell{overflow-wrap:normal;word-break:normal}
.finding.sev-critical .fhead .idx{background:var(--sev-critical)}
.finding.sev-high .fhead .idx{background:var(--sev-high)}
.finding.sev-medium .fhead .idx{background:var(--sev-medium)}
.finding.sev-low .fhead .idx{background:var(--sev-low)}
.finding.sev-info .fhead .idx{background:var(--sev-info)}
.rem-box{background:var(--rem-bg);border:1px solid var(--rem-border);
  border-radius:10px;padding:12px 14px;margin-top:8px}
.rem-head{display:flex;align-items:center;gap:10px;margin-bottom:6px}
.rem-head b{font:700 10px/1 "JetBrains Mono",ui-monospace,monospace;letter-spacing:.1em;
  text-transform:uppercase;color:var(--rem-head)}
.rem-head .copy-btn{margin-left:auto}
.rem-box p{margin:0;font-size:13.5px;color:var(--rem-ink);line-height:1.5}
.ev-pre{margin:10px 0 0;background:var(--code);color:var(--codeink);padding:11px 13px;
  border-radius:8px;border:1px solid var(--line);
  font:12px/1.55 "JetBrains Mono",ui-monospace,monospace;white-space:pre-wrap;
  word-break:break-word}
.ev-actions{display:flex;justify-content:flex-end;margin-top:8px}
.empty-state{background:var(--card);border:1px dashed var(--border-hi);border-radius:12px;
  padding:28px;text-align:center;color:var(--mut);margin:14px 0;box-shadow:var(--shadow-sm)}
"""


def _esc(value: object, *, max_chars: int | None = None) -> str:
    text = "-" if value is None else str(value)
    if max_chars is not None:
        text = redact_inline_text(text, max_chars=max_chars)
    return html.escape(text, quote=True)


def _search_blob(*parts: object) -> str:
    return " ".join(str(p) for p in parts if p).lower()


def _sev_tag(severity: str) -> str:
    sev = severity.upper() if severity else "INFO"
    css = sev.lower() if sev in _SEVERITIES else "info"
    return f'<span class="tag sev-{css}">{_esc(sev)}</span>'


def _hero_html(report: Any, sev_counts: dict[str, int], safe_target: str) -> str:
    total = len(report.findings)
    blockers = sum(1 for f in report.findings if f.is_deploy_blocker)
    gate = str(report.gate_decision).upper()
    gate_cls = gate.lower() if gate in {"BLOCK", "WARN", "PASS"} else "warn"
    generated = getattr(report, "generated_at", None)
    gen_pill = (
        f'<span class="pill">{_esc(generated.strftime("%Y-%m-%d %H:%M UTC"))}</span>'
        if hasattr(generated, "strftime")
        else ""
    )
    mode_label = str(getattr(report, "mode", "HYBRID") or "HYBRID")

    if gate == "PASS":
        headline = 'Security audit <span class="hl-clean">passed.</span>'
        lede = f"No blocking findings detected on <code>{safe_target}</code>."
    elif gate == "BLOCK":
        headline = (
            f'Audit <span class="hl">blocked</span> &middot; '
            f'{blockers} deploy blocker{"s" if blockers != 1 else ""}.'
        )
        lede = (
            f"Resolve blocking findings or operational errors on <code>{safe_target}</code> "
            "before deploying."
        )
    else:
        headline = f"{total} finding{'s' if total != 1 else ''} require review."
        lede = (
            f"Non-blocking findings detected on <code>{safe_target}</code>. "
            "Review remediation guidance below."
        )

    segments = [(lvl, sev_counts[lvl], _SEV_CSS_VAR[lvl]) for lvl in _SEVERITIES]
    chart_html = render_distribution_pie_svg(segments, total_label="findings")

    blocker_stat_cls = "stat hot" if blockers > 0 else "stat ok"
    return f"""<div class="hero"><div class="hero-in">
  <div class="hbar">{REPORT_BRAND_LOGO_HTML}
    <span class="brand">WebSecurity SDK</span>
    <div class="pills"><span class="pill">{_esc(mode_label)}</span>{gen_pill}
      {REPORT_THEME_TOGGLE_HTML}</div></div>
  <div class="herogrid">
    <div class="hero-info">
      <span class="badge-eyebrow eyebrow gate-{gate_cls}"><i class="dot"></i>Security Audit
        &middot; {_esc(gate)} &middot; exit={int(report.exit_code)}</span>
      <h1 class="big">{headline}</h1>
      <p class="lede">{lede}</p>
    </div>
    <div class="hero-chart">{chart_html}</div>
  </div>
</div></div>
<div class="wrap"><div class="stats">
  <div class="stat"><div class="l">Total Findings</div><div class="v">{total}</div></div>
  <div class="{blocker_stat_cls}"><div class="l">Deploy Blockers</div>
    <div class="v">{blockers}</div></div>
  <div class="stat"><div class="l">Suppressed</div>
    <div class="v">{int(report.suppressed_count)}</div></div>
  <div class="stat"><div class="l">Baseline Filtered</div>
    <div class="v">{int(report.baseline_filtered_count)}</div></div>
</div>"""


def _toolbar_html(report: Any, sev_counts: dict[str, int]) -> str:
    sev_btns = [
        '<button type="button" class="fbtn active" data-filter-group="severity" '
        'data-filter-value="ALL" aria-pressed="true">ALL</button>'
    ]
    for lvl in _SEVERITIES:
        if sev_counts[lvl] > 0:
            sev_btns.append(
                f'<button type="button" class="fbtn" data-filter-group="severity" '
                f'data-filter-value="{lvl}" aria-pressed="false">{lvl} ({sev_counts[lvl]})</button>'
            )

    layers = sorted({ly for f in report.findings for ly in f.source_layers})
    layer_group = (
        render_custom_select_html(
            group="layers",
            label="Layer",
            all_label="All layers",
            options=[(ly, ly) for ly in layers],
        )
        if layers
        else ""
    )

    return f"""<div class="toolbar" role="region" aria-label="Report filters">
  <div class="toolbar-row">
    <input type="search" class="search-input" data-report-search
      placeholder="Search title, endpoint, file, parameter, CWE..."
      aria-label="Search findings">
    <button type="button" class="fbtn blocker-btn" data-blocker-toggle aria-pressed="false">
      Only Deploy Blockers</button>
    <div class="view-tabs" role="group" aria-label="View mode">
      <button type="button" class="vbtn" data-view-mode="exec" aria-pressed="false">
        Executive</button>
      <button type="button" class="vbtn active" data-view-mode="dev" aria-pressed="true">
        Developer</button>
      <button type="button" class="vbtn" data-view-mode="full" aria-pressed="false">
        Full Audit</button>
    </div>
    <span class="count-pill" data-visible-count>{len(report.findings)} items</span>
  </div>
  <div class="toolbar-row">
    <div class="filter-group"><span class="filter-label">Severity</span>{"".join(sev_btns)}</div>
    {layer_group}
  </div>
</div>"""


def _summary_row(f: Any, idx: int) -> str:
    sev = str(f.severity).upper()
    layers_csv = ",".join(f.source_layers)
    safe_title = redact_inline_text(f.title, max_chars=240)
    safe_loc = redact_endpoint(f.location)
    safe_param = redact_inline_text(str(f.parameter), max_chars=120) if f.parameter else ""
    search_attr = _esc(
        _search_blob(safe_title, safe_loc, f.cwe_id, f.owasp_category, safe_param, layers_csv)
    )
    blocker = ' <span class="blocker-badge">Blocker</span>' if f.is_deploy_blocker else ""
    layer_pills = "".join(f'<span class="layer-pill">{_esc(ly)}</span>' for ly in f.source_layers)
    return (
        f'<tr data-finding-item="row" data-severity="{_esc(sev)}" '
        f'data-layers="{_esc(layers_csv)}" '
        f'data-blocker="{"true" if f.is_deploy_blocker else "false"}" '
        f'data-search="{search_attr}">'
        f'<td class="n">{idx:02d}</td>'
        f'<td class="sev-cell"><div class="sev-stack">{_sev_tag(sev)}{blocker}</div></td>'
        f'<td class="conf-cell"><b>{_esc(f.confidence)}</b></td>'
        f'<td class="cat"><b>{_esc(f.owasp_category)}</b>'
        f'<span class="sub">{_esc(f.cwe_id)}</span></td>'
        f'<td class="layers-cell">{layer_pills}</td>'
        f'<td><b>{_esc(safe_title)}</b><br>'
        f'<small class="mono">{_esc(safe_loc)}</small></td>'
        f'<td><a href="#uf{idx}">Details &rarr;</a></td></tr>'
    )


def _detail_card(f: Any, idx: int) -> str:
    sev = str(f.severity).upper()
    sev_cls = sev.lower() if sev in _SEVERITIES else "info"
    layers_csv = ",".join(f.source_layers)
    safe_title = redact_inline_text(f.title, max_chars=240)
    safe_loc = redact_endpoint(f.location)
    safe_ev = redact_inline_text(f.evidence_excerpt, max_chars=490)
    safe_rem = redact_inline_text(f.remediation, max_chars=490)
    safe_param = redact_inline_text(str(f.parameter), max_chars=120) if f.parameter else ""
    search_attr = _esc(
        _search_blob(safe_title, safe_loc, f.cwe_id, f.owasp_category, safe_param, layers_csv)
    )
    blocker_badge = ' <span class="blocker-badge">Blocker</span>' if f.is_deploy_blocker else ""
    chips = [
        f"Confidence <b>{_esc(f.confidence)}</b>",
        f"OWASP <b>{_esc(f.owasp_category)}</b>",
        f"Rule <b class='mono'>{_esc(f.rule_id)}</b>",
        f"Layers <b class='mono'>{_esc(', '.join(f.source_layers))}</b>",
    ]
    if f.parameter:
        chips.append(f"Parameter <b class='mono'>{_esc(f.parameter, max_chars=120)}</b>")

    return f"""<section class="finding finding-details sev-{sev_cls}" id="uf{idx}"
  data-finding-item="card" data-severity="{_esc(sev)}" data-layers="{_esc(layers_csv)}"
  data-blocker="{"true" if f.is_deploy_blocker else "false"}" data-search="{search_attr}">
  <div class="fhead">
    <div class="idx">{idx:02d}</div>
    <h3>{_esc(safe_title)}</h3>
    <span class="cwe">{_esc(f.cwe_id)}</span>
    {_sev_tag(sev)}{blocker_badge}
    <div class="where"><b class="mono">{_esc(safe_loc)}</b></div>
  </div>
  <div class="fbody">
    <div class="chips">{"".join(f'<span class="chip">{c}</span>' for c in chips)}</div>
    <div class="rem-box">
      <div class="rem-head">
        <b>Remediation</b>
        <button type="button" class="copy-btn" data-copy-for="rem-{idx}"
          data-label="Copy Remediation">Copy Remediation</button>
      </div>
      <p data-copy-id="rem-{idx}">{_esc(safe_rem)}</p>
    </div>
    <details class="audit-fold" data-audit-details>
      <summary>Raw evidence &amp; metadata</summary>
      <div class="audit-body">
        <pre class="ev-pre" data-copy-id="ev-{idx}">{_esc(safe_ev)}</pre>
        <div class="ev-actions">
          <button type="button" class="copy-btn" data-copy-for="ev-{idx}"
            data-label="Copy Evidence">Copy Evidence</button>
        </div>
        <p class="chip audit-meta" style="margin-top:10px;display:inline-block">
          Finding ID <b class="mono">{_esc(f.finding_id)}</b>
        </p>
      </div>
    </details>
  </div>
</section>"""


def render_predeploy_html(report: Any) -> str:
    """Render a self-contained dark-hero interactive HTML report from UnifiedFindings."""
    safe_target = html.escape(_safe_redact_url(report.target_url), quote=True)
    sev_counts: dict[str, int] = {
        lvl: sum(1 for f in report.findings if str(f.severity).upper() == lvl)
        for lvl in _SEVERITIES
    }

    errors_html = ""
    if report.operational_errors:
        err_items = "".join(
            f"<li>{_esc(e, max_chars=400)}</li>" for e in report.operational_errors
        )
        errors_html = (
            '<div class="ops-err"><b>Operational Errors</b>'
            f"<ul>{err_items}</ul></div>"
        )

    warnings_html = ""
    if getattr(report, "warnings", None):
        warn_items = "".join(
            f"<li>{_esc(w, max_chars=400)}</li>" for w in report.warnings
        )
        warnings_html = (
            '<div class="ops-warn"><b>Audit Warnings</b>'
            f"<ul>{warn_items}</ul></div>"
        )

    rows_html = "".join(_summary_row(f, i + 1) for i, f in enumerate(report.findings))
    cards_html = "".join(_detail_card(f, i + 1) for i, f in enumerate(report.findings))
    empty_state = (
        '<div class="empty-state">No findings detected for this security audit run.</div>'
        if not report.findings
        else ""
    )

    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"{REPORT_CSP_META}"
        f"{REPORT_FAVICON_LINK_HTML}"
        f"<title>WebSecuritySDK Security Audit — {_esc(report.gate_decision)}</title>"
        f"<style>{REPORT_BASE_CSS}{_PREDEPLOY_EXTRA_CSS}</style>"
        "</head><body>"
        f"{render_report_blobs_svg(f'predeploy:{safe_target}:{len(report.findings)}')}"
        f"{_hero_html(report, sev_counts, safe_target)}"
        f"{errors_html}"
        f"{warnings_html}"
        f"{_toolbar_html(report, sev_counts)}"
        '<div class="sec-h"><h2>Unified Security Findings</h2>'
        f'<span class="note">{len(report.findings)} total</span></div>'
        '<table class="sum">'
        '<colgroup><col style="width:44px"><col style="width:118px">'
        '<col style="width:112px"><col style="width:156px">'
        '<col style="width:168px"><col><col style="width:86px"></colgroup>'
        '<thead><tr><th>#</th><th>Severity</th><th>Confidence</th>'
        "<th>OWASP / CWE</th><th>Layers</th><th>Title &amp; Location</th><th></th>"
        f"</tr></thead><tbody>{rows_html or '<tr><td colspan=7>No findings detected.</td></tr>'}"
        "</tbody></table>"
        f"{cards_html or empty_state}"
        f"<footer><span><b>WebSecurity SDK</b> &middot; Security Audit Report</span>"
        f"<span>Gate: <b>{_esc(report.gate_decision)}</b> (exit={int(report.exit_code)})</span>"
        f'<span>Target <b class="mono">{safe_target}</b></span></footer>'
        f"</div>{render_interactive_script_tag()}</body></html>"
    )


__all__ = ["REPORT_CSP_META", "render_predeploy_html"]
