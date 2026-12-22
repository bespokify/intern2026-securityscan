"""HTML rendering for PreDeployScanReport with dark-hero dossier UX, CSP SHA-256, and redaction."""

from __future__ import annotations

import html
from typing import Any

from websecuritycheck.results.report_ui import (
    REPORT_BASE_CSS,
    REPORT_CSP_META,
    REPORT_THEME_TOGGLE_HTML,
    render_interactive_script_tag,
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
  border-left:4px solid var(--err);
  border-radius:10px;padding:12px 15px;margin:16px 0;color:var(--err)}
.ops-err ul{margin:6px 0 0;padding-left:18px;font-size:13px}
.blocker-badge{display:inline-block;background:var(--err-bg);color:var(--err);
  border:1px solid var(--err-border);padding:2px 7px;border-radius:999px;
  font:700 9.5px/1.2 "JetBrains Mono",ui-monospace,monospace;
  text-transform:uppercase;margin-left:6px}
.layer-pill{display:inline-block;background:var(--code);color:var(--mut);
  border-radius:5px;padding:2px 6px;margin:1px 3px 1px 0;
  font:600 9.5px/1.3 "JetBrains Mono",ui-monospace,monospace}
.finding.sev-critical .fhead{background:#191212}
.finding.sev-critical .fhead .idx{background:var(--sev-critical)}
.finding.sev-high .fhead{background:#191511}
.finding.sev-high .fhead .idx{background:var(--sev-high)}
.finding.sev-medium .fhead{background:#191710}
.finding.sev-medium .fhead .idx{background:var(--sev-medium)}
.finding.sev-low .fhead{background:#12151a}
.finding.sev-low .fhead .idx{background:var(--sev-low)}
.finding.sev-info .fhead{background:#161614}
.finding.sev-info .fhead .idx{background:var(--sev-info)}
.rem-box{background:var(--rem-bg);border:1px solid var(--rem-border);
  border-left:4px solid var(--good);
  border-radius:10px;padding:12px 14px;margin-top:8px}
.rem-head{display:flex;align-items:center;gap:10px;margin-bottom:6px}
.rem-head b{font:700 10px/1 "JetBrains Mono",ui-monospace,monospace;letter-spacing:.1em;
  text-transform:uppercase;color:var(--rem-head)}
.rem-head .copy-btn{margin-left:auto}
.rem-box p{margin:0;font-size:13.5px;color:var(--rem-ink);line-height:1.5}
.ev-pre{margin:10px 0 0;background:#0c0c0b;color:#e8e5dd;padding:11px 13px;
  border-radius:8px;border:1px solid var(--line);
  font:12px/1.55 "JetBrains Mono",ui-monospace,monospace;white-space:pre-wrap;
  word-break:break-word}
.ev-actions{display:flex;justify-content:flex-end;margin-top:8px}
.empty-state{background:var(--card);border:1px dashed #cbd5e1;border-radius:12px;
  padding:28px;text-align:center;color:var(--mut);margin:14px 0}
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
    gate_cls = gate.lower() if gate in {"block", "warn", "pass"} else "warn"
    generated = getattr(report, "generated_at", None)
    gen_pill = (
        f'<span class="pill">{_esc(generated.strftime("%Y-%m-%d %H:%M UTC"))}</span>'
        if hasattr(generated, "strftime")
        else ""
    )
    mode_label = str(getattr(report, "mode", "HYBRID") or "HYBRID")

    if gate == "PASS":
        headline = 'Pre-deploy gate <span class="hl-clean">passed.</span>'
        lede = f"No blocking findings detected on <code>{safe_target}</code>."
    elif gate == "BLOCK":
        headline = (
            f'Gate <span class="hl">blocked</span> &middot; '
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

    seg: list[str] = []
    legend: list[str] = []
    if total > 0:
        for lvl in _SEVERITIES:
            count = sev_counts[lvl]
            if not count:
                continue
            pct = (count / total) * 100.0
            var = _SEV_CSS_VAR[lvl]
            seg.append(f'<span style="width:{pct:.1f}%;background:var({var})"></span>')
            legend.append(f'<span><i style="background:var({var})"></i>{count} {lvl}</span>')
    else:
        legend.append('<span><i style="background:var(--good)"></i>0 findings</span>')

    blocker_stat_cls = "stat hot" if blockers > 0 else "stat ok"
    return f"""<div class="hero"><div class="hero-in">
  <div class="hbar"><span class="logo">&#9678;</span>
    <span class="brand">WebSecurity SDK<small>Pre-deploy Security Gate Report</small></span>
    <div class="pills"><span class="pill">{_esc(mode_label)}</span>{gen_pill}
      {REPORT_THEME_TOGGLE_HTML}</div></div>
  <div class="herogrid">
    <span class="gate-pill gate-{gate_cls}">Gate: {_esc(gate)}
      <span class="exit">exit={int(report.exit_code)}</span></span>
    <h1 class="big">{headline}</h1>
    <p class="lede">{lede}</p>
    <div class="breakdown">{"".join(seg)}</div>
    <div class="legend">{"".join(legend)}</div>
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
    layer_group = ""
    if layers:
        l_btns = [
            '<button type="button" class="fbtn active" data-filter-group="layers" '
            'data-filter-value="ALL" aria-pressed="true">ALL</button>'
        ]
        for ly in layers:
            esc_ly = _esc(ly)
            l_btns.append(
                f'<button type="button" class="fbtn" data-filter-group="layers" '
                f'data-filter-value="{esc_ly}" aria-pressed="false">{esc_ly}</button>'
            )
        layer_group = (
            '<div class="filter-group"><span class="filter-label">Layer</span>'
            f'{"".join(l_btns)}</div>'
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
    search_attr = _esc(
        _search_blob(safe_title, safe_loc, f.cwe_id, f.owasp_category, f.parameter, layers_csv)
    )
    blocker = ' <span class="blocker-badge">Blocker</span>' if f.is_deploy_blocker else ""
    layer_pills = "".join(f'<span class="layer-pill">{_esc(ly)}</span>' for ly in f.source_layers)
    return (
        f'<tr data-finding-item="row" data-severity="{_esc(sev)}" '
        f'data-layers="{_esc(layers_csv)}" '
        f'data-blocker="{"true" if f.is_deploy_blocker else "false"}" '
        f'data-search="{search_attr}">'
        f'<td class="n">{idx:02d}</td>'
        f'<td>{_sev_tag(sev)}{blocker}</td>'
        f'<td><b>{_esc(f.confidence)}</b></td>'
        f'<td class="cat"><b>{_esc(f.owasp_category)}</b>'
        f'<span class="sub">{_esc(f.cwe_id)}</span></td>'
        f'<td>{layer_pills}</td>'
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
    search_attr = _esc(
        _search_blob(safe_title, safe_loc, f.cwe_id, f.owasp_category, f.parameter, layers_csv)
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

    rows_html = "".join(_summary_row(f, i + 1) for i, f in enumerate(report.findings))
    cards_html = "".join(_detail_card(f, i + 1) for i, f in enumerate(report.findings))
    empty_state = (
        '<div class="empty-state">No findings detected for this pre-deploy run.</div>'
        if not report.findings
        else ""
    )

    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"{REPORT_CSP_META}"
        "<title>WebSecuritySDK Pre-Deploy Report</title>"
        f"<style>{REPORT_BASE_CSS}{_PREDEPLOY_EXTRA_CSS}</style>"
        "</head><body>"
        f"{_hero_html(report, sev_counts, safe_target)}"
        f"{errors_html}"
        f"{_toolbar_html(report, sev_counts)}"
        '<div class="sec-h"><h2>Unified Security Findings</h2>'
        f'<span class="note">{len(report.findings)} total</span></div>'
        '<table class="sum"><thead><tr><th>#</th><th>Severity</th><th>Confidence</th>'
        "<th>OWASP / CWE</th><th>Layers</th><th>Title &amp; Location</th><th></th>"
        f"</tr></thead><tbody>{rows_html or '<tr><td colspan=7>No findings detected.</td></tr>'}"
        "</tbody></table>"
        f"{cards_html or empty_state}"
        f"<footer><span><b>WebSecurity SDK</b> &middot; Pre-deploy security gate</span>"
        f"<span>Gate: <b>{_esc(report.gate_decision)}</b> (exit={int(report.exit_code)})</span>"
        f'<span>Target <b class="mono">{safe_target}</b></span></footer>'
        f"</div>{render_interactive_script_tag()}</body></html>"
    )


__all__ = ["REPORT_CSP_META", "render_predeploy_html"]
