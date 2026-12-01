"""HTML report for a lab SQLi e2e run: the test plan plus the sqlmap verdict.

Kept separate from the runner so the orchestration stays pure and the report can
be restyled or reused without touching the pipeline wiring.
"""

from __future__ import annotations

import html
from pathlib import Path

_CSS = """
:root{--bg:#f4f6f8;--card:#fff;--ink:#1a1e27;--mut:#5b6573;--line:#e2e6ec;
--accent:#3257d1;--code:#f0f2f6;--good:#1f7a52;--good-bg:#e3f3ea;--warn:#8a6d1f;
--warn-bg:#f7eed6;--bad:#b0432c;--bad-bg:#f8e3dd;}
@media(prefers-color-scheme:dark){:root:not([data-theme=light]){--bg:#13151a;
--card:#1c2027;--ink:#e8ebef;--mut:#99a2b0;--line:#2d333d;--accent:#7c9bff;
--code:#232832;--good:#5cc08c;--good-bg:#1c3328;--warn:#e0b45c;--warn-bg:#332c17;
--bad:#e88a71;--bad-bg:#3a241d;}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);
font-family:-apple-system,Segoe UI,Roboto,system-ui,sans-serif;line-height:1.55}
.wrap{max-width:860px;margin:0 auto;padding:40px 24px 80px}
.eyebrow{font:600 11px/1 ui-monospace,Consolas,monospace;letter-spacing:.14em;
text-transform:uppercase;color:var(--mut);margin:0 0 10px}
h1{font-size:26px;letter-spacing:-.02em;margin:0 0 6px}
h2{font-size:15px;letter-spacing:-.01em;margin:34px 0 10px;
padding-bottom:6px;border-bottom:1px solid var(--line)}
.sub{color:var(--mut);font-size:13.5px;margin:0 0 4px}
.hero{display:flex;align-items:center;gap:16px;margin:20px 0;padding:18px 20px;
border-radius:12px;border:1px solid var(--line);background:var(--card)}
.badge{font:700 15px/1 ui-monospace,monospace;padding:9px 16px;border-radius:9px}
.b-good{color:var(--good);background:var(--good-bg)}
.b-warn{color:var(--warn);background:var(--warn-bg)}
.b-bad{color:var(--bad);background:var(--bad-bg)}
.hero .kv{font-size:13px;color:var(--mut)}.hero .kv b{color:var(--ink);font-weight:600}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin:14px 0}
.stat{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px}
.stat .l{font:600 10px/1 ui-monospace,monospace;letter-spacing:.08em;
text-transform:uppercase;color:var(--mut)}.stat .v{font-size:17px;font-weight:650;margin-top:5px}
pre{background:var(--code);border:1px solid var(--line);border-radius:10px;padding:14px 16px;
overflow-x:auto;font:12.5px/1.6 ui-monospace,Consolas,monospace;margin:8px 0}
pre .sink{color:var(--bad);font-weight:700}
table{border-collapse:collapse;width:100%;font-size:13px;margin-top:6px}
th,td{text-align:left;padding:8px 11px;border-bottom:1px solid var(--line);vertical-align:top}
th{font:600 10px/1.2 ui-monospace,monospace;letter-spacing:.06em;
text-transform:uppercase;color:var(--mut)}
td.mono,.mono{font-family:ui-monospace,Consolas,monospace;font-size:12px}
.pill{display:inline-block;font:600 11px/1 ui-monospace,monospace;
padding:3px 8px;border-radius:999px}
.p-ok{color:var(--good);background:var(--good-bg)}.p-skip{color:var(--mut);background:var(--code)}
.hint{color:var(--accent);font-weight:600}
.proof{background:var(--card);border:1px solid var(--line);border-left:3px solid var(--good);
border-radius:8px;padding:12px 14px;margin:8px 0;font-size:13px}
footer{margin-top:40px;color:var(--mut);font-size:12px;
border-top:1px solid var(--line);padding-top:14px}
"""


def _e(value: object) -> str:
    return html.escape(str(value))


def _code_block(sink_code: str | None) -> str:
    if not sink_code:
        return "-"
    rows = []
    for line in sink_code.splitlines():
        cls = ' class="sink"' if line.lstrip().startswith(">") else ""
        rows.append(f"<span{cls}>{_e(line)}</span>")
    return "<pre>" + "\n".join(rows) + "</pre>"


def _plan_rows(test_cases: list[dict]) -> str:
    out = []
    for case in test_cases:
        a = case.get("capability_arguments") or {}
        tech = case.get("technique") or (a.get("techniques") or [""])[0] or ""
        cap = _e(case["capability_id"]) + (f" / {_e(tech)}" if tech else "")
        hints = (
            ", ".join(
                f'<span class="hint">{k}</span>={_e(a[k])}'
                for k in ("dbms_hint", "injection_prefix", "injection_suffix", "union_columns")
                if a.get(k) is not None
            )
            or "-"
        )
        stops = ", ".join(case.get("stop_conditions") or []) or "-"
        opt = " <span class='pill p-skip'>optional</span>" if case.get("optional") else ""
        budget = (
            f"{_e(a.get('max_requests') or case.get('max_requests'))} req · "
            f"{_e(a.get('timeout_seconds') or case.get('timeout_seconds'))}s"
        )
        out.append(
            f"<tr><td>{_e(case['test_case_id'])}{opt}</td><td>{cap}</td>"
            f"<td>{_e(case.get('purpose') or case.get('tactic_step_ref'))}</td>"
            f"<td class='mono'>{hints}</td><td>{budget}</td>"
            f"<td class='mono'>{_e(stops)}</td></tr>"
        )
    return "".join(out)


def _exec_rows(case_results) -> str:
    out = []
    for c in case_results or []:
        cls = "p-ok" if str(c.status) == "EXECUTED" else "p-skip"
        pill = f'<span class="pill {cls}">{_e(c.status)}</span>'
        triggered = ", ".join(c.triggered_stop_conditions or []) or "-"
        out.append(
            f"<tr><td>{_e(c.test_case_id)}</td><td>{_e(c.capability_id)}</td><td>{pill}</td>"
            f"<td class='mono'>{_e(c.skip_reason or '-')}</td>"
            f"<td class='mono'>{_e(triggered)}</td></tr>"
        )
    return "".join(out)


def _proofs(proofs) -> str:
    out = []
    for p in proofs or []:
        summary = _e(p.redacted_payload_summary or "(no payload summary)")
        out.append(
            f"<div class='proof'><b class='mono'>{_e(p.technique.value)}</b> · "
            f"verified={_e(p.verified)} · repeatable={_e(p.repeatable)}<br>"
            f"<span class='mono'>{summary}</span><br>"
            f"<span class='sub'>control obs: {_e(len(p.control_observation_refs))} · "
            f"test obs: {_e(len(p.test_observation_refs))} · "
            f"evidence: {_e(len(p.evidence_refs))}</span></div>"
        )
    return "".join(out)


def write_report(
    path: Path,
    handoff: dict,
    result,
    *,
    use_llm: bool,
    sink_code: str | None,
    rationale: str,
) -> None:
    """Render a detailed, self-contained HTML report of the plan and the verdict."""
    plan = handoff["plan"]
    rt = handoff["resolved_target"]
    endpoint = rt.get("endpoint") or {}
    inp = rt.get("input") or {}
    sink = rt.get("sink") or {}
    outcome = result.outcome.value
    badge = {"CONFIRMED": "b-good", "NOT_CONFIRMED": "b-warn"}.get(outcome, "b-bad")
    confirmed = ", ".join(t.value for t in result.confirmed_techniques)
    planner = "gpt-4o" if use_llm else "deterministic"
    limits = plan.get("execution_limits") or {}
    proofs_html = _proofs(result.proofs)

    doc = f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Lab SQLi E2E Report</title><style>{_CSS}</style></head>
<body><div class="wrap">
<p class="eyebrow">WebSecurity SDK · M1 → M2 → M3 · {planner} planner</p>
<h1>SQL Injection — live lab verdict</h1>
<p class="sub">{_e(endpoint.get('method'))} {_e(endpoint.get('url'))} ·
parameter <b>{_e(inp.get('parameter'))}</b> ({_e(inp.get('location'))})</p>

<div class="hero">
  <span class="badge {badge}">{_e(outcome)}</span>
  <div class="kv">
    <div>DBMS <b>{_e(result.dbms_identified or '-')}</b> ·
    confirmed <b>{_e(confirmed or 'none')}</b></div>
    <div>stop: {_e(result.stop_reason or '-')} ·
    budget used {_e(result.estimated_requests_budget_used)} req ·
    {_e(len(result.artifact_refs or []))} artifacts</div>
  </div>
</div>

<div class="grid">
  <div class="stat"><div class="l">Outcome</div><div class="v">{_e(outcome)}</div></div>
  <div class="stat"><div class="l">DBMS</div>
    <div class="v">{_e(result.dbms_identified or '-')}</div></div>
  <div class="stat"><div class="l">Technique</div>
    <div class="v">{_e(confirmed or '-')}</div></div>
  <div class="stat"><div class="l">Test cases</div>
    <div class="v">{_e(len(plan['test_cases']))}</div></div>
</div>

<h2>Why — the sink Module 2 found</h2>
<p class="sub">{_e(rationale)}</p>
<p class="sub mono">{_e(sink.get('file'))}:{_e(sink.get('line'))} ·
{_e(sink.get('kind'))} · {_e(sink.get('rule_id'))}</p>
{_code_block(sink_code)}

{('<h2>Proof</h2>' + proofs_html) if proofs_html else ''}

<h2>Test plan — what Stage B produced</h2>
<table><thead><tr><th>Case</th><th>Capability</th><th>Purpose</th>
<th>Injection hints</th><th>Budget</th><th>Stop if</th></tr></thead>
<tbody>{_plan_rows(plan['test_cases'])}</tbody></table>

<h2>Execution — what sqlmap did</h2>
<table><thead><tr><th>Case</th><th>Capability</th><th>Status</th>
<th>Skip reason</th><th>Triggered</th></tr></thead>
<tbody>{_exec_rows(result.case_results)}</tbody></table>

<footer>Plan {_e(plan['plan_id'])} · hypothesis {_e(plan.get('hypothesis_ref'))} ·
aggregate budget {_e(limits.get('aggregate_max_requests'))} req ·
generated by examples/run_lab_sqli_e2e.py</footer>
</div></body></html>"""
    path.write_text(doc, encoding="utf-8")
