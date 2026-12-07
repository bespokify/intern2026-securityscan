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
h3{font-size:12px;margin:16px 0 6px;letter-spacing:.04em;
text-transform:uppercase;color:var(--mut)}
.finding{background:var(--card);border:1px solid var(--line);border-radius:12px;
padding:20px 22px;margin:18px 0}
.fhead{display:flex;align-items:center;gap:14px;margin-bottom:10px}
.finding table{margin-top:12px}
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


def _proofs(proofs) -> str:
    # Works for both the SQLi DetectionProof (carries a technique) and the XSS
    # XSSProof (reflection-based, no technique), so one report renders either.
    out = []
    # Verified proofs first so a CONFIRMED finding leads with what confirmed it,
    # not a trailing non-verified candidate.
    for p in sorted(proofs or [], key=lambda x: not getattr(x, "verified", False)):
        summary = _e(getattr(p, "redacted_payload_summary", None) or "(no payload summary)")
        technique = getattr(p, "technique", None)
        label = _e(technique.value if technique is not None else "XSS reflection")
        repeatable = getattr(p, "repeatable", None)
        rep = f" · repeatable={_e(repeatable)}" if repeatable is not None else ""
        ctl = len(getattr(p, "control_observation_refs", []) or [])
        tst = len(getattr(p, "test_observation_refs", []) or [])
        evd = len(getattr(p, "evidence_refs", []) or [])
        out.append(
            f"<div class='proof'><b class='mono'>{label}</b> · "
            f"verified={_e(getattr(p, 'verified', '?'))}{rep}<br>"
            f"<span class='mono'>{summary}</span><br>"
            f"<span class='sub'>control obs: {_e(ctl)} · "
            f"test obs: {_e(tst)} · evidence: {_e(evd)}</span></div>"
        )
    return "".join(out)


def _finding_section(finding: dict) -> str:
    handoff = finding["handoff"]
    result = finding["result"]
    plan = handoff["plan"]
    rt = handoff["resolved_target"]
    endpoint = rt.get("endpoint") or {}
    inp = rt.get("input") or {}
    sink = rt.get("sink") or {}
    outcome = result.outcome.value
    badge = {"CONFIRMED": "b-good", "NOT_CONFIRMED": "b-warn"}.get(outcome, "b-bad")
    confirmed = ", ".join(t.value for t in result.confirmed_techniques)
    proofs_html = _proofs(result.proofs)
    where = f"{_e(endpoint.get('method'))} {_e(endpoint.get('url'))}"

    # Category-agnostic summary line: only show DBMS / techniques when present
    # (they are SQLi concepts), always show how many proofs actually verified.
    n_verified = sum(1 for p in (result.proofs or []) if getattr(p, "verified", False))
    bits = []
    if finding.get("category"):
        bits.append(f"<b>{_e(finding['category'])}</b>")
    bits.append(f"parameter <b>{_e(inp.get('parameter'))}</b> ({_e(inp.get('location'))})")
    if result.dbms_identified:
        bits.append(f"DBMS {_e(result.dbms_identified)}")
    if confirmed:
        bits.append(f"techniques {_e(confirmed)}")
    bits.append(f"{_e(n_verified)} verified proof(s)")
    bits.append(f"{_e(result.estimated_requests_budget_used)} req")

    return f"""
<section class="finding">
<div class="fhead">
  <span class="badge {badge}">{_e(outcome)}</span>
  <div><div class="mono">{where}</div>
  <div class="sub">{' &middot; '.join(bits)}</div></div>
</div>

<p class="sub">{_e(finding['rationale'])}</p>
<p class="sub mono">{_e(sink.get('file'))}:{_e(sink.get('line'))} ·
{_e(sink.get('kind'))} · {_e(sink.get('rule_id'))}</p>
{_code_block(finding['sink_code'])}

{('<h3>Proof</h3>' + proofs_html) if proofs_html else ''}

<table><thead><tr><th>Case</th><th>Capability</th><th>Purpose</th>
<th>Hints</th><th>Budget</th><th>Execution</th></tr></thead>
<tbody>{_plan_exec_rows(plan['test_cases'], result.case_results)}</tbody></table>
</section>"""


def _plan_exec_rows(test_cases: list[dict], case_results) -> str:
    status_by_id = {c.test_case_id: str(c.status) for c in (case_results or [])}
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
        status = status_by_id.get(case["test_case_id"], "-")
        cls = "p-ok" if status == "EXECUTED" else "p-skip"
        budget = f"{_e(a.get('max_requests') or case.get('max_requests'))} req"
        out.append(
            f"<tr><td>{_e(case['test_case_id'])}</td><td>{cap}</td>"
            f"<td>{_e(case.get('purpose') or case.get('tactic_step_ref'))}</td>"
            f"<td class='mono'>{hints}</td><td>{budget}</td>"
            f"<td><span class='pill {cls}'>{_e(status)}</span></td></tr>"
        )
    return "".join(out)


def write_report(
    path: Path,
    findings: list[dict],
    *,
    use_llm: bool,
    target: str,
    title: str = "A05 Injection — live lab verdict",
) -> None:
    """Render one combined HTML report covering every endpoint tested.

    `findings` may mix categories (each finding optionally carries a "category"
    label); `title` names what the run covered (SQLi, XSS, or both).
    """
    planner = "gpt-4o" if use_llm else "deterministic"
    total = len(findings)
    confirmed = sum(1 for f in findings if f["result"].outcome.value == "CONFIRMED")
    sections = "".join(_finding_section(f) for f in findings)

    doc = f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Lab A05 E2E Report</title><style>{_CSS}</style></head>
<body><div class="wrap">
<p class="eyebrow">WebSecurity SDK · M1 → M2 → M3 · {planner} planner</p>
<h1>{_e(title)}</h1>
<p class="sub">Target <b class="mono">{_e(target)}</b></p>

<div class="grid">
  <div class="stat"><div class="l">Endpoints tested</div><div class="v">{_e(total)}</div></div>
  <div class="stat"><div class="l">Confirmed</div><div class="v">{_e(confirmed)}</div></div>
  <div class="stat"><div class="l">Planner</div><div class="v">{planner}</div></div>
</div>

{sections}

<footer>generated by examples/run_lab_e2e.py · {_e(total)} endpoint(s),
{_e(confirmed)} confirmed</footer>
</div></body></html>"""
    path.write_text(doc, encoding="utf-8")
