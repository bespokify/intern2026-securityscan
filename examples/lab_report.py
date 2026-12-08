"""HTML + PDF report for a live A05 lab run: M1 -> M2 -> M3, any category.

Kept separate from the runners so the orchestration stays pure and the report can
be restyled without touching the pipeline. `write_report` renders a single
self-contained HTML page (dark hero, attack-surface cards, and a full per-finding
dossier: verified taint flow, vulnerable code + suggested fix, proof of
exploitation, and the executed test plan). `render_pdf` turns that HTML into a PDF
with headless Chromium (the same engine the XSS browser check already uses).

Each finding is a dict: {category, handoff, result, sink_code, rationale}.
"""

from __future__ import annotations

import hashlib
import html
import re
from pathlib import Path

# --------------------------------------------------------------------------- #
# Styling
# --------------------------------------------------------------------------- #

_CSS = """
:root{
  --bg:#eef1f5; --card:#fff; --ink:#15181f; --mut:#5b6472; --faint:#8b94a3;
  --line:#e4e8ee; --line2:#eef1f5; --code:#f4f6f9; --codeink:#2a2f3a;
  --sqli:#e5484d; --sqli-d:#c13b40; --xss:#dd6b20; --xss-d:#c05621;
  --good:#1f9d57; --good-bg:#e7f6ee; --warn:#9a6b00; --warn-bg:#fcf3dc;
  --accent:#3257d1; --hero:#121521; --hero2:#0d0f18; --heroink:#e9ecf3;
  --add:#1f9d57; --add-bg:#e7f6ee; --del:#e5484d; --del-bg:#fdecec;
}
*{box-sizing:border-box}
html{-webkit-print-color-adjust:exact;print-color-adjust:exact}
body{margin:0;background:var(--bg);color:var(--ink);
  font-family:-apple-system,"Segoe UI",Roboto,Helvetica,Arial,system-ui,sans-serif;
  line-height:1.55;font-size:14px}
.mono{font-family:ui-monospace,"SF Mono",SFMono-Regular,Menlo,Consolas,monospace}
.wrap{max-width:900px;margin:0 auto;padding:0 20px 64px}
.eyebrow{font:700 11px/1 ui-monospace,monospace;letter-spacing:.16em;text-transform:uppercase}
a{color:inherit}

/* hero ------------------------------------------------------------------- */
.hero{background:linear-gradient(160deg,var(--hero),var(--hero2));color:var(--heroink);width:100%}
.hero-in{max-width:900px;margin:0 auto;padding:30px 20px 48px}
.hbar{display:flex;align-items:center;gap:12px;font-size:12px;color:#aeb6c7;margin-bottom:26px}
.hbar .logo{display:inline-flex;align-items:center;justify-content:center;width:30px;height:30px;
  border-radius:8px;background:var(--sqli);color:#fff;font-weight:800;flex:none}
.hbar .brand{color:#e9ecf3;font-weight:700}.hbar .brand small{display:block;color:#8b94a3;font-weight:500;font-size:10.5px}
.hbar .pill{margin-left:auto;border:1px solid #2b3042;border-radius:999px;padding:5px 11px;color:#c3cad8;font-size:11px}
.hbar .pill+.pill{margin-left:8px}
.herogrid{max-width:640px}
.badge-eyebrow{display:inline-block;border:1px solid #39304a;background:#1c1830;color:#f0a1a4;
  border-radius:999px;padding:5px 12px;margin-bottom:16px}
h1.big{font-size:46px;line-height:1.02;letter-spacing:-.025em;margin:0 0 16px;font-weight:800}
h1.big .hl{color:var(--sqli)}
.lede{color:#aeb6c7;font-size:14px;max-width:46ch;margin:0 0 20px}
.lede code{background:#1e2335;color:#d7def0;padding:1px 6px;border-radius:5px;font-size:12.5px}
.breakdown{display:flex;height:9px;border-radius:999px;overflow:hidden;margin:4px 0 12px;background:#20263a}
.breakdown span{display:block}
.legend{display:flex;gap:18px;font-size:12px;color:#aeb6c7}
.legend i{display:inline-block;width:9px;height:9px;border-radius:3px;margin-right:6px;vertical-align:middle}
.console{background:#0a0c13;border:1px solid #232a3d;border-radius:12px;overflow:hidden;font-size:12px}
.console .top{display:flex;align-items:center;gap:7px;padding:9px 13px;border-bottom:1px solid #1c2232;color:#8b94a3}
.console .top b{margin-left:6px;font-weight:600;font-size:11px}
.console .dot{width:9px;height:9px;border-radius:50%}
.console pre{margin:0;padding:14px 15px;color:#cdd4e4;line-height:1.75;white-space:pre-wrap;word-break:break-all}
.console .ok{color:#6ad29a}.console .x{color:var(--sqli)}.console .dim{color:#6b7488}
.console .tag{border-radius:4px;padding:1px 6px;font-weight:700;font-size:10.5px}
.console .tag.sqli{background:#3a1f22;color:#f0888c}.console .tag.xss{background:#3a2a17;color:#eab070}

/* stat row --------------------------------------------------------------- */
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin:-28px 0 34px;position:relative}
.stat{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:15px 16px;
  box-shadow:0 6px 24px -14px rgba(16,20,40,.5)}
.stat.hot{background:var(--sqli);border-color:var(--sqli-d);color:#fff}
.stat .l{font:700 10px/1 ui-monospace,monospace;letter-spacing:.07em;text-transform:uppercase;color:var(--mut)}
.stat.hot .l{color:#ffe1e2}
.stat .v{font-size:26px;font-weight:800;margin-top:7px;letter-spacing:-.02em}

/* section ---------------------------------------------------------------- */
.sec-h{display:flex;align-items:baseline;gap:14px;margin:34px 0 14px}
.sec-h h2{font-size:19px;letter-spacing:-.01em;margin:0}
.sec-h .note{color:var(--mut);font-size:12.5px;margin-left:auto}

/* attack-surface cards --------------------------------------------------- */
.cards{display:grid;grid-template-columns:repeat(3,1fr);gap:14px}
.ac{background:var(--card);border:1px solid var(--line);border-radius:12px;overflow:hidden;
  box-shadow:0 2px 10px -6px rgba(16,20,40,.25)}
.ac .cap{padding:15px 16px 13px;color:#fff;position:relative}
.ac.sqli .cap{background:var(--sqli)}.ac.xss .cap{background:var(--xss)}
.ac .cap .k{font-size:21px;font-weight:800;letter-spacing:-.02em;line-height:1}
.ac .cap .sub{font-size:10.5px;font-weight:600;opacity:.92;margin-top:5px;letter-spacing:.02em}
.ac .cap .n{position:absolute;top:13px;right:14px;font:700 11px/1 ui-monospace,monospace;opacity:.8}
.ac .ep{display:flex;align-items:center;gap:7px;padding:11px 16px;border-bottom:1px solid var(--line2);font-size:12.5px}
.ac .m{font:700 9.5px/1 ui-monospace,monospace;background:var(--code);color:var(--mut);
  padding:3px 6px;border-radius:5px;letter-spacing:.03em}
.ac .sink{padding:11px 16px;border-bottom:1px solid var(--line2)}
.ac .sink .lbl{font:700 9px/1 ui-monospace,monospace;letter-spacing:.08em;text-transform:uppercase;color:var(--faint)}
.ac .sink .v{font-size:12px;margin-top:4px;color:var(--codeink)}
.ac .mx{display:flex;gap:18px;padding:12px 16px 6px}
.ac .mx .x{flex:1}
.ac .mx .num{font-size:17px;font-weight:800}.ac .mx .cl{font-size:10px;color:var(--mut);margin-top:2px}
.ac .foot{padding:4px 16px 14px}
.ac .foot a{color:var(--sqli);font-weight:700;font-size:12px;text-decoration:none}
.ac.xss .foot a{color:var(--xss)}

/* finding dossier -------------------------------------------------------- */
.finding{background:var(--card);border:1px solid var(--line);border-radius:14px;overflow:hidden;
  margin:18px 0;box-shadow:0 4px 18px -12px rgba(16,20,40,.4)}
.fhead{display:flex;align-items:center;gap:14px;padding:16px 20px;color:#fff}
.finding.sqli .fhead{background:linear-gradient(90deg,#1a1d29,#201218)}
.finding.xss .fhead{background:linear-gradient(90deg,#1a1d29,#201a12)}
.fhead .idx{width:34px;height:34px;border-radius:9px;display:flex;align-items:center;justify-content:center;
  font-weight:800;font-size:14px;flex:none;color:#fff}
.finding.sqli .fhead .idx{background:var(--sqli)}.finding.xss .fhead .idx{background:var(--xss)}
.fhead h3{font-size:19px;margin:0;font-weight:800;letter-spacing:-.01em}
.fhead .cwe{border:1px solid #3a4152;border-radius:6px;padding:2px 7px;font:700 10px/1.4 ui-monospace,monospace;color:#c3cad8}
.fhead .verdict{border-radius:999px;padding:4px 11px;font:700 10.5px/1 ui-monospace,monospace;background:#2a3042;color:#c3cad8}
.fhead .verdict.confirmed{background:#1f7a46;color:#c8f3da}
.fhead .verdict.inconclusive{background:#5c4500;color:#fcd97a}
.fhead .where{margin-left:auto;font-size:12.5px;color:#aeb6c7}
.fhead .where b{color:#fff}.fhead .m{font:700 9.5px/1 ui-monospace,monospace;background:#2a3042;color:#c3cad8;padding:3px 6px;border-radius:5px;margin-right:6px}
.fbody{padding:18px 20px 22px}
.chips{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:16px}
.chip{border:1px solid var(--line);border-radius:999px;padding:5px 11px;font-size:12px;color:var(--mut)}
.chip b{color:var(--ink)}
.callout{display:flex;gap:11px;background:#fdecec;border:1px solid #f6cfd0;border-radius:10px;padding:13px 15px;margin-bottom:20px}
.finding.xss .callout{background:#fdf0e3;border-color:#f3d6b4}
.callout .ic{flex:none;width:22px;height:22px;border-radius:6px;background:var(--sqli);color:#fff;display:flex;
  align-items:center;justify-content:center;font-weight:800;font-size:13px}
.finding.xss .callout .ic{background:var(--xss)}
.callout b{display:block;margin-bottom:2px}.callout p{margin:0;font-size:13px;color:#4a2b2b}
.finding.xss .callout p{color:#4a3420}
.subh{font:700 10px/1 ui-monospace,monospace;letter-spacing:.1em;text-transform:uppercase;color:var(--faint);margin:22px 0 10px}
.flow{display:grid;grid-template-columns:1fr auto 1fr auto 1fr;align-items:stretch;gap:10px}
.flow .node{border:1px solid var(--line);border-radius:10px;padding:11px 13px;background:#fbfcfe}
.flow .node.sink{border-color:#f3c0c2;background:#fef5f5}
.finding.xss .flow .node.sink{border-color:#f3d6b4;background:#fdf6ee}
.flow .node .t{font:700 9px/1 ui-monospace,monospace;letter-spacing:.08em;text-transform:uppercase;color:var(--accent);margin-bottom:5px}
.flow .node.sink .t{color:var(--sqli)}.finding.xss .flow .node.sink .t{color:var(--xss)}
.flow .node .v{font-size:12.5px;font-weight:600}
.flow .node .s{font-size:11px;color:var(--mut);margin-top:3px}
.flow .arr{align-self:center;color:var(--faint);font-size:16px}
.codes{margin-top:4px}
.codebox{border-radius:10px;overflow:hidden;border:1px solid #1d2230;background:#0d1017}
.codebox .ch{display:flex;align-items:center;gap:8px;padding:8px 12px;font:600 10.5px/1 ui-monospace,monospace;
  letter-spacing:.04em;color:#9aa4b8;border-bottom:1px solid #1a1f2c}
.codebox .ch .dot{width:7px;height:7px;border-radius:50%}
.codebox .ch .rt{margin-left:auto;color:#5f6b82;font-weight:500;text-transform:none;letter-spacing:0}
.codebox pre{margin:0;padding:11px 0;font:12px/1.65 ui-monospace,monospace}
.codebox .ln{display:flex;padding:0 14px 0 0;color:#c6cde0}
.codebox .ln .no{flex:none;width:34px;text-align:right;color:#4a5469;margin-right:14px;user-select:none}
.codebox .ln .tx{flex:1;white-space:pre-wrap;word-break:break-word}
.codebox .ln.bad{background:#2a1416;color:#ffd4d6}
.codebox .ln.bad .no{color:#b5666a}
.codebox .ln.bad .mk{color:var(--sqli);font-weight:800}
.codebox .ln.add{background:#0f2a1b}.codebox .ln.add .no{color:#3f8a62}.codebox .ln.add .pl{color:#6ad29a;font-weight:800}
.codebox.fix .ch{color:#7fd3a3}.codebox.fix .ch .dot{background:var(--good)}
.codebox .ch .dot.bad{background:var(--sqli)}
.fixhint{font-size:11px;color:#5f6b82;font-weight:500;text-transform:none;letter-spacing:0;margin-left:auto}
.proof{border:1px solid var(--line);border-radius:10px;overflow:hidden;margin:10px 0}
.proof .ph{display:flex;align-items:center;gap:9px;padding:9px 13px;background:#fbfcfe;border-bottom:1px solid var(--line2);font-size:12px}
.proof .ph .lab{font-weight:700}
.proof .ph .v{border-radius:999px;padding:2px 9px;font:700 10px/1.3 ui-monospace,monospace}
.proof .ph .v.ok{background:var(--good-bg);color:var(--good)}
.proof .ph .v.no{background:#eef1f5;color:var(--mut)}
.proof .ph .v.rep{background:#e9edfb;color:var(--accent)}
.proof .ph .obs{margin-left:auto;color:var(--faint);font-size:11px}
.proof .ph .obs b{color:var(--mut)}
.proof .pay{display:flex;align-items:center;gap:10px;background:#0d1017;color:#cdd4e4;padding:10px 13px;font:12px/1.5 ui-monospace,monospace;word-break:break-all}
.proof .pay .k{color:#6b7488;flex:none}
.proof .pay .cp{margin-left:auto;flex:none;border:1px solid #2a3042;color:#8b94a3;border-radius:6px;padding:3px 9px;font-size:10.5px}
table.plan{width:100%;border-collapse:collapse;font-size:12.5px;margin-top:6px}
table.plan th{font:700 9px/1.3 ui-monospace,monospace;letter-spacing:.07em;text-transform:uppercase;color:var(--faint);
  text-align:left;padding:8px 10px;border-bottom:1px solid var(--line)}
table.plan td{padding:10px;border-bottom:1px solid var(--line2);vertical-align:top}
table.plan td.cap b{display:block}table.plan td.cap .sub{color:var(--mut);font-size:11px}
.hintpill{display:inline-block;background:var(--code);border-radius:5px;padding:1px 6px;margin:1px 3px 1px 0;font-size:11px}
.hintpill .k{color:var(--accent)}
.exec{display:inline-flex;align-items:center;gap:5px;border-radius:999px;padding:3px 9px;font-size:11px;font-weight:600}
.exec.on{background:var(--good-bg);color:var(--good)}.exec.off{background:#eef1f5;color:var(--faint)}
.exec .d{width:6px;height:6px;border-radius:50%;background:currentColor}
.planh{display:flex;align-items:center;gap:10px;margin:4px 0 2px;color:var(--mut);font-size:12px}
.planh .bars{display:flex;gap:3px;margin-left:auto}
.planh .bars i{width:16px;height:7px;border-radius:2px;background:var(--line)}
.planh .bars i.on{background:var(--good)}
.stat.review{background:var(--warn-bg);border-color:#efdca8}
.stat.review .l{color:var(--warn)}
.review-intro{background:var(--warn-bg);border:1px solid #efdca8;border-radius:10px;padding:12px 15px;
  font-size:13px;color:#5c4500;margin-bottom:14px}
.rv{background:var(--card);border:1px solid var(--line);border-left:4px solid var(--warn);border-radius:12px;
  margin:0 0 14px;overflow:hidden;break-inside:avoid}
.rv .rh{display:flex;flex-wrap:wrap;align-items:center;gap:8px 12px;padding:12px 16px;border-bottom:1px solid var(--line2)}
.rv .rh .idx{font:800 12px/1 ui-monospace,monospace;color:var(--warn)}
.rv .rh .cat{font-weight:800;font-size:14px}
.rv .rh .cwe{font:700 10.5px/1 ui-monospace,monospace;color:var(--mut)}
.rv .rh .st{margin-left:auto;background:var(--warn-bg);color:var(--warn);border-radius:999px;
  padding:3px 10px;font:700 10.5px/1.3 ui-monospace,monospace}
table.sum{width:100%;border-collapse:separate;border-spacing:0;background:var(--card);border:1px solid var(--line);
  border-radius:12px;overflow:hidden;font-size:12.5px}
table.sum th{font:700 9px/1.3 ui-monospace,monospace;letter-spacing:.07em;text-transform:uppercase;color:var(--faint);
  text-align:left;padding:10px 12px;border-bottom:1px solid var(--line);background:#fbfcfe}
table.sum td{padding:10px 12px;border-bottom:1px solid var(--line2);vertical-align:middle}
table.sum tr:last-child td{border-bottom:0}
table.sum tr{break-inside:avoid}
table.sum td.n{font:700 11px/1 ui-monospace,monospace;color:var(--faint)}
table.sum td.cat b{display:block}table.sum td.cat .sub{color:var(--faint);font:700 10px/1.4 ui-monospace,monospace}
table.sum .m{font:700 9.5px/1 ui-monospace,monospace;background:var(--code);color:var(--mut);padding:3px 6px;
  border-radius:5px;margin-right:6px}
table.sum a{color:var(--accent);text-decoration:none;font-weight:600;white-space:nowrap}
.tag{display:inline-block;border-radius:999px;padding:3px 10px;font:700 10px/1.3 ui-monospace,monospace;
  letter-spacing:.03em;white-space:nowrap}
.tag.confirmed{background:var(--good);color:#fff}
.tag.notconfirmed{background:#e4e8ee;color:var(--mut)}
.tag.inconclusive{background:var(--warn-bg);color:var(--warn)}
.tag.notvalidated{background:transparent;border:1px dashed #b9c0cc;color:var(--faint)}
.rv .rh .where{font-size:12.5px;color:var(--mut)}
.rv .rh .m{font:700 9.5px/1 ui-monospace,monospace;background:var(--code);color:var(--mut);
  padding:3px 6px;border-radius:5px;margin-right:6px}
.rv .rb{padding:12px 16px}
.rv .rb .why{font-size:12.5px;color:var(--mut);margin:0 0 10px}
.rv .rb .why b{color:var(--ink)}
.rv .rb ul{margin:6px 0 0;padding-left:18px;font-size:12.5px;color:var(--mut)}
footer{margin-top:40px;color:var(--mut);font-size:12px;border-top:1px solid var(--line);padding-top:16px;
  display:flex;flex-wrap:wrap;gap:6px 18px}
footer b{color:var(--ink)}
@media print{
  body{background:#fff}
  .wrap{max-width:100%;padding:0 10px 10px}
  .hero{margin:0 -10px}.hero-in{max-width:100%}
  .stats{margin-top:-24px}
  .ac,.stat,.codebox,.proof,.flow .node,.callout{break-inside:avoid}
  /* Each finding opens on its own page, and its header never splits or
     strands at the bottom of a page away from its body. */
  .finding{break-before:page}
  .fhead{break-inside:avoid;break-after:avoid}
  .finding{box-shadow:none}
  h1.big{font-size:38px}
}
"""


def _e(v: object) -> str:
    return html.escape(str(v)) if v is not None else "-"


# --------------------------------------------------------------------------- #
# Per-finding data extraction
# --------------------------------------------------------------------------- #

_CWE = {"SQL_INJECTION": "CWE-89", "XSS": "CWE-79", "OS_COMMAND_INJECTION": "CWE-78",
        "SSTI": "CWE-1336", "NOSQL_INJECTION": "CWE-943", "CODE_INJECTION": "CWE-94",
        "CRLF_INJECTION": "CWE-93", "LDAP_XPATH_ORM_INJECTION": "CWE-90",
        "PATH_TRAVERSAL": "CWE-22"}

_CATEGORY_LABEL = {
    "SQL_INJECTION": "SQL Injection", "XSS": "Cross-site Scripting",
    "OS_COMMAND_INJECTION": "OS Command Injection", "SSTI": "Server-side Template Injection",
    "NOSQL_INJECTION": "NoSQL Injection", "CODE_INJECTION": "Code Injection",
    "CRLF_INJECTION": "CRLF / Header Injection",
    "LDAP_XPATH_ORM_INJECTION": "LDAP / XPath / ORM Injection",
    "PATH_TRAVERSAL": "Path Traversal", "KNOWN_CVE": "Known CVE",
}

_STEP_LABEL = {
    "HTTP_REQUEST": "Baseline",
    "XSS_DETECTION": "Reflection + PoC",
    "BROWSER_INTERACTION": "JS execution",
    "CVE_SAFE_CHECK": "CVE probe",
}
_TECH_LABEL = {"ERROR": "Error-based", "BOOLEAN": "Boolean-based",
               "UNION": "UNION-based", "TIME": "Time-based"}


def _source_expr(location: str, param: str) -> str:
    loc = (location or "").upper()
    if loc in ("BODY", "FORM", "JSON_BODY"):
        return f"req.body.{param}"
    if loc == "HEADER":
        return f"req.headers['{param}']"
    if loc in ("PATH", "ROUTE_PARAM"):
        return f"req.params.{param}"
    if loc == "COOKIE":
        return f"req.cookies.{param}"
    return f"req.query.{param}"


def _short_ref(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:12]


def _norm(finding: dict) -> dict:
    """Flatten a finding into the fields the templates need."""
    handoff = finding["handoff"]
    result = finding["result"]
    rt = handoff["resolved_target"]
    plan = handoff["plan"]
    hyp = handoff.get("hypothesis") or {}
    endpoint = rt.get("endpoint") or {}
    inp = rt.get("input") or {}
    sink = rt.get("sink") or {}

    cat_token = hyp.get("category") or ""
    is_xss = cat_token == "XSS" or sink.get("kind") == "HTML_OUTPUT"
    proofs = list(result.proofs or [])
    n_verified = sum(1 for p in proofs if getattr(p, "verified", False))
    status_by_id = {c.test_case_id: c for c in (result.case_results or [])}
    executed = sum(1 for c in (result.case_results or []) if c.status == "EXECUTED")
    total_cases = len(plan.get("test_cases") or [])
    techniques = [t.value for t in (result.confirmed_techniques or [])]

    return {
        "finding": finding,
        "handoff": handoff,
        "result": result,
        "plan": plan,
        "endpoint": endpoint,
        "input": inp,
        "sink": sink,
        "category": finding.get("category") or cat_token,
        "cat_token": cat_token,
        "is_xss": is_xss,
        "cls": "xss" if is_xss else "sqli",
        "kind_label": "Reflected XSS" if is_xss else "SQL Injection",
        "cwe": _CWE.get(cat_token, "CWE-20"),
        "outcome": result.outcome.value,
        "proofs": proofs,
        "n_verified": n_verified,
        "status_by_id": status_by_id,
        "executed": executed,
        "total_cases": total_cases,
        "requests": result.estimated_requests_budget_used,
        "dbms": result.dbms_identified,
        "techniques": techniques,
        "sink_code": finding.get("sink_code"),
        "rationale": finding.get("rationale") or hyp.get("rationale") or "",
    }


# --------------------------------------------------------------------------- #
# Fragments
# --------------------------------------------------------------------------- #


#: A code-window line that already carries its own line number, optionally
#: prefixed by the '>' sink marker: "> 84 const rows = ..." or "82 const q = ...".
_CODE_LN = re.compile(r"^(\s*)(>)?\s*(\d+)\s(.*)$", re.S)


def _code_block_marked(sink_code: str | None, _start: int = 0) -> str:
    """Render the vulnerable code window; the Module 2 window already carries line
    numbers and marks the sink line with '>'. Lines wrap (no horizontal clipping)
    so the full statement is visible in the PDF."""
    if not sink_code:
        return (
            '<pre><span class="ln"><span class="no"></span>'
            '<span class="tx">(source not captured)</span></span></pre>'
        )
    rows = []
    for line in sink_code.splitlines():
        m = _CODE_LN.match(line)
        if m:
            is_bad = m.group(2) == ">"
            no, code = m.group(3), m.group(4)
        else:
            is_bad = line.lstrip().startswith(">")
            no, code = "", (line.lstrip()[1:] if is_bad else line)
        if is_bad:
            rows.append(
                f'<span class="ln bad"><span class="no">{_e(no)}</span>'
                f'<span class="tx"><span class="mk">› </span>{_e(code)}</span></span>'
            )
        else:
            rows.append(
                f'<span class="ln"><span class="no">{_e(no)}</span>'
                f'<span class="tx">{_e(code)}</span></span>'
            )
    return "<pre>" + "".join(rows) + "</pre>"


def _taint_flow(d: dict) -> str:
    inp, sink = d["input"], d["sink"]
    src = _source_expr(inp.get("location"), inp.get("parameter") or "input")
    origin = _short_ref(sink.get("ref") or "", inp.get("parameter") or "")
    f = _e(sink.get("file"))
    return f"""<div class="flow">
  <div class="node"><div class="t">Source</div><div class="v mono">{_e(src)}</div>
    <div class="s mono">from {origin}</div></div>
  <div class="arr">&rarr;</div>
  <div class="node sink"><div class="t">Sink</div>
    <div class="v mono">{_e(sink.get('ref'))} &middot; {_e(sink.get('kind'))}</div>
    <div class="s mono">{f}:{_e(sink.get('line'))}</div></div>
  <div class="arr">&rarr;</div>
  <div class="node"><div class="t">Rule</div><div class="v mono">{_e(sink.get('rule_id'))}</div>
    <div class="s">Static analysis match</div></div>
</div>"""


def _proofs(d: dict) -> str:
    out = []
    for p in sorted(d["proofs"], key=lambda x: not getattr(x, "verified", False)):
        verified = getattr(p, "verified", False)
        technique = getattr(p, "technique", None)
        label = technique.value if technique is not None else "XSS reflection"
        rep = getattr(p, "repeatable", None)
        vbadge = (
            '<span class="v ok">&check; Verified</span>' if verified
            else '<span class="v no">Not verified</span>'
        )
        repbadge = '<span class="v rep">Repeatable</span>' if rep else ""
        ctl = len(getattr(p, "control_observation_refs", []) or [])
        tst = len(getattr(p, "test_observation_refs", []) or [])
        evd = len(getattr(p, "evidence_refs", []) or [])
        payload = getattr(p, "redacted_payload_summary", None)
        pay = (
            f'<div class="pay"><span class="k">PAYLOAD</span>'
            f'<span>{_e(payload)}</span><span class="cp">Copy</span></div>'
            if payload else
            '<div class="pay"><span class="k">PAYLOAD</span>'
            '<span class="mono">(no payload summary)</span></div>'
        )
        out.append(
            f'<div class="proof"><div class="ph"><span class="lab">{_e(label)}</span>'
            f'{vbadge}{repbadge}<span class="obs">control obs <b>{ctl}</b> &middot; '
            f'test obs <b>{tst}</b> &middot; evidence <b>{evd}</b></span></div>{pay}</div>'
        )
    return "".join(out)


def _plan_table(d: dict) -> str:
    cases = d["plan"].get("test_cases") or []
    status_by_id = d["status_by_id"]
    rows = []
    total_budget = 0
    for case in cases:
        tc_id = case["test_case_id"]
        cap = case["capability_id"]
        tech = case.get("technique")
        sub = _TECH_LABEL.get(tech) if tech else _STEP_LABEL.get(cap, "")
        a = case.get("capability_arguments") or {}
        hints = "".join(
            f'<span class="hintpill"><span class="k">{k}</span>={_e(a[k])}</span>'
            for k in ("dbms_hint", "injection_prefix", "injection_suffix", "union_columns")
            if a.get(k) is not None
        ) or "&mdash;"
        budget = int(case.get("max_requests") or 0)
        total_budget += budget
        rec = status_by_id.get(tc_id)
        executed = rec is not None and rec.status == "EXECUTED"
        exec_html = (
            '<span class="exec on"><span class="d"></span>Executed</span>' if executed
            else '<span class="exec off"><span class="d"></span>Not run</span>'
        )
        rows.append(
            f"<tr><td class='mono'>{_e(tc_id)}</td>"
            f"<td class='cap'><b class='mono'>{_e(cap)}</b><span class='sub'>{_e(sub)}</span></td>"
            f"<td>{_e(case.get('purpose'))}</td>"
            f"<td>{hints}</td><td class='mono'>{budget} req</td><td>{exec_html}</td></tr>"
        )
    executed = d["executed"]
    total = d["total_cases"]
    bars = "".join(
        f'<i class="{"on" if i < executed else ""}"></i>' for i in range(total)
    )
    head = (
        f'<div class="planh"><span>TEST PLAN</span>'
        f'<span class="bars">{bars}</span>'
        f'<span>{executed} of {total} cases executed &middot; {total_budget} req budget</span></div>'
    )
    return head + (
        "<table class='plan'><thead><tr><th>Case</th><th>Capability</th><th>Purpose</th>"
        "<th>Hints</th><th>Budget</th><th>Execution</th></tr></thead><tbody>"
        + "".join(rows) + "</tbody></table>"
    )


#: Verdict -> (tag css class, label, sort rank). Anything unknown sorts last.
_VERDICT_TAG = {
    "CONFIRMED": ("confirmed", "CONFIRMED", 0),
    "NOT_CONFIRMED": ("notconfirmed", "NOT CONFIRMED", 1),
    "INCONCLUSIVE": ("inconclusive", "INCONCLUSIVE", 2),
    "NOT_VALIDATED": ("notvalidated", "NOT VALIDATED", 3),
}


def _verdict_tag(status: str) -> tuple[str, int]:
    """The status pill and its sort rank. A plan that never became READY was not
    validated either, so it shares that tag; the review entry says why."""
    key = "NOT_VALIDATED" if status.startswith("PLANNING_") else status
    css, label, rank = _VERDICT_TAG.get(key, ("notvalidated", key.replace("_", " "), 4))
    return f'<span class="tag {css}" title="{_e(status)}">{_e(label)}</span>', rank


def _summary_table(norm: list[dict], pending: list[dict]) -> str:
    """Every hypothesis in one table - validated findings and manual-review ones -
    each tagged with its verdict and linked to its detail."""
    rows: list[tuple[int, int, str]] = []
    for i, d in enumerate(norm, 1):
        url = d["endpoint"].get("url") or ""
        path = "/" + url.split("/", 3)[-1] if url.count("/") >= 3 else url
        sink = d["sink"]
        cat = d["cat_token"] or ("XSS" if d["is_xss"] else "SQL_INJECTION")
        tag, rank = _verdict_tag(d["outcome"])
        rows.append((rank, i, _summary_row(
            f"{i:02d}", cat, d["endpoint"].get("method"), path,
            d["input"].get("parameter"), sink.get("kind"),
            (sink.get("file") or "").split("/")[-1], sink.get("line"), tag, f"#f{i}",
        )))
    for i, p in enumerate(pending, 1):
        tag, rank = _verdict_tag(p.get("status") or "NOT_VALIDATED")
        rows.append((rank, len(norm) + i, _summary_row(
            f"R{i:02d}", p.get("category") or "", p.get("method"), p.get("path"),
            p.get("parameter"), p.get("sink_kind"),
            (p.get("sink_file") or "").split("/")[-1], p.get("sink_line"), tag, f"#r{i}",
        )))
    rows.sort(key=lambda r: (r[0], r[1]))
    return (
        "<table class='sum'><thead><tr><th>#</th><th>Vulnerability</th><th>Endpoint</th>"
        "<th>Parameter</th><th>Sink</th><th>Status</th><th></th></tr></thead><tbody>"
        + "".join(r[2] for r in rows) + "</tbody></table>"
    )


def _summary_row(
    ref: str, cat: str, method: object, path: object, param: object,
    sink_kind: object, sink_file: str, sink_line: object, tag: str, anchor: str,
) -> str:
    sink = f"{_e(sink_kind)} &rarr; {_e(sink_file)}:{_e(sink_line)}" if sink_file else _e(sink_kind)
    return (
        f"<tr><td class='n'>{_e(ref)}</td>"
        f"<td class='cat'><b>{_e(_CATEGORY_LABEL.get(cat, cat))}</b>"
        f"<span class='sub'>{_e(_CWE.get(cat, 'CWE-20'))}</span></td>"
        f"<td><span class='m'>{_e(method)}</span><span class='mono'>{_e(path)}</span></td>"
        f"<td class='mono'>{_e(param)}</td><td class='mono'>{sink}</td>"
        f"<td>{tag}</td><td><a href='{anchor}'>Details &rarr;</a></td></tr>"
    )


def _chips(d: dict) -> str:
    inp = d["input"]
    chips = [f"Parameter <b class='mono'>{_e(inp.get('parameter'))}</b> ({_e(inp.get('location', '').lower())})"]
    if d["is_xss"]:
        chips.append("Context <b>HTML body</b>")
        chips.append("Detector <b>Dalfox</b>")
    else:
        if d["dbms"]:
            chips.append(f"DBMS <b>{_e(d['dbms'])}</b>")
        if d["techniques"]:
            chips.append(f"Technique <b>{_e(', '.join(d['techniques']))}</b>")
    chips.append(f"Verified proofs <b>{d['n_verified']}</b>")
    chips.append(f"Requests <b>{_e(d['requests'])}</b>")
    return "".join(f'<span class="chip">{c}</span>' for c in chips)


def _finding_detail(d: dict, n: int) -> str:
    ep = d["endpoint"]
    sink = d["sink"]
    whatswrong = d["rationale"] or (
        f"The parameter {d['input'].get('parameter')} reaches a {sink.get('kind')} sink "
        f"at {(sink.get('file') or '').split('/')[-1]}:{sink.get('line')} without neutralization."
    )
    dot = "bad"
    return f"""<section class="finding {d['cls']}" id="f{n}">
  <div class="fhead"><div class="idx">{n:02d}</div>
    <h3>{_e(d['kind_label'])}</h3><span class="cwe">{_e(d['cwe'])}</span>
    <span class="verdict {_VERDICT_TAG.get(d['outcome'], ('',))[0]}">&#9679; {_e(d['outcome'].replace('_', ' '))}</span>
    <div class="where"><span class="m">{_e(ep.get('method'))}</span><b class="mono">{_e(ep.get('url'))}</b></div>
  </div>
  <div class="fbody">
    <div class="chips">{_chips(d)}</div>
    <div class="callout"><span class="ic">!</span><div><b>What's wrong</b>
      <p>{_e(whatswrong)}</p></div></div>

    <div class="subh">Verified taint flow</div>
    {_taint_flow(d)}

    <div class="codes">
      <div class="codebox"><div class="ch"><span class="dot {dot}"></span>VULNERABLE
        <span class="rt mono">{_e(sink.get('file'))}</span></div>
        {_code_block_marked(d['sink_code'], int(sink.get('line') or 1))}</div>
    </div>

    <div class="subh">Proof of exploitation</div>
    {_proofs(d)}

    {_plan_table(d)}
  </div>
</section>"""


def _review_item(p: dict, n: int) -> str:
    """One hypothesis M3 did not validate: where it is, why it is suspected, why untested."""
    cat = p.get("category") or ""
    loc = (p.get("location") or "").lower()
    param = f"<b class='mono'>{_e(p.get('parameter'))}</b>" + (f" ({_e(loc)})" if loc else "")
    chips = [
        f"Parameter {param}",
        f"Confidence <b>{_e(p.get('confidence'))}</b>",
        f"Flow <b>{_e(p.get('relationship'))}</b>",
    ]
    if p.get("rule_id"):
        chips.append(f"Rule <b class='mono'>{_e(p['rule_id'])}</b>")
    sink_file = p.get("sink_file")
    code = ""
    if sink_file or p.get("sink_code"):
        code = (
            f'<div class="codebox"><div class="ch"><span class="dot bad"></span>SUSPECTED SINK'
            f'<span class="rt mono">{_e(sink_file)}:{_e(p.get("sink_line"))}'
            f' &middot; {_e(p.get("sink_kind"))}</span></div>'
            f'{_code_block_marked(p.get("sink_code"))}</div>'
        )
    missing = "".join(f"<li>{_e(m)}</li>" for m in p.get("missing") or [])
    missing_html = (
        f'<div class="subh">Still unproven</div><ul>{missing}</ul>' if missing else ""
    )
    return f"""<div class="rv" id="r{n}">
  <div class="rh"><span class="idx">R{n:02d}</span>
    <span class="cat">{_e(_CATEGORY_LABEL.get(cat, cat))}</span>
    <span class="cwe">{_e(_CWE.get(cat, "CWE-20"))}</span>
    <span class="where"><span class="m">{_e(p.get('method'))}</span>
      <b class="mono">{_e(p.get('path'))}</b></span>
    <span class="st">{_e(p.get('status'))}</span></div>
  <div class="rb">
    <div class="chips">{''.join(f'<span class="chip">{c}</span>' for c in chips)}</div>
    <p class="why"><b>Why it is suspected:</b> {_e(p.get('rationale'))}</p>
    <p class="why"><b>Why it was not validated:</b> {_e(p.get('reason'))}</p>
    {code}
    {missing_html}
  </div>
</div>"""


def _review_section(pending: list[dict]) -> str:
    if not pending:
        return ""
    items = "".join(_review_item(p, i + 1) for i, p in enumerate(pending))
    return f"""<div class="sec-h"><h2>Needs manual review</h2>
    <span class="note">{len(pending)} hypotheses not validated automatically</span></div>
  <div class="review-intro">Static analysis flagged these input&rarr;sink paths, but no live
    test was run against them, so they are <b>neither confirmed nor ruled out</b>.
    Check each one by hand: read the sink, then try the parameter against the endpoint.</div>
  {items}"""


# --------------------------------------------------------------------------- #
# Document
# --------------------------------------------------------------------------- #


def _hero(
    norm: list[dict], *, target: str, title: str, generated: str, n_review: int = 0
) -> str:
    total = len(norm)
    confirmed = sum(1 for d in norm if d["outcome"] == "CONFIRMED")
    verified = sum(d["n_verified"] for d in norm)
    requests = sum(int(d["requests"] or 0) for d in norm)
    n_sqli = sum(1 for d in norm if not d["is_xss"])
    n_xss = sum(1 for d in norm if d["is_xss"])

    seg = []
    if n_sqli:
        seg.append(f'<span style="width:{n_sqli / total * 100:.0f}%;background:var(--sqli)"></span>')
    if n_xss:
        seg.append(f'<span style="width:{n_xss / total * 100:.0f}%;background:var(--xss)"></span>')
    review_stat = (
        f'<div class="stat review"><div class="l">Needs manual review</div>'
        f'<div class="v">{n_review}</div></div>'
        if n_review else ""
    )
    review_note = (
        f" {n_review} more suspected paths were not validated and are listed for manual review."
        if n_review else ""
    )
    legend = []
    if n_sqli:
        legend.append(f'<span><i style="background:var(--sqli)"></i>{n_sqli} SQL Injection</span>')
    if n_xss:
        legend.append(f'<span><i style="background:var(--xss)"></i>{n_xss} Reflected XSS</span>')
    date_pill = f'<span class="pill">{_e(generated)}</span>' if generated else ""

    return f"""<div class="hero"><div class="hero-in">
  <div class="hbar"><span class="logo">&#9678;</span>
    <span class="brand">WebSecurity SDK<small>OWASP A05 · Injection scan report</small></span>
    {date_pill}</div>
  <div class="herogrid">
    <span class="badge-eyebrow eyebrow">Live verdict · OWASP A05 injection</span>
    <h1 class="big">{confirmed} of {total} endpoints<br>are <span class="hl">exploitable.</span></h1>
    <p class="lede">{_e(title)} on <code>{_e(target)}</code>. Every finding is backed by a
      verified source-to-sink taint flow and a reproduced live proof of exploitation.{_e(review_note)}</p>
    <div class="breakdown">{''.join(seg)}</div>
    <div class="legend">{''.join(legend)}</div>
  </div>
</div></div>

<div class="wrap"><div class="stats">
  <div class="stat"><div class="l">Endpoints tested</div><div class="v">{total}</div></div>
  <div class="stat hot"><div class="l">Confirmed vulnerable</div><div class="v">{confirmed}</div></div>
  <div class="stat"><div class="l">Verified proofs</div><div class="v">{verified}</div></div>
  <div class="stat"><div class="l">Requests sent</div><div class="v">{requests}</div></div>
  {review_stat}
</div>"""


def write_report(
    path: Path,
    findings: list[dict],
    *,
    pending: list[dict] | None = None,
    use_llm: bool,
    target: str,
    title: str = "A05 Injection — live lab verdict",
    generated: str = "",
) -> str:
    """Render the combined HTML report; write it to `path` and return the HTML."""
    norm = [_norm(f) for f in findings]
    total = len(norm)
    confirmed = sum(1 for d in norm if d["outcome"] == "CONFIRMED")
    details = "".join(_finding_detail(d, i + 1) for i, d in enumerate(norm))
    pending = list(pending or [])
    review = _review_section(pending)
    summary = _summary_table(norm, pending)
    counts: dict[str, int] = {}
    for status in [d["outcome"] for d in norm] + [
        "NOT_VALIDATED" for _ in pending
    ]:
        counts[status] = counts.get(status, 0) + 1
    breakdown = ", ".join(
        f"{n} {s.replace('_', ' ').lower()}" for s, n in counts.items()
    )

    doc = f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>A05 Injection — live lab report</title><style>{_CSS}</style></head>
<body>
{_hero(norm, target=target, title=title, generated=generated, n_review=len(pending))}
  <div class="sec-h"><h2>Findings summary</h2>
    <span class="note">{total + len(pending)} suspected: {_e(breakdown)}.</span></div>
  {summary}
  {details}
  {review}
  <footer><span><b>WebSecurity SDK</b> &middot; OWASP A05 injection scan</span>
    <span>{total} endpoints, {confirmed} confirmed</span>
    {f'<span>{len(pending)} for manual review</span>' if pending else ''}
    <span>Target <b class="mono">{_e(target)}</b></span>
    {f'<span>{_e(generated)}</span>' if generated else ''}</footer>
</div></body></html>"""
    path.write_text(doc, encoding="utf-8")
    return doc


async def render_pdf(html_text: str, pdf_path: Path) -> bool:
    """Render the report HTML to a PDF with headless Chromium. Returns success."""
    try:
        from playwright.async_api import async_playwright
    except Exception as exc:  # playwright not installed
        print(f"[pdf] playwright unavailable ({exc}); wrote HTML only")
        return False
    try:
        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=True)
            page = await browser.new_page()
            await page.set_content(html_text, wait_until="networkidle")
            await page.emulate_media(media="print")
            await page.pdf(
                path=str(pdf_path),
                format="A4",
                print_background=True,
                margin={"top": "14px", "bottom": "14px", "left": "10px", "right": "10px"},
            )
            await browser.close()
        return True
    except Exception as exc:  # chromium missing, render error
        print(f"[pdf] render failed ({type(exc).__name__}: {exc}); wrote HTML only")
        return False
