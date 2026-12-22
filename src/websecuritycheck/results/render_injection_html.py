"""Self-contained dark-hero dossier HTML + PDF renderer for InjectionReport.

Preserves the full visual dossier layout (dark hero, multi-category breakdown,
stat cards, summary table, per-finding taint flow / code snippet / proofs /
executed test plan, manual-review cards, and print pagination) while enforcing
strict report security invariants:
- CSP meta tag (``REPORT_CSP_META``) with ``default-src 'none'``
- ``html.escape(..., quote=True)`` on every interpolated field
- URL / endpoint / inline secret redaction before HTML rendering
- Symlink-safe atomic writes via ``safe_write_text``
- Headless Chromium PDF rendering with ``java_script_enabled=False``
"""

from __future__ import annotations

import hashlib
import html
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from websecuritycheck.policy.redaction import redact_text
from websecuritycheck.results.export import safe_write_text
from websecuritycheck.results.report_ui import (
    REPORT_BASE_CSS,
    REPORT_CSP_META,
    REPORT_THEME_TOGGLE_HTML,
    render_interactive_script_tag,
)
from websecuritycheck.results.taxonomy import (
    lookup_category_taxonomy,
    normalize_category,
)
from websecuritycheck.results.unified_mappers import (
    _safe_redact_url,
    redact_endpoint,
    redact_inline_text,
)

# --------------------------------------------------------------------------- #
# Styling
# --------------------------------------------------------------------------- #

_CSS = REPORT_BASE_CSS + """
.finding.xss .fhead{background:linear-gradient(90deg,#1a1d29,#201a12)}
  --bg:#eef1f5; --card:#fff; --ink:#15181f; --mut:#5b6472; --faint:#8b94a3;
  --line:#e4e8ee; --line2:#eef1f5; --code:#f4f6f9; --codeink:#2a2f3a;
  --sqli:#e5484d; --sqli-d:#c13b40; --xss:#dd6b20; --xss-d:#c05621;
  --code-cat:#7c3aed; --ssti:#0891b2; --crlf:#2563eb; --nosql:#db2777;
  --other:#475569; --good:#1f9d57; --good-bg:#e7f6ee; --warn:#9a6b00;
  --warn-bg:#fcf3dc; --err:#dc2626; --err-bg:#fee2e2; --accent:#3257d1;
  --hero:#121521; --hero2:#0d0f18; --heroink:#e9ecf3;
}
*{box-sizing:border-box}
html{-webkit-print-color-adjust:exact;print-color-adjust:exact}
body{margin:0;background:var(--bg);color:var(--ink);
  font-family:-apple-system,"Segoe UI",Roboto,Helvetica,Arial,system-ui,sans-serif;
  line-height:1.55;font-size:14px}
.mono{font-family:ui-monospace,"SF Mono",SFMono-Regular,Menlo,Consolas,monospace}
.wrap{max-width:900px;margin:0 auto;padding:0 20px 64px}
.eyebrow{font:700 11px/1 ui-monospace,monospace;letter-spacing:.16em;
  text-transform:uppercase}
a{color:inherit}

/* hero ------------------------------------------------------------------- */
.hero{background:linear-gradient(160deg,var(--hero),var(--hero2));
  color:var(--heroink);width:100%}
.hero-in{max-width:900px;margin:0 auto;padding:30px 20px 48px}
.hbar{display:flex;align-items:center;gap:12px;font-size:12px;
  color:#aeb6c7;margin-bottom:26px}
.hbar .logo{display:inline-flex;align-items:center;justify-content:center;
  width:30px;height:30px;border-radius:8px;background:var(--sqli);
  color:#fff;font-weight:800;flex:none}
.hbar .brand{color:#e9ecf3;font-weight:700}
.hbar .brand small{display:block;color:#8b94a3;font-weight:500;font-size:10.5px}
.hbar .pills{margin-left:auto;display:flex;flex-wrap:wrap;gap:8px;
  justify-content:flex-end}
.hbar .pill{border:1px solid #2b3042;border-radius:999px;padding:5px 11px;
  color:#c3cad8;font-size:11px}
.herogrid{max-width:680px}
.badge-eyebrow{display:inline-block;border:1px solid #39304a;background:#1c1830;
  color:#f0a1a4;border-radius:999px;padding:5px 12px;margin-bottom:16px}
h1.big{font-size:46px;line-height:1.02;letter-spacing:-.025em;margin:0 0 16px;
  font-weight:800}
h1.big .hl{color:var(--sqli)}
.lede{color:#aeb6c7;font-size:14px;max-width:52ch;margin:0 0 20px}
.lede code{background:#1e2335;color:#d7def0;padding:1px 6px;border-radius:5px;
  font-size:12.5px}
.breakdown{display:flex;height:9px;border-radius:999px;overflow:hidden;
  margin:4px 0 12px;background:#20263a}
.breakdown span{display:block}
.legend{display:flex;flex-wrap:wrap;gap:8px 18px;font-size:12px;color:#aeb6c7}
.legend i{display:inline-block;width:9px;height:9px;border-radius:3px;
  margin-right:6px;vertical-align:middle}

/* stat row --------------------------------------------------------------- */
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));
  gap:12px;margin:-28px 0 34px;position:relative}
.stat{background:var(--card);border:1px solid var(--line);border-radius:12px;
  padding:15px 16px;box-shadow:0 6px 24px -14px rgba(16,20,40,.5)}
.stat.hot{background:var(--sqli);border-color:var(--sqli-d);color:#fff}
.stat .l{font:700 10px/1 ui-monospace,monospace;letter-spacing:.07em;
  text-transform:uppercase;color:var(--mut)}
.stat.hot .l{color:#ffe1e2}
.stat .v{font-size:26px;font-weight:800;margin-top:7px;letter-spacing:-.02em}
.stat.review{background:var(--warn-bg);border-color:#efdca8}
.stat.review .l{color:var(--warn)}

/* section ---------------------------------------------------------------- */
.sec-h{display:flex;align-items:baseline;gap:14px;margin:34px 0 14px}
.sec-h h2{font-size:19px;letter-spacing:-.01em;margin:0}
.sec-h .note{color:var(--mut);font-size:12.5px;margin-left:auto}

/* summary table ---------------------------------------------------------- */
table.sum{width:100%;border-collapse:separate;border-spacing:0;
  background:var(--card);border:1px solid var(--line);border-radius:12px;
  overflow:hidden;font-size:12.5px}
table.sum th{font:700 9px/1.3 ui-monospace,monospace;letter-spacing:.07em;
  text-transform:uppercase;color:var(--faint);text-align:left;padding:10px 12px;
  border-bottom:1px solid var(--line);background:#fbfcfe}
table.sum td{padding:10px 12px;border-bottom:1px solid var(--line2);
  vertical-align:middle}
table.sum tr:last-child td{border-bottom:0}
table.sum tr{break-inside:avoid}
table.sum td.n{font:700 11px/1 ui-monospace,monospace;color:var(--faint)}
table.sum td.cat b{display:block}
table.sum td.cat .sub{color:var(--faint);font:700 10px/1.4 ui-monospace,monospace}
table.sum .m{font:700 9.5px/1 ui-monospace,monospace;background:var(--code);
  color:var(--mut);padding:3px 6px;border-radius:5px;margin-right:6px}
table.sum a{color:var(--accent);text-decoration:none;font-weight:600;
  white-space:nowrap}
.tag{display:inline-block;border-radius:999px;padding:3px 10px;
  font:700 10px/1.3 ui-monospace,monospace;letter-spacing:.03em;
  white-space:nowrap}
.tag.confirmed{background:var(--good);color:#fff}
.tag.notconfirmed{background:#e4e8ee;color:var(--mut)}
.tag.inconclusive{background:var(--warn-bg);color:var(--warn)}
.tag.error{background:var(--err);color:#fff}
.tag.notvalidated{background:transparent;border:1px dashed #b9c0cc;
  color:var(--faint)}

/* finding dossier -------------------------------------------------------- */
.finding{background:var(--card);border:1px solid var(--line);border-radius:14px;
  overflow:hidden;margin:18px 0;box-shadow:0 4px 18px -12px rgba(16,20,40,.4)}
.fhead{display:flex;flex-wrap:wrap;align-items:center;gap:10px 14px;
  padding:16px 20px;color:#fff;background:linear-gradient(90deg,#1a1d29,#201218)}
.finding.xss .fhead{background:linear-gradient(90deg,#1a1d29,#201a12)}
.finding.code .fhead{background:linear-gradient(90deg,#1a1d29,#1e142e)}
.finding.ssti .fhead{background:linear-gradient(90deg,#1a1d29,#0f2027)}
.finding.crlf .fhead{background:linear-gradient(90deg,#1a1d29,#121c2e)}
.finding.nosql .fhead{background:linear-gradient(90deg,#1a1d29,#271322)}
.finding.other .fhead{background:linear-gradient(90deg,#1a1d29,#1e2430)}
.fhead .idx{width:34px;height:34px;border-radius:9px;display:flex;
  align-items:center;justify-content:center;font-weight:800;font-size:14px;
  flex:none;color:#fff;background:var(--sqli)}
.finding.xss .fhead .idx{background:var(--xss)}
.finding.code .fhead .idx{background:var(--code-cat)}
.finding.ssti .fhead .idx{background:var(--ssti)}
.finding.crlf .fhead .idx{background:var(--crlf)}
.finding.nosql .fhead .idx{background:var(--nosql)}
.finding.other .fhead .idx{background:var(--other)}
.fhead h3{font-size:19px;margin:0;font-weight:800;letter-spacing:-.01em}
.fhead .cwe{border:1px solid #3a4152;border-radius:6px;padding:2px 7px;
  font:700 10px/1.4 ui-monospace,monospace;color:#c3cad8}
.fhead .verdict{border-radius:999px;padding:4px 11px;
  font:700 10.5px/1 ui-monospace,monospace;background:#2a3042;color:#c3cad8}
.fhead .verdict.confirmed{background:#1f7a46;color:#c8f3da}
.fhead .verdict.inconclusive{background:#5c4500;color:#fcd97a}
.fhead .verdict.error{background:#7f1d1d;color:#fecaca}
.fhead .where{margin-left:auto;font-size:12.5px;color:#aeb6c7;
  word-break:break-all}
.fhead .where b{color:#fff}
.fhead .m{font:700 9.5px/1 ui-monospace,monospace;background:#2a3042;
  color:#c3cad8;padding:3px 6px;border-radius:5px;margin-right:6px}
.fbody{padding:18px 20px 22px}
.chips{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:16px}
.chip{border:1px solid var(--line);border-radius:999px;padding:5px 11px;
  font-size:12px;color:var(--mut)}
.chip b{color:var(--ink)}
.callout{display:flex;gap:11px;background:var(--sink-bg);border:1px solid var(--sink-border);
  border-radius:10px;padding:13px 15px;margin-bottom:20px}
.finding.xss .callout{background:rgba(224,122,50,.09);border-color:rgba(224,122,50,.35)}
.finding.code .callout{background:rgba(139,92,246,.09);border-color:rgba(139,92,246,.35)}
.finding.ssti .callout{background:rgba(6,182,212,.09);border-color:rgba(6,182,212,.35)}
.finding.crlf .callout{background:rgba(59,130,246,.09);border-color:rgba(59,130,246,.35)}
.finding.nosql .callout{background:rgba(236,72,153,.09);border-color:rgba(236,72,153,.35)}
.finding.other .callout{background:var(--bg-elev);border-color:var(--border-hi)}
.callout .ic{flex:none;width:22px;height:22px;border-radius:6px;
  background:var(--sqli);color:#fff;display:flex;align-items:center;
  justify-content:center;font-weight:800;font-size:13px}
.finding.xss .callout .ic{background:var(--xss)}
.finding.code .callout .ic{background:var(--code-cat)}
.finding.ssti .callout .ic{background:var(--ssti)}
.finding.crlf .callout .ic{background:var(--crlf)}
.finding.nosql .callout .ic{background:var(--nosql)}
.finding.other .callout .ic{background:var(--other)}
.callout b{display:block;margin-bottom:2px}
.callout p{margin:0;font-size:13px;color:var(--callout-ink)}
.subh{font:700 10px/1 ui-monospace,monospace;letter-spacing:.1em;
  text-transform:uppercase;color:var(--faint);margin:22px 0 10px}
.flow{display:grid;grid-template-columns:1fr auto 1fr auto 1fr;
  align-items:stretch;gap:10px}
.flow .node{border:1px solid var(--line);border-radius:10px;padding:11px 13px;
  background:var(--bg-elev)}
.flow .node.sink{border-color:var(--sink-border);background:var(--sink-bg)}
.finding.xss .flow .node.sink{border-color:rgba(224,122,50,.38);background:rgba(224,122,50,.09)}
.finding.code .flow .node.sink{border-color:rgba(139,92,246,.38);background:rgba(139,92,246,.09)}
.finding.ssti .flow .node.sink{border-color:rgba(6,182,212,.38);background:rgba(6,182,212,.09)}
.finding.crlf .flow .node.sink{border-color:rgba(59,130,246,.38);background:rgba(59,130,246,.09)}
.finding.nosql .flow .node.sink{border-color:rgba(236,72,153,.38);background:rgba(236,72,153,.09)}
.finding.other .flow .node.sink{border-color:var(--border-hi);background:var(--card-2)}
.flow .node .t{font:700 9px/1 ui-monospace,monospace;letter-spacing:.08em;
  text-transform:uppercase;color:var(--accent);margin-bottom:5px}
.flow .node.sink .t{color:var(--sqli)}
.finding.xss .flow .node.sink .t{color:var(--xss)}
.finding.code .flow .node.sink .t{color:var(--code-cat)}
.finding.ssti .flow .node.sink .t{color:var(--ssti)}
.finding.crlf .flow .node.sink .t{color:var(--crlf)}
.finding.nosql .flow .node.sink .t{color:var(--nosql)}
.finding.other .flow .node.sink .t{color:var(--other)}
.stop-reason{margin:-10px 0 18px;padding:9px 12px;border-radius:8px;
  background:var(--stop-bg);border:1px solid var(--stop-border);
  color:var(--stop-ink);font-size:12.5px}
.stop-reason b{font:700 10px/1 ui-monospace,monospace;letter-spacing:.06em;
  text-transform:uppercase;margin-right:6px}
.proof .pay .ptx{flex:1}
.flow .node .v{font-size:12.5px;font-weight:600;word-break:break-word}
.flow .node .s{font-size:11px;color:var(--mut);margin-top:3px;
  word-break:break-word}
.flow .arr{align-self:center;color:var(--faint);font-size:16px}
.codes{margin-top:12px}
.codebox{border-radius:10px;overflow:hidden;border:1px solid #1d2230;
  background:#0d1017}
.codebox .ch{display:flex;align-items:center;gap:8px;padding:8px 12px;
  font:600 10.5px/1 ui-monospace,monospace;letter-spacing:.04em;color:#9aa4b8;
  border-bottom:1px solid #1a1f2c}
.codebox .ch .dot{width:7px;height:7px;border-radius:50%}
.codebox .ch .dot.bad{background:var(--sqli)}
.codebox .ch .rt{margin-left:auto;color:#5f6b82;font-weight:500;
  text-transform:none;letter-spacing:0}
.codebox pre{margin:0;padding:11px 0;font:12px/1.65 ui-monospace,monospace}
.codebox .ln{display:flex;padding:0 14px 0 0;color:#c6cde0}
.codebox .ln .no{flex:none;width:34px;text-align:right;color:#4a5469;
  margin-right:14px;user-select:none}
.codebox .ln .tx{flex:1;white-space:pre-wrap;word-break:break-word}
.codebox .ln.bad{background:#2a1416;color:#ffd4d6}
.codebox .ln.bad .no{color:#b5666a}
.codebox .ln.bad .mk{color:var(--sqli);font-weight:800}
.proof{border:1px solid var(--line);border-radius:10px;overflow:hidden;
  margin:10px 0}
.proof .ph{display:flex;flex-wrap:wrap;align-items:center;gap:9px;
  padding:9px 13px;background:var(--bg-elev);border-bottom:1px solid var(--line2);
  font-size:12px}
.proof .ph .lab{font-weight:700}
.proof .ph .v{border-radius:999px;padding:2px 9px;
  font:700 10px/1.3 ui-monospace,monospace}
.proof .ph .v.ok{background:var(--good-bg);color:var(--good)}
.proof .ph .v.no{background:var(--code);color:var(--mut)}
.proof .ph .v.rep{background:rgba(59,130,246,.16);color:var(--accent)}
.proof .ph .obs{margin-left:auto;color:var(--faint);font-size:11px}
.proof .ph .obs b{color:var(--mut)}
.proof .pay{display:flex;align-items:flex-start;gap:10px;background:#0d1017;
  color:#cdd4e4;padding:10px 13px;font:12px/1.5 ui-monospace,monospace;
  word-break:break-all}
.proof .pay .k{color:#6b7488;flex:none}
.empty-note{color:var(--mut);font-size:12.5px;margin:4px 0 10px}
table.plan{width:100%;border-collapse:collapse;font-size:12.5px;margin-top:6px}
table.plan th{font:700 9px/1.3 ui-monospace,monospace;letter-spacing:.07em;
  text-transform:uppercase;color:var(--faint);text-align:left;padding:8px 10px;
  border-bottom:1px solid var(--line)}
table.plan td{padding:10px;border-bottom:1px solid var(--line2);
  vertical-align:top}
table.plan td.cap b{display:block}
table.plan td.cap .sub{color:var(--mut);font-size:11px}
.hintpill{display:inline-block;background:var(--code);border-radius:5px;
  padding:1px 6px;margin:1px 3px 1px 0;font-size:11px}
.hintpill .k{color:var(--accent)}
.exec{display:inline-flex;align-items:center;gap:5px;border-radius:999px;
  padding:3px 9px;font-size:11px;font-weight:600}
.exec.on{background:var(--good-bg);color:var(--good)}
.exec.off{background:#eef1f5;color:var(--faint)}
.exec .d{width:6px;height:6px;border-radius:50%;background:currentColor}
.planh{display:flex;align-items:center;gap:10px;margin:18px 0 2px;
  color:var(--mut);font-size:12px}
.planh .bars{display:flex;gap:3px;margin-left:auto}
.planh .bars i{width:16px;height:7px;border-radius:2px;background:var(--line)}
.planh .bars i.on{background:var(--good)}

/* manual review ---------------------------------------------------------- */
.review-intro{background:var(--warn-bg);border:1px solid var(--warn-border);
  border-radius:10px;padding:12px 15px;font-size:13px;color:var(--warn);
  margin-bottom:14px}
.rv{background:var(--card);border:1px solid var(--line);
  border-left:4px solid var(--warn);border-radius:12px;margin:0 0 14px;
  overflow:hidden;break-inside:avoid}
.rv .rh{display:flex;flex-wrap:wrap;align-items:center;gap:8px 12px;
  padding:12px 16px;border-bottom:1px solid var(--line2)}
.rv .rh .idx{font:800 12px/1 ui-monospace,monospace;color:var(--warn)}
.rv .rh .cat{font-weight:800;font-size:14px}
.rv .rh .cwe{font:700 10.5px/1 ui-monospace,monospace;color:var(--mut)}
.rv .rh .where{font-size:12.5px;color:var(--mut)}
.rv .rh .m{font:700 9.5px/1 ui-monospace,monospace;background:var(--code);
  color:var(--mut);padding:3px 6px;border-radius:5px;margin-right:6px}
.rv .rh .st{margin-left:auto;background:var(--warn-bg);color:var(--warn);
  border-radius:999px;padding:3px 10px;font:700 10.5px/1.3 ui-monospace,monospace}
.rv .rb{padding:12px 16px}
.rv .rb .why{font-size:12.5px;color:var(--mut);margin:0 0 10px}
.rv .rb .why b{color:var(--ink)}
.rv .rb ul{margin:6px 0 0;padding-left:18px;font-size:12.5px;color:var(--mut)}

footer{margin-top:40px;color:var(--mut);font-size:12px;
  border-top:1px solid var(--line);padding-top:16px;display:flex;
  flex-wrap:wrap;gap:6px 18px}
footer b{color:var(--ink)}
@media print{
  body{background:#fff}
  .wrap{max-width:100%;padding:0 10px 10px}
  .hero{margin:0 -10px}.hero-in{max-width:100%}
  .stats{margin-top:-24px}
  .stat,.codebox,.proof,.flow .node,.callout{break-inside:avoid}
  .finding{break-before:page;box-shadow:none}
  .fhead{break-inside:avoid;break-after:avoid}
  h1.big{font-size:38px}
}
"""

# --------------------------------------------------------------------------- #
# Category & verdict metadata
# --------------------------------------------------------------------------- #

# canonical token -> (css_class, css_var, display_label); CWE sourced from taxonomy.py
_CATEGORY_THEME: dict[str, tuple[str, str, str]] = {
    "SQL_INJECTION": ("sqli", "--sqli", "SQL Injection"),
    "XSS": ("xss", "--xss", "Reflected XSS"),
    "CODE_INJECTION": ("code", "--code-cat", "Code Injection"),
    "SSTI": ("ssti", "--ssti", "Server-side Template Injection"),
    "CRLF_INJECTION": ("crlf", "--crlf", "CRLF / Header Injection"),
    "NOSQL_INJECTION": ("nosql", "--nosql", "NoSQL Injection"),
    "OS_COMMAND_INJECTION": ("other", "--other", "OS Command Injection"),
    "LDAP_XPATH_ORM_INJECTION": ("other", "--other", "LDAP / XPath / ORM Injection"),
    "PATH_TRAVERSAL": ("other", "--other", "Path Traversal"),
    "KNOWN_CVE": ("other", "--other", "Known CVE"),
}

_DISPLAY_LABEL_TO_TOKEN: dict[str, str] = {
    "cross-site scripting": "XSS",
    "server-side template injection": "SSTI",
    "crlf / header injection": "CRLF_INJECTION",
    "ldap / xpath / orm injection": "LDAP_XPATH_ORM_INJECTION",
}

_STEP_LABEL: dict[str, str] = {
    "HTTP_REQUEST": "Baseline",
    "XSS_DETECTION": "Reflection + PoC",
    "BROWSER_INTERACTION": "JS execution",
    "CVE_SAFE_CHECK": "CVE probe",
    "SAFE_HTTP_VERIFY": "Safe HTTP probe",
    "UNAUTH_ACCESS_CHECK": "Auth bypass probe",
}

_TECH_LABEL: dict[str, str] = {
    "ERROR": "Error-based",
    "BOOLEAN": "Boolean-based",
    "UNION": "UNION-based",
    "TIME": "Time-based",
}

_VERDICT_TAG: dict[str, tuple[str, str, int]] = {
    "CONFIRMED": ("confirmed", "CONFIRMED", 0),
    "NOT_CONFIRMED": ("notconfirmed", "NOT CONFIRMED", 1),
    "ERROR": ("error", "ERROR", 2),
    "INCONCLUSIVE": ("inconclusive", "INCONCLUSIVE", 3),
    "NOT_VALIDATED": ("notvalidated", "NOT VALIDATED", 4),
}

_CODE_LN = re.compile(r"^(\s*)(>)?\s*(\d+)\s(.*)$", re.S)


# --------------------------------------------------------------------------- #
# Escaping, redaction & normalization helpers
# --------------------------------------------------------------------------- #


def _esc(value: object, *, max_chars: int | None = None) -> str:
    text = "-" if value is None else str(value)
    if max_chars is not None:
        text = redact_inline_text(text, max_chars=max_chars)
    return html.escape(text, quote=True)


def _outcome_str(result: object) -> str:
    raw_outcome = getattr(result, "outcome", "")
    return str(getattr(raw_outcome, "value", raw_outcome) or "UNKNOWN")


def _canonical_category(raw_cat: str, sink_kind: str = "") -> str:
    token = (raw_cat or "").strip()
    if token:
        mapped = _DISPLAY_LABEL_TO_TOKEN.get(token.casefold())
        if mapped:
            return mapped
        normalized = normalize_category(token)
        if normalized != "UNKNOWN":
            return normalized
    if sink_kind == "HTML_OUTPUT":
        return "XSS"
    return "OTHER"


def _category_info(token: str, fallback_label: str = "") -> tuple[str, str, str, str]:
    cwe = lookup_category_taxonomy(token).cwe_id
    if token in _CATEGORY_THEME:
        css_cls, css_var, label = _CATEGORY_THEME[token]
        return (css_cls, css_var, label, cwe)
    label = fallback_label or token.replace("_", " ").title() or "Injection"
    return ("other", "--other", label, cwe)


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
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:12]


def _extract_display_path(redacted_url: str) -> str:
    if not redacted_url:
        return "-"
    try:
        parsed = urlsplit(redacted_url)
    except ValueError:
        return redacted_url
    if parsed.scheme and parsed.netloc:
        return parsed.path or "/"
    return redacted_url


def _norm(finding: dict[str, Any]) -> dict[str, Any]:
    """Safely normalize a finding dict (including sparse test stubs)."""
    handoff = finding.get("handoff") or {}
    result = finding.get("result")
    rt = handoff.get("resolved_target") or {}
    plan = handoff.get("plan") or {}
    hyp = handoff.get("hypothesis") or {}
    endpoint = rt.get("endpoint") or {}
    inp = rt.get("input") or {}
    sink = rt.get("sink") or {}

    raw_cat = str(hyp.get("category") or finding.get("category") or "")
    cat_token = _canonical_category(raw_cat, str(sink.get("kind") or ""))
    css_cls, css_var, display_label, cwe = _category_info(
        cat_token, fallback_label=str(finding.get("category") or "")
    )
    is_xss = cat_token == "XSS"

    proofs = list(getattr(result, "proofs", None) or [])
    n_verified = sum(1 for p in proofs if getattr(p, "verified", False))
    case_results = list(getattr(result, "case_results", None) or [])
    status_by_id = {
        getattr(c, "test_case_id", ""): c
        for c in case_results
        if getattr(c, "test_case_id", None)
    }
    executed = sum(1 for c in case_results if getattr(c, "status", "") == "EXECUTED")
    total_cases = len(plan.get("test_cases") or [])
    techniques = [
        str(getattr(t, "value", t))
        for t in (getattr(result, "confirmed_techniques", None) or [])
    ]
    raw_url = str(endpoint.get("url") or "")
    safe_ep_url = redact_endpoint(raw_url) if raw_url else ""

    return {
        "finding": finding,
        "handoff": handoff,
        "result": result,
        "plan": plan,
        "endpoint": endpoint,
        "safe_ep_url": safe_ep_url,
        "safe_ep_path": _extract_display_path(safe_ep_url),
        "input": inp,
        "sink": sink,
        "cat_token": cat_token,
        "is_xss": is_xss,
        "cls": css_cls,
        "css_var": css_var,
        "kind_label": display_label,
        "cwe": cwe,
        "outcome": _outcome_str(result),
        "stop_reason": (
            str(getattr(result, "stop_reason", "")).strip() or None
            if getattr(result, "stop_reason", None)
            else None
        ),
        "proofs": proofs,
        "n_verified": n_verified,
        "status_by_id": status_by_id,
        "executed": executed,
        "total_cases": total_cases,
        "requests": int(getattr(result, "estimated_requests_budget_used", 0) or 0),
        "dbms": getattr(result, "dbms_identified", None),
        "techniques": techniques,
        "sink_code": finding.get("sink_code"),
        "rationale": finding.get("rationale") or hyp.get("rationale") or "",
    }


# --------------------------------------------------------------------------- #
# HTML fragments
# --------------------------------------------------------------------------- #


def _code_block_marked(sink_code: str | None) -> str:
    if not sink_code:
        return (
            '<pre><span class="ln"><span class="no"></span>'
            '<span class="tx">(source not captured)</span></span></pre>'
        )
    raw_snippet = str(sink_code)
    redacted_snippet = redact_text(raw_snippet, max_chars=max(16_000, len(raw_snippet) + 64))
    rows: list[str] = []
    for line in redacted_snippet.splitlines():
        m = _CODE_LN.match(line)
        if m:
            is_bad = m.group(2) == ">"
            no, code = m.group(3), m.group(4)
        else:
            is_bad = line.lstrip().startswith(">")
            no, code = "", (line.lstrip()[1:] if is_bad else line)
        safe_code = _esc(code, max_chars=2000)
        if is_bad:
            rows.append(
                f'<span class="ln bad"><span class="no">{_esc(no)}</span>'
                f'<span class="tx"><span class="mk">&rsaquo; </span>{safe_code}</span></span>'
            )
        else:
            rows.append(
                f'<span class="ln"><span class="no">{_esc(no)}</span>'
                f'<span class="tx">{safe_code}</span></span>'
            )
    return "<pre>" + "".join(rows) + "</pre>"


def _taint_flow(d: dict[str, Any]) -> str:
    inp, sink = d["input"], d["sink"]
    param = str(inp.get("parameter") or "input")
    src = _source_expr(str(inp.get("location") or ""), param)
    origin = _short_ref(str(sink.get("ref") or ""), param)
    sink_file = _esc(sink.get("file"))
    return (
        '<div class="flow">'
        f'<div class="node"><div class="t">Source</div>'
        f'<div class="v mono">{_esc(src)}</div>'
        f'<div class="s mono">from {origin}</div></div>'
        '<div class="arr">&rarr;</div>'
        f'<div class="node sink"><div class="t">Sink</div>'
        f'<div class="v mono">{_esc(sink.get("ref"))} &middot; {_esc(sink.get("kind"))}</div>'
        f'<div class="s mono">{sink_file}:{_esc(sink.get("line"))}</div></div>'
        '<div class="arr">&rarr;</div>'
        f'<div class="node"><div class="t">Rule</div>'
        f'<div class="v mono">{_esc(sink.get("rule_id"))}</div>'
        '<div class="s">Static analysis match</div></div>'
        "</div>"
    )


def _proof_label(proof: object, d: dict[str, Any]) -> str:
    technique = getattr(proof, "technique", None)
    if technique is not None:
        return str(getattr(technique, "value", technique))
    verify_mode = getattr(proof, "verify_mode", None)
    if verify_mode is not None:
        return str(getattr(verify_mode, "value", verify_mode))
    template_id = getattr(proof, "template_id", None)
    if template_id:
        return str(template_id)
    check_mode = getattr(proof, "check_mode", None)
    if check_mode is not None:
        return str(getattr(check_mode, "value", check_mode))
    return "XSS reflection" if d["is_xss"] else str(d["kind_label"])


def _proof_payload_text(proof: object) -> str | None:
    for attr in (
        "redacted_payload_summary",
        "matched_payload",
        "redacted_evidence_summary",
        "evidence_excerpt",
    ):
        val = getattr(proof, attr, None)
        if val is not None and str(val).strip():
            return str(val)
    return None


def _proofs(d: dict[str, Any], finding_idx: int) -> str:
    proofs = d["proofs"]
    if not proofs:
        return '<p class="empty-note">No exploitation proofs recorded for this finding.</p>'
    out: list[str] = []
    for p_idx, p in enumerate(
        sorted(proofs, key=lambda x: not getattr(x, "verified", False)), 1
    ):
        verified = bool(getattr(p, "verified", False))
        label = _proof_label(p, d)
        rep = getattr(p, "repeatable", None)
        vbadge = (
            '<span class="v ok">&check; Verified</span>'
            if verified
            else '<span class="v no">Not verified</span>'
        )
        repbadge = '<span class="v rep">Repeatable</span>' if rep else ""
        ctl = len(getattr(p, "control_observation_refs", None) or [])
        tst = len(getattr(p, "test_observation_refs", None) or [])
        evd = len(getattr(p, "evidence_refs", None) or [])
        payload = _proof_payload_text(p)
        copy_id = f"pay-{finding_idx}-{p_idx}"
        if payload:
            pay = (
                '<div class="pay"><span class="k">PAYLOAD</span>'
                f'<span class="ptx" data-copy-id="{copy_id}">{_esc(payload, max_chars=512)}</span>'
                f'<button type="button" class="copy-btn dark" data-copy-for="{copy_id}" '
                'data-label="Copy Payload">Copy Payload</button></div>'
            )
        else:
            pay = (
                '<div class="pay"><span class="k">PAYLOAD</span>'
                '<span class="mono ptx">(no payload summary)</span></div>'
            )
        out.append(
            f'<div class="proof"><div class="ph"><span class="lab">{_esc(label)}</span>'
            f'{vbadge}{repbadge}<span class="obs audit-meta">control obs <b>{ctl}</b> &middot; '
            f'test obs <b>{tst}</b> &middot; evidence <b>{evd}</b></span></div>{pay}</div>'
        )
    return "".join(out)


def _plan_table(d: dict[str, Any]) -> str:
    cases = d["plan"].get("test_cases") or []
    if not cases:
        return ""
    status_by_id = d["status_by_id"]
    rows: list[str] = []
    total_budget = 0
    for case in cases:
        tc_id = str(case.get("test_case_id") or "")
        cap = str(case.get("capability_id") or "")
        tech = case.get("technique")
        sub = _TECH_LABEL.get(str(tech), "") if tech else _STEP_LABEL.get(cap, "")
        args = case.get("capability_arguments") or {}
        hints = (
            "".join(
                f'<span class="hintpill"><span class="k">{_esc(k)}</span>'
                f"={_esc(args[k], max_chars=120)}</span>"
                for k in (
                    "dbms_hint",
                    "injection_prefix",
                    "injection_suffix",
                    "union_columns",
                    "verify_mode",
                )
                if args.get(k) is not None
            )
            or "&mdash;"
        )
        budget = int(case.get("max_requests") or 0)
        total_budget += budget
        rec = status_by_id.get(tc_id)
        executed = rec is not None and getattr(rec, "status", "") == "EXECUTED"
        exec_html = (
            '<span class="exec on"><span class="d"></span>Executed</span>'
            if executed
            else '<span class="exec off"><span class="d"></span>Not run</span>'
        )
        rows.append(
            f"<tr><td class='mono'>{_esc(tc_id)}</td>"
            f"<td class='cap'><b class='mono'>{_esc(cap)}</b>"
            f"<span class='sub'>{_esc(sub)}</span></td>"
            f"<td>{_esc(case.get('purpose'), max_chars=240)}</td>"
            f"<td>{hints}</td><td class='mono'>{budget} req</td><td>{exec_html}</td></tr>"
        )
    executed_n = d["executed"]
    total = d["total_cases"]
    bars = "".join(
        f'<i class="{"on" if i < executed_n else ""}"></i>' for i in range(total)
    )
    head = (
        '<div class="planh"><span>TEST PLAN</span>'
        f'<span class="bars">{bars}</span>'
        f"<span>{executed_n} of {total} cases executed &middot; {total_budget} req budget</span>"
        "</div>"
    )
    return (
        '<details class="audit-fold" data-audit-details>'
        f"<summary>TEST PLAN &middot; {executed_n} of {total} cases executed "
        f"&middot; {total_budget} req budget</summary>"
        '<div class="audit-body">'
        + head
        + "<table class='plan'><thead><tr><th>Case</th><th>Capability</th><th>Purpose</th>"
        "<th>Hints</th><th>Budget</th><th>Execution</th></tr></thead><tbody>"
        + "".join(rows)
        + "</tbody></table></div></details>"
    )


def _verdict_tag(status: str) -> tuple[str, int]:
    key = "NOT_VALIDATED" if status.startswith("PLANNING_") else status
    css, label, rank = _VERDICT_TAG.get(key, ("notvalidated", key.replace("_", " "), 5))
    return f'<span class="tag {css}" title="{_esc(status)}">{_esc(label)}</span>', rank


def _search_blob(*parts: object) -> str:
    return " ".join(str(p) for p in parts if p).lower()


def _summary_row(
    ref: str,
    label: str,
    cwe: str,
    method: object,
    path: str,
    param: object,
    sink_kind: object,
    sink_file: str,
    sink_line: object,
    tag: str,
    anchor: str,
    *,
    verdict_token: str,
    category_token: str,
) -> str:
    file_base = sink_file.rsplit("/", 1)[-1].rsplit("\\", 1)[-1] if sink_file else ""
    sink = (
        f"{_esc(sink_kind)} &rarr; {_esc(file_base)}:{_esc(sink_line)}"
        if file_base
        else _esc(sink_kind)
    )
    search = _esc(_search_blob(ref, label, cwe, method, path, param, sink_file, verdict_token))
    return (
        f'<tr data-finding-item="row" data-verdict="{_esc(verdict_token)}" '
        f'data-category="{_esc(category_token)}" data-search="{search}">'
        f"<td class='n'>{_esc(ref)}</td>"
        f"<td class='cat'><b>{_esc(label)}</b>"
        f"<span class='sub'>{_esc(cwe)}</span></td>"
        f"<td><span class='m'>{_esc(method)}</span>"
        f"<span class='mono'>{_esc(path)}</span></td>"
        f"<td class='mono'>{_esc(param)}</td><td class='mono'>{sink}</td>"
        f"<td>{tag}</td><td><a href='{anchor}'>Details &rarr;</a></td></tr>"
    )


def _summary_table(norm: list[dict[str, Any]], pending: list[dict[str, Any]]) -> str:
    rows: list[tuple[int, int, str]] = []
    for i, d in enumerate(norm, 1):
        sink = d["sink"]
        tag, rank = _verdict_tag(d["outcome"])
        rows.append(
            (
                rank,
                i,
                _summary_row(
                    f"{i:02d}",
                    d["kind_label"],
                    d["cwe"],
                    d["endpoint"].get("method"),
                    d["safe_ep_path"],
                    d["input"].get("parameter"),
                    sink.get("kind"),
                    str(sink.get("file") or ""),
                    sink.get("line"),
                    tag,
                    f"#f{i}",
                    verdict_token=d["outcome"],
                    category_token=d["cat_token"],
                ),
            )
        )
    for i, p in enumerate(pending, 1):
        cat_token = _canonical_category(str(p.get("category") or ""))
        _, _, label, cwe = _category_info(cat_token, fallback_label=str(p.get("category") or ""))
        tag, rank = _verdict_tag(str(p.get("status") or "NOT_VALIDATED"))
        safe_path = redact_endpoint(str(p.get("path") or "")) if p.get("path") else "-"
        rows.append(
            (
                rank,
                len(norm) + i,
                _summary_row(
                    f"R{i:02d}",
                    label,
                    cwe,
                    p.get("method"),
                    safe_path,
                    p.get("parameter"),
                    p.get("sink_kind"),
                    str(p.get("sink_file") or ""),
                    p.get("sink_line"),
                    tag,
                    f"#r{i}",
                    verdict_token="NOT_VALIDATED",
                    category_token=cat_token,
                ),
            )
        )
    rows.sort(key=lambda r: (r[0], r[1]))
    body = "".join(r[2] for r in rows) or "<tr><td colspan='7'>No findings recorded.</td></tr>"
    return (
        "<table class='sum'><thead><tr><th>#</th><th>Vulnerability</th><th>Endpoint</th>"
        "<th>Parameter</th><th>Sink</th><th>Status</th><th></th></tr></thead><tbody>"
        f"{body}</tbody></table>"
    )


def _chips(d: dict[str, Any]) -> str:
    inp = d["input"]
    loc = str(inp.get("location") or "").lower()
    loc_txt = f" ({_esc(loc)})" if loc else ""
    chips = [f"Parameter <b class='mono'>{_esc(inp.get('parameter'))}</b>{loc_txt}"]
    if d["is_xss"]:
        chips.append("Detector <b>Dalfox</b>")
    else:
        if d["dbms"]:
            chips.append(f"DBMS <b>{_esc(d['dbms'])}</b>")
        if d["techniques"]:
            chips.append(f"Technique <b>{_esc(', '.join(d['techniques']))}</b>")
    chips.append(f"Verified proofs <b>{d['n_verified']}</b>")
    chips.append(f"Requests <b>{d['requests']}</b>")
    return "".join(f'<span class="chip">{c}</span>' for c in chips)


def _finding_detail(d: dict[str, Any], n: int) -> str:
    ep = d["endpoint"]
    sink = d["sink"]
    sink_file = str(sink.get("file") or "")
    file_base = sink_file.rsplit("/", 1)[-1].rsplit("\\", 1)[-1] if sink_file else "-"
    whatswrong = d["rationale"] or (
        f"The parameter {d['input'].get('parameter')} reaches a {sink.get('kind')} sink "
        f"at {file_base}:{sink.get('line')} without neutralization."
    )
    verdict_css = _VERDICT_TAG.get(d["outcome"], ("", "", 5))[0]
    verdict_cls = f"verdict {verdict_css}".strip()
    method_html = _esc(ep.get("method"))
    ep_url_html = _esc(d["safe_ep_url"] or "-")
    stop_reason_html = ""
    if d["outcome"] in ("ERROR", "INCONCLUSIVE") and d["stop_reason"]:
        stop_reason_html = (
            '<div class="stop-reason"><b>Stop reason</b>'
            f'{_esc(d["stop_reason"], max_chars=180)}</div>'
        )
    search_attr = _esc(
        _search_blob(
            d["kind_label"],
            d["cwe"],
            ep.get("method"),
            d["safe_ep_url"],
            d["input"].get("parameter"),
            sink.get("file"),
            d["outcome"],
        )
    )
    return f"""<section class="finding {d['cls']}" id="f{n}"
  data-finding-item="card" data-verdict="{_esc(d['outcome'])}"
  data-category="{_esc(d['cat_token'])}" data-search="{search_attr}">
  <div class="fhead"><div class="idx">{n:02d}</div>
    <h3>{_esc(d['kind_label'])}</h3><span class="cwe">{_esc(d['cwe'])}</span>
    <span class="{verdict_cls}">&#9679; {_esc(d['outcome'].replace('_', ' '))}</span>
    <div class="where"><span class="m">{method_html}</span>
      <b class="mono">{ep_url_html}</b></div>
  </div>
  <div class="fbody">
    <div class="chips">{_chips(d)}</div>
    <div class="callout"><span class="ic">!</span><div><b>What's wrong</b>
      <p>{_esc(whatswrong, max_chars=490)}</p></div></div>
    {stop_reason_html}

    <div class="subh">Verified taint flow</div>
    {_taint_flow(d)}

    <div class="codes">
      <div class="codebox"><div class="ch"><span class="dot bad"></span>VULNERABLE
        <span class="rt mono">{_esc(sink.get('file'))}</span></div>
        {_code_block_marked(d['sink_code'])}</div>
    </div>

    <div class="subh">Proof of exploitation</div>
    {_proofs(d, n)}

    {_plan_table(d)}
  </div>
</section>"""


def _review_item(p: dict[str, Any], n: int) -> str:
    cat_token = _canonical_category(str(p.get("category") or ""))
    _, _, label, cwe = _category_info(cat_token, fallback_label=str(p.get("category") or ""))
    loc = str(p.get("location") or "").lower()
    param = f"<b class='mono'>{_esc(p.get('parameter'))}</b>" + (
        f" ({_esc(loc)})" if loc else ""
    )
    chips = [
        f"Parameter {param}",
        f"Confidence <b>{_esc(p.get('confidence'))}</b>",
        f"Flow <b>{_esc(p.get('relationship'))}</b>",
    ]
    if p.get("rule_id"):
        chips.append(f"Rule <b class='mono'>{_esc(p['rule_id'])}</b>")
    sink_file = p.get("sink_file")
    code = ""
    if sink_file or p.get("sink_code"):
        code = (
            '<div class="codebox"><div class="ch"><span class="dot bad"></span>SUSPECTED SINK'
            f'<span class="rt mono">{_esc(sink_file)}:{_esc(p.get("sink_line"))}'
            f' &middot; {_esc(p.get("sink_kind"))}</span></div>'
            f'{_code_block_marked(p.get("sink_code"))}</div>'
        )
    missing = "".join(
        f"<li>{_esc(m, max_chars=240)}</li>" for m in (p.get("missing") or [])
    )
    missing_html = (
        f'<div class="subh">Still unproven</div><ul>{missing}</ul>' if missing else ""
    )
    safe_path = redact_endpoint(str(p.get("path") or "")) if p.get("path") else "-"
    rv_search = _esc(_search_blob(label, cwe, p.get("method"), safe_path, p.get("parameter")))
    return f"""<div class="rv" id="r{n}" data-finding-item="card"
  data-verdict="NOT_VALIDATED" data-category="{_esc(cat_token)}" data-search="{rv_search}">
  <div class="rh"><span class="idx">R{n:02d}</span>
    <span class="cat">{_esc(label)}</span>
    <span class="cwe">{_esc(cwe)}</span>
    <span class="where"><span class="m">{_esc(p.get('method'))}</span>
      <b class="mono">{_esc(safe_path)}</b></span>
    <span class="st">{_esc(p.get('status') or 'NOT_VALIDATED')}</span></div>
  <div class="rb">
    <div class="chips">{"".join(f'<span class="chip">{c}</span>' for c in chips)}</div>
    <p class="why"><b>Why it is suspected:</b> {_esc(p.get('rationale'), max_chars=490)}</p>
    <p class="why"><b>Why it was not validated:</b> {_esc(p.get('reason'), max_chars=490)}</p>
    {code}
    {missing_html}
  </div>
</div>"""


def _review_section(pending: list[dict[str, Any]]) -> str:
    if not pending:
        return ""
    items = "".join(_review_item(p, i + 1) for i, p in enumerate(pending))
    return (
        '<div class="sec-h"><h2>Needs manual review</h2>'
        f'<span class="note">{len(pending)} hypotheses not validated automatically</span></div>'
        '<div class="review-intro">Static analysis flagged these input&rarr;sink paths, but no '
        "live test was run against them, so they are <b>neither confirmed nor ruled out</b>. "
        "Check each one by hand: read the sink, then try the parameter against the endpoint.</div>"
        f"{items}"
    )


def _hero(
    norm: list[dict[str, Any]],
    *,
    safe_target: str,
    safe_title: str,
    safe_generated: str,
    mode_label: str,
    n_review: int = 0,
) -> str:
    total = len(norm)
    confirmed = sum(1 for d in norm if d["outcome"] == "CONFIRMED")
    verified = sum(d["n_verified"] for d in norm)
    requests = sum(d["requests"] for d in norm)

    cat_counts: dict[str, tuple[str, str, int]] = {}
    for d in norm:
        key = d["cat_token"]
        if key in cat_counts:
            var, label, count = cat_counts[key]
            cat_counts[key] = (var, label, count + 1)
        else:
            cat_counts[key] = (d["css_var"], d["kind_label"], 1)

    seg: list[str] = []
    legend: list[str] = []
    if total > 0:
        for css_var, label, count in cat_counts.values():
            pct = (count / total) * 100.0
            seg.append(f'<span style="width:{pct:.1f}%;background:var({css_var})"></span>')
            legend.append(
                f'<span><i style="background:var({css_var})"></i>{count} {_esc(label)}</span>'
            )

    review_stat = (
        f'<div class="stat review"><div class="l">Needs manual review</div>'
        f'<div class="v">{n_review}</div></div>'
        if n_review
        else ""
    )
    review_note = (
        f" {n_review} more suspected paths were not validated and are listed for manual review."
        if n_review
        else ""
    )
    pills = [f'<span class="pill">{_esc(mode_label)}</span>']
    if safe_generated:
        pills.append(f'<span class="pill">{safe_generated}</span>')

    if confirmed == 0:
        hero_h1 = (
            f'<h1 class="big">0 of {total} endpoints<br>'
            'confirmed <span class="hl-clean">exploitable.</span></h1>'
        )
    else:
        hero_h1 = (
            f'<h1 class="big">{confirmed} of {total} endpoints<br>are '
            '<span class="hl">exploitable.</span></h1>'
        )

    return f"""<div class="hero"><div class="hero-in">
  <div class="hbar"><span class="logo">&#9678;</span>
    <span class="brand">WebSecurity SDK<small>OWASP A05 · Injection scan report</small></span>
    <div class="pills">{"".join(pills)}{REPORT_THEME_TOGGLE_HTML}</div></div>
  <div class="herogrid">
    <span class="badge-eyebrow eyebrow">Live verdict · OWASP A05 injection</span>
    {hero_h1}
    <p class="lede">{safe_title} on <code>{safe_target}</code>. Every confirmed finding is
      backed by a verified source-to-sink taint flow and live exploitation
      evidence.{_esc(review_note)}</p>
    <div class="breakdown">{"".join(seg)}</div>
    <div class="legend">{"".join(legend)}</div>
  </div>
</div></div>

<div class="wrap"><div class="stats">
  <div class="stat"><div class="l">Endpoints tested</div><div class="v">{total}</div></div>
  <div class="stat hot">
    <div class="l">Confirmed vulnerable</div><div class="v">{confirmed}</div>
  </div>
  <div class="stat"><div class="l">Verified proofs</div><div class="v">{verified}</div></div>
  <div class="stat"><div class="l">Requests sent</div><div class="v">{requests}</div></div>
  {review_stat}
</div>"""


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #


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
    """Render a self-contained, CSP-protected dark-hero dossier HTML report."""
    pending_items = list(pending or [])
    norm = [_norm(f) for f in findings]
    total = len(norm)
    confirmed = sum(1 for d in norm if d["outcome"] == "CONFIRMED")

    safe_target = html.escape(_safe_redact_url(target), quote=True)
    safe_title = _esc(title, max_chars=240)
    safe_generated = _esc(generated) if generated else ""
    mode_label = "LLM-assisted" if use_llm else "Deterministic"

    counts: dict[str, int] = {}
    for status in [d["outcome"] for d in norm] + ["NOT_VALIDATED" for _ in pending_items]:
        counts[status] = counts.get(status, 0) + 1
    breakdown = (
        ", ".join(f"{n} {s.replace('_', ' ').lower()}" for s, n in counts.items())
        or "none"
    )

    hero_html = _hero(
        norm,
        safe_target=safe_target,
        safe_title=safe_title,
        safe_generated=safe_generated,
        mode_label=mode_label,
        n_review=len(pending_items),
    )
    summary_html = _summary_table(norm, pending_items)
    details_html = "".join(_finding_detail(d, i + 1) for i, d in enumerate(norm))
    review_html = _review_section(pending_items)
    pending_footer = (
        f"<span>{len(pending_items)} for manual review</span>" if pending_items else ""
    )
    gen_footer = f"<span>{safe_generated}</span>" if safe_generated else ""
    suspected_total = total + len(pending_items)

    def _scan_toolbar() -> str:
        verdicts = sorted(
            {d["outcome"] for d in norm} | ({"NOT_VALIDATED"} if pending_items else set())
        )
        v_btns = [
            '<button type="button" class="fbtn active" data-filter-group="verdict" '
            'data-filter-value="ALL" aria-pressed="true">ALL</button>'
        ]
        for v in verdicts:
            label = v.replace("_", " ")
            v_btns.append(
                f'<button type="button" class="fbtn" data-filter-group="verdict" '
                f'data-filter-value="{_esc(v)}" aria-pressed="false">{_esc(label)}</button>'
            )
        cats: dict[str, str] = {}
        for d in norm:
            cats.setdefault(d["cat_token"], d["kind_label"])
        for p in pending_items:
            ct = _canonical_category(str(p.get("category") or ""))
            _, _, lbl, _ = _category_info(ct, fallback_label=str(p.get("category") or ""))
            cats.setdefault(ct, lbl)
        c_btns = [
            '<button type="button" class="fbtn active" data-filter-group="category" '
            'data-filter-value="ALL" aria-pressed="true">ALL</button>'
        ]
        for ct, lbl in cats.items():
            c_btns.append(
                f'<button type="button" class="fbtn" data-filter-group="category" '
                f'data-filter-value="{_esc(ct)}" aria-pressed="false">{_esc(lbl)}</button>'
            )
        return f"""<div class="toolbar" role="region" aria-label="Report filters">
  <div class="toolbar-row">
    <input type="search" class="search-input" data-report-search
      placeholder="Search endpoint, file, parameter, CWE, vulnerability..."
      aria-label="Search findings">
    <div class="view-tabs" role="group" aria-label="View mode">
      <button type="button" class="vbtn" data-view-mode="exec" aria-pressed="false">
        Executive</button>
      <button type="button" class="vbtn active" data-view-mode="dev" aria-pressed="true">
        Developer</button>
      <button type="button" class="vbtn" data-view-mode="full" aria-pressed="false">
        Full Audit</button>
    </div>
    <span class="count-pill" data-visible-count>{suspected_total} items</span>
  </div>
  <div class="toolbar-row">
    <div class="filter-group"><span class="filter-label">Verdict</span>{"".join(v_btns)}</div>
    <div class="filter-group"><span class="filter-label">Category</span>{"".join(c_btns)}</div>
  </div>
</div>"""

    doc = (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"{REPORT_CSP_META}"
        f"<title>{safe_title}</title><style>{_CSS}</style></head><body>"
        f"{hero_html}"
        f"{_scan_toolbar()}"
        '<div class="sec-h"><h2>Findings summary</h2>'
        f'<span class="note">{suspected_total} suspected: {_esc(breakdown)}.</span></div>'
        f"{summary_html}"
        f"{details_html}"
        f"{review_html}"
        f"<footer><span><b>WebSecurity SDK</b> &middot; OWASP A05 injection scan</span>"
        f"<span>{total} endpoints, {confirmed} confirmed</span>"
        f"{pending_footer}"
        f'<span>Target <b class="mono">{safe_target}</b></span>'
        f"{gen_footer}</footer>"
        f"</div>{render_interactive_script_tag()}</body></html>"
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
