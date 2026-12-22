"""Shared dark-hero dossier CSS, strict SHA-256 CSP, and zero-XSS interactive JS.

Both ``predeploy-report.html`` and ``scan-report.html`` use these primitives so
reports stay visually consistent, work 100% offline with progressive enhancement,
and preserve strict security invariants:

- ``default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'none'``
- ``script-src 'sha256-<digest>'`` computed directly from ``REPORT_INTERACTIVE_JS``
  (never ``'unsafe-inline'`` or ``'unsafe-eval'``).
- Zero DOM-XSS sinks: JS only toggles ``hidden``/classes/``details.open`` and
  copies existing DOM ``textContent`` via ``navigator.clipboard.writeText``.
"""

from __future__ import annotations

import base64
import hashlib

REPORT_INTERACTIVE_JS = """(function(){
  "use strict";
  var body = document.body;
  var state = { filters: {}, blockersOnly: false, query: "" };
  var items = Array.prototype.slice.call(document.querySelectorAll("[data-finding-item]"));
  var countEl = document.querySelector("[data-visible-count]");
  var searchEl = document.querySelector("[data-report-search]");
  var blockerBtn = document.querySelector("[data-blocker-toggle]");
  var viewBtns = Array.prototype.slice.call(document.querySelectorAll("[data-view-mode]"));
  var filterBtns = Array.prototype.slice.call(document.querySelectorAll("[data-filter-group]"));
  var copyBtns = Array.prototype.slice.call(document.querySelectorAll("[data-copy-for]"));
  var auditDetails = Array.prototype.slice.call(
    document.querySelectorAll("details[data-audit-details]")
  );

  function matches(el){
    var ds = el.dataset;
    for (var group in state.filters){
      var wanted = state.filters[group];
      if (!wanted || wanted === "ALL") continue;
      if (group === "layers"){
        var raw = (ds.layers || "").split(",");
        if (raw.indexOf(wanted) === -1) return false;
      } else {
        if ((ds[group] || "").toUpperCase() !== wanted.toUpperCase()) return false;
      }
    }
    if (state.blockersOnly && ds.blocker !== "true") return false;
    if (state.query){
      var hay = (ds.search || el.textContent || "").toLowerCase();
      if (hay.indexOf(state.query) === -1) return false;
    }
    return true;
  }

  function applyFilters(){
    var visibleCards = 0;
    var hasCards = false;
    for (var i = 0; i < items.length; i++){
      var el = items[i];
      var show = matches(el);
      el.hidden = !show;
      if (el.dataset.findingItem === "card"){
        hasCards = true;
        if (show) visibleCards++;
      } else if (!hasCards && show && el.dataset.findingItem === "row"){
        visibleCards++;
      }
    }
    if (countEl){
      countEl.textContent = String(visibleCards) + (visibleCards === 1 ? " item" : " items");
    }
  }

  filterBtns.forEach(function(btn){
    btn.addEventListener("click", function(){
      var group = btn.dataset.filterGroup;
      var value = btn.dataset.filterValue || "ALL";
      state.filters[group] = value;
      filterBtns.forEach(function(other){
        if (other.dataset.filterGroup === group){
          other.classList.toggle("active", other === btn);
          other.setAttribute("aria-pressed", other === btn ? "true" : "false");
        }
      });
      applyFilters();
    });
  });

  if (blockerBtn){
    blockerBtn.addEventListener("click", function(){
      state.blockersOnly = !state.blockersOnly;
      blockerBtn.classList.toggle("active", state.blockersOnly);
      blockerBtn.setAttribute("aria-pressed", state.blockersOnly ? "true" : "false");
      applyFilters();
    });
  }

  if (searchEl){
    searchEl.addEventListener("input", function(){
      state.query = (searchEl.value || "").trim().toLowerCase();
      applyFilters();
    });
  }

  function setViewMode(mode){
    body.classList.remove("view-exec", "view-dev", "view-full");
    body.classList.add("view-" + mode);
    viewBtns.forEach(function(btn){
      var active = btn.dataset.viewMode === mode;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-pressed", active ? "true" : "false");
    });
    auditDetails.forEach(function(d){
      d.open = mode === "full";
    });
  }

  viewBtns.forEach(function(btn){
    btn.addEventListener("click", function(){
      setViewMode(btn.dataset.viewMode || "dev");
    });
  });

  copyBtns.forEach(function(btn){
    btn.addEventListener("click", function(){
      var targetId = btn.dataset.copyFor || "";
      var safeId = targetId.replace(/[^a-zA-Z0-9_-]/g, "");
      var src = safeId ? document.querySelector("[data-copy-id='" + safeId + "']") : null;
      if (!src || !navigator.clipboard || !navigator.clipboard.writeText) return;
      var text = (src.textContent || "").trim();
      var label = btn.dataset.label || "Copy";
      navigator.clipboard.writeText(text).then(function(){
        btn.textContent = "Copied";
        btn.classList.add("ok");
        window.setTimeout(function(){
          btn.textContent = label;
          btn.classList.remove("ok");
        }, 1500);
      }).catch(function(){
        btn.textContent = "Copy failed";
        window.setTimeout(function(){ btn.textContent = label; }, 1500);
      });
    });
  });

  setViewMode("dev");
  applyFilters();
})();"""

REPORT_BASE_CSS = """
:root{
  --bg:#eef1f5; --card:#fff; --ink:#15181f; --mut:#5b6472; --faint:#8b94a3;
  --line:#e4e8ee; --line2:#eef1f5; --code:#f4f6f9; --codeink:#2a2f3a;
  --sqli:#e5484d; --sqli-d:#c13b40; --xss:#dd6b20; --xss-d:#c05621;
  --code-cat:#7c3aed; --ssti:#0891b2; --crlf:#2563eb; --nosql:#db2777;
  --other:#475569; --good:#1f9d57; --good-bg:#e7f6ee; --warn:#9a6b00;
  --warn-bg:#fcf3dc; --err:#dc2626; --err-bg:#fee2e2; --accent:#3257d1;
  --hero:#121521; --hero2:#0d0f18; --heroink:#e9ecf3;
  --sev-critical:#dc2626; --sev-high:#ea580c; --sev-medium:#ca8a04;
  --sev-low:#2563eb; --sev-info:#64748b;
}
*{box-sizing:border-box}
html{-webkit-print-color-adjust:exact;print-color-adjust:exact}
body{margin:0;background:var(--bg);color:var(--ink);
  font-family:-apple-system,"Segoe UI",Roboto,Helvetica,Arial,system-ui,sans-serif;
  line-height:1.55;font-size:14px}
.mono{font-family:ui-monospace,"SF Mono",SFMono-Regular,Menlo,Consolas,monospace}
.wrap{max-width:960px;margin:0 auto;padding:0 20px 64px}
.eyebrow{font:700 11px/1 ui-monospace,monospace;letter-spacing:.16em;
  text-transform:uppercase}
a{color:inherit}
[hidden]{display:none!important}

/* hero ------------------------------------------------------------------- */
.hero{background:linear-gradient(160deg,var(--hero),var(--hero2));
  color:var(--heroink);width:100%}
.hero-in{max-width:960px;margin:0 auto;padding:30px 20px 48px}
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
.herogrid{max-width:700px}
.badge-eyebrow{display:inline-block;border:1px solid #39304a;background:#1c1830;
  color:#f0a1a4;border-radius:999px;padding:5px 12px;margin-bottom:16px}
h1.big{font-size:44px;line-height:1.05;letter-spacing:-.025em;margin:0 0 16px;
  font-weight:800}
h1.big .hl{color:var(--sqli)}
h1.big .hl-clean{color:#4ade80}
.lede{color:#aeb6c7;font-size:14px;max-width:58ch;margin:0 0 20px}
.lede code{background:#1e2335;color:#d7def0;padding:1px 6px;border-radius:5px;
  font-size:12.5px}
.breakdown{display:flex;height:9px;border-radius:999px;overflow:hidden;
  margin:4px 0 12px;background:#20263a}
.breakdown span{display:block}
.legend{display:flex;flex-wrap:wrap;gap:8px 18px;font-size:12px;color:#aeb6c7}
.legend i{display:inline-block;width:9px;height:9px;border-radius:3px;
  margin-right:6px;vertical-align:middle}

/* stat row --------------------------------------------------------------- */
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));
  gap:12px;margin:-28px 0 26px;position:relative}
.stat{background:var(--card);border:1px solid var(--line);border-radius:12px;
  padding:15px 16px;box-shadow:0 6px 24px -14px rgba(16,20,40,.5)}
.stat.hot{background:var(--sqli);border-color:var(--sqli-d);color:#fff}
.stat.ok{background:var(--good);border-color:#157a43;color:#fff}
.stat .l{font:700 10px/1 ui-monospace,monospace;letter-spacing:.07em;
  text-transform:uppercase;color:var(--mut)}
.stat.hot .l{color:#ffe1e2}
.stat.ok .l{color:#d1fae5}
.stat .v{font-size:26px;font-weight:800;margin-top:7px;letter-spacing:-.02em}
.stat.review{background:var(--warn-bg);border-color:#efdca8}
.stat.review .l{color:var(--warn)}

/* interactive toolbar ---------------------------------------------------- */
.toolbar{background:var(--card);border:1px solid var(--line);border-radius:12px;
  padding:12px 14px;margin:18px 0 14px;display:flex;flex-direction:column;
  gap:10px;box-shadow:0 4px 14px -12px rgba(16,20,40,.35)}
.toolbar-row{display:flex;flex-wrap:wrap;align-items:center;gap:8px}
.search-input{flex:1;min-width:210px;border:1px solid var(--line);
  border-radius:8px;padding:7px 11px;font-size:13px;background:#fbfcfe;
  color:var(--ink)}
.search-input:focus{outline:2px solid var(--accent);outline-offset:1px}
.filter-group{display:flex;flex-wrap:wrap;align-items:center;gap:5px}
.filter-label{font:700 9.5px/1 ui-monospace,monospace;letter-spacing:.08em;
  text-transform:uppercase;color:var(--faint);margin-right:3px}
.fbtn,.vbtn{border:1px solid var(--line);background:#fff;color:var(--mut);
  border-radius:999px;padding:4px 10px;font-size:11.5px;font-weight:600;
  cursor:pointer;transition:background .12s,color .12s,border-color .12s}
.fbtn:hover,.vbtn:hover{border-color:#b9c2d2;color:var(--ink)}
.fbtn.active{background:var(--hero);border-color:var(--hero);color:#fff}
.fbtn.blocker-btn.active{background:var(--err);border-color:var(--err);color:#fff}
.view-tabs{display:inline-flex;background:#eef1f5;padding:3px;
  border-radius:999px;gap:2px}
.vbtn{border:0;background:transparent;padding:4px 11px}
.vbtn.active{background:#fff;color:var(--ink);
  box-shadow:0 1px 3px rgba(16,20,40,.14)}
.count-pill{margin-left:auto;font:700 11px/1 ui-monospace,monospace;
  color:var(--mut);background:#f4f6f9;border:1px solid var(--line);
  padding:5px 10px;border-radius:999px}

/* copy button & audit fold ----------------------------------------------- */
.copy-btn{border:1px solid var(--line);background:#fff;color:var(--mut);
  border-radius:6px;padding:3px 9px;font:600 10.5px/1.3 ui-monospace,monospace;
  cursor:pointer;white-space:nowrap;flex:none}
.copy-btn:hover{border-color:#94a3b8;color:var(--ink)}
.copy-btn.ok{background:var(--good-bg);border-color:#86efac;color:var(--good)}
.copy-btn.dark{background:#1b2131;border-color:#323b52;color:#cbd5e1}
.copy-btn.dark:hover{border-color:#64748b;color:#fff}
.copy-btn.dark.ok{background:#14532d;border-color:#22c55e;color:#bbf7d0}
details.audit-fold{margin-top:14px;border:1px solid var(--line);
  border-radius:10px;background:#fbfcfe;overflow:hidden}
details.audit-fold summary{padding:9px 13px;cursor:pointer;
  font:700 10.5px/1.3 ui-monospace,monospace;letter-spacing:.06em;
  text-transform:uppercase;color:var(--mut);user-select:none}
details.audit-fold summary:hover{color:var(--ink)}
details.audit-fold .audit-body{padding:0 13px 13px;border-top:1px solid var(--line2)}

/* view mode rules -------------------------------------------------------- */
body.view-exec .finding,body.view-exec .rv,body.view-exec .finding-details{display:none}
body.view-exec .audit-meta{display:none}
body.view-dev .audit-meta{display:none}
body.view-full .audit-meta{display:inline}

/* section ---------------------------------------------------------------- */
.sec-h{display:flex;align-items:baseline;gap:14px;margin:28px 0 12px}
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
.tag.sev-critical{background:var(--sev-critical);color:#fff}
.tag.sev-high{background:var(--sev-high);color:#fff}
.tag.sev-medium{background:#fef3c7;color:#92400e}
.tag.sev-low{background:#dbeafe;color:#1e40af}
.tag.sev-info{background:#e2e8f0;color:#475569}

/* finding cards ---------------------------------------------------------- */
.finding{background:var(--card);border:1px solid var(--line);border-radius:14px;
  overflow:hidden;margin:18px 0;box-shadow:0 4px 18px -12px rgba(16,20,40,.4)}
.fhead{display:flex;flex-wrap:wrap;align-items:center;gap:10px 14px;
  padding:16px 20px;color:#fff;background:linear-gradient(90deg,#1a1d29,#201218)}
.fhead .idx{width:34px;height:34px;border-radius:9px;display:flex;
  align-items:center;justify-content:center;font-weight:800;font-size:14px;
  flex:none;color:#fff;background:var(--sqli)}
.fhead h3{font-size:18px;margin:0;font-weight:800;letter-spacing:-.01em}
.fhead .cwe{border:1px solid #3a4152;border-radius:6px;padding:2px 7px;
  font:700 10px/1.4 ui-monospace,monospace;color:#c3cad8}
.fhead .where{margin-left:auto;font-size:12.5px;color:#aeb6c7;
  word-break:break-all}
.fhead .where b{color:#fff}
.fbody{padding:18px 20px 22px}
.chips{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:14px}
.chip{border:1px solid var(--line);border-radius:999px;padding:4px 10px;
  font-size:11.5px;color:var(--mut)}
.chip b{color:var(--ink)}

footer{margin-top:40px;color:var(--mut);font-size:12px;
  border-top:1px solid var(--line);padding-top:16px;display:flex;
  flex-wrap:wrap;gap:6px 18px}
footer b{color:var(--ink)}

@media print{
  body{background:#fff}
  .toolbar,.copy-btn{display:none!important}
  .wrap{max-width:100%;padding:0 10px 10px}
  .hero{margin:0 -10px}.hero-in{max-width:100%}
  .stats{margin-top:-24px}
  .stat,.codebox,.proof,.flow .node,.callout{break-inside:avoid}
  .finding{break-before:page;box-shadow:none}
  .fhead{break-inside:avoid;break-after:avoid}
  h1.big{font-size:36px}
  body.view-exec .finding-details{display:block!important}
  details.audit-fold{border-color:#d1d5db}
}
"""


def compute_script_sha256(script: str) -> str:
    """Return the CSP source token ``sha256-<base64>`` for ``script``."""
    digest = hashlib.sha256(script.encode("utf-8")).digest()
    return "sha256-" + base64.b64encode(digest).decode("ascii")


def build_report_csp_meta(script: str | None = None) -> str:
    """Build a strict CSP ``<meta>`` tag with optional SHA-256 ``script-src``."""
    policy = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'none'"
    if script:
        policy += f"; script-src '{compute_script_sha256(script)}'"
    return f'<meta http-equiv="Content-Security-Policy" content="{policy}">'


REPORT_CSP_META = build_report_csp_meta(REPORT_INTERACTIVE_JS)


def render_interactive_script_tag() -> str:
    """Return the single inline ``<script>`` tag matched by ``REPORT_CSP_META``."""
    return f"<script>{REPORT_INTERACTIVE_JS}</script>"


__all__ = [
    "REPORT_BASE_CSS",
    "REPORT_CSP_META",
    "REPORT_INTERACTIVE_JS",
    "build_report_csp_meta",
    "compute_script_sha256",
    "render_interactive_script_tag",
]
