"""Shared Landing-aligned dark/light dossier CSS, SHA-256 CSP, and zero-XSS interactive JS.

Both ``predeploy-report.html`` and ``scan-report.html`` use these primitives so
reports match the matte obsidian / warm-paper aesthetic of the Landing Page while
keeping relaxed, scannable semantic colors for severities, verdicts, and categories:

- ``default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'none'``
- ``script-src 'sha256-<digest>'`` computed directly from ``REPORT_INTERACTIVE_JS``
  (never ``'unsafe-inline'`` or ``'unsafe-eval'``).
- Zero DOM-XSS sinks: JS only toggles ``hidden``/classes/``details.open``,
  switches ``data-theme``, and copies DOM ``textContent`` via clipboard API.
"""

from __future__ import annotations

import base64
import hashlib
import html
import math
from collections.abc import Sequence

REPORT_THEME_TOGGLE_HTML = (
    '<button type="button" class="theme-toggle" data-theme-toggle '
    'aria-label="Toggle color theme" aria-pressed="false">'
    '<svg class="icon-sun" viewBox="0 0 24 24" aria-hidden="true">'
    '<circle cx="12" cy="12" r="4"></circle>'
    '<path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41'
    'M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41"></path></svg>'
    '<svg class="icon-moon" viewBox="0 0 24 24" aria-hidden="true" hidden>'
    '<path d="M21 12.79A9 9 0 1 1 11.21 3a7 7 0 0 0 9.79 9.79z"></path></svg>'
    "</button>"
)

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
  var themeBtn = document.querySelector("[data-theme-toggle]");
  var sunIcon = themeBtn ? themeBtn.querySelector(".icon-sun") : null;
  var moonIcon = themeBtn ? themeBtn.querySelector(".icon-moon") : null;

  function readSavedTheme(){
    try {
      var saved = window.localStorage.getItem("websec-report-theme");
      if (saved === "light" || saved === "dark") return saved;
    } catch (_e) {}
    return "dark";
  }

  function applyTheme(theme){
    var mode = theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", mode);
    if (sunIcon && moonIcon){
      sunIcon.hidden = mode !== "dark";
      moonIcon.hidden = mode !== "light";
    }
    if (themeBtn){
      themeBtn.setAttribute(
        "aria-label",
        mode === "dark" ? "Switch to light mode" : "Switch to dark mode"
      );
      themeBtn.setAttribute("aria-pressed", mode === "light" ? "true" : "false");
    }
    try {
      window.localStorage.setItem("websec-report-theme", mode);
    } catch (_e) {}
  }

  if (themeBtn){
    themeBtn.addEventListener("click", function(){
      var cur = document.documentElement.getAttribute("data-theme") || "dark";
      applyTheme(cur === "dark" ? "light" : "dark");
    });
  }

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

  applyTheme(readSavedTheme());
  setViewMode("dev");
  applyFilters();
})();"""

REPORT_BASE_CSS = """
:root{
  color-scheme:dark;
  --bg:#090908; --bg-elev:#0f0f0e; --card:#121210; --card-2:#181815;
  --ink:#f1eee7; --mut:#9a968e; --faint:#6c6963;
  --line:#22221f; --line2:#1a1a18; --border-hi:#34332f;
  --pill-bg:#f1eee7; --pill-ink:#0d0d0c;
  --code:#191916; --codeink:#e8e5dd;
  --hero:#0c0c0b; --hero2:#090908; --heroink:#f1eee7; --heromut:#9a968e;
  --heroline:#262622; --herocode:#181815;
  --sqli:#e5484d; --sqli-d:#c13b40; --xss:#e07a32; --xss-d:#c05621;
  --code-cat:#8b5cf6; --ssti:#06b6d4; --crlf:#3b82f6; --nosql:#ec4899;
  --other:#64748b; --good:#22c55e; --good-bg:rgba(34,197,94,.14);
  --warn:#f59e0b; --warn-bg:rgba(245,158,11,.13); --warn-border:rgba(245,158,11,.35);
  --err:#ef4444; --err-bg:rgba(239,68,68,.14); --err-border:rgba(239,68,68,.38);
  --accent:#93c5fd;
  --sev-critical:#ef4444; --sev-high:#f97316; --sev-medium:#eab308;
  --sev-low:#3b82f6; --sev-info:#64748b;
  --rem-bg:rgba(34,197,94,.08); --rem-border:rgba(34,197,94,.32); --rem-ink:#dcfce7;
  --rem-head:#4ade80;
  --callout-ink:#dedad0;
  --stop-bg:rgba(249,115,22,.11); --stop-border:rgba(249,115,22,.35); --stop-ink:#fdba74;
  --sink-bg:rgba(229,72,77,.09); --sink-border:rgba(229,72,77,.35);
}
html[data-theme="light"]{
  color-scheme:light;
  --bg:#f6f4ef; --bg-elev:#efece5; --card:#ffffff; --card-2:#f4f1ea;
  --ink:#121210; --mut:#5c5952; --faint:#848078;
  --line:#dedad0; --line2:#ebe7de; --border-hi:#c8c3b8;
  --pill-bg:#121210; --pill-ink:#f6f4ef;
  --code:#efece5; --codeink:#171714;
  --hero:#121210; --hero2:#0a0a09; --heroink:#f6f4ef; --heromut:#b6b1a7;
  --heroline:#2f2e2a; --herocode:#1f1f1c;
  --good:#15803d; --good-bg:rgba(21,128,61,.11);
  --warn:#92400e; --warn-bg:rgba(217,119,6,.11); --warn-border:rgba(217,119,6,.32);
  --err:#b91c1c; --err-bg:rgba(185,28,28,.09); --err-border:rgba(185,28,28,.3);
  --accent:#2563eb;
  --rem-bg:#ecfdf5; --rem-border:#a7f3d0; --rem-ink:#064e3b; --rem-head:#065f46;
  --callout-ink:#2f2b27;
  --stop-bg:#fff7ed; --stop-border:#fdba74; --stop-ink:#9a3412;
  --sink-bg:#fef2f2; --sink-border:#fecaca;
}
*{box-sizing:border-box}
html{-webkit-print-color-adjust:exact;print-color-adjust:exact}
body{margin:0;background:var(--bg);color:var(--ink);
  font-family:"Inter","Geist",-apple-system,BlinkMacSystemFont,
    "Segoe UI",Roboto,Helvetica,Arial,sans-serif;
  line-height:1.56;font-size:14px;transition:background-color .18s ease,color .18s ease}
.mono{font-family:"JetBrains Mono",ui-monospace,"SF Mono",SFMono-Regular,Menlo,Consolas,monospace}
.wrap{max-width:1040px;margin:0 auto;padding:0 18px 64px}
.eyebrow{font:600 11px/1 "JetBrains Mono",ui-monospace,monospace;letter-spacing:.12em;
  text-transform:uppercase}
a{color:inherit}
[hidden]{display:none!important}

/* hero ------------------------------------------------------------------- */
.hero{background:linear-gradient(160deg,var(--hero),var(--hero2));
  color:var(--heroink);width:100%;border-bottom:1px solid var(--heroline)}
.hero-in{max-width:1040px;margin:0 auto;padding:28px 18px 48px}
.hbar{display:flex;align-items:center;gap:12px;font-size:12px;
  color:var(--heromut);margin-bottom:26px}
.hbar .logo{display:inline-flex;align-items:center;justify-content:center;
  width:30px;height:30px;border-radius:8px;background:var(--heroink);
  color:var(--hero);font-weight:800;flex:none}
.hbar .brand{color:var(--heroink);font-weight:600;letter-spacing:-.01em}
.hbar .brand small{display:block;color:var(--heromut);font-weight:500;font-size:10.5px}
.hbar .pills{margin-left:auto;display:flex;flex-wrap:wrap;align-items:center;gap:8px;
  justify-content:flex-end}
.hbar .pill{border:1px solid var(--heroline);border-radius:999px;padding:5px 11px;
  color:var(--heromut);font-size:11px;font-family:"JetBrains Mono",ui-monospace,monospace}
.theme-toggle{width:32px;height:32px;padding:0;display:inline-flex;align-items:center;
  justify-content:center;border:1px solid var(--heroline);background:transparent;
  color:var(--heroink);border-radius:999px;cursor:pointer;flex:none}
.theme-toggle svg{width:15px;height:15px;fill:none;stroke:currentColor;
  stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}
.theme-toggle:hover{border-color:var(--heromut)}
.herogrid{max-width:740px}
.badge-eyebrow{display:inline-block;border:1px solid var(--heroline);background:var(--herocode);
  color:var(--heromut);border-radius:999px;padding:5px 12px;margin-bottom:16px}
h1.big{font-size:clamp(34px,4.5vw,48px);line-height:1.05;letter-spacing:-.035em;margin:0 0 16px;
  font-weight:500}
h1.big .hl{color:var(--sqli)}
h1.big .hl-clean{color:#4ade80}
.lede{color:var(--heromut);font-size:14.5px;max-width:58ch;margin:0 0 20px}
.lede code{background:var(--herocode);color:var(--heroink);padding:1px 6px;border-radius:5px;
  font-size:12.5px}
.breakdown{display:flex;height:8px;border-radius:999px;overflow:hidden;
  margin:4px 0 12px;background:var(--herocode)}
.breakdown span{display:block}
.dist-wrap{display:flex;flex-wrap:wrap;align-items:center;gap:20px;margin-top:8px}
.dist-chart{width:118px;height:118px;flex:none;display:block}
.dist-total{fill:var(--heroink);font:600 22px/1 "Inter",-apple-system,sans-serif}
.dist-sub{fill:var(--heromut);font:500 9px/1 "JetBrains Mono",ui-monospace,monospace;
  text-transform:uppercase;letter-spacing:.08em}
.dist-legend{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));
  gap:8px 18px;font-size:12.5px;color:var(--heromut);flex:1;min-width:190px}
.dist-legend span{display:flex;align-items:center;gap:7px;white-space:nowrap}
.dist-legend i{display:inline-block;width:9px;height:9px;border-radius:3px;flex:none}
.dist-legend b{color:var(--heroink);font-weight:600}
.dist-legend .pct{margin-left:auto;color:var(--heromut);font-size:11px;
  font-family:"JetBrains Mono",ui-monospace,monospace}
.legend{display:flex;flex-wrap:wrap;gap:8px 18px;font-size:12px;color:var(--heromut)}
.legend i{display:inline-block;width:9px;height:9px;border-radius:3px;
  margin-right:6px;vertical-align:middle}

/* stat row --------------------------------------------------------------- */
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));
  gap:12px;margin:-26px 0 26px;position:relative}
.stat{background:var(--card);border:1px solid var(--line);border-radius:12px;
  padding:15px 16px}
.stat.hot{background:var(--sqli);border-color:var(--sqli-d);color:#fff}
.stat.ok{background:var(--good);border-color:#157a43;color:#fff}
.stat .l{font:600 10px/1 "JetBrains Mono",ui-monospace,monospace;letter-spacing:.07em;
  text-transform:uppercase;color:var(--mut)}
.stat.hot .l{color:#ffe4e6}
.stat.ok .l{color:#dcfce7}
.stat .v{font-size:26px;font-weight:600;margin-top:8px;letter-spacing:-.025em}
.stat.review{background:var(--warn-bg);border-color:var(--warn-border)}
.stat.review .l{color:var(--warn)}

/* interactive toolbar ---------------------------------------------------- */
.toolbar{background:var(--card);border:1px solid var(--line);border-radius:12px;
  padding:12px 14px;margin:18px 0 14px;display:flex;flex-direction:column;gap:10px}
.toolbar-row{display:flex;flex-wrap:wrap;align-items:center;gap:8px}
.search-input{flex:1;min-width:210px;border:1px solid var(--border-hi);
  border-radius:999px;padding:7px 14px;font-size:13px;background:var(--bg-elev);
  color:var(--ink)}
.search-input::placeholder{color:var(--faint)}
.search-input:focus{outline:1.5px solid var(--ink);outline-offset:1px}
.filter-group{display:flex;flex-wrap:wrap;align-items:center;gap:5px}
.filter-label{font:600 9.5px/1 "JetBrains Mono",ui-monospace,monospace;letter-spacing:.08em;
  text-transform:uppercase;color:var(--faint);margin-right:3px}
.fbtn,.vbtn{border:1px solid var(--line);background:transparent;color:var(--mut);
  border-radius:999px;padding:5px 11px;font-size:11.5px;font-weight:500;
  cursor:pointer;transition:background .12s,color .12s,border-color .12s}
.fbtn:hover,.vbtn:hover{border-color:var(--border-hi);color:var(--ink)}
.fbtn.active{background:var(--pill-bg);border-color:var(--pill-bg);color:var(--pill-ink)}
.fbtn.blocker-btn.active{background:var(--err);border-color:var(--err);color:#fff}
.view-tabs{display:inline-flex;background:var(--bg-elev);border:1px solid var(--line);
  padding:3px;border-radius:999px;gap:2px}
.vbtn{border:0;background:transparent;padding:4px 11px}
.vbtn.active{background:var(--pill-bg);color:var(--pill-ink)}
.count-pill{margin-left:auto;font:600 11px/1 "JetBrains Mono",ui-monospace,monospace;
  color:var(--mut);background:var(--bg-elev);border:1px solid var(--line);
  padding:5px 10px;border-radius:999px}

/* copy button & audit fold ----------------------------------------------- */
.copy-btn{border:1px solid var(--border-hi);background:transparent;color:var(--ink);
  border-radius:999px;padding:3px 10px;font:500 10.5px/1.3 "JetBrains Mono",ui-monospace,monospace;
  cursor:pointer;white-space:nowrap;flex:none}
.copy-btn:hover{background:var(--card-2);border-color:var(--mut)}
.copy-btn.ok{background:var(--good-bg);border-color:var(--good);color:var(--good)}
.copy-btn.dark{background:#181815;border-color:#34332f;color:#f1eee7}
.copy-btn.dark:hover{border-color:#9a968e;color:#fff}
.copy-btn.dark.ok{background:rgba(34,197,94,.2);border-color:#22c55e;color:#bbf7d0}
details.audit-fold{margin-top:14px;border:1px solid var(--line);
  border-radius:10px;background:var(--bg-elev);overflow:hidden}
details.audit-fold summary{padding:9px 13px;cursor:pointer;
  font:600 10.5px/1.3 "JetBrains Mono",ui-monospace,monospace;letter-spacing:.06em;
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
.sec-h h2{font-size:20px;font-weight:500;letter-spacing:-.02em;margin:0}
.sec-h .note{color:var(--mut);font-size:12.5px;margin-left:auto}

/* summary table ---------------------------------------------------------- */
table.sum{width:100%;border-collapse:separate;border-spacing:0;
  background:var(--card);border:1px solid var(--line);border-radius:12px;
  overflow:hidden;font-size:12.5px}
table.sum th{font:600 9.5px/1.3 "JetBrains Mono",ui-monospace,monospace;letter-spacing:.07em;
  text-transform:uppercase;color:var(--faint);text-align:left;padding:10px 12px;
  border-bottom:1px solid var(--line);background:var(--bg-elev)}
table.sum td{padding:11px 12px;border-bottom:1px solid var(--line2);
  vertical-align:middle;color:var(--ink)}
table.sum tr:last-child td{border-bottom:0}
table.sum tr{break-inside:avoid}
table.sum td.n{font:600 11px/1 "JetBrains Mono",ui-monospace,monospace;color:var(--faint)}
table.sum td.cat b{display:block;font-weight:500}
table.sum td.cat .sub{color:var(--faint);font:600 10px/1.4 "JetBrains Mono",ui-monospace,monospace}
table.sum .m{font:600 9.5px/1 "JetBrains Mono",ui-monospace,monospace;background:var(--code);
  color:var(--mut);padding:3px 6px;border-radius:5px;margin-right:6px}
table.sum a{color:var(--ink);text-decoration:none;font-weight:500;
  border-bottom:1px solid var(--border-hi);white-space:nowrap}
table.sum a:hover{border-color:var(--ink)}
.tag{display:inline-block;border-radius:999px;padding:3px 10px;
  font:700 10px/1.3 "JetBrains Mono",ui-monospace,monospace;letter-spacing:.03em;
  white-space:nowrap}
.tag.confirmed{background:var(--good);color:#fff}
.tag.notconfirmed{background:var(--code);color:var(--mut)}
.tag.inconclusive{background:var(--warn-bg);color:var(--warn);border:1px solid var(--warn-border)}
.tag.error{background:var(--err);color:#fff}
.tag.notvalidated{background:transparent;border:1px dashed var(--border-hi);
  color:var(--faint)}
.tag.sev-critical{background:var(--sev-critical);color:#fff}
.tag.sev-high{background:var(--sev-high);color:#fff}
.tag.sev-medium{background:rgba(234,179,8,.18);color:#eab308;border:1px solid rgba(234,179,8,.4)}
.tag.sev-low{background:rgba(59,130,246,.16);color:#60a5fa;border:1px solid rgba(59,130,246,.38)}
.tag.sev-info{background:var(--code);color:var(--mut)}
html[data-theme="light"] .tag.sev-medium{background:#fef3c7;color:#92400e;border-color:#fcd34d}
html[data-theme="light"] .tag.sev-low{background:#dbeafe;color:#1e40af;border-color:#93c5fd}

/* finding cards ---------------------------------------------------------- */
.finding{background:var(--card);border:1px solid var(--line);border-radius:14px;
  overflow:hidden;margin:18px 0}
.fhead{display:flex;flex-wrap:wrap;align-items:center;gap:10px 14px;
  padding:15px 20px;color:#f1eee7;background:#161614;border-bottom:1px solid var(--line)}
.fhead .idx{width:34px;height:34px;border-radius:9px;display:flex;
  align-items:center;justify-content:center;font-weight:700;font-size:13.5px;
  flex:none;color:#fff;background:var(--sqli)}
.fhead h3{font-size:17.5px;margin:0;font-weight:500;letter-spacing:-.015em}
.fhead .cwe{border:1px solid #34332f;border-radius:6px;padding:2px 7px;
  font:600 10px/1.4 "JetBrains Mono",ui-monospace,monospace;color:#b6b1a7}
.fhead .where{margin-left:auto;font-size:12.5px;color:#9a968e;
  word-break:break-all}
.fhead .where b{color:#f1eee7;font-weight:500}
.fbody{padding:18px 20px 22px}
.chips{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:14px}
.chip{border:1px solid var(--line);background:var(--bg-elev);border-radius:999px;
  padding:4px 10px;font-size:11.5px;color:var(--mut)}
.chip b{color:var(--ink);font-weight:500}

footer{margin-top:40px;color:var(--mut);font-size:12px;
  border-top:1px solid var(--line);padding-top:16px;display:flex;
  flex-wrap:wrap;gap:6px 18px}
footer b{color:var(--ink);font-weight:500}

@media print{
  :root,html[data-theme="light"]{
    color-scheme:light;
    --bg:#ffffff; --bg-elev:#f5f4f0; --card:#ffffff; --card-2:#f5f4f0;
    --ink:#111110; --mut:#52504a; --faint:#7a766e;
    --line:#d6d3cb; --line2:#e6e3dc; --border-hi:#b8b4aa;
    --code:#f3f2ee; --codeink:#1a1a18;
    --rem-bg:#ecfdf5; --rem-border:#a7f3d0; --rem-ink:#064e3b; --rem-head:#065f46;
    --callout-ink:#2f2b27;
    --stop-bg:#fff7ed; --stop-border:#fdba74; --stop-ink:#9a3412;
  }
  body{background:#fff;color:#111}
  .toolbar,.copy-btn,.theme-toggle{display:none!important}
  .wrap{max-width:100%;padding:0 10px 10px}
  .hero{margin:0 -10px}.hero-in{max-width:100%}
  .stats{margin-top:-24px}
  .stat,.codebox,.proof,.flow .node,.callout{break-inside:avoid}
  .finding{break-before:page;box-shadow:none}
  .fhead{break-inside:avoid;break-after:avoid}
  h1.big{font-size:36px}
  body.view-exec .finding,body.view-exec .rv,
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


def render_distribution_pie_svg(
    segments: Sequence[tuple[str, int, str]],
    *,
    total_label: str = "total",
) -> str:
    """Render a zero-JS inline SVG donut pie chart + legend.

    ``segments`` is a sequence of ``(label, count, css_var_name)`` tuples,
    e.g. ``[("CRITICAL", 2, "--sev-critical"), ("MEDIUM", 1, "--sev-medium")]``.
    Works offline and in headless PDF exports with JavaScript disabled.
    """
    active = [(label, int(count), css_var) for label, count, css_var in segments if count > 0]
    total = sum(count for _, count, _ in active)
    radius = 40.0
    circumference = 2.0 * math.pi * radius

    if total == 0:
        rings = (
            f'<circle cx="54" cy="54" r="{radius:.1f}" fill="none" '
            'stroke="var(--heroline)" stroke-width="14"></circle>'
        )
        legend_html = (
            '<span><i style="background:var(--good)"></i><b>0</b> '
            f"{html.escape(total_label, quote=True)}</span>"
        )
    else:
        ring_parts = [
            f'<circle cx="54" cy="54" r="{radius:.1f}" fill="none" '
            'stroke="var(--herocode)" stroke-width="14"></circle>'
        ]
        legend_parts: list[str] = []
        offset = 0.0
        for label, count, css_var in active:
            frac = count / total
            dash = frac * circumference
            esc_label = html.escape(label, quote=True)
            pct = frac * 100.0
            ring_parts.append(
                f'<circle cx="54" cy="54" r="{radius:.1f}" fill="none" '
                f'stroke="var({css_var})" stroke-width="14" '
                f'stroke-dasharray="{dash:.2f} {circumference:.2f}" '
                f'stroke-dashoffset="{-offset:.2f}" '
                'transform="rotate(-90 54 54)">'
                f"<title>{esc_label}: {count} ({pct:.1f}%)</title></circle>"
            )
            legend_parts.append(
                f'<span><i style="background:var({css_var})"></i>'
                f"<b>{count} {esc_label}</b>"
                f'<span class="pct">{pct:.0f}%</span></span>'
            )
            offset += dash
        rings = "".join(ring_parts)
        legend_html = "".join(legend_parts)

    esc_total_label = html.escape(total_label, quote=True)
    return (
        '<div class="dist-wrap">'
        '<svg class="dist-chart" viewBox="0 0 108 108" role="img" '
        f'aria-label="Distribution chart ({total} {esc_total_label})">'
        f"{rings}"
        f'<text class="dist-total" x="54" y="53" text-anchor="middle">{total}</text>'
        f'<text class="dist-sub" x="54" y="67" text-anchor="middle">{esc_total_label}</text>'
        "</svg>"
        f'<div class="dist-legend">{legend_html}</div>'
        "</div>"
    )


__all__ = [
    "REPORT_BASE_CSS",
    "REPORT_CSP_META",
    "REPORT_INTERACTIVE_JS",
    "REPORT_THEME_TOGGLE_HTML",
    "build_report_csp_meta",
    "compute_script_sha256",
    "render_distribution_pie_svg",
    "render_interactive_script_tag",
]
