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

  var themeTimer = 0;

  function applyTheme(theme, animate){
    var mode = theme === "light" ? "light" : "dark";
    var root = document.documentElement;
    if (animate){
      root.classList.add("theme-transition");
      if (themeTimer) window.clearTimeout(themeTimer);
      themeTimer = window.setTimeout(function(){
        root.classList.remove("theme-transition");
        themeTimer = 0;
      }, 540);
    }
    root.setAttribute("data-theme", mode);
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
      applyTheme(cur === "dark" ? "light" : "dark", true);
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

  applyTheme(readSavedTheme(), false);
  setViewMode("dev");
  applyFilters();
})();"""

REPORT_BASE_CSS = """
:root{
  color-scheme:dark;
  --bg:#000000; --bg-elev:#0a0a0a; --card:#0f0f0f; --card-2:#161616;
  --ink:#ffffff; --mut:#a3a3a3; --faint:#737373;
  --line:#222222; --line2:#1a1a1a; --border-hi:#333333;
  --pill-bg:#ffffff; --pill-ink:#000000;
  --code:#141414; --codeink:#f5f5f5;
  --hero:#0a0a0a; --hero2:#000000; --heroink:#ffffff; --heromut:#a3a3a3;
  --heroline:#262626; --herocode:#141414;
  --blob-stroke:rgba(255,255,255,.11); --blob-stroke-hi:rgba(255,255,255,.18);
  --sqli:#ef4444; --sqli-d:#dc2626; --xss:#f97316; --xss-d:#ea580c;
  --code-cat:#a855f7; --ssti:#06b6d4; --crlf:#3b82f6; --nosql:#ec4899;
  --other:#737373; --good:#22c55e; --good-bg:rgba(34,197,94,.14);
  --warn:#f59e0b; --warn-bg:rgba(245,158,11,.13); --warn-border:rgba(245,158,11,.35);
  --err:#ef4444; --err-bg:rgba(239,68,68,.12); --err-border:rgba(239,68,68,.38);
  --accent:#ffffff;
  --sev-critical:#ef4444; --sev-high:#f97316; --sev-medium:#eab308;
  --sev-low:#3b82f6; --sev-info:#737373;
  --rem-bg:#0a0a0a; --rem-border:#262626; --rem-ink:#e5e5e5;
  --rem-head:#22c55e;
  --callout-ink:#d4d4d4;
  --stop-bg:#0a0a0a; --stop-border:#333333; --stop-ink:#fdba74;
  --sink-bg:#0a0a0a; --sink-border:#2e2e2e;
  --shadow-sm:0 1px 2px rgba(0,0,0,.45),0 6px 18px rgba(0,0,0,.38);
  --shadow-md:0 2px 8px rgba(0,0,0,.52),0 14px 32px rgba(0,0,0,.45);
}
html[data-theme="light"]{
  color-scheme:light;
  --bg:#f4f4f4; --bg-elev:#ececec; --card:#ffffff; --card-2:#f6f6f6;
  --ink:#000000; --mut:#525252; --faint:#737373;
  --line:#d6d6d6; --line2:#e5e5e5; --border-hi:#bdbdbd;
  --pill-bg:#000000; --pill-ink:#ffffff;
  --code:#f2f2f2; --codeink:#111111;
  --hero:#f4f4f4; --hero2:#f4f4f4; --heroink:#000000; --heromut:#525252;
  --heroline:#d6d6d6; --herocode:#ffffff;
  --blob-stroke:rgba(0,0,0,.10); --blob-stroke-hi:rgba(0,0,0,.17);
  --good:#15803d; --good-bg:rgba(21,128,61,.10);
  --warn:#b45309; --warn-bg:rgba(217,119,6,.10); --warn-border:rgba(217,119,6,.32);
  --err:#dc2626; --err-bg:rgba(220,38,38,.08); --err-border:rgba(220,38,38,.32);
  --accent:#000000;
  --rem-bg:#f8f8f8; --rem-border:#dcdcdc; --rem-ink:#171717; --rem-head:#15803d;
  --callout-ink:#262626;
  --stop-bg:#f8f8f8; --stop-border:#dcdcdc; --stop-ink:#b45309;
  --sink-bg:#f8f8f8; --sink-border:#cfcfcf;
  --shadow-sm:0 1px 3px rgba(0,0,0,.07),0 4px 14px rgba(0,0,0,.06);
  --shadow-md:0 2px 8px rgba(0,0,0,.08),0 12px 28px rgba(0,0,0,.08);
}
html.theme-transition,
html.theme-transition *,
html.theme-transition *::before,
html.theme-transition *::after{
  transition:background-color .48s cubic-bezier(.22,1,.36,1),
    color .48s cubic-bezier(.22,1,.36,1),
    border-color .48s cubic-bezier(.22,1,.36,1),
    box-shadow .48s cubic-bezier(.22,1,.36,1),
    fill .48s cubic-bezier(.22,1,.36,1),
    stroke .48s cubic-bezier(.22,1,.36,1)!important}
@media (prefers-reduced-motion:reduce){
  html.theme-transition,
  html.theme-transition *,
  html.theme-transition *::before,
  html.theme-transition *::after{transition:none!important}
}
*{box-sizing:border-box;scrollbar-width:thin;scrollbar-color:var(--border-hi) var(--bg)}
html{-webkit-print-color-adjust:exact;print-color-adjust:exact}
::-webkit-scrollbar{width:7px;height:7px}
::-webkit-scrollbar-track{background:var(--bg)}
::-webkit-scrollbar-thumb{background:var(--border-hi);border-radius:999px;
  border:1.5px solid var(--bg)}
::-webkit-scrollbar-thumb:hover{background:var(--mut)}
::-webkit-scrollbar-corner{background:var(--bg)}
body{margin:0;position:relative;overflow-x:hidden;background:var(--bg);color:var(--ink);
  font-family:"Inter","Geist",-apple-system,BlinkMacSystemFont,
    "Segoe UI",Roboto,Helvetica,Arial,sans-serif;
  line-height:1.56;font-size:14px;transition:background-color .42s ease,color .42s ease}
.mono{font-family:"JetBrains Mono",ui-monospace,"SF Mono",SFMono-Regular,Menlo,Consolas,monospace}
.wrap{max-width:1280px;margin:0 auto;padding:0 56px 64px;position:relative;z-index:1}
.report-blobs-wrap{position:absolute;inset:0;overflow:hidden;z-index:0;pointer-events:none}
.report-blobs{position:absolute;top:0;left:50%;transform:translateX(-50%);
  width:1440px;min-width:100%;height:2200px;display:block;pointer-events:none}
.report-blobs path{fill:none;stroke:var(--blob-stroke);stroke-width:1.3;
  vector-effect:non-scaling-stroke}
.report-blobs path.hi{stroke:var(--blob-stroke-hi);stroke-width:1.6}
.eyebrow{font:600 11px/1 "JetBrains Mono",ui-monospace,monospace;letter-spacing:.12em;
  text-transform:uppercase}
a{color:inherit}
[hidden]{display:none!important}

/* hero ------------------------------------------------------------------- */
.hero{background:transparent;color:var(--heroink);width:100%;
  position:relative;z-index:1}
.hero-in{max-width:1280px;margin:0 auto;padding:28px 56px 26px}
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
.herogrid{display:grid;grid-template-columns:minmax(0,1.35fr) minmax(250px,0.85fr);
  gap:32px;align-items:center}
.hero-info{min-width:0}
.hero-chart{background:var(--card);border:1px solid var(--line);
  border-radius:14px;padding:18px 20px;display:flex;justify-content:center;
  box-shadow:var(--shadow-sm)}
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
.dist-wrap{display:flex;flex-direction:column;align-items:center;gap:16px;
  margin-top:0;width:100%}
.dist-chart{width:136px;height:136px;flex:none;display:block}
.dist-total{fill:var(--heroink);font:600 22px/1 "Inter",-apple-system,sans-serif}
.dist-sub{fill:var(--heromut);font:500 9px/1 "JetBrains Mono",ui-monospace,monospace;
  text-transform:uppercase;letter-spacing:.08em}
.dist-legend{display:grid;grid-template-columns:repeat(auto-fit,minmax(108px,1fr));
  gap:8px 14px;font-size:12px;color:var(--heromut);width:100%}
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
  gap:12px;margin:4px 0 26px;position:relative}
.stat{background:var(--card);border:1px solid var(--line);border-radius:12px;
  padding:15px 16px;box-shadow:var(--shadow-sm)}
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
  padding:12px 14px;margin:18px 0 14px;display:flex;flex-direction:column;gap:10px;
  box-shadow:var(--shadow-sm)}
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
.copy-btn.dark{background:#0f0f0f;border-color:#333333;color:#ffffff}
.copy-btn.dark:hover{border-color:#a3a3a3;color:#ffffff}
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
  overflow:hidden;font-size:12.5px;box-shadow:var(--shadow-sm)}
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
  overflow:visible;margin:18px 0;scroll-margin-top:16px;box-shadow:var(--shadow-md)}
.fhead{position:sticky;top:0;z-index:5;display:flex;flex-wrap:wrap;align-items:center;
  gap:10px 14px;padding:15px 20px;color:var(--ink);
  border-radius:13px 13px 0 0;
  background:linear-gradient(90deg,var(--card-2),var(--card));
  border-bottom:1px solid var(--line)}
.fhead .idx{width:34px;height:34px;border-radius:9px;display:flex;
  align-items:center;justify-content:center;font-weight:700;font-size:13.5px;
  flex:none;color:#fff;background:var(--sqli)}
.fhead h3{font-size:17.5px;margin:0;font-weight:500;letter-spacing:-.015em;color:var(--ink)}
.fhead .cwe{border:1px solid var(--border-hi);border-radius:6px;padding:2px 7px;
  font:600 10px/1.4 "JetBrains Mono",ui-monospace,monospace;color:var(--mut)}
.fhead .where{margin-left:auto;font-size:12.5px;color:var(--mut);
  word-break:break-all}
.fhead .where b{color:var(--ink);font-weight:500}
.fbody{padding:18px 20px 22px;border-radius:0 0 13px 13px}
.chips{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:14px}
.chip{border:1px solid var(--line);background:var(--bg-elev);border-radius:999px;
  padding:4px 10px;font-size:11.5px;color:var(--mut)}
.chip b{color:var(--ink);font-weight:500}

footer{margin-top:40px;color:var(--mut);font-size:12px;
  border-top:1px solid var(--line);padding-top:16px;display:flex;
  flex-wrap:wrap;gap:6px 18px}
footer b{color:var(--ink);font-weight:500}

@media (max-width:760px){
  .wrap,.hero-in{padding-left:20px;padding-right:20px}
  .herogrid{grid-template-columns:1fr;gap:20px}
}
@media print{
  :root,html[data-theme="light"]{
    color-scheme:light;
    --bg:#ffffff; --bg-elev:#f5f5f5; --card:#ffffff; --card-2:#f0f0f0;
    --ink:#000000; --mut:#525252; --faint:#737373;
    --line:#d4d4d4; --line2:#e5e5e5; --border-hi:#bfbfbf;
    --hero:#fafafa; --hero2:#ffffff; --heroink:#000000; --heromut:#525252;
    --heroline:#e5e5e5; --herocode:#f0f0f0;
    --code:#f4f4f4; --codeink:#111111;
    --rem-bg:#fafafa; --rem-border:#e5e5e5; --rem-ink:#111111; --rem-head:#15803d;
    --callout-ink:#262626;
    --stop-bg:#fafafa; --stop-border:#e5e5e5; --stop-ink:#b45309;
  }
  body{background:#fff;color:#000}
  .toolbar,.copy-btn,.theme-toggle,.report-blobs-wrap,.report-blobs{display:none!important}
  .wrap{max-width:100%;padding:0 10px 10px}
  .hero{margin:0 -10px}.hero-in{max-width:100%}
  .stats{margin-top:4px}
  .stat,.toolbar,.hero-chart,table.sum,.finding,.rv{box-shadow:none}
  .stat,.codebox,.proof,.flow .node,.callout{break-inside:avoid}
  .finding{break-before:page;box-shadow:none;overflow:hidden}
  .fhead{position:static;break-inside:avoid;break-after:avoid}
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


def render_report_blobs_svg(seed: str = "report") -> str:
    """Render randomized (seeded) monochrome contour blob curves for report backdrop."""
    digest = hashlib.sha256(seed.encode("utf-8")).digest()
    dx1 = (digest[0] % 90) - 45
    dy1 = (digest[1] % 70) - 35
    dx2 = (digest[2] % 90) - 45
    dy2 = (digest[3] % 90) - 45
    dx3 = (digest[4] % 80) - 40
    dy3 = (digest[5] % 80) - 40

    paths: list[str] = []
    # Top-right sweeping contour cluster
    for i in range(6):
        off = i * 24
        cls = ' class="hi"' if i in (0, 3) else ""
        paths.append(
            f"<path{cls} d='M{920 + dx1 + off},-60 "
            f"C{960 + dx1 + off},{95 + dy1 - i * 10} "
            f"{870 + dx1 + off},{235 + dy1 - i * 14} "
            f"{1020 + dx1 + off},{320 + dy1 - i * 18} "
            f"C{1170 + dx1 + off},{405 + dy1 - i * 20} "
            f"{1310 + dx1},{285 + dy1 - i * 16} 1500,{355 + dy1 - i * 22}'/>"
        )
    # Mid-left organic wave cluster
    for i in range(5):
        off = i * 24
        cls = ' class="hi"' if i in (0, 2) else ""
        paths.append(
            f"<path{cls} d='M-80,{780 + dy2 + off} "
            f"C{90 + dx2 - i * 12},{700 + dy2 + off} "
            f"{260 + dx2 - i * 18},{810 + dy2 + off} "
            f"{275 + dx2 - i * 20},{970 + dy2 + off} "
            f"C{290 + dx2 - i * 22},{1130 + dy2 + off} "
            f"{160 + dx2 - i * 16},{1265 + dy2 + off} -80,{1290 + dy2 + off}'/>"
        )
    # Lower-right soft contour cluster
    for i in range(5):
        off = i * 24
        cls = ' class="hi"' if i in (0, 3) else ""
        paths.append(
            f"<path{cls} d='M1500,{1480 + dy3 + off} "
            f"C{1310 + dx3 + i * 14},{1435 + dy3 + off} "
            f"{1145 + dx3 + i * 18},{1540 + dy3 + off} "
            f"{1125 + dx3 + i * 20},{1705 + dy3 + off} "
            f"C{1105 + dx3 + i * 22},{1870 + dy3 + off} "
            f"{1260 + dx3 + i * 16},{2000 + dy3 + off} 1500,{2015 + dy3 + off}'/>"
        )
    return (
        '<div class="report-blobs-wrap" aria-hidden="true">'
        '<svg class="report-blobs" viewBox="0 0 1440 2200" '
        'preserveAspectRatio="xMidYMin slice" aria-hidden="true">'
        + "".join(paths)
        + "</svg></div>"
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
    "render_report_blobs_svg",
]
