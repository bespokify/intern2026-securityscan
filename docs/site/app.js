(function () {
  "use strict";

  var COMMANDS = {
    pull: "docker pull ghcr.io/bespokify/websec-injection:v0.2.0",
    doctor:
      "docker run --rm ghcr.io/bespokify/websec-injection:v0.2.0 doctor",
    scan:
      "docker run --rm -v \"$(pwd)\":/work ghcr.io/bespokify/websec-injection:v0.2.0 \\\n" +
      "  scan --target http://host.docker.internal:4101 \\\n" +
      "  --source /work/app --categories sqli,xss,ssti \\\n" +
      "  --report /work/reports/scan-report.html \\\n" +
      "  --json /work/reports/scan-report.json",
    predeploy:
      "docker run --rm -v \"$(pwd)\":/work ghcr.io/bespokify/websec-injection:v0.2.0 \\\n" +
      "  predeploy --target http://host.docker.internal:4101 \\\n" +
      "  --source /work/app --with-canary \\\n" +
      "  --output-dir /work/reports/predeploy"
  };

  var SAMPLE_BEFORE = {
    report_type: "predeploy",
    gate_decision: "BLOCK",
    findings: [
      {
        finding_id: "UF-a1b2c3d4e501",
        severity: "CRITICAL",
        cwe_id: "CWE-89",
        category: "SQL_INJECTION",
        title: "SQL Injection on /api/v1/products",
        location: "GET /api/v1/products"
      },
      {
        finding_id: "UF-a1b2c3d4e502",
        severity: "CRITICAL",
        cwe_id: "CWE-798",
        category: "SECRETS",
        title: "Hardcoded API Token in source config",
        location: "src/config/env.js:11"
      },
      {
        finding_id: "UF-a1b2c3d4e503",
        severity: "MEDIUM",
        cwe_id: "CWE-693",
        category: "MISSING_CSP",
        title: "Missing Content-Security-Policy header",
        location: "GET /"
      },
      {
        finding_id: "UF-a1b2c3d4e505",
        severity: "LOW",
        cwe_id: "CWE-306",
        category: "MISSING_AUTH_GUARD",
        title: "Missing Auth Middleware on 2 routes under /api/v1/reports",
        location: "/api/v1/reports/* (src/routes/reports.js)"
      }
    ]
  };

  var SAMPLE_AFTER = {
    report_type: "predeploy",
    gate_decision: "BLOCK",
    findings: [
      {
        finding_id: "UF-a1b2c3d4e503",
        severity: "MEDIUM",
        cwe_id: "CWE-693",
        category: "MISSING_CSP",
        title: "Missing Content-Security-Policy header",
        location: "GET /"
      },
      {
        finding_id: "UF-a1b2c3d4e504",
        severity: "HIGH",
        cwe_id: "CWE-942",
        category: "CORS_WILDCARD",
        title: "Permissive CORS wildcard with credentials",
        location: "src/app.js:21"
      },
      {
        finding_id: "UF-a1b2c3d4e505",
        severity: "LOW",
        cwe_id: "CWE-306",
        category: "MISSING_AUTH_GUARD",
        title: "Missing Auth Middleware on 2 routes under /api/v1/reports",
        location: "/api/v1/reports/* (src/routes/reports.js)"
      }
    ]
  };

  // Dark / Light theme toggle (icon-only + safe localStorage fallback)
  var themeBtn = document.querySelector("[data-theme-toggle]");
  var sunIcon = themeBtn ? themeBtn.querySelector(".icon-sun") : null;
  var moonIcon = themeBtn ? themeBtn.querySelector(".icon-moon") : null;
  function readSavedTheme() {
    try {
      var saved = window.localStorage.getItem("websec-theme");
      if (saved === "light" || saved === "dark") return saved;
    } catch (_err) {
      // ignore storage restrictions
    }
    return window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches
      ? "light"
      : "dark";
  }

  var themeTimer = 0;

  function applyTheme(theme, animate) {
    var normalized = theme === "light" ? "light" : "dark";
    var root = document.documentElement;
    if (animate) {
      root.classList.add("theme-transition");
      if (themeTimer) window.clearTimeout(themeTimer);
      themeTimer = window.setTimeout(function () {
        root.classList.remove("theme-transition");
        themeTimer = 0;
      }, 540);
    }
    root.setAttribute("data-theme", normalized);
    if (sunIcon && moonIcon) {
      sunIcon.hidden = normalized !== "dark";
      moonIcon.hidden = normalized !== "light";
    }
    if (themeBtn) {
      themeBtn.setAttribute(
        "aria-label",
        normalized === "dark" ? "Switch to light mode" : "Switch to dark mode"
      );
      themeBtn.setAttribute("aria-pressed", normalized === "light" ? "true" : "false");
    }
    try {
      window.localStorage.setItem("websec-theme", normalized);
    } catch (_err) {
      // ignore storage restrictions
    }
  }

  applyTheme(readSavedTheme(), false);
  if (themeBtn) {
    themeBtn.addEventListener("click", function () {
      var current = document.documentElement.getAttribute("data-theme") || "dark";
      applyTheme(current === "dark" ? "light" : "dark", true);
    });
  }

  // Strix-style 3 CLI Modes interactive showcase (click + scroll)
  var modeSteps = Array.prototype.slice.call(document.querySelectorAll("[data-mode-step]"));
  var modePanels = Array.prototype.slice.call(document.querySelectorAll("[data-mode-panel]"));
  var modeRails = Array.prototype.slice.call(document.querySelectorAll("[data-mode-rail]"));
  var winCrumb = document.getElementById("win-mode-crumb");

  var activeMode = "scan";

  function selectMode(key) {
    if (!key || key === activeMode) return;
    activeMode = key;
    modeSteps.forEach(function (step) {
      var active = step.dataset.modeStep === key;
      step.classList.toggle("active", active);
      step.setAttribute("aria-selected", active ? "true" : "false");
    });
    modePanels.forEach(function (panel) {
      panel.hidden = panel.dataset.modePanel !== key;
    });
    modeRails.forEach(function (rail) {
      rail.classList.toggle("active", rail.dataset.modeRail === key);
    });
    if (winCrumb) {
      winCrumb.textContent = key;
    }
  }

  var modeOrder = ["scan", "predeploy", "doctor"];
  var modesTrack = document.getElementById("modes-scroll-track");
  var navEl = document.querySelector(".nav");

  function syncNavHeight() {
    if (!navEl) return;
    document.documentElement.style.setProperty("--nav-h", String(navEl.offsetHeight) + "px");
  }
  syncNavHeight();
  window.addEventListener("resize", syncNavHeight);

  var scrollAnimId = 0;
  var lockScrollSpy = false;

  function easeInOutCubic(t) {
    return t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2;
  }

  function scrollToModeStep(key) {
    if (!modesTrack || window.innerWidth <= 860) {
      selectMode(key);
      return;
    }
    var idx = modeOrder.indexOf(key);
    if (idx < 0) return;
    var navH = navEl ? navEl.offsetHeight : 63;
    var trackTop = modesTrack.getBoundingClientRect().top + window.scrollY - navH;
    var scrollable = Math.max(1, modesTrack.offsetHeight - (window.innerHeight - navH));
    var targetY = trackTop + scrollable * ((idx + 0.5) / modeOrder.length);
    var startY = window.scrollY;
    var delta = targetY - startY;
    var duration = 480;
    var startTime = 0;

    if (scrollAnimId) {
      window.cancelAnimationFrame(scrollAnimId);
    }
    lockScrollSpy = true;
    selectMode(key);

    if (Math.abs(delta) < 2) {
      lockScrollSpy = false;
      return;
    }

    function stepFrame(now) {
      if (!startTime) startTime = now;
      var t = Math.min(1, (now - startTime) / duration);
      window.scrollTo({ top: startY + delta * easeInOutCubic(t), behavior: "instant" });
      if (t < 1) {
        scrollAnimId = window.requestAnimationFrame(stepFrame);
      } else {
        scrollAnimId = 0;
        window.requestAnimationFrame(function () {
          lockScrollSpy = false;
        });
      }
    }
    scrollAnimId = window.requestAnimationFrame(stepFrame);
  }

  function cancelAutoScroll() {
    if (scrollAnimId) {
      window.cancelAnimationFrame(scrollAnimId);
      scrollAnimId = 0;
    }
    lockScrollSpy = false;
  }
  window.addEventListener("wheel", cancelAutoScroll, { passive: true });
  window.addEventListener("touchstart", cancelAutoScroll, { passive: true });

  modeSteps.forEach(function (step) {
    step.addEventListener("click", function () {
      scrollToModeStep(step.dataset.modeStep);
    });
  });
  modeRails.forEach(function (rail) {
    rail.addEventListener("click", function () {
      scrollToModeStep(rail.dataset.modeRail);
    });
  });

  function updateModeFromScroll() {
    if (lockScrollSpy || !modesTrack || window.innerWidth <= 860) return;
    var navH = navEl ? navEl.offsetHeight : 63;
    var rect = modesTrack.getBoundingClientRect();
    var scrollable = Math.max(1, rect.height - (window.innerHeight - navH));
    var progress = (navH - rect.top) / scrollable;
    if (progress <= 0) {
      selectMode(modeOrder[0]);
      return;
    }
    if (progress >= 1) {
      selectMode(modeOrder[modeOrder.length - 1]);
      return;
    }
    var idx = Math.min(modeOrder.length - 1, Math.floor(progress * modeOrder.length));
    selectMode(modeOrder[idx]);
  }

  window.addEventListener("scroll", updateModeFromScroll, { passive: true });
  updateModeFromScroll();

  // Command tabs
  var cmdOut = document.getElementById("cmd-output");
  var cmdTabs = Array.prototype.slice.call(document.querySelectorAll("[data-cmd-tab]"));
  cmdTabs.forEach(function (tab) {
    tab.addEventListener("click", function () {
      var key = tab.dataset.cmdTab;
      if (!COMMANDS[key] || !cmdOut) return;
      cmdOut.textContent = COMMANDS[key];
      cmdTabs.forEach(function (t) {
        var active = t === tab;
        t.classList.toggle("active", active);
        t.setAttribute("aria-pressed", active ? "true" : "false");
      });
    });
  });

  var copyCmdBtn = document.querySelector("[data-copy-cmd]");
  if (copyCmdBtn && cmdOut) {
    copyCmdBtn.addEventListener("click", function () {
      if (!navigator.clipboard || !navigator.clipboard.writeText) return;
      navigator.clipboard.writeText(cmdOut.textContent || "").then(function () {
        copyCmdBtn.textContent = "Copied";
        copyCmdBtn.classList.add("ok");
        window.setTimeout(function () {
          copyCmdBtn.textContent = "Copy Command";
          copyCmdBtn.classList.remove("ok");
        }, 1500);
      });
    });
  }

  // Live Demo iframe switcher
  var demoFrame = document.getElementById("demo-frame");
  var demoTabs = Array.prototype.slice.call(document.querySelectorAll("[data-demo-src]"));
  demoTabs.forEach(function (tab) {
    tab.addEventListener("click", function () {
      var src = tab.dataset.demoSrc;
      if (!src || !demoFrame) return;
      demoFrame.setAttribute("src", src);
      demoTabs.forEach(function (t) {
        var active = t === tab;
        t.classList.toggle("active", active);
        t.setAttribute("aria-pressed", active ? "true" : "false");
      });
    });
  });

  // Client-side JSON Diff utility (pure DOM API, zero unsafe sinks)
  var beforeInput = document.getElementById("diff-before");
  var afterInput = document.getElementById("diff-after");
  var sampleBtn = document.getElementById("load-sample-diff");
  var errBox = document.getElementById("diff-error");
  var resultsBox = document.getElementById("diff-results");
  var summaryBox = document.getElementById("diff-summary");
  var tbody = document.getElementById("diff-tbody");

  var state = { before: null, after: null };

  function clearChildren(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function showError(msg) {
    if (!errBox) return;
    errBox.textContent = msg;
    errBox.hidden = false;
  }

  function hideError() {
    if (!errBox) return;
    errBox.textContent = "";
    errBox.hidden = true;
  }

  function normalizeReport(obj) {
    if (!obj || typeof obj !== "object" || !Array.isArray(obj.findings)) {
      throw new Error("JSON must contain a top-level 'findings' array.");
    }
    var map = Object.create(null);
    obj.findings.forEach(function (f, i) {
      if (!f || typeof f !== "object") return;
      var id = String(f.finding_id || f.id || ("IDX-" + i));
      map[id] = {
        id: id,
        level: String(f.severity || f.verdict || "UNKNOWN"),
        category: String(f.category || f.category_label || "UNKNOWN"),
        cwe: String(f.cwe_id || "-"),
        title: String(f.title || f.category_label || f.category || "-"),
        loc: String(f.location || f.path || f.endpoint || "-")
      };
    });
    var status = String(obj.gate_decision || obj.status || "N/A");
    return { map: map, status: status };
  }

  function makeStatCard(label, value, cls) {
    var div = document.createElement("div");
    div.className = "dstat " + (cls || "");
    var l = document.createElement("div");
    l.className = "l";
    l.textContent = label;
    var v = document.createElement("div");
    v.className = "v";
    v.textContent = String(value);
    div.appendChild(l);
    div.appendChild(v);
    return div;
  }

  function renderDiff() {
    if (!state.before || !state.after || !summaryBox || !tbody || !resultsBox) return;
    hideError();
    var before;
    var after;
    try {
      before = normalizeReport(state.before);
      after = normalizeReport(state.after);
    } catch (err) {
      showError(err && err.message ? err.message : "Invalid report JSON schema.");
      resultsBox.hidden = true;
      return;
    }

    var rows = [];
    var fixed = 0;
    var added = 0;
    var unchanged = 0;

    Object.keys(before.map).forEach(function (id) {
      if (!after.map[id]) {
        fixed++;
        rows.push({ kind: "fixed", item: before.map[id] });
      } else {
        unchanged++;
        rows.push({ kind: "unchanged", item: after.map[id] });
      }
    });
    Object.keys(after.map).forEach(function (id) {
      if (!before.map[id]) {
        added++;
        rows.push({ kind: "new", item: after.map[id] });
      }
    });

    var order = { new: 0, fixed: 1, unchanged: 2 };
    rows.sort(function (a, b) {
      return order[a.kind] - order[b.kind] || a.item.id.localeCompare(b.item.id);
    });

    clearChildren(summaryBox);
    summaryBox.appendChild(makeStatCard("Fixed", fixed, "fixed"));
    summaryBox.appendChild(makeStatCard("New", added, "new"));
    summaryBox.appendChild(makeStatCard("Unchanged", unchanged, "unchanged"));
    summaryBox.appendChild(
      makeStatCard("Gate / Status", before.status + " → " + after.status, "")
    );

    clearChildren(tbody);
    if (!rows.length) {
      var emptyTr = document.createElement("tr");
      var emptyTd = document.createElement("td");
      emptyTd.colSpan = 5;
      emptyTd.textContent = "No findings present in either report.";
      emptyTr.appendChild(emptyTd);
      tbody.appendChild(emptyTr);
    } else {
      rows.forEach(function (row) {
        var tr = document.createElement("tr");

        var tdStatus = document.createElement("td");
        var badge = document.createElement("span");
        badge.className = "dstatus " + row.kind;
        badge.textContent = row.kind.toUpperCase();
        tdStatus.appendChild(badge);
        tr.appendChild(tdStatus);

        var tdLevel = document.createElement("td");
        tdLevel.className = "mono";
        tdLevel.textContent = row.item.level;
        tr.appendChild(tdLevel);

        var tdId = document.createElement("td");
        tdId.className = "mono";
        tdId.textContent = row.item.id;
        tr.appendChild(tdId);

        var tdCat = document.createElement("td");
        tdCat.textContent = row.item.category + " (" + row.item.cwe + ")";
        tr.appendChild(tdCat);

        var tdTitle = document.createElement("td");
        var titleEl = document.createElement("div");
        titleEl.textContent = row.item.title;
        var locEl = document.createElement("small");
        locEl.className = "mono";
        locEl.textContent = row.item.loc;
        tdTitle.appendChild(titleEl);
        tdTitle.appendChild(locEl);
        tr.appendChild(tdTitle);

        tbody.appendChild(tr);
      });
    }

    resultsBox.hidden = false;
  }

  function handleFileInput(input, slot) {
    if (!input) return;
    input.addEventListener("change", function () {
      var file = input.files && input.files[0];
      if (!file) return;
      var reader = new FileReader();
      reader.onload = function () {
        try {
          state[slot] = JSON.parse(String(reader.result || ""));
          hideError();
          renderDiff();
        } catch (_err) {
          state[slot] = null;
          showError("Could not parse " + file.name + " as valid JSON.");
          if (resultsBox) resultsBox.hidden = true;
        }
      };
      reader.onerror = function () {
        showError("Failed to read file " + file.name + ".");
      };
      reader.readAsText(file, "utf-8");
    });
  }

  handleFileInput(beforeInput, "before");
  handleFileInput(afterInput, "after");

  if (sampleBtn) {
    sampleBtn.addEventListener("click", function () {
      state.before = SAMPLE_BEFORE;
      state.after = SAMPLE_AFTER;
      renderDiff();
    });
  }
})();
