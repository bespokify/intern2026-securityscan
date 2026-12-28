(function () {
  "use strict";

  var COMMANDS = {
    pull: "docker pull ghcr.io/bespokify/websec-injection:v0.4.0",
    doctor:
      "docker run --rm ghcr.io/bespokify/websec-injection:v0.4.0 doctor --strict",
    audit:
      "docker run --rm -v \"$(pwd)\":/work ghcr.io/bespokify/websec-injection:v0.4.0 \\\n" +
      "  audit --target http://host.docker.internal:4101 \\\n" +
      "  --source /work/app --live-osv --with-nuclei \\\n" +
      "  --output-dir /work/reports/audit",
    scan:
      "docker run --rm -v \"$(pwd)\":/work -e OPENAI_API_KEY \\\n" +
      "  ghcr.io/bespokify/websec-injection:v0.4.0 \\\n" +
      "  scan --target http://host.docker.internal:4101 \\\n" +
      "  --source /work/app --model openai:gpt-6.1-terra \\\n" +
      "  --report /work/reports/scan-report.html \\\n" +
      "  --json /work/reports/scan-report.json",
    full:
      "docker run --rm -v \"$(pwd)\":/work -e OPENAI_API_KEY \\\n" +
      "  ghcr.io/bespokify/websec-injection:v0.4.0 \\\n" +
      "  full --target http://host.docker.internal:4101 \\\n" +
      "  --source /work/app --model openai:gpt-6.1-terra \\\n" +
      "  --live-osv --with-nuclei \\\n" +
      "  --output-dir /work/reports/full"
  };

  // Populate exactly 2 fixed, smooth flow-field dotted spiral vortices
  (function renderDottedVortices() {
    var hosts = document.querySelectorAll("[data-vortex]");
    if (!hosts.length || !document.createElementNS) return;
    var NS = "http://www.w3.org/2000/svg";
    var PRESETS = {
      hero: {
        dir: 1,
        arms: 30,
        turns: 1.55,
        maxR: 252,
        sx: 1.06,
        sy: 0.92,
        rot: 0.42,
        phase: 0.7
      },
      benchmarks: {
        dir: -1,
        arms: 28,
        turns: 1.48,
        maxR: 248,
        sx: 0.94,
        sy: 1.06,
        rot: 1.95,
        phase: 1.8
      }
    };
    var ARM_CLASSES = ["dot-spiral", "dot-spiral fine", "dot-spiral micro"];

    function el(tag, attrs) {
      var node = document.createElementNS(NS, tag);
      for (var k in attrs) node.setAttribute(k, String(attrs[k]));
      return node;
    }

    function buildSmoothPath(pts) {
      if (pts.length < 3) return "";
      var d = "M" + pts[0][0].toFixed(1) + "," + pts[0][1].toFixed(1);
      for (var i = 1; i < pts.length - 1; i++) {
        var mx = (pts[i][0] + pts[i + 1][0]) * 0.5;
        var my = (pts[i][1] + pts[i + 1][1]) * 0.5;
        d +=
          " Q" +
          pts[i][0].toFixed(1) +
          "," +
          pts[i][1].toFixed(1) +
          " " +
          mx.toFixed(1) +
          "," +
          my.toFixed(1);
      }
      var last = pts[pts.length - 1];
      return d + " T" + last[0].toFixed(1) + "," + last[1].toFixed(1);
    }

    Array.prototype.forEach.call(hosts, function (host) {
      var key = host.getAttribute("data-vortex") || "hero";
      var z = PRESETS[key];
      if (!z) return;
      var cx = 280;
      var cy = 280;
      var cosR = Math.cos(z.rot);
      var sinR = Math.sin(z.rot);

      host.appendChild(
        el("circle", {
          cx: cx,
          cy: cy,
          r: 78,
          fill: "var(--ink)",
          "fill-opacity": "0.035"
        })
      );
      host.appendChild(
        el("circle", { cx: cx, cy: cy, r: 5.5, class: "vortex-core-ring" })
      );
      host.appendChild(
        el("circle", { cx: cx, cy: cy, r: 1.8, class: "vortex-core-dot" })
      );

      for (var a = 0; a < z.arms; a++) {
        var baseAngle = (a / z.arms) * Math.PI * 2;
        var steps = 56;
        var pts = [];
        for (var i = 0; i <= steps; i++) {
          var t = i / steps;
          var ang =
            baseAngle +
            z.dir * Math.pow(t, 0.94) * z.turns * Math.PI * 2 +
            0.12 * Math.sin(t * Math.PI * 2 + z.phase);
          var wobble =
            1 +
            0.055 * Math.sin(ang * 2 + z.phase) +
            0.028 * Math.cos(ang * 3 - z.phase);
          var r = (9 + Math.pow(t, 1.08) * z.maxR) * wobble;
          var lx = Math.cos(ang) * r * z.sx;
          var ly = Math.sin(ang) * r * z.sy;
          pts.push([cx + lx * cosR - ly * sinR, cy + lx * sinR + ly * cosR]);
        }
        host.appendChild(
          el("path", {
            d: buildSmoothPath(pts),
            class: ARM_CLASSES[a % ARM_CLASSES.length]
          })
        );
      }
    });
  })();

  // Dark / Light theme toggle (icon-only CSS swap + safe localStorage fallback)
  var themeBtn = document.querySelector("[data-theme-toggle]");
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
    if (themeBtn) {
      themeBtn.setAttribute(
        "aria-label",
        normalized === "dark" ? "Switch to light mode" : "Switch to dark mode"
      );
      themeBtn.removeAttribute("aria-pressed");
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

  // Strix-style 3 Core Modes interactive showcase (click + scroll)
  var modeSteps = Array.prototype.slice.call(document.querySelectorAll("[data-mode-step]"));
  var modePanels = Array.prototype.slice.call(document.querySelectorAll("[data-mode-panel]"));
  var modeRails = Array.prototype.slice.call(document.querySelectorAll("[data-mode-rail]"));
  var winCrumb = document.getElementById("win-mode-crumb");

  var activeMode = "audit";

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

  var modeOrder = ["audit", "scan", "full"];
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

  var prefersReducedMotion =
    window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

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

    if (Math.abs(delta) < 2 || prefersReducedMotion) {
      window.scrollTo({ top: targetY, behavior: "instant" });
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
  function isScrollKey(ev) {
    return (
      ev.key === "ArrowDown" ||
      ev.key === "ArrowUp" ||
      ev.key === "PageDown" ||
      ev.key === "PageUp" ||
      ev.key === "Home" ||
      ev.key === "End" ||
      ev.key === " "
    );
  }
  window.addEventListener("wheel", cancelAutoScroll, { passive: true });
  window.addEventListener("touchstart", cancelAutoScroll, { passive: true });
  window.addEventListener("keydown", function (ev) {
    if (isScrollKey(ev)) cancelAutoScroll();
  });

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

  if (modesTrack) {
    window.addEventListener("scroll", updateModeFromScroll, { passive: true });
    window.addEventListener("resize", updateModeFromScroll);
    updateModeFromScroll();
  }

  // Scroll-highlighted isometric 4-stage architecture map + direct detail column
  var archTrack = document.getElementById("arch-scroll-track");
  var archSplit = document.getElementById("arch-split");
  var archWrap = document.getElementById("arch-stage-wrap");
  var archNodes = Array.prototype.slice.call(document.querySelectorAll("[data-arch-node]"));
  var archDetails = Array.prototype.slice.call(document.querySelectorAll("[data-arch-detail]"));
  var stageCount = archDetails.length || 4;
  var activeArch = -1;
  var archAnimId = 0;
  var lockArchSpy = false;

  function setArchStage(idx) {
    if (idx === activeArch || !archWrap) return;
    activeArch = idx;
    archWrap.setAttribute("data-active-stage", String(idx));
    if (archSplit) archSplit.setAttribute("data-active-stage", String(idx));
    archNodes.forEach(function (node) {
      var on = Number(node.dataset.archNode) === idx;
      node.setAttribute("aria-pressed", on ? "true" : "false");
    });
    archDetails.forEach(function (panel) {
      panel.hidden = Number(panel.dataset.archDetail) !== idx;
    });
  }

  function scrollToArchStage(idx) {
    if (!archTrack || window.innerWidth <= 860) {
      setArchStage(idx);
      return;
    }
    var navH = navEl ? navEl.offsetHeight : 63;
    var trackTop = archTrack.getBoundingClientRect().top + window.scrollY - navH;
    var scrollable = Math.max(1, archTrack.offsetHeight - (window.innerHeight - navH));
    var targetY = trackTop + scrollable * ((idx + 0.5) / stageCount);
    var startY = window.scrollY;
    var delta = targetY - startY;
    var duration = 460;
    var startTime = 0;

    if (archAnimId) window.cancelAnimationFrame(archAnimId);
    lockArchSpy = true;
    setArchStage(idx);

    if (Math.abs(delta) < 2 || prefersReducedMotion) {
      window.scrollTo({ top: targetY, behavior: "instant" });
      lockArchSpy = false;
      return;
    }
    function step(now) {
      if (!startTime) startTime = now;
      var t = Math.min(1, (now - startTime) / duration);
      window.scrollTo({ top: startY + delta * easeInOutCubic(t), behavior: "instant" });
      if (t < 1) {
        archAnimId = window.requestAnimationFrame(step);
      } else {
        archAnimId = 0;
        window.requestAnimationFrame(function () { lockArchSpy = false; });
      }
    }
    archAnimId = window.requestAnimationFrame(step);
  }

  function cancelArchAutoScroll() {
    if (archAnimId) {
      window.cancelAnimationFrame(archAnimId);
      archAnimId = 0;
    }
    lockArchSpy = false;
  }
  window.addEventListener("wheel", cancelArchAutoScroll, { passive: true });
  window.addEventListener("touchstart", cancelArchAutoScroll, { passive: true });
  window.addEventListener("keydown", function (ev) {
    if (isScrollKey(ev)) cancelArchAutoScroll();
  });

  archNodes.forEach(function (node) {
    node.addEventListener("click", function () {
      scrollToArchStage(Number(node.dataset.archNode) || 0);
    });
    node.addEventListener("keydown", function (ev) {
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        scrollToArchStage(Number(node.dataset.archNode) || 0);
      }
    });
  });

  function updateArchFromScroll() {
    if (lockArchSpy || !archTrack || window.innerWidth <= 860) return;
    var navH = navEl ? navEl.offsetHeight : 63;
    var rect = archTrack.getBoundingClientRect();
    var scrollable = Math.max(1, rect.height - (window.innerHeight - navH));
    var progress = (navH - rect.top) / scrollable;
    if (progress <= 0) {
      setArchStage(0);
      return;
    }
    if (progress >= 1) {
      setArchStage(stageCount - 1);
      return;
    }
    var idx = Math.min(stageCount - 1, Math.floor(progress * stageCount));
    setArchStage(idx);
  }

  if (archWrap) {
    setArchStage(0);
    window.addEventListener("scroll", updateArchFromScroll, { passive: true });
    window.addEventListener("resize", updateArchFromScroll);
    updateArchFromScroll();
  }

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

  function bindCopyButton(btn, getText, defaultLabel) {
    var resetTimer = 0;
    btn.addEventListener("click", function () {
      if (resetTimer) {
        window.clearTimeout(resetTimer);
        resetTimer = 0;
      }
      if (!navigator.clipboard || !navigator.clipboard.writeText) {
        btn.textContent = "Clipboard unavailable";
        btn.classList.remove("ok");
        resetTimer = window.setTimeout(function () {
          btn.textContent = defaultLabel;
          resetTimer = 0;
        }, 1500);
        return;
      }
      navigator.clipboard
        .writeText(getText())
        .then(function () {
          btn.textContent = "Copied";
          btn.classList.add("ok");
          resetTimer = window.setTimeout(function () {
            btn.textContent = defaultLabel;
            btn.classList.remove("ok");
            resetTimer = 0;
          }, 1500);
        })
        .catch(function () {
          btn.textContent = "Copy failed";
          btn.classList.remove("ok");
          resetTimer = window.setTimeout(function () {
            btn.textContent = defaultLabel;
            resetTimer = 0;
          }, 1500);
        });
    });
  }

  var copyCmdBtn = document.querySelector("[data-copy-cmd]");
  if (copyCmdBtn && cmdOut) {
    bindCopyButton(
      copyCmdBtn,
      function () {
        return cmdOut.textContent || "";
      },
      copyCmdBtn.textContent || "Copy Command"
    );
  }

  // Generic copy buttons on docs.html
  Array.prototype.slice.call(document.querySelectorAll("[data-copy-target]")).forEach(function (btn) {
    var id = btn.dataset.copyTarget;
    var target = id ? document.getElementById(id) : null;
    if (!target) return;
    bindCopyButton(
      btn,
      function () {
        return target.textContent || "";
      },
      btn.textContent || "Copy"
    );
  });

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

  // Internals pipeline mode filter (architecture.html)
  var intModeBtns = Array.prototype.slice.call(document.querySelectorAll("[data-int-mode]"));
  var intStageCards = Array.prototype.slice.call(
    document.querySelectorAll("[data-int-pipeline] [data-int-modes]")
  );
  if (intModeBtns.length && intStageCards.length) {
    intModeBtns.forEach(function (btn) {
      btn.addEventListener("click", function () {
        var selected = btn.dataset.intMode || "all";
        intModeBtns.forEach(function (b) {
          var active = b === btn;
          b.classList.toggle("active", active);
          b.setAttribute("aria-pressed", active ? "true" : "false");
        });
        intStageCards.forEach(function (card) {
          var modes = (card.dataset.intModes || "").split(",");
          var match = selected === "all" || modes.indexOf(selected) !== -1;
          card.classList.toggle("is-dimmed", !match);
          card.classList.toggle("is-highlighted", selected !== "all" && match);
        });
      });
    });
  }

  // Click-to-inspect SVG nodes (architecture.html — pure attribute/class toggling)
  var inspectGroups = Array.prototype.slice.call(
    document.querySelectorAll("[data-inspect-group]")
  );
  inspectGroups.forEach(function (group) {
    var nodes = Array.prototype.slice.call(group.querySelectorAll("[data-inspect-node]"));
    var panels = Array.prototype.slice.call(group.querySelectorAll("[data-inspect-panel]"));
    if (!nodes.length || !panels.length) return;

    function selectNode(targetId) {
      nodes.forEach(function (node) {
        var active = node.getAttribute("data-inspect-node") === targetId;
        node.classList.toggle("is-selected", active);
        node.setAttribute("aria-pressed", active ? "true" : "false");
      });
      panels.forEach(function (panel) {
        var active = panel.getAttribute("data-inspect-panel") === targetId;
        panel.hidden = !active;
      });
    }

    nodes.forEach(function (node) {
      var id = node.getAttribute("data-inspect-node");
      if (!id) return;
      node.addEventListener("click", function () {
        selectNode(id);
      });
      node.addEventListener("keydown", function (ev) {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          selectNode(id);
        }
      });
    });
  });
})();
