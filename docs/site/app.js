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
})();
