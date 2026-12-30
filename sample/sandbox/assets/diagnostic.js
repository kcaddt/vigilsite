/* VigilSite /fr/diagnostic-icpe/ — CSP-Strict 3-Step Diagnostic Animation (Pure DOM API & CSS classes) */
(function () {
  "use strict";

  function $(id) {
    return document.getElementById(id);
  }

  function trackEvent(eventName, props) {
    if (typeof window === "undefined" || !window.umami || typeof window.umami.track !== "function") {
      return;
    }
    try {
      if (props) {
        window.umami.track(eventName, props);
      } else {
        window.umami.track(eventName);
      }
    } catch (_err) {
      // Non-blocking analytics guard.
    }
  }

  var stepButtons = document.querySelectorAll("[data-anim-step]");
  var toggleBtn = $("diag-anim-toggle");
  var progressFill = $("diag-anim-progress-fill");
  var subtitleEl = $("diag-anim-subtitle");
  var dropzoneEl = $("anim-dropzone");
  var scanBarEl = $("anim-scan-bar-fill");
  var scanPctEl = $("anim-scan-pct");

  if (!stepButtons.length || !progressFill || !subtitleEl) {
    return;
  }

  var SUBTITLES = {
    1: "Étape 1 / 3 · Déposez votre fichier (.csv ou .txt)",
    2: "Étape 2 / 3 · Croisement sur 56 886 établissements et rattachement SIREN",
    3: "Étape 3 / 3 · Bilan d'exposition immédiat, sans stockage"
  };

  var prefersReduced =
    typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  var animStep = 1;
  var animPaused = prefersReduced;
  var timers = [];

  function clearTimers() {
    for (var i = 0; i < timers.length; i += 1) {
      window.clearTimeout(timers[i]);
    }
    timers = [];
  }

  function schedule(fn, delayMs) {
    timers.push(window.setTimeout(fn, delayMs));
  }

  function setToggleLabel(paused) {
    if (!toggleBtn) return;
    toggleBtn.textContent = paused ? "▶ Rejouer" : "⏸ Pause";
    toggleBtn.setAttribute("aria-pressed", String(!paused));
  }

  function showStep(step, autoAdvance) {
    clearTimers();
    animStep = step;

    for (var i = 0; i < stepButtons.length; i += 1) {
      var btn = stepButtons[i];
      var isCurrent = parseInt(btn.getAttribute("data-anim-step") || "0", 10) === step;
      btn.classList.toggle("is-active", isCurrent);
      btn.setAttribute("aria-pressed", String(isCurrent));
    }

    for (var k = 1; k <= 3; k += 1) {
      var scene = $("anim-scene-" + k);
      if (scene) scene.hidden = k !== step;
    }

    subtitleEl.textContent = SUBTITLES[step] || SUBTITLES[1];
    progressFill.setAttribute("data-step", String(step));

    if (step === 1 && dropzoneEl) {
      dropzoneEl.classList.remove("is-dragging", "is-dropping", "is-dropped");
      if (prefersReduced) {
        dropzoneEl.classList.add("is-dragging", "is-dropping", "is-dropped");
      } else {
        schedule(function () {
          dropzoneEl.classList.add("is-dragging");
        }, 220);
        schedule(function () {
          dropzoneEl.classList.add("is-dropping");
        }, 950);
        schedule(function () {
          dropzoneEl.classList.add("is-dropped");
        }, 1450);
      }
      if (autoAdvance && !animPaused) {
        schedule(function () {
          showStep(2, true);
        }, 2800);
      }
    } else if (step === 2 && scanBarEl && scanPctEl) {
      var tileIds = ["scan-tile-1", "scan-tile-2", "scan-tile-3"];
      if (prefersReduced) {
        scanBarEl.setAttribute("data-scan", "100");
        scanPctEl.textContent = "100 %";
        for (var r = 0; r < tileIds.length; r += 1) {
          var rt = $(tileIds[r]);
          if (rt) rt.classList.add("is-lit");
        }
      } else {
        scanBarEl.setAttribute("data-scan", "0");
        scanPctEl.textContent = "0 %";
        for (var t = 0; t < tileIds.length; t += 1) {
          var tile = $(tileIds[t]);
          if (tile) tile.classList.remove("is-lit");
        }
        schedule(function () {
          scanBarEl.setAttribute("data-scan", "38");
          scanPctEl.textContent = "38 %";
          if ($("scan-tile-1")) $("scan-tile-1").classList.add("is-lit");
        }, 180);
        schedule(function () {
          scanBarEl.setAttribute("data-scan", "74");
          scanPctEl.textContent = "74 %";
          if ($("scan-tile-2")) $("scan-tile-2").classList.add("is-lit");
        }, 780);
        schedule(function () {
          scanBarEl.setAttribute("data-scan", "100");
          scanPctEl.textContent = "100 %";
          if ($("scan-tile-3")) $("scan-tile-3").classList.add("is-lit");
        }, 1350);
      }
      if (autoAdvance && !animPaused) {
        schedule(function () {
          showStep(3, true);
        }, 2900);
      }
    } else {
      var resTiles = document.querySelectorAll("[data-res-idx]");
      for (var j = 0; j < resTiles.length; j += 1) {
        if (prefersReduced) {
          resTiles[j].classList.add("is-visible");
        } else {
          resTiles[j].classList.remove("is-visible");
          (function (node, delay) {
            schedule(function () {
              node.classList.add("is-visible");
            }, delay);
          })(resTiles[j], 160 + j * 170);
        }
      }
      if (autoAdvance && !animPaused) {
        schedule(function () {
          showStep(1, true);
        }, 4200);
      }
    }
  }

  for (var s = 0; s < stepButtons.length; s += 1) {
    (function (btn) {
      btn.addEventListener("click", function () {
        animPaused = true;
        setToggleLabel(true);
        var stepNum = parseInt(btn.getAttribute("data-anim-step") || "1", 10);
        trackEvent("diagnostic_anim_step", { step: String(stepNum) });
        showStep(stepNum, false);
      });
    })(stepButtons[s]);
  }

  if (toggleBtn) {
    toggleBtn.addEventListener("click", function () {
      trackEvent("diagnostic_anim_toggle");
      if (animPaused) {
        animPaused = false;
        setToggleLabel(false);
        showStep(animStep === 3 ? 1 : animStep, true);
      } else {
        animPaused = true;
        clearTimers();
        setToggleLabel(true);
      }
    });
  }

  setToggleLabel(animPaused);
  showStep(prefersReduced ? 3 : 1, !animPaused);
})();
