/* VigilSite /confidentialite — CNIL Audience Measurement Opt-Out Controller.
 *
 * Security & privacy invariants:
 * - Zero unsafe DOM sinks (textContent / attribute / classList updates only).
 * - Zero inline CSS mutations (CSS classes and attributes only).
 * - Never writes to localStorage on page load; ONLY writes/removes the single
 *   literal opt-out key "umami.disabled" upon explicit visitor click.
 */
(function () {
  "use strict";

  var OPT_OUT_KEY = "umami.disabled";
  var btn = document.getElementById("analytics-optout-btn");
  var statusEl = document.getElementById("analytics-optout-status");

  if (!btn || !statusEl) {
    return;
  }

  function isBrowserDntEnabled() {
    return (
      navigator.doNotTrack === "1" ||
      window.doNotTrack === "1" ||
      navigator.msDoNotTrack === "1"
    );
  }

  function readOptOutState() {
    try {
      return window.localStorage.getItem(OPT_OUT_KEY) === "1";
    } catch (_err) {
      return false;
    }
  }

  function writeOptOutState(disabled) {
    try {
      if (disabled) {
        window.localStorage.setItem(OPT_OUT_KEY, "1");
      } else {
        window.localStorage.removeItem(OPT_OUT_KEY);
      }
      return true;
    } catch (_err) {
      return false;
    }
  }

  function renderState() {
    var optedOut = readOptOutState();
    var dntActive = isBrowserDntEnabled();

    if (optedOut) {
      statusEl.textContent =
        "Statut actuel : mesure d'audience Umami désactivée sur ce navigateur (préférence locale enregistrée).";
      btn.textContent = "Réactiver la mesure d'audience";
      btn.setAttribute("aria-pressed", "true");
      btn.classList.add("is-opted-out");
    } else if (dntActive) {
      statusEl.textContent =
        "Statut actuel : votre navigateur envoie déjà le signal Do Not Track (DNT). La mesure Umami est automatiquement suspendue.";
      btn.textContent = "Enregistrer aussi l'opposition locale";
      btn.setAttribute("aria-pressed", "false");
      btn.classList.remove("is-opted-out");
    } else {
      statusEl.textContent =
        "Statut actuel : mesure d'audience agrégée sans cookies active (exemption CNIL).";
      btn.textContent = "Désactiver la mesure d'audience sur ce navigateur";
      btn.setAttribute("aria-pressed", "false");
      btn.classList.remove("is-opted-out");
    }
  }

  btn.addEventListener("click", function () {
    var nextDisabled = !readOptOutState();
    var ok = writeOptOutState(nextDisabled);
    if (!ok) {
      statusEl.textContent =
        "Impossible d'enregistrer votre choix (stockage navigateur bloqué). Activez l'option Do Not Track dans votre navigateur.";
      return;
    }
    renderState();
  });

  renderState();
})();
