/**
 * VigilSite Standalone Pricing Page Controller (/fr/tarifs/).
 *
 * Security invariants enforced throughout this module:
 * - Zero unsafe DOM sinks (textContent / classList / attribute updates only).
 * - Zero inline CSS mutations (uses semantic CSS classes and hidden attributes only).
 * - Zero persistent browser storage (stateless in-memory state only).
 * - Web3Forms submission with honeypot check and mailto fallback.
 */

const CONTACT_EMAIL = "lucien@vigilsite.com";
const WEB3FORMS_ENDPOINT = "https://api.web3forms.com/submit";

/**
 * Emit a cookieless Umami custom event when loaded (closed enum values only; zero PII/SIRET).
 * @param {string} eventName
 * @param {Record<string, string>} [props]
 */
function trackEvent(eventName, props) {
  if (typeof window === "undefined" || !window.umami || typeof window.umami.track !== "function") {
    return;
  }
  try {
    if (props && Object.keys(props).length > 0) {
      window.umami.track(eventName, props);
    } else {
      window.umami.track(eventName);
    }
  } catch {
    // Non-blocking analytics guard.
  }
}
// Public Web3Forms form identifier (client-side safe, bound server-side to lucien@vigilsite.com).
const WEB3FORMS_ACCESS_KEY = "be99c3fb-d6d0-4349-86a9-faa4eb5f2aa5";

const SIRET_14_RE = /\b\d{14}\b/;

const PRICING_DATA = {
  annual: {
    essentiel_25: {
      amount: "75 € HT",
      billing: "Facturé 900 € HT / an · 2 mois offerts (180 € économisés)",
      meta: "Soit 3,00 € / SIRET / mois · Cabinets SSP, avocats et PME.",
      option: "Essentiel (25 SIRET) — 900 € HT/an",
      pill: "Sélection : Essentiel · Annuel · 900 € HT / an (2 mois offerts)",
    },
    portfolio_100: {
      amount: "150 € HT",
      billing: "Facturé 1 800 € HT / an · 2 mois offerts (360 € économisés)",
      meta: "Soit 1,50 € / SIRET / mois · Assureurs, courtiers et foncières 1510.",
      pack: "+50 €",
      option: "Portefeuille (100 SIRET) — 1 800 € HT/an",
      pill: "Sélection : Portefeuille · Annuel · 1 800 € HT / an (2 mois offerts)",
    },
    enterprise_500: {
      amount: "325 € HT",
      billing: "Facturé 3 900 € HT / an · 2 mois offerts (780 € économisés)",
      meta: "Soit 0,65 € / SIRET / mois · Assureurs et grands groupes (interne).",
      option: "Entreprise (500 SIRET) — 3 900 € HT/an",
      pill: "Sélection : Entreprise · Annuel · 3 900 € HT / an (2 mois offerts)",
    },
    pilot_60d: {
      option: "Pilote dédié 60 jours — Sur cadrage",
      pill: "Sélection : Pilote dédié 60 jours · Sur cadrage",
    },
    oem_api: {
      option: "Licence OEM / API — Sur devis (dès 9 000 € HT/an · contrat annuel)",
      pill: "Sélection : Licence OEM / API · Contrat annuel · Dès 9 000 € HT / an",
    },
    liveMsg:
      "Facturation annuelle sélectionnée (2 mois offerts) : Essentiel 75 € HT/mois, Portefeuille 150 € HT/mois, Entreprise 325 € HT/mois.",
  },
  monthly: {
    essentiel_25: {
      amount: "90 € HT",
      billing: "Facturation mensuelle · sans engagement",
      meta: "Soit 3,60 € / SIRET / mois · Cabinets SSP, avocats et PME.",
      option: "Essentiel (25 SIRET) — 90 € HT/mois",
      pill: "Sélection : Essentiel · Mensuel · 90 € HT / mois",
    },
    portfolio_100: {
      amount: "180 € HT",
      billing: "Facturation mensuelle · sans engagement",
      meta: "Soit 1,80 € / SIRET / mois · Assureurs, courtiers et foncières 1510.",
      pack: "+60 €",
      option: "Portefeuille (100 SIRET) — 180 € HT/mois",
      pill: "Sélection : Portefeuille · Mensuel · 180 € HT / mois",
    },
    enterprise_500: {
      amount: "390 € HT",
      billing: "Facturation mensuelle · sans engagement",
      meta: "Soit 0,78 € / SIRET / mois · Assureurs et grands groupes (interne).",
      option: "Entreprise (500 SIRET) — 390 € HT/mois",
      pill: "Sélection : Entreprise · Mensuel · 390 € HT / mois",
    },
    pilot_60d: {
      option: "Pilote dédié 60 jours — Sur cadrage",
      pill: "Sélection : Pilote dédié 60 jours · Sur cadrage",
    },
    oem_api: {
      option: "Licence OEM / API — Sur devis (dès 9 000 € HT/an · contrat annuel)",
      pill: "Sélection : Licence OEM / API · Contrat annuel · Dès 9 000 € HT / an",
    },
    liveMsg:
      "Facturation mensuelle sans engagement sélectionnée : Essentiel 90 € HT/mois, Portefeuille 180 € HT/mois, Entreprise 390 € HT/mois.",
  },
};

const TIER_DEFAULT_VOLUME = {
  essentiel_25: "6_25",
  portfolio_100: "25_100",
  enterprise_500: "250_500",
  pilot_60d: "25_100",
  oem_api: "oem_france",
};

const TIER_ALIASES = {
  essentiel: "essentiel_25",
  essentiel_25: "essentiel_25",
  portfolio: "portfolio_100",
  portefeuille: "portfolio_100",
  portfolio_100: "portfolio_100",
  enterprise: "enterprise_500",
  entreprise: "enterprise_500",
  enterprise_500: "enterprise_500",
  pilot: "pilot_60d",
  pilot_60d: "pilot_60d",
  pilote: "pilot_60d",
  oem: "oem_api",
  oem_api: "oem_api",
};

const state = {
  billingMode: "annual",
  selectedTier: "portfolio_100",
  drawerOpen: false,
  drawerOpener: null,
};

function prefersReducedMotion() {
  return (
    typeof window !== "undefined" &&
    typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches
  );
}

function setText(id, text) {
  const node = document.getElementById(id);
  if (node) {
    node.textContent = text;
  }
}

function setFeedback(message, isError = false) {
  const node = document.getElementById("pricing-feedback");
  if (!node) {
    return;
  }
  node.textContent = message;
  node.classList.toggle("is-error", isError);
}

function updateSelectionPill() {
  const tierSelect = document.getElementById("pricing-tier-select");
  const engSelect = document.getElementById("pricing-engagement-select");
  if (!tierSelect) {
    return;
  }
  const tier = tierSelect.value;
  state.selectedTier = tier;

  if (engSelect) {
    if (tier === "pilot_60d") {
      engSelect.value = "pilot_60d";
    } else if (tier === "oem_api" && engSelect.value === "pilot_60d") {
      engSelect.value = "subscription";
    }
  }

  const data = PRICING_DATA[state.billingMode];
  const basePill = (data[tier] && data[tier].pill) || data.portfolio_100.pill;
  if (engSelect && engSelect.value === "pilot_60d" && tier !== "pilot_60d") {
    setText(
      "pricing-selection-pill",
      `Sélection : Pilote dédié 60 jours → ${basePill.replace(/^Sélection\s*:\s*/, "")}`
    );
  } else {
    setText("pricing-selection-pill", basePill);
  }
}

function renderBillingMode(announce) {
  const mode = state.billingMode === "monthly" ? "monthly" : "annual";
  state.billingMode = mode;
  const data = PRICING_DATA[mode];

  document.querySelectorAll("[data-billing]").forEach((btn) => {
    const active = btn.getAttribute("data-billing") === mode;
    btn.setAttribute("aria-checked", String(active));
    btn.setAttribute("tabindex", active ? "0" : "-1");
    btn.classList.toggle("is-active", active);
  });

  setText("pr-essentiel-amount", data.essentiel_25.amount);
  setText("pr-essentiel-billing", data.essentiel_25.billing);
  setText("pr-essentiel-meta", data.essentiel_25.meta);

  setText("pr-portfolio-amount", data.portfolio_100.amount);
  setText("pr-portfolio-billing", data.portfolio_100.billing);
  setText("pr-portfolio-meta", data.portfolio_100.meta);
  setText("pr-portfolio-pack", data.portfolio_100.pack);

  setText("pr-enterprise-amount", data.enterprise_500.amount);
  setText("pr-enterprise-billing", data.enterprise_500.billing);
  setText("pr-enterprise-meta", data.enterprise_500.meta);

  const tierSelect = document.getElementById("pricing-tier-select");
  if (tierSelect) {
    Array.from(tierSelect.options).forEach((opt) => {
      if (data[opt.value] && data[opt.value].option) {
        opt.textContent = data[opt.value].option;
      }
    });
  }

  updateSelectionPill();
  if (announce) {
    setText("tarifs-billing-live", data.liveMsg);
  }
}

function selectTier(tierId, shouldScroll) {
  const resolved = TIER_ALIASES[String(tierId || "").toLowerCase()] || "portfolio_100";
  const tierSelect = document.getElementById("pricing-tier-select");
  const engSelect = document.getElementById("pricing-engagement-select");
  const volSelect = document.getElementById("pricing-volume-select");

  if (tierSelect) {
    tierSelect.value = resolved;
  }
  if (engSelect) {
    engSelect.value = resolved === "pilot_60d" ? "pilot_60d" : "subscription";
  }
  if (volSelect && TIER_DEFAULT_VOLUME[resolved]) {
    volSelect.value = TIER_DEFAULT_VOLUME[resolved];
  }
  updateSelectionPill();

  if (shouldScroll) {
    const quoteCard = document.getElementById("devis");
    if (quoteCard) {
      quoteCard.scrollIntoView({
        behavior: prefersReducedMotion() ? "auto" : "smooth",
        block: "start",
      });
    }
    const emailInput = document.getElementById("pricing-email-input");
    if (emailInput) {
      window.setTimeout(() => {
        emailInput.focus({ preventScroll: true });
      }, 150);
    }
  }
}

function readUrlPrefill() {
  const params = new URLSearchParams(window.location.search);
  const rawBilling = (params.get("billing") || "").trim().toLowerCase();
  if (rawBilling === "monthly" || rawBilling === "mensuel") {
    state.billingMode = "monthly";
  }

  const rawTier = (params.get("tier") || "").trim().toLowerCase();
  const hash = (window.location.hash || "").trim().toLowerCase();
  if (rawTier && TIER_ALIASES[rawTier]) {
    selectTier(rawTier, false);
  } else if (hash === "#oem") {
    selectTier("oem_api", false);
  }
}

function buildQuoteFallbackBody(payload) {
  return [
    "Bonjour,",
    "",
    "Demande de devis depuis vigilsite.com/fr/tarifs/ :",
    "",
    `Sélection : ${payload.selection}`,
    `Périodicité : ${payload.periodicite}`,
    `Mode d'engagement : ${payload.engagement}`,
    `Volume estimé : ${payload.volume}`,
    `Entreprise : ${payload.entreprise}`,
    `Email professionnel : ${payload.email}`,
    `Contexte : ${payload.contexte || "Non précisé"}`,
  ].join("\n");
}

async function handleQuoteSubmit(event) {
  event.preventDefault();
  const botcheck = document.getElementById("pricing-botcheck");
  if (botcheck && botcheck.checked) {
    return;
  }

  const email = (document.getElementById("pricing-email-input")?.value || "").trim();
  const company = (document.getElementById("pricing-company-input")?.value || "").trim();
  const contextText = (document.getElementById("pricing-context-input")?.value || "").trim();
  const tierSelect = document.getElementById("pricing-tier-select");
  const engSelect = document.getElementById("pricing-engagement-select");
  const volSelect = document.getElementById("pricing-volume-select");

  if (!email || !company) {
    setFeedback("Merci de renseigner votre email professionnel et votre entreprise.", true);
    return;
  }
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    setFeedback("Adresse email professionnelle invalide.", true);
    return;
  }
  if (SIRET_14_RE.test(contextText)) {
    setFeedback(
      "Par confidentialité, n'indiquez pas de numéro SIRET à 14 chiffres dans ce champ libre.",
      true
    );
    return;
  }

  const tierCode = tierSelect ? tierSelect.value || "portfolio_100" : "portfolio_100";
  const tierLabel = tierSelect ? tierSelect.options[tierSelect.selectedIndex]?.textContent || "" : "";
  const engLabel = engSelect ? engSelect.options[engSelect.selectedIndex]?.textContent || "" : "";
  const volLabel = volSelect ? volSelect.options[volSelect.selectedIndex]?.textContent || "" : "";
  const selectionPill = document.getElementById("pricing-selection-pill")?.textContent || tierLabel;

  const submitBtn = document.getElementById("pricing-submit-btn");
  const prevLabel = submitBtn ? submitBtn.textContent : "";
  const subject = `VigilSite — Devis / Cadrage (${tierLabel} · ${company})`;

  const payload = {
    access_key: WEB3FORMS_ACCESS_KEY,
    subject,
    from_name: "VigilSite — Page Tarifs",
    replyto: email,
    email,
    entreprise: company,
    palier: tierLabel,
    periodicite: state.billingMode === "monthly" ? "Mensuel" : "Annuel (2 mois offerts)",
    engagement: engLabel,
    volume: volLabel,
    selection: selectionPill,
    contexte: contextText || "Non précisé",
    source_page: "/fr/tarifs/",
  };

  if (submitBtn) {
    submitBtn.disabled = true;
    submitBtn.textContent = "Envoi en cours…";
  }
  setFeedback("");

  try {
    const response = await fetch(WEB3FORMS_ENDPOINT, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify(payload),
    });
    const result = await response.json();
    if (!response.ok || !result.success) {
      throw new Error(result.message || `HTTP ${response.status}`);
    }
    const formEl = document.getElementById("pricing-quote-form");
    if (formEl) {
      formEl.reset();
    }
    trackEvent("pricing_quote_submitted", { tier: tierCode, period: state.billingMode });
    renderBillingMode(false);
    setFeedback(
      "Merci, votre demande de devis a bien été transmise. Nous revenons vers vous sous 24 h ouvrées."
    );
  } catch {
    setFeedback("Envoi direct indisponible — ouverture de votre messagerie en secours.", true);
    const body = encodeURIComponent(buildQuoteFallbackBody(payload));
    window.location.href = `mailto:${CONTACT_EMAIL}?subject=${encodeURIComponent(subject)}&body=${body}`;
  } finally {
    if (submitBtn) {
      submitBtn.disabled = false;
      submitBtn.textContent = prevLabel;
    }
  }
}

function initMobileDrawer() {
  const openBtn = document.getElementById("mobile-menu-open");
  const closeBtn = document.getElementById("mobile-menu-close");
  const drawer = document.getElementById("mobile-nav-drawer");
  const backdrop = document.getElementById("mobile-drawer-backdrop");
  if (!openBtn || !drawer || !backdrop) {
    return;
  }

  const closeDrawer = (restoreFocus) => {
    if (!state.drawerOpen) {
      return;
    }
    state.drawerOpen = false;
    drawer.hidden = true;
    backdrop.hidden = true;
    openBtn.setAttribute("aria-expanded", "false");
    if (restoreFocus && state.drawerOpener && state.drawerOpener.isConnected) {
      state.drawerOpener.focus();
    }
    state.drawerOpener = null;
  };

  const openDrawer = () => {
    state.drawerOpen = true;
    state.drawerOpener = openBtn;
    drawer.hidden = false;
    backdrop.hidden = false;
    openBtn.setAttribute("aria-expanded", "true");
    if (closeBtn) {
      closeBtn.focus();
    }
  };

  openBtn.addEventListener("click", openDrawer);
  if (closeBtn) {
    closeBtn.addEventListener("click", () => closeDrawer(true));
  }
  backdrop.addEventListener("click", () => closeDrawer(true));
  drawer.querySelectorAll("a").forEach((link) => {
    link.addEventListener("click", () => closeDrawer(false));
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && state.drawerOpen) {
      event.preventDefault();
      closeDrawer(true);
    }
  });
}

function init() {
  const yearEl = document.getElementById("footer-year");
  if (yearEl) {
    yearEl.textContent = String(new Date().getFullYear());
  }

  initMobileDrawer();

  const billingGroup = document.getElementById("tarifs-billing-group");
  const billingBtns = Array.from(document.querySelectorAll("[data-billing]"));
  billingBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      const nextPeriod = btn.getAttribute("data-billing") || "annual";
      if (state.billingMode !== nextPeriod) {
        trackEvent("pricing_billing_toggle", { period: nextPeriod });
      }
      state.billingMode = nextPeriod;
      renderBillingMode(true);
    });
  });

  if (billingGroup) {
    billingGroup.addEventListener("keydown", (event) => {
      const idx = billingBtns.indexOf(document.activeElement);
      if (idx < 0) {
        return;
      }
      let nextIdx = -1;
      if (event.key === "ArrowRight" || event.key === "ArrowDown") {
        nextIdx = (idx + 1) % billingBtns.length;
      } else if (event.key === "ArrowLeft" || event.key === "ArrowUp") {
        nextIdx = (idx - 1 + billingBtns.length) % billingBtns.length;
      }
      if (nextIdx >= 0) {
        event.preventDefault();
        const target = billingBtns[nextIdx];
        state.billingMode = target.getAttribute("data-billing") || "annual";
        renderBillingMode(true);
        target.focus();
      }
    });
  }

  document.querySelectorAll("[data-select-tier]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const tierCode = btn.getAttribute("data-select-tier") || "portfolio_100";
      trackEvent("pricing_tier_select", { tier: tierCode });
      selectTier(tierCode, true);
    });
  });

  const tierSelect = document.getElementById("pricing-tier-select");
  if (tierSelect) {
    tierSelect.addEventListener("change", updateSelectionPill);
  }
  const engSelect = document.getElementById("pricing-engagement-select");
  if (engSelect) {
    engSelect.addEventListener("change", updateSelectionPill);
  }

  const form = document.getElementById("pricing-quote-form");
  if (form) {
    form.addEventListener("submit", handleQuoteSubmit);
  }

  readUrlPrefill();
  renderBillingMode(false);
}

document.addEventListener("DOMContentLoaded", init);
