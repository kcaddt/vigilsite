/**
 * VigilSite V0 Static Sandbox — Pure Vanilla ES Module.
 *
 * Security invariants enforced throughout this file:
 * - Zero unsafe DOM sinks (strictly createElement / textContent / replaceChildren).
 * - Strict allow-list validation on every external Georisques PDF URL.
 * - CSV formula-injection neutralization before client-side file download.
 */

const CONTACT_EMAIL = "lucien@vigilsite.com";
const WEB3FORMS_ENDPOINT = "https://api.web3forms.com/submit";
// Public Web3Forms form identifier (client-side safe, bound server-side to lucien@vigilsite.com).
const WEB3FORMS_ACCESS_KEY = "be99c3fb-d6d0-4349-86a9-faa4eb5f2aa5";
const DATA_URL = "./data/sample_250.json";
const ALLOWED_PDF_HOSTS = new Set(["www.georisques.gouv.fr", "georisques.gouv.fr"]);

const ACT_TYPE_LABELS_FR = {
  INSPECTION_REPORT: "Rapport d'inspection",
  APMD_FORMAL_NOTICE: "Mise en demeure",
  LIFTING_ORDER: "Levée",
  SANCTION_FINE_OR_SUSPENSION: "Sanction / Astreinte",
  APC_COMPLEMENTARY_ORDER: "AP complémentaire",
  AUTHORIZATION_ORDER: "Autorisation",
};

const INSPECTOR_FOLLOWUP_LABELS_FR = {
  PROPOSED_APMD: "Proposition APMD",
  ADMIN_FOLLOWUP: "Suites administratives",
  COMPLIANT: "Conforme / Aucune suite",
  UNKNOWN: "Suites non précisées",
};

const ENFORCEMENT_FALLBACK_LABELS_FR = {
  LIFTED: "Levée publiée",
  SANCTIONED: "Sanction / Astreinte",
  OVERDUE: "Échéance dépassée (sans levée publiée)",
  OPEN: "En cours (sans levée publiée)",
};

const SEVERITY_LABELS_FR = {
  CRITICAL: "Critique",
  MAJOR: "Majeur",
  MINOR: "Mineur",
};

const SEVESO_LABELS_FR = {
  SEUIL_HAUT: "Seveso Seuil Haut",
  SEUIL_BAS: "Seveso Seuil Bas",
};

const REGIME_LABELS_FR = {
  AUTORISATION: "Autorisation",
  ENREGISTREMENT: "Enregistrement",
  DECLARATION: "Déclaration",
};

const CATEGORY_LABELS_FR = {
  FIRE_SAFETY_SPRINKLER: "Incendie / APSAD",
  RETENTION_CONTAINMENT: "Rétention / Confinement",
  WATER_DISCHARGE_VLE: "Eau / Piézomètres",
  AIR_EMISSIONS_VLE: "Rejets Air / VLE",
  PFAS_HAZARDOUS_SUBSTANCES: "PFAS / Substances",
  UNLABELED_OR_ILLEGAL_STORAGE: "Stockage non conforme",
  WASTE_MANAGEMENT: "Déchets / Filières",
  NOISE_NUISANCE: "Nuisances sonores",
  ADMINISTRATIVE_DECLARATION: "Régularisation",
  OTHER: "Autre prescription",
};

const PRESET_QUERIES = [
  { label: "ARKEMA", query: "ARKEMA" },
  { label: "LUBRIZOL", query: "LUBRIZOL" },
  { label: "ROQUETTE", query: "ROQUETTE" },
];

const SVG_NS = "http://www.w3.org/2000/svg";

// Verified simplified WGS84 coastlines for Metropolitan France and Corsica (lon, lat)
const FRANCE_MAINLAND_POLY = [
  [2.38, 51.05],
  [2.55, 50.82],
  [3.25, 50.72],
  [4.15, 50.3],
  [4.85, 50.15],
  [5.82, 49.55],
  [6.36, 49.47],
  [7.6, 49.05],
  [8.23, 48.97],
  [7.8, 48.58],
  [7.58, 47.6],
  [7.13, 47.46],
  [6.14, 46.23],
  [6.87, 46.4],
  [7.05, 45.85],
  [6.73, 45.08],
  [7.0, 44.35],
  [7.53, 43.78],
  [7.27, 43.69],
  [6.65, 43.2],
  [5.93, 43.1],
  [5.37, 43.28],
  [4.85, 43.34],
  [3.88, 43.52],
  [3.15, 42.98],
  [3.17, 42.44],
  [1.75, 42.5],
  [0.1, 42.7],
  [-0.75, 42.92],
  [-1.78, 43.37],
  [-1.45, 43.68],
  [-1.25, 44.65],
  [-1.08, 45.57],
  [-1.16, 46.15],
  [-1.82, 46.5],
  [-2.22, 47.27],
  [-3.36, 47.72],
  [-4.73, 48.04],
  [-4.77, 48.42],
  [-3.98, 48.73],
  [-2.02, 48.65],
  [-1.51, 48.64],
  [-1.94, 49.72],
  [-1.25, 49.68],
  [-1.12, 49.38],
  [0.1, 49.49],
  [0.28, 49.76],
  [1.08, 49.93],
  [1.58, 50.22],
  [1.58, 50.87],
];

const CORSICA_POLY = [
  [9.4, 43.0],
  [9.55, 42.2],
  [9.26, 41.38],
  [8.72, 41.78],
  [8.56, 42.45],
  [9.1, 42.75],
];

// Public client-side CARTO Basemaps key (Positron light_all@2x tiles).
const CARTO_BASEMAPS_KEY = "cb1_5ocn_1_3d216529a77c3f5b7149011c";
const CARTO_HOSTS = [
  "a.basemaps.cartocdn.com",
  "b.basemaps.cartocdn.com",
  "c.basemaps.cartocdn.com",
  "d.basemaps.cartocdn.com",
];

const SEVERITY_RANK = {
  CRITICAL: 3,
  MAJOR: 2,
  MINOR: 1,
};

const MAP_CATEGORY_SPEC = {
  FIRE_SAFETY_SPRINKLER: { key: "fire", specificity: 2 },
  RETENTION_CONTAINMENT: { key: "fire", specificity: 2 },
  WATER_DISCHARGE_VLE: { key: "water", specificity: 2 },
  AIR_EMISSIONS_VLE: { key: "water", specificity: 2 },
  PFAS_HAZARDOUS_SUBSTANCES: { key: "water", specificity: 2 },
  WASTE_MANAGEMENT: { key: "waste", specificity: 2 },
  UNLABELED_OR_ILLEGAL_STORAGE: { key: "waste", specificity: 2 },
  ADMINISTRATIVE_DECLARATION: { key: "admin", specificity: 1 },
  NOISE_NUISANCE: { key: "admin", specificity: 1 },
  OTHER: { key: "admin", specificity: 0 },
};

const FILTER_TO_MAP_CATEGORY = {
  FIRE: "fire",
  WATER_AIR: "water",
  WASTE: "waste",
  ADMIN: "admin",
};

const ALLOWED_URL_FILTERS = new Set(["ALL", "FIRE", "WATER_AIR", "WASTE", "ADMIN", "SUSPENSION"]);
const ALLOWED_URL_TABS = new Set(["map", "risk", "portfolio", "dev"]);
const FRENCH_DEPT_CODE_RE = /^(?:0[1-9]|[1-8]\d|9[0-5]|2[ab])$/i;

// Single-parameter ?from= presets prevent multi-param &amp; links in static SEO HTML.
const FROM_SLUG_PRESETS = {
  "solutions-ssp": {
    profile: "Bureau d'études SSP / ICPE",
    need: "Recherche ponctuelle par SIRET",
  },
  "solutions-assureurs": {
    profile: "Assureur / Courtier",
    need: "Veille et alertes sur portefeuille",
  },
  "solutions-foncieres": {
    profile: "Foncière / Investisseur",
    need: "Veille et alertes sur portefeuille",
  },
  "solutions-avocats": {
    profile: "Avocat / Conseil",
    need: "Recherche ponctuelle par SIRET",
  },
  "solutions-saas": {
    profile: "Éditeur SaaS EHS / KYB",
    need: "Intégration API / Webhook",
  },
  api: {
    profile: "Éditeur SaaS EHS / KYB",
    need: "Intégration API / Webhook",
  },
  mcp: {
    profile: "Éditeur SaaS EHS / KYB",
    need: "Intégration API / Webhook",
  },
  barometre: {
    profile: "Bureau d'études SSP / ICPE",
    need: "Veille et alertes sur portefeuille",
  },
  observatoire: {
    profile: "Bureau d'études SSP / ICPE",
    need: "Veille et alertes sur portefeuille",
  },
  "guide-l171-8": {
    profile: "Avocat / Conseil",
    need: "Veille et alertes sur portefeuille",
  },
  "guide-1510": {
    profile: "Foncière / Investisseur",
    need: "Veille et alertes sur portefeuille",
  },
  "guide-api-ocr": {
    profile: "Éditeur SaaS EHS / KYB",
    need: "Intégration API / Webhook",
  },
  "guide-due-diligence": {
    profile: "Bureau d'études SSP / ICPE",
    need: "Recherche ponctuelle par SIRET",
  },
  "independent-access": {
    profile: "Autre",
    need: "Veille et alertes sur portefeuille",
  },
};

const TILE_SIZE = 256;
const DEFAULT_MAP_VIEW = {
  centerLat: 46.35,
  centerLon: 2.45,
  zoom: 5.45,
  minZoom: 4.5,
  maxZoom: 13,
};

const tileCache = new Map();

const state = {
  records: [],
  filtered: [],
  selectedSiteId: null,
  heroRecords: [],
  heroIndex: 0,
  heroPaused: false,
  query: "",
  requestedSiret: "",
  activeFilter: "ALL",
  activeView: "map",
  activeDevFormat: "webhook",
  mapCenterLat: DEFAULT_MAP_VIEW.centerLat,
  mapCenterLon: DEFAULT_MAP_VIEW.centerLon,
  mapZoom: DEFAULT_MAP_VIEW.zoom,
  mapUserZoomed: false,
  mapSuppressClick: false,
  urlContext: null,
};

const HERO_FLAGSHIP_KEYS = ["arkema", "lubrizol", "roquette"];
const HERO_ROTATION_MS = 5500;
let heroRotationTimer = null;

const TOUR_STEPS = ["portfolio", "dossier", "deadlines", "connectors"];
const TOUR_SITE_IDS = ["0003900069", "0005205103", "0003700143", "0003013111"];
const TOUR_AUTOPLAY_MS = 6500;
const TOUR_STEP_META = {
  portfolio: {
    stepLabel: "Étape 1 / 4",
    url: "app.vigilsite.com/",
    title: "Portefeuille",
    sub: "4 établissements suivis · triés par urgence réglementaire",
  },
  dossier: {
    stepLabel: "Étape 2 / 4",
    url: "app.vigilsite.com/dossier/0005205103",
    title: "Fiche DREAL et Synthèse IA",
    sub: "Synthèse IA, motifs extraits à la page et lien PDF officiel",
  },
  deadlines: {
    stepLabel: "Étape 3 / 4",
    url: "app.vigilsite.com/echeances",
    title: "Échéances",
    sub: "Calendrier chronologique des délais critiques et export CSV",
  },
  connectors: {
    stepLabel: "Étape 4 / 4",
    url: "app.vigilsite.com/connecteurs",
    title: "Connecteurs",
    sub: "Alertes Teams, Slack, CRM, Power BI, API REST et MCP (sur cadrage)",
  },
};
let tourActiveStep = "portfolio";
let tourSelectedSiteId = "0005205103";
let tourPlaying = false;
let tourPausedByHover = false;
let tourAutoplayTimer = null;
let mobileDrawerOpen = false;
let mobileDrawerOpener = null;

/**
 * Validate that an external PDF link points strictly to an HTTPS Georisques host.
 * @param {string} rawUrl
 * @returns {string | null}
 */
function sanitizeGeorisquesUrl(rawUrl) {
  if (typeof rawUrl !== "string" || !rawUrl.trim()) {
    return null;
  }
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "https:" || !ALLOWED_PDF_HOSTS.has(parsed.hostname)) {
      return null;
    }
    return parsed.href;
  } catch {
    return null;
  }
}

/**
 * Neutralize spreadsheet formula injection (=, +, -, @, tab, CR) and quote RFC 4180 cells.
 * @param {unknown} value
 * @returns {string}
 */
function sanitizeCsvCell(value) {
  let str = value === null || value === undefined ? "" : String(value);
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\n\r]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

/**
 * Create a DOM element with safe textContent and attributes (no raw HTML injection).
 * @param {string} tag
 * @param {Record<string, string>} [attrs]
 * @param {string | null} [text]
 * @returns {HTMLElement}
 */
function el(tag, attrs = {}, text = null) {
  const node = document.createElement(tag);
  for (const [key, val] of Object.entries(attrs)) {
    node.setAttribute(key, val);
  }
  if (text !== null) {
    node.textContent = text;
  }
  return node;
}

/**
 * Check whether the user agent requests reduced motion.
 * @returns {boolean}
 */
function prefersReducedMotion() {
  return (
    typeof window !== "undefined" &&
    typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches
  );
}

/**
 * Build a neutral-surface OK badge with a 6px green status dot (never a filled green pill).
 * @param {string} label
 * @returns {HTMLElement}
 */
function buildOkStatusBadge(label) {
  const badge = el("span", { class: "badge badge-ok" });
  badge.append(
    el("span", { class: "status-dot", "aria-hidden": "true" }),
    document.createTextNode(label)
  );
  return badge;
}

/**
 * Build a motif badge prefixed by a vivid 7px dot matching the map pin color.
 * @param {string} ncCategory
 * @returns {HTMLElement}
 */
function buildCategoryBadge(ncCategory) {
  const spec = MAP_CATEGORY_SPEC[ncCategory] || { key: "admin", specificity: 0 };
  const label = CATEGORY_LABELS_FR[ncCategory] || ncCategory;
  const badge = el("span", { class: "badge" });
  badge.append(
    el("span", { class: `cat-dot is-${spec.key}`, "aria-hidden": "true" }),
    document.createTextNode(label)
  );
  return badge;
}

/**
 * Format a numeric value with French locale thousands separators (no trailing .0).
 * @param {unknown} value
 * @returns {string}
 */
function formatFrNumber(value) {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    return "";
  }
  const maximumFractionDigits = Number.isInteger(value) ? 0 : 2;
  return new Intl.NumberFormat("fr-FR", {
    maximumFractionDigits,
  }).format(value);
}

/**
 * Format a Euro amount using French locale separators.
 * @param {unknown} amount
 * @returns {string}
 */
function formatEur(amount) {
  if (typeof amount !== "number" || !Number.isFinite(amount)) {
    return "";
  }
  return `${formatFrNumber(amount)} €`;
}

/**
 * Format quantified capacity/surface for a detailed ICPE rubrique row.
 * @param {Record<string, any>} rubrique
 * @returns {string}
 */
function formatRubriqueCapacity(rubrique) {
  if (!rubrique || typeof rubrique.quantity !== "number" || !Number.isFinite(rubrique.quantity)) {
    return "—";
  }
  const formattedQty = formatFrNumber(rubrique.quantity);
  const unit = typeof rubrique.unit === "string" ? rubrique.unit.trim() : "";
  return unit ? `${formattedQty} ${unit}` : formattedQty;
}

/**
 * Build a semantic lifecycle badge for a site's verified enforcement_status object.
 * @param {Record<string, any> | null | undefined} enforcementStatus
 * @returns {HTMLElement | null}
 */
function buildEnforcementStatusBadge(enforcementStatus) {
  if (!enforcementStatus || typeof enforcementStatus !== "object") {
    return null;
  }
  const code = String(enforcementStatus.code || "OPEN");
  const fullLabel =
    enforcementStatus.label_fr ||
    ENFORCEMENT_FALLBACK_LABELS_FR[code] ||
    ENFORCEMENT_FALLBACK_LABELS_FR.OPEN;
  const shortLabels = {
    OVERDUE: "Échéance dépassée",
    OPEN: "APMD en cours",
    SANCTIONED: "Sanction publiée",
    LIFTED: "Levée publiée",
  };
  const label = shortLabels[code] || fullLabel;
  if (code === "LIFTED") {
    const badge = buildOkStatusBadge(label);
    badge.title = fullLabel;
    return badge;
  }
  if (code === "SANCTIONED") {
    return el("span", { class: "badge badge-danger", title: fullLabel }, label);
  }
  if (code === "OVERDUE") {
    return el("span", { class: "badge badge-warn", title: fullLabel }, label);
  }
  return el("span", { class: "badge badge-brand", title: fullLabel }, label);
}

/**
 * Format an ISO YYYY-MM-DD timestamp/date into DD/MM/YYYY for French UI display.
 * @param {string | null | undefined} raw
 * @returns {string}
 */
function formatFrDateShort(raw) {
  if (typeof raw !== "string") {
    return "";
  }
  const m = raw.trim().match(/^(\d{4})-(\d{2})-(\d{2})/);
  return m ? `${m[3]}/${m[2]}/${m[1]}` : "";
}

/**
 * Build the app-parity Synthèse IA card strictly via safe DOM / SVG APIs.
 * @param {Record<string, any>} rec
 * @returns {HTMLElement | null}
 */
function buildAiSummaryCard(rec) {
  const text = typeof rec.ai_summary === "string" ? rec.ai_summary.trim() : "";
  if (!text) {
    return null;
  }
  const card = el("section", { class: "ai-summary-card", "aria-label": "Synthèse IA" });
  const head = el("div", { class: "ai-summary-head" });
  const left = el("div", { class: "ai-summary-head-left" });
  const icon = svgEl("svg", {
    width: 14,
    height: 14,
    viewBox: "0 0 16 16",
    fill: "none",
    stroke: "currentColor",
    "stroke-width": "1.5",
    class: "ai-summary-icon",
    "aria-hidden": "true",
  });
  icon.append(svgEl("path", { d: "M8 1.5l1.6 4.9L14.5 8l-4.9 1.6L8 14.5l-1.6-4.9L1.5 8l4.9-1.6L8 1.5z" }));
  left.append(icon, el("h4", { class: "ai-summary-title" }, "Synthèse IA"));
  head.append(left);
  const dateStr = formatFrDateShort(rec.ai_summary_generated_at);
  if (dateStr) {
    head.append(el("span", { class: "ai-summary-date" }, `Mise à jour le ${dateStr}`));
  }
  card.append(head, el("p", { class: "ai-summary-text" }, text));
  return card;
}

/**
 * Build a crisp French act-type badge for regulatory timeline entries.
 * @param {string | null | undefined} actType
 * @returns {HTMLElement}
 */
function buildActTypeBadge(actType) {
  const label = ACT_TYPE_LABELS_FR[actType] || actType || "Acte ICPE";
  if (actType === "LIFTING_ORDER") {
    return buildOkStatusBadge(label);
  }
  if (actType === "SANCTION_FINE_OR_SUSPENSION") {
    return el("span", { class: "badge badge-danger" }, label);
  }
  if (actType === "APMD_FORMAL_NOTICE") {
    return el("span", { class: "badge badge-brand" }, label);
  }
  return el("span", { class: "badge" }, label);
}

/**
 * Return a non-mutating newest-first copy of a site's regulatory timeline.
 * @param {Record<string, any>} rec
 * @returns {Array<Record<string, any>>}
 */
function getSortedTimeline(rec) {
  if (!rec || !Array.isArray(rec.timeline)) {
    return [];
  }
  return [...rec.timeline]
    .filter((entry) => entry && typeof entry === "object")
    .sort((a, b) => String(b.date || "").localeCompare(String(a.date || "")));
}

/**
 * Pick the most recent 2025-2026 Level 2 OCR'd inspection, lifting, or sanction entry.
 * @param {Record<string, any>} rec
 * @returns {Record<string, any> | null}
 */
function getLatestOcrTimelineEntry(rec) {
  const eligibleTypes = new Set([
    "INSPECTION_REPORT",
    "LIFTING_ORDER",
    "SANCTION_FINE_OR_SUSPENSION",
  ]);
  const sorted = getSortedTimeline(rec);
  const recentMatch = sorted.find(
    (entry) =>
      eligibleTypes.has(entry.act_type) &&
      entry.ocr_status === "EXTRACTED" &&
      entry.ocr_summary &&
      typeof entry.ocr_summary === "object" &&
      String(entry.date || "") >= "2025-01-01"
  );
  if (recentMatch) {
    return recentMatch;
  }
  return (
    sorted.find(
      (entry) =>
        eligibleTypes.has(entry.act_type) &&
        entry.ocr_status === "EXTRACTED" &&
        entry.ocr_summary &&
        typeof entry.ocr_summary === "object"
    ) || null
  );
}

/**
 * Build compact API/Webhook/MCP snippet for the latest OCR'd inspection/lifting/sanction event.
 * @param {Record<string, any>} rec
 * @returns {Record<string, any> | null}
 */
function buildLatestOcrSnippet(rec) {
  const entry = getLatestOcrTimelineEntry(rec);
  if (!entry) {
    return null;
  }
  return {
    date: entry.date || null,
    act_type: entry.act_type || null,
    title: entry.title || ACT_TYPE_LABELS_FR[entry.act_type] || null,
    source_pdf_url: sanitizeGeorisquesUrl(entry.source_pdf_url) || null,
    ocr_summary: entry.ocr_summary,
  };
}

/**
 * Build structured safe DOM children for a Level 2 OCR summary (inspection, lifting, sanction).
 * @param {Record<string, any>} entry
 * @returns {Array<HTMLElement>}
 */
function buildOcrSummaryNodes(entry) {
  const ocr = entry && entry.ocr_summary;
  if (!ocr || typeof ocr !== "object") {
    return [];
  }
  const nodes = [];
  const metaRow = el("div", { class: "timeline-ocr-meta" });

  if (entry.act_type === "INSPECTION_REPORT") {
    const hasMaj =
      typeof ocr.major_non_conformities_count === "number" &&
      Number.isFinite(ocr.major_non_conformities_count);
    const hasMin =
      typeof ocr.minor_observations_count === "number" &&
      Number.isFinite(ocr.minor_observations_count);
    const countParts = [];
    if (hasMaj) {
      const n = ocr.major_non_conformities_count;
      countParts.push(`${formatFrNumber(n)} NC majeure${n > 1 ? "s" : ""}`);
    }
    if (hasMin) {
      const m = ocr.minor_observations_count;
      countParts.push(`${formatFrNumber(m)} observation${m > 1 ? "s" : ""}`);
    }
    if (countParts.length > 0) {
      const badgeCls = hasMaj && ocr.major_non_conformities_count > 0 ? "badge badge-warn" : "badge";
      metaRow.append(el("span", { class: badgeCls }, countParts.join(" · ")));
    }

    if (
      ocr.inspector_followup &&
      ocr.inspector_followup !== "UNKNOWN" &&
      INSPECTOR_FOLLOWUP_LABELS_FR[ocr.inspector_followup]
    ) {
      const followupLabel = `Suites DREAL : ${INSPECTOR_FOLLOWUP_LABELS_FR[ocr.inspector_followup]}`;
      if (ocr.inspector_followup === "PROPOSED_APMD") {
        metaRow.append(el("span", { class: "badge badge-danger" }, followupLabel));
      } else if (ocr.inspector_followup === "ADMIN_FOLLOWUP") {
        metaRow.append(el("span", { class: "badge badge-warn" }, followupLabel));
      } else if (ocr.inspector_followup === "COMPLIANT") {
        metaRow.append(buildOkStatusBadge(followupLabel));
      }
    }
  } else if (entry.act_type === "LIFTING_ORDER") {
    metaRow.append(buildOkStatusBadge("Levée vérifiée"));
    if (ocr.lifted_apmd_date) {
      metaRow.append(el("span", { class: "badge" }, `APMD du ${ocr.lifted_apmd_date}`));
    }
  } else if (entry.act_type === "SANCTION_FINE_OR_SUSPENSION") {
    metaRow.append(el("span", { class: "badge badge-danger" }, "Sanction"));
    if (typeof ocr.sanction_amount_eur === "number" && ocr.sanction_amount_eur > 0) {
      metaRow.append(
        el("span", { class: "badge badge-danger" }, `Amende ${formatEur(ocr.sanction_amount_eur)}`)
      );
    }
    if (typeof ocr.daily_astreinte_eur === "number" && ocr.daily_astreinte_eur > 0) {
      metaRow.append(
        el(
          "span",
          { class: "badge badge-danger" },
          `Astreinte ${formatEur(ocr.daily_astreinte_eur)}/j`
        )
      );
    }
  }

  if (typeof ocr.source_pdf_page === "number" && ocr.source_pdf_page >= 1) {
    metaRow.append(el("span", { class: "badge" }, `p. ${ocr.source_pdf_page}`));
  }

  if (metaRow.childNodes.length > 0) {
    nodes.push(metaRow);
  }

  if (typeof ocr.summary === "string" && ocr.summary.trim()) {
    nodes.push(el("p", { class: "timeline-ocr-summary" }, ocr.summary.trim()));
  }

  if (Array.isArray(ocr.themes) && ocr.themes.length > 0) {
    const themesRow = el("div", { class: "timeline-ocr-themes" });
    for (const theme of ocr.themes.slice(0, 4)) {
      if (typeof theme === "string" && theme.trim()) {
        themesRow.append(el("span", { class: "badge" }, theme.trim()));
      }
    }
    if (themesRow.childNodes.length > 0) {
      nodes.push(themesRow);
    }
  }

  return nodes;
}

/**
 * Wrap OCR summary nodes inside a bordered .timeline-ocr-box container.
 * @param {Record<string, any>} entry
 * @returns {HTMLElement | null}
 */
function buildTimelineOcrBox(entry) {
  if (!entry || entry.ocr_status !== "EXTRACTED" || !entry.ocr_summary) {
    return null;
  }
  const children = buildOcrSummaryNodes(entry);
  if (!children.length) {
    return null;
  }
  const box = el("div", { class: "timeline-ocr-box" });
  box.append(...children);
  return box;
}

function normalizeText(value) {
  return String(value || "")
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .trim();
}

function formatDeadline(nc) {
  if (nc.compliance_deadline_date) {
    return `Avant le ${nc.compliance_deadline_date}`;
  }
  if (nc.compliance_deadline_months) {
    return `${nc.compliance_deadline_months} mois`;
  }
  return "Sans délai";
}

function earliestDeadlineLabel(rec) {
  const ncs = rec.non_conformities || [];
  const dates = ncs.map((n) => n.compliance_deadline_date).filter(Boolean).sort();
  if (dates.length > 0) {
    return dates[0];
  }
  const months = ncs
    .map((n) => n.compliance_deadline_months)
    .filter((m) => typeof m === "number" && m > 0)
    .sort((a, b) => a - b);
  if (months.length > 0) {
    return `${months[0]} mois`;
  }
  return "Sans délai";
}

/**
 * Classify a site into one of 4 vivid map pin categories based on its primary non-conformity.
 * Concrete technical motifs (fire/water/waste) outrank generic OTHER/administrative entries.
 * @param {Record<string, any>} rec
 * @returns {"fire" | "water" | "waste" | "admin"}
 */
function classifyMapCategory(rec) {
  const ncs = rec.non_conformities || [];
  if (!ncs.length) {
    return "admin";
  }
  let bestKey = "admin";
  let bestSpec = -1;
  let bestSev = -1;
  for (const nc of ncs) {
    const spec = MAP_CATEGORY_SPEC[nc.category] || { key: "admin", specificity: 0 };
    const sev = SEVERITY_RANK[nc.severity] || 0;
    if (spec.specificity > bestSpec || (spec.specificity === bestSpec && sev > bestSev)) {
      bestKey = spec.key;
      bestSpec = spec.specificity;
      bestSev = sev;
    }
  }
  return bestKey;
}

/**
 * Return all distinct vivid map category keys present across a site's non-conformities.
 * @param {Record<string, any>} rec
 * @returns {Set<"fire" | "water" | "waste" | "admin">}
 */
function getRecordMapCategories(rec) {
  const ncs = rec.non_conformities || [];
  if (!ncs.length) {
    return new Set(["admin"]);
  }
  const keys = new Set();
  for (const nc of ncs) {
    const spec = MAP_CATEGORY_SPEC[nc.category] || { key: "admin", specificity: 0 };
    keys.add(spec.key);
  }
  return keys;
}

/**
 * Return True when any non-conformity on the site belongs to the given map category key.
 * @param {Record<string, any>} rec
 * @param {"fire" | "water" | "waste" | "admin"} catKey
 * @returns {boolean}
 */
function hasMapCategory(rec, catKey) {
  return getRecordMapCategories(rec).has(catKey);
}

/**
 * Resolve the pin fill color for a site: uses the active category filter when filtered
 * so multi-motif sites match the active layer, otherwise uses the site's dominant motif.
 * @param {Record<string, any>} rec
 * @param {string} activeFilter
 * @returns {"fire" | "water" | "waste" | "admin"}
 */
function resolveMarkerCategory(rec, activeFilter) {
  const forcedKey = FILTER_TO_MAP_CATEGORY[activeFilter];
  if (forcedKey && hasMapCategory(rec, forcedKey)) {
    return forcedKey;
  }
  return classifyMapCategory(rec);
}

function matchesQuickFilter(rec, filterCode) {
  const targetCat = FILTER_TO_MAP_CATEGORY[filterCode];
  if (targetCat) {
    return hasMapCategory(rec, targetCat);
  }
  if (filterCode === "SUSPENSION") {
    return Boolean(rec.financial_exposure && rec.financial_exposure.suspension_risk);
  }
  return true;
}

function matchesSearchQuery(rec, rawQuery) {
  const q = normalizeText(rawQuery);
  if (!q) {
    return true;
  }
  const loc = rec.location || {};
  // Exact 2-character department match avoids nationwide SIRET/postal-code substring false positives.
  if (FRENCH_DEPT_CODE_RE.test(q)) {
    return normalizeText(loc.department) === q;
  }
  const digitsOnly = q.replace(/\s+/g, "");
  const cls = rec.classification || {};
  const profile = rec.site_profile || {};
  const enforcement = rec.enforcement_status || {};
  const ncText = (rec.non_conformities || [])
    .map((n) => `${n.category} ${n.summary} ${n.referenced_article || ""}`)
    .join(" ");
  const rubText = Array.isArray(rec.rubriques_detailed)
    ? rec.rubriques_detailed.map((r) => `${r.code || ""} ${r.nature || ""}`).join(" ")
    : "";

  const searchable = normalizeText(
    [
      rec.site_id,
      rec.siret,
      rec.siren,
      rec.establishment_name,
      rec.parent_group_name,
      loc.municipality,
      loc.department,
      loc.postal_code,
      cls.regime,
      cls.seveso_status,
      (cls.rubriques || []).join(" "),
      rubText,
      profile.activity_status,
      profile.dreal_service,
      profile.naf_code,
      enforcement.label_fr,
      rec.act_type,
      ncText,
    ].join(" ")
  );

  if (searchable.includes(q)) {
    return true;
  }
  if (/^\d{9,14}$/.test(digitsOnly)) {
    return (rec.siret || "").includes(digitsOnly) || (rec.siren || "").includes(digitsOnly);
  }
  return false;
}

/**
 * Pick 3 distinct flagship verified records for the Hero diagram cycle (ARKEMA, LUBRIZOL, ROQUETTE).
 * @returns {Array<Record<string, any>>}
 */
function selectHeroRecords() {
  if (!state.records.length) {
    return [];
  }
  const picked = [];
  for (const key of HERO_FLAGSHIP_KEYS) {
    const match = state.records.find(
      (rec) =>
        normalizeText(rec.establishment_name).includes(key) &&
        !picked.some((item) => item.site_id === rec.site_id)
    );
    if (match) {
      picked.push(match);
    }
  }
  for (const rec of state.records) {
    if (picked.length >= 3) {
      break;
    }
    if (!picked.some((item) => item.site_id === rec.site_id)) {
      picked.push(rec);
    }
  }
  return picked;
}

/**
 * Populate the Hero diagram structured key-value rows and header link for a given record.
 * @param {Record<string, any>} record
 * @param {HTMLElement} kvList
 * @param {HTMLElement | null} fileMetaEl
 * @param {HTMLElement | null} pdfLinkEl
 */
function hydrateHeroOutput(record, kvList, fileMetaEl, pdfLinkEl) {
  const loc = record.location || {};
  const ncs = record.non_conformities || [];
  const leadNc = ncs[ncs.length - 1] || ncs[0] || null;
  const cleanName = String(record.establishment_name || "").replace(/\s+/g, " ").trim();

  if (fileMetaEl) {
    fileMetaEl.textContent = `Arrêté Géorisques · ${record.source_pdf_pages || "?"}p`;
  }
  if (pdfLinkEl) {
    const safePdfUrl = sanitizeGeorisquesUrl(record.source_pdf_url);
    if (safePdfUrl) {
      pdfLinkEl.setAttribute("href", safePdfUrl);
      pdfLinkEl.hidden = false;
    } else {
      pdfLinkEl.hidden = true;
    }
  }

  const rows = [
    ["SIRET", record.siret || "N/A", true, false],
    ["Site", `${cleanName} (${loc.department || "?"})`, false, false],
    [
      "Acte",
      `${ACT_TYPE_LABELS_FR[record.act_type] || "Arrêté ICPE"} · ${record.act_date || ""}`,
      false,
      false,
    ],
    [
      "Motif clé",
      leadNc ? CATEGORY_LABELS_FR[leadNc.category] || leadNc.category : "Prescription ICPE",
      false,
      true,
    ],
    [
      "Échéance",
      leadNc
        ? `${formatDeadline(leadNc)} · p. ${leadNc.source_pdf_page || "?"}`
        : "Voir l'arrêté",
      true,
      false,
    ],
  ];

  const rowNodes = rows.map(([label, value, isMono, asBrandTag]) => {
    const rowEl = el("div", { class: "diagram-kv-row" });
    rowEl.append(el("dt", {}, label));
    const dd = el("dd", isMono ? { class: "is-mono" } : {});
    if (asBrandTag) {
      dd.append(el("span", { class: "badge badge-brand" }, value));
    } else {
      dd.textContent = value;
    }
    rowEl.append(dd);
    return rowEl;
  });

  kvList.replaceChildren(...rowNodes);
}

/**
 * Render the Hero visual diagram once (keeping CSS OCR scan animation unbroken) and wire step controls.
 * @param {Record<string, any> | null} record
 */
function renderHeroProof(record) {
  const frameEl = document.getElementById("hero-proof-frame");
  if (!frameEl) {
    return;
  }
  if (!record) {
    frameEl.replaceChildren();
    return;
  }

  // Node 1: Unstructured PDF wireframe with continuous subtle OCR scan beam
  const sourceNode = el("div", { class: "diagram-node is-source" });
  const sourceTop = el("div", { class: "diagram-source-top" });
  const fileInfo = el("div", { class: "diagram-file" });
  const fileMeta = el("span", { id: "hero-file-meta" });
  fileInfo.append(el("span", { class: "diagram-file-tag" }, "PDF"), fileMeta);
  const scanBadge = record.source_pdf_is_scanned
    ? el("span", { class: "badge badge-warn" }, "Scan · non structuré")
    : buildOkStatusBadge("PDF non structuré");
  sourceTop.append(fileInfo, scanBadge);

  const wireLines = el("div", { class: "diagram-wire-lines", "aria-hidden": "true" });
  wireLines.append(
    el("div", { class: "wire-bar w-1" }),
    el("div", { class: "wire-bar w-2" }),
    el("div", { class: "wire-bar w-3" })
  );
  sourceNode.append(sourceTop, wireLines);

  // Connector with downward pulse synchronized with OCR scan
  const connector = el("div", { class: "diagram-connector", "aria-hidden": "true" });
  connector.append(
    el("span", { class: "connector-stem" }),
    el("span", { class: "connector-label" }, "↓  Extraction et indexation par SIRET")
  );

  // Node 2: Structured Key-Value Output + quiet 3-example step switcher
  const outputNode = el("div", { class: "diagram-node is-output" });
  const outputHead = el("div", { class: "diagram-output-head" });
  outputHead.append(el("span", { class: "diagram-output-title" }, "Données structurées"));

  const headRight = el("div", { class: "diagram-head-right" });
  if (state.heroRecords.length > 1) {
    const stepsEl = el("div", {
      class: "diagram-steps",
      role: "group",
      "aria-label": "Changer d'exemple d'arrêté",
    });
    state.heroRecords.forEach((item, idx) => {
      const btn = el("button", {
        type: "button",
        class: idx === state.heroIndex ? "diagram-step-btn is-active" : "diagram-step-btn",
        "aria-label": `Exemple ${idx + 1} : ${item.establishment_name}`,
        "data-hero-index": String(idx),
      });
      btn.addEventListener("click", () => {
        setHeroExample(idx, true);
      });
      stepsEl.append(btn);
    });
    headRight.append(stepsEl);
  }

  const pdfLink = el(
    "a",
    {
      id: "hero-pdf-link",
      href: "#",
      target: "_blank",
      rel: "noopener noreferrer",
      class: "proof-pdf-link",
    },
    "PDF source →"
  );
  headRight.append(pdfLink);
  outputHead.append(headRight);

  const kvList = el("dl", { id: "hero-kv-list", class: "diagram-kv" });
  hydrateHeroOutput(record, kvList, fileMeta, pdfLink);

  outputNode.append(outputHead, kvList);
  frameEl.replaceChildren(sourceNode, connector, outputNode);
}

/**
 * Smoothly crossfade the Hero diagram to another verified flagship record without resetting CSS scan.
 * @param {number} nextIndex
 * @param {boolean} [animate]
 */
function setHeroExample(nextIndex, animate = true) {
  if (!state.heroRecords.length) {
    return;
  }
  const normalized = ((nextIndex % state.heroRecords.length) + state.heroRecords.length) % state.heroRecords.length;
  state.heroIndex = normalized;
  const record = state.heroRecords[normalized];
  const kvList = document.getElementById("hero-kv-list");
  const fileMeta = document.getElementById("hero-file-meta");
  const pdfLink = document.getElementById("hero-pdf-link");

  document.querySelectorAll(".diagram-step-btn").forEach((btn, idx) => {
    btn.classList.toggle("is-active", idx === normalized);
  });

  if (!kvList) {
    renderHeroProof(record);
    return;
  }

  const prefersReduced =
    typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  if (!animate || prefersReduced) {
    hydrateHeroOutput(record, kvList, fileMeta, pdfLink);
    return;
  }

  kvList.classList.add("is-fading");
  window.setTimeout(() => {
    hydrateHeroOutput(record, kvList, fileMeta, pdfLink);
    kvList.classList.remove("is-fading");
  }, 180);
}

/**
 * Start gentle automatic rotation across the 3 flagship records (pauses on hover/focus, honors reduced motion).
 */
function startHeroRotation() {
  if (heroRotationTimer !== null) {
    window.clearInterval(heroRotationTimer);
    heroRotationTimer = null;
  }
  const prefersReduced =
    typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (prefersReduced || state.heroRecords.length < 2) {
    return;
  }

  const frameEl = document.getElementById("hero-proof-frame");
  if (frameEl && !frameEl.dataset.rotationBound) {
    frameEl.dataset.rotationBound = "true";
    frameEl.addEventListener("mouseenter", () => {
      state.heroPaused = true;
    });
    frameEl.addEventListener("mouseleave", () => {
      state.heroPaused = false;
    });
    frameEl.addEventListener("focusin", () => {
      state.heroPaused = true;
    });
    frameEl.addEventListener("focusout", () => {
      state.heroPaused = false;
    });
  }

  heroRotationTimer = window.setInterval(() => {
    if (!state.heroPaused && !document.hidden) {
      setHeroExample(state.heroIndex + 1, true);
    }
  }, HERO_ROTATION_MS);
}

/**
 * Reset active sandbox search and category filters back to the full 250-SIRET pool.
 */
function resetSandboxFilters() {
  state.query = "";
  state.activeFilter = "ALL";
  const searchInput = document.getElementById("search-input");
  if (searchInput) {
    searchInput.value = "";
  }
  resetMapView();
  document.querySelectorAll(".filter-chip").forEach((chip) => {
    chip.classList.toggle("is-active", chip.dataset.filter === "ALL");
  });
}

/**
 * Format raw ICPE rubrique units with typographic superscripts (m3 -> m³, m2 -> m²).
 * @param {string | null | undefined} unit
 * @returns {string}
 */
function formatDisplayUnit(unit) {
  if (typeof unit !== "string") {
    return "";
  }
  return unit
    .trim()
    .replace(/\bm3\b/g, "m³")
    .replace(/\bm2\b/g, "m²")
    .replace(/m3\//g, "m³/")
    .replace(/m2\//g, "m²/");
}

/**
 * Format a compact human label for a rubrique row in the visual triptych.
 * @param {Record<string, any>} rub
 * @returns {string}
 */
function formatCompactRubriqueLabel(rub) {
  const code = rub && rub.code ? String(rub.code) : "ICPE";
  const rawNature = rub && typeof rub.nature === "string" ? rub.nature.trim() : "";
  const lower = rawNature.toLowerCase();
  if (code === "1510" || lower.includes("entrepot") || lower.includes("entrepôt")) {
    return `${code} · Entrepôt`;
  }
  if (code === "1530" || lower.includes("papiers")) {
    return `${code} · Papiers / cartons`;
  }
  if (code === "4331" || lower.includes("liquides inflammables")) {
    return `${code} · Liquides inflammables`;
  }
  if (code === "1414" || lower.includes("gaz inflammables")) {
    return `${code} · Gaz inflammables`;
  }
  if (code === "2770" || lower.includes("déchets dangereux")) {
    return `${code} · Déchets dangereux`;
  }
  const shortNature = rawNature.split(/[(:]/)[0].trim();
  const compact = shortNature.length > 22 ? `${shortNature.slice(0, 21).trim()}…` : shortNature;
  return compact ? `${code} · ${compact}` : `Rubrique ${code}`;
}

/**
 * Resolve verified records for the 4-site Guided Portal Tour preview.
 * @returns {Array<Record<string, any>>}
 */
function getTourRecords() {
  const byId = new Map(state.records.map((rec) => [rec.site_id, rec]));
  const picked = [];
  for (const sid of TOUR_SITE_IDS) {
    const rec = byId.get(sid);
    if (rec) {
      picked.push(rec);
    }
  }
  return picked.length ? picked : state.records.slice(0, 4);
}

/**
 * Render the Step 01 Portefeuille preview table and mobile cards from real sample_250.json records.
 */
function renderTourPortfolio() {
  const tbody = document.getElementById("tour-portfolio-tbody");
  const mobileHost = document.getElementById("tour-portfolio-mobile");
  const records = getTourRecords();
  if (!records.length) {
    return;
  }

  if (tbody) {
    const rows = records.map((rec) => {
      const tr = el("tr");
      const loc = rec.location || {};
      const ncs = rec.non_conformities || [];
      const leadCat = ncs[0] ? CATEGORY_LABELS_FR[ncs[0].category] || ncs[0].category : "ICPE";

      const tdSite = el("td");
      tdSite.append(
        el("strong", {}, rec.establishment_name || "Site ICPE"),
        el(
          "div",
          { class: "tour-cell-meta" },
          `SIRET ${rec.siret || "N/A"} · ${loc.municipality || ""} (${loc.department || "?"})`
        )
      );

      const tdStatus = el("td");
      const statusStack = el("div", { class: "badge-row" });
      const statusBadge = buildEnforcementStatusBadge(rec.enforcement_status);
      if (statusBadge) {
        statusStack.append(statusBadge);
      }
      if (rec.financial_exposure && rec.financial_exposure.suspension_risk) {
        statusStack.append(el("span", { class: "badge badge-danger" }, "L.171-8 II"));
      }
      tdStatus.append(statusStack);

      const tdMotif = el("td", {}, leadCat);
      const tdDl = el(
        "td",
        { class: "mono-cell" },
        rec.enforcement_status && rec.enforcement_status.code === "LIFTED"
          ? "Levée"
          : earliestDeadlineLabel(rec)
      );

      const tdAction = el("td");
      const btn = el(
        "button",
        {
          type: "button",
          class: "btn-secondary tour-inline-btn",
          "data-tour-open-site": rec.site_id,
        },
        "Voir fiche →"
      );
      btn.addEventListener("click", () => {
        stopTourAutoplay();
        renderTourDossier(rec.site_id);
        selectTourStep("dossier", false);
      });
      tdAction.append(btn);

      tr.append(tdSite, tdStatus, tdMotif, tdDl, tdAction);
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  if (mobileHost) {
    const cards = records.map((rec) => {
      const loc = rec.location || {};
      const ncs = rec.non_conformities || [];
      const leadCat = ncs[0] ? CATEGORY_LABELS_FR[ncs[0].category] || ncs[0].category : "ICPE";
      const card = el("div", { class: "tour-mobile-card" });

      const top = el("div", { class: "tour-mobile-card-top" });
      const idBox = el("div");
      idBox.append(
        el("strong", {}, rec.establishment_name || "Site ICPE"),
        el(
          "div",
          { class: "tour-cell-meta" },
          `SIRET ${rec.siret || "N/A"} · ${loc.municipality || ""} (${loc.department || "?"})`
        )
      );
      top.append(idBox);
      const statusBadge = buildEnforcementStatusBadge(rec.enforcement_status);
      if (statusBadge) {
        top.append(statusBadge);
      }

      const meta = el(
        "div",
        { class: "tour-cell-meta" },
        `${leadCat} · Échéance : ${
          rec.enforcement_status && rec.enforcement_status.code === "LIFTED"
            ? "Levée publiée"
            : earliestDeadlineLabel(rec)
        }`
      );
      const openBtn = el(
        "button",
        { type: "button", class: "btn-secondary tour-mobile-open-btn" },
        "Ouvrir la fiche DREAL →"
      );
      openBtn.addEventListener("click", () => {
        stopTourAutoplay();
        renderTourDossier(rec.site_id);
        selectTourStep("dossier", false);
      });

      card.append(top, meta, openBtn);
      return card;
    });
    mobileHost.replaceChildren(...cards);
  }
}

/**
 * Render Step 02 (Fiche DREAL et Synthèse IA) for a verified site using real portal URL /dossier/{site_id}.
 * @param {string} siteId
 */
function renderTourDossier(siteId) {
  const host = document.getElementById("tour-dossier-host");
  if (!host) {
    return;
  }
  const records = getTourRecords();
  const rec =
    records.find((item) => item.site_id === siteId) ||
    state.records.find((item) => item.site_id === siteId) ||
    records[0] ||
    null;
  if (!rec) {
    return;
  }
  tourSelectedSiteId = rec.site_id;

  document.querySelectorAll("[data-tour-dossier-site]").forEach((btn) => {
    btn.classList.toggle("is-active", btn.dataset.tourDossierSite === rec.site_id);
  });

  if (tourActiveStep === "dossier") {
    const urlBar = document.getElementById("tour-url-bar");
    if (urlBar) {
      urlBar.textContent = `app.vigilsite.com/dossier/${rec.site_id}`;
    }
  }

  const loc = rec.location || {};
  const cls = rec.classification || {};
  const profile = rec.site_profile || {};
  const stats = rec.site_stats || {};
  const ncs = rec.non_conformities || [];
  const leadNc = ncs[0] || null;
  const safePdfUrl = sanitizeGeorisquesUrl(rec.source_pdf_url);

  const headCard = el("div", { class: "tour-card tour-dossier-head" });
  const headLeft = el("div", { class: "tour-dossier-id" });
  if (profile.dreal_service) {
    headLeft.append(el("div", { class: "tour-dossier-dreal" }, profile.dreal_service));
  }
  headLeft.append(
    el(
      "div",
      { class: "tour-dossier-title" },
      `${rec.establishment_name} · ${loc.municipality || ""} (${loc.department || "?"})`
    ),
    el(
      "div",
      { class: "tour-cell-meta" },
      `SIRET ${rec.siret || "N/A"} · Code AIOT ${rec.site_id} · ${REGIME_LABELS_FR[cls.regime] || "ICPE"}`
    )
  );
  const badgeRow = el("div", { class: "badge-row" });
  const statusBadge = buildEnforcementStatusBadge(rec.enforcement_status);
  if (statusBadge) {
    badgeRow.append(statusBadge);
  }
  if (rec.financial_exposure && rec.financial_exposure.suspension_risk) {
    badgeRow.append(el("span", { class: "badge badge-danger" }, "Suspension (L.171-8 II)"));
  }
  if (typeof stats.inspections_total === "number" && typeof stats.acts_total === "number") {
    badgeRow.append(
      el(
        "span",
        { class: "badge" },
        `${formatFrNumber(stats.inspections_total)} inspections · ${formatFrNumber(stats.acts_total)} actes`
      )
    );
  }
  headLeft.append(badgeRow);
  headCard.append(headLeft);

  if (safePdfUrl) {
    headCard.append(
      el(
        "a",
        {
          href: safePdfUrl,
          target: "_blank",
          rel: "noopener noreferrer",
          class: "btn-primary tour-inline-btn",
        },
        leadNc && leadNc.source_pdf_page
          ? `PDF officiel (p. ${leadNc.source_pdf_page}) ↗`
          : "Arrêté PDF officiel ↗"
      )
    );
  }

  const children = [headCard];

  const aiCard = buildAiSummaryCard(rec);
  if (aiCard) {
    children.push(aiCard);
  }

  const detailGrid = el("div", { class: "tour-dossier-grid" });
  if (leadNc) {
    const ncCard = el("div", { class: "tour-card tour-dossier-nc" });
    const ncHead = el("div", { class: "tour-card-bar" });
    ncHead.append(
      buildCategoryBadge(leadNc.category),
      el("span", { class: "badge" }, `${formatDeadline(leadNc)} · p. ${leadNc.source_pdf_page || "?"}`)
    );
    const ncBody = el("div", { class: "tour-dossier-nc-body" });
    ncBody.append(el("p", { class: "nc-summary" }, leadNc.summary || ""));
    if (leadNc.referenced_article) {
      ncBody.append(el("div", { class: "nc-foot" }, `Réf. : ${leadNc.referenced_article}`));
    }
    ncCard.append(ncHead, ncBody);
    detailGrid.append(ncCard);
  }

  const rubCard = el("div", { class: "tour-card tour-dossier-rub" });
  rubCard.append(
    el("div", { class: "tour-card-bar" }, "Rubriques ICPE autorisées")
  );
  const rubList = el("dl", { class: "tour-rub-list" });
  const rubRows = Array.isArray(rec.rubriques_detailed) ? rec.rubriques_detailed.slice(0, 3) : [];
  for (const rub of rubRows) {
    const row = el("div", { class: "tour-rub-row" });
    const capText = formatRubriqueCapacity(rub);
    row.append(
      el("dt", {}, formatCompactRubriqueLabel(rub)),
      el("dd", {}, capText !== "—" ? capText : REGIME_LABELS_FR[rub.regime] || "ICPE")
    );
    rubList.append(row);
  }
  if (!rubRows.length) {
    const row = el("div", { class: "tour-rub-row" });
    row.append(el("dt", {}, "Régime ICPE"), el("dd", {}, REGIME_LABELS_FR[cls.regime] || "ICPE"));
    rubList.append(row);
  }
  rubCard.append(rubList);
  detailGrid.append(rubCard);

  children.push(detailGrid);
  host.replaceChildren(...children);
}

function updateTourPlayButton() {
  const btn = document.getElementById("tour-play-toggle");
  if (!btn) {
    return;
  }
  btn.setAttribute("aria-pressed", String(tourPlaying));
  btn.textContent = tourPlaying ? "❚❚ Pause" : "▶ Lecture auto";
  btn.setAttribute(
    "aria-label",
    tourPlaying
      ? "Mettre en pause la lecture automatique du portail"
      : "Lancer la lecture automatique des 4 écrans du portail"
  );
  document.querySelectorAll(".tour-step-tab[data-tour-step]").forEach((tab) => {
    const isActive = tab.dataset.tourStep === tourActiveStep;
    tab.classList.toggle("is-playing", isActive && tourPlaying && !prefersReducedMotion());
  });
}

function stopTourAutoplay() {
  tourPlaying = false;
  if (tourAutoplayTimer !== null) {
    window.clearInterval(tourAutoplayTimer);
    tourAutoplayTimer = null;
  }
  updateTourPlayButton();
}

function startTourAutoplay() {
  if (prefersReducedMotion()) {
    return;
  }
  if (tourAutoplayTimer !== null) {
    window.clearInterval(tourAutoplayTimer);
  }
  tourPlaying = true;
  updateTourPlayButton();
  tourAutoplayTimer = window.setInterval(() => {
    if (!tourPlaying || tourPausedByHover || document.hidden) {
      return;
    }
    const idx = TOUR_STEPS.indexOf(tourActiveStep);
    const nextStep = TOUR_STEPS[(idx + 1) % TOUR_STEPS.length];
    selectTourStep(nextStep, true);
  }, TOUR_AUTOPLAY_MS);
}

/**
 * Switch the Guided 4-Step Portal Tour to a given screen and sync real URL bar and sidebar.
 * @param {string} stepId
 * @param {boolean} [fromAutoplay]
 */
function selectTourStep(stepId, fromAutoplay = false) {
  if (!TOUR_STEPS.includes(stepId)) {
    return;
  }
  if (!fromAutoplay && tourPlaying) {
    stopTourAutoplay();
  }
  tourActiveStep = stepId;

  document.querySelectorAll(".tour-step-tab[data-tour-step]").forEach((tab) => {
    const active = tab.dataset.tourStep === stepId;
    tab.classList.toggle("is-active", active);
    tab.setAttribute("aria-selected", String(active));
    tab.setAttribute("tabindex", active ? "0" : "-1");
    tab.classList.remove("is-playing");
    if (active && tourPlaying && !prefersReducedMotion()) {
      void tab.offsetWidth;
      tab.classList.add("is-playing");
    }
  });

  document.querySelectorAll("[data-tour-panel]").forEach((panel) => {
    panel.hidden = panel.dataset.tourPanel !== stepId;
  });

  document.querySelectorAll("[data-tour-sb]").forEach((btn) => {
    const target = btn.dataset.tourSb;
    const isActive = target === stepId || (stepId === "dossier" && target === "portfolio");
    btn.classList.toggle("is-active", isActive);
  });

  const meta = TOUR_STEP_META[stepId] || TOUR_STEP_META.portfolio;
  const urlBar = document.getElementById("tour-url-bar");
  const stepBadge = document.getElementById("tour-step-badge");
  const appTitle = document.getElementById("tour-app-title");
  const appSub = document.getElementById("tour-app-sub");

  if (urlBar) {
    urlBar.textContent =
      stepId === "dossier" ? `app.vigilsite.com/dossier/${tourSelectedSiteId}` : meta.url;
  }
  if (stepBadge) {
    stepBadge.textContent = meta.stepLabel;
  }
  if (appTitle) {
    appTitle.textContent = meta.title;
  }
  if (appSub) {
    appSub.textContent = meta.sub;
  }
}

/**
 * Initialize the Guided 4-Step Portal Tour controls, keyboard navigation, and live data hydration.
 */
function initPortalTour() {
  const tablist = document.getElementById("tour-step-tablist");
  const tabs = Array.from(document.querySelectorAll(".tour-step-tab[data-tour-step]"));

  tabs.forEach((tab) => {
    if (tab.dataset.tourBound === "true") {
      return;
    }
    tab.dataset.tourBound = "true";
    tab.addEventListener("click", () => {
      selectTourStep(tab.dataset.tourStep || "portfolio", false);
    });
  });

  if (tablist && tablist.dataset.tourKeysBound !== "true") {
    tablist.dataset.tourKeysBound = "true";
    tablist.addEventListener("keydown", (event) => {
      const idx = tabs.indexOf(document.activeElement);
      if (idx < 0) {
        return;
      }
      let nextIdx = -1;
      if (event.key === "ArrowRight") {
        nextIdx = (idx + 1) % tabs.length;
      } else if (event.key === "ArrowLeft") {
        nextIdx = (idx - 1 + tabs.length) % tabs.length;
      } else if (event.key === "Home") {
        nextIdx = 0;
      } else if (event.key === "End") {
        nextIdx = tabs.length - 1;
      }
      if (nextIdx >= 0) {
        event.preventDefault();
        selectTourStep(tabs[nextIdx].dataset.tourStep || "portfolio", false);
        tabs[nextIdx].focus();
      }
    });
  }

  document.querySelectorAll("[data-tour-jump]").forEach((btn) => {
    if (btn.dataset.tourJumpBound === "true") {
      return;
    }
    btn.dataset.tourJumpBound = "true";
    btn.addEventListener("click", () => {
      selectTourStep(btn.dataset.tourJump || "portfolio", false);
    });
  });

  document.querySelectorAll("[data-tour-dossier-site]").forEach((btn) => {
    if (btn.dataset.tourSiteBound === "true") {
      return;
    }
    btn.dataset.tourSiteBound = "true";
    btn.addEventListener("click", () => {
      stopTourAutoplay();
      renderTourDossier(btn.dataset.tourDossierSite || "0005205103");
    });
  });

  const playBtn = document.getElementById("tour-play-toggle");
  if (playBtn && playBtn.dataset.tourPlayBound !== "true") {
    playBtn.dataset.tourPlayBound = "true";
    playBtn.addEventListener("click", () => {
      if (tourPlaying) {
        stopTourAutoplay();
      } else {
        startTourAutoplay();
      }
    });
  }

  const section = document.getElementById("siret-overview");
  if (section && section.dataset.tourHoverBound !== "true") {
    section.dataset.tourHoverBound = "true";
    section.addEventListener("mouseenter", () => {
      tourPausedByHover = true;
    });
    section.addEventListener("mouseleave", () => {
      tourPausedByHover = false;
    });
    section.addEventListener("focusin", () => {
      tourPausedByHover = true;
    });
    section.addEventListener("focusout", () => {
      tourPausedByHover = false;
    });
  }

  renderTourPortfolio();
  renderTourDossier(tourSelectedSiteId);
  selectTourStep("portfolio", false);
  updateTourPlayButton();
}

/**
 * Wire the accessible mobile slide-over drawer (Escape key, backdrop click, focus return).
 */
function initMobileDrawer() {
  const openBtn = document.getElementById("mobile-menu-open");
  const closeBtn = document.getElementById("mobile-menu-close");
  const drawer = document.getElementById("mobile-nav-drawer");
  const backdrop = document.getElementById("mobile-drawer-backdrop");
  if (!openBtn || !drawer || !backdrop || openBtn.dataset.drawerBound === "true") {
    return;
  }
  openBtn.dataset.drawerBound = "true";

  const closeDrawer = (restoreFocus) => {
    if (!mobileDrawerOpen) {
      return;
    }
    mobileDrawerOpen = false;
    drawer.hidden = true;
    backdrop.hidden = true;
    openBtn.setAttribute("aria-expanded", "false");
    if (restoreFocus && mobileDrawerOpener && mobileDrawerOpener.isConnected) {
      mobileDrawerOpener.focus();
    }
    mobileDrawerOpener = null;
  };

  const openDrawer = () => {
    mobileDrawerOpen = true;
    mobileDrawerOpener = openBtn;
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
    if (event.key === "Escape" && mobileDrawerOpen) {
      event.preventDefault();
      closeDrawer(true);
    }
  });
}

function collectContactLead() {
  return {
    firstName: (document.getElementById("contact-first-name")?.value || "").trim(),
    lastName: (document.getElementById("contact-last-name")?.value || "").trim(),
    company: (document.getElementById("contact-company")?.value || "").trim(),
    email: (document.getElementById("contact-email")?.value || "").trim(),
    profile: (document.getElementById("contact-profile")?.value || "").trim(),
    need: (document.getElementById("contact-need")?.value || "").trim(),
  };
}

/**
 * Read cookieless attribution and allow-listed deep-link parameters strictly in memory.
 * Stateless across page loads with zero persistent client storage.
 * @returns {{
 *   filter: string,
 *   query: string,
 *   tab: string,
 *   profil: string,
 *   besoin: string,
 *   fromSlug: string,
 *   sourcePage: string,
 *   utmSource: string,
 *   utmMedium: string,
 *   utmCampaign: string,
 *   referrerHost: string,
 * }}
 */
function readUrlContext() {
  const params = new URLSearchParams(window.location.search);
  let referrerHost = "direct";
  if (document.referrer) {
    try {
      const parsed = new URL(document.referrer);
      if (parsed.hostname && parsed.hostname !== window.location.hostname) {
        referrerHost = parsed.hostname.slice(0, 120);
      } else if (parsed.hostname === window.location.hostname) {
        referrerHost = `internal:${(parsed.pathname || "/").slice(0, 120)}`;
      }
    } catch {
      referrerHost = "unknown";
    }
  }

  const rawFilter = (params.get("filter") || "").trim().toUpperCase();
  const rawTab = (params.get("tab") || "").trim().toLowerCase();
  const fromSlug = (params.get("from") || "").trim().slice(0, 120);
  const sourcePage = fromSlug || (window.location.pathname || "/").slice(0, 120);

  return {
    filter: ALLOWED_URL_FILTERS.has(rawFilter) ? rawFilter : "",
    query: (params.get("q") || "").trim().slice(0, 120),
    tab: ALLOWED_URL_TABS.has(rawTab) ? rawTab : "",
    profil: (params.get("profil") || "").trim().slice(0, 120),
    besoin: (params.get("besoin") || "").trim().slice(0, 120),
    fromSlug,
    sourcePage,
    utmSource: (params.get("utm_source") || "").trim().slice(0, 80),
    utmMedium: (params.get("utm_medium") || "").trim().slice(0, 80),
    utmCampaign: (params.get("utm_campaign") || "").trim().slice(0, 80),
    referrerHost,
  };
}

/**
 * Resolve a ?from= slug (including dynamic obs-* observatory hubs) to default form selects.
 * @param {string} fromSlug
 * @returns {{ profile: string, need: string } | null}
 */
function resolveFromPreset(fromSlug) {
  const normalized = String(fromSlug || "").trim().toLowerCase();
  if (!normalized) {
    return null;
  }
  if (FROM_SLUG_PRESETS[normalized]) {
    return FROM_SLUG_PRESETS[normalized];
  }
  if (normalized.startsWith("obs-")) {
    if (normalized.includes("1510")) {
      return {
        profile: "Foncière / Investisseur",
        need: "Veille et alertes sur portefeuille",
      };
    }
    if (normalized.includes("fire") || normalized.includes("incendie")) {
      return {
        profile: "Assureur / Courtier",
        need: "Veille et alertes sur portefeuille",
      };
    }
    if (
      normalized.includes("admin") ||
      normalized.includes("regularisation") ||
      normalized.includes("suspension")
    ) {
      return {
        profile: "Avocat / Conseil",
        need: "Veille et alertes sur portefeuille",
      };
    }
    return {
      profile: "Bureau d'études SSP / ICPE",
      need: "Veille et alertes sur portefeuille",
    };
  }
  return null;
}

/**
 * Assign a select value strictly when it matches an existing option in the DOM.
 * @param {HTMLSelectElement | null} selectEl
 * @param {string} targetValue
 */
function applySelectOption(selectEl, targetValue) {
  if (!selectEl || !targetValue) {
    return;
  }
  const hasMatch = Array.from(selectEl.options).some((opt) => opt.value === targetValue);
  if (hasMatch) {
    selectEl.value = targetValue;
  }
}

/**
 * Pre-select #contact-profile and #contact-need from ?from= presets or explicit query params.
 * @param {ReturnType<typeof readUrlContext> | null} ctx
 */
function applyUrlContextToForm(ctx) {
  if (!ctx) {
    return;
  }
  const profileSelect = document.getElementById("contact-profile");
  const needSelect = document.getElementById("contact-need");
  const preset = resolveFromPreset(ctx.fromSlug);
  if (preset) {
    applySelectOption(profileSelect, preset.profile);
    applySelectOption(needSelect, preset.need);
  }
  if (ctx.profil) {
    applySelectOption(profileSelect, ctx.profil);
  }
  if (ctx.besoin) {
    applySelectOption(needSelect, ctx.besoin);
  }
}

/**
 * Apply allow-listed ?filter=, ?q=, and ?tab= query parameters to the interactive sandbox.
 * @param {ReturnType<typeof readUrlContext> | null} ctx
 */
function applyUrlContextToSandbox(ctx) {
  if (!ctx) {
    return;
  }
  if (ctx.filter && ALLOWED_URL_FILTERS.has(ctx.filter)) {
    state.activeFilter = ctx.filter;
    document.querySelectorAll(".filter-chip").forEach((chip) => {
      chip.classList.toggle("is-active", chip.dataset.filter === ctx.filter);
    });
  }
  if (ctx.query) {
    state.query = ctx.query;
    const searchInput = document.getElementById("search-input");
    if (searchInput) {
      searchInput.value = ctx.query;
    }
  }
  if (ctx.tab && ALLOWED_URL_TABS.has(ctx.tab)) {
    switchView(ctx.tab);
  }
}

function buildRequestText(lead) {
  const fullName = [lead.firstName, lead.lastName].filter(Boolean).join(" ");
  const ctx = state.urlContext || readUrlContext();
  const lines = [
    "Bonjour,",
    "",
    "Demande de contact depuis le portail VigilSite :",
    "",
    `Contact : ${fullName}`,
    `Entreprise : ${lead.company}`,
    `Email : ${lead.email}`,
    `Profil : ${lead.profile}`,
    `Besoin principal : ${lead.need}`,
  ];
  if (state.requestedSiret) {
    lines.push(`SIRET / Recherche testée : ${state.requestedSiret}`);
  }
  lines.push(`Page source : ${ctx.sourcePage || "/"}`);
  lines.push(`Référent : ${ctx.referrerHost || "direct"}`);
  if (ctx.utmSource) {
    lines.push(`utm_source : ${ctx.utmSource}`);
  }
  if (ctx.utmMedium) {
    lines.push(`utm_medium : ${ctx.utmMedium}`);
  }
  if (ctx.utmCampaign) {
    lines.push(`utm_campaign : ${ctx.utmCampaign}`);
  }
  return lines.join("\n");
}

function setFormFeedback(message, isError = false) {
  const feedbackEl = document.getElementById("copy-feedback");
  if (!feedbackEl) {
    return;
  }
  feedbackEl.textContent = message;
  feedbackEl.classList.toggle("is-error", isError);
}

async function handleContactSubmit(event) {
  event.preventDefault();
  const botcheck = document.getElementById("contact-botcheck");
  if (botcheck && botcheck.checked) {
    return;
  }

  const lead = collectContactLead();
  if (!lead.firstName || !lead.lastName || !lead.company || !lead.email) {
    setFormFeedback("Merci de renseigner votre prénom, nom, entreprise et email.", true);
    return;
  }
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(lead.email)) {
    setFormFeedback("Adresse email invalide.", true);
    return;
  }

  const submitBtn = document.getElementById("send-request-btn");
  const subject = `VigilSite — Contact (${lead.profile} · ${lead.company})`;

  if (WEB3FORMS_ACCESS_KEY) {
    const prevLabel = submitBtn ? submitBtn.textContent : "";
    if (submitBtn) {
      submitBtn.disabled = true;
      submitBtn.textContent = "Envoi en cours…";
    }
    setFormFeedback("");
    try {
      const ctx = state.urlContext || readUrlContext();
      const response = await fetch(WEB3FORMS_ENDPOINT, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
        },
        body: JSON.stringify({
          access_key: WEB3FORMS_ACCESS_KEY,
          subject,
          from_name: "VigilSite — Portail Géorisques",
          replyto: lead.email,
          prenom: lead.firstName,
          nom: lead.lastName,
          entreprise: lead.company,
          email: lead.email,
          profil: lead.profile,
          besoin_principal: lead.need,
          siret_recherche: state.requestedSiret || "Non précisé",
          source_page: ctx.sourcePage || "/",
          utm_source: ctx.utmSource || "",
          utm_medium: ctx.utmMedium || "",
          utm_campaign: ctx.utmCampaign || "",
          referrer_host: ctx.referrerHost || "direct",
        }),
      });
      const payload = await response.json();
      if (!response.ok || !payload.success) {
        throw new Error(payload.message || `HTTP ${response.status}`);
      }
      const formEl = document.getElementById("contact-form");
      if (formEl) {
        formEl.reset();
      }
      state.requestedSiret = "";
      setFormFeedback("Merci, votre demande a bien été transmise.");
    } catch {
      setFormFeedback(
        "Envoi direct indisponible — ouverture de votre messagerie en secours.",
        true
      );
      const body = encodeURIComponent(buildRequestText(lead));
      window.location.href = `mailto:${CONTACT_EMAIL}?subject=${encodeURIComponent(subject)}&body=${body}`;
    } finally {
      if (submitBtn) {
        submitBtn.disabled = false;
        submitBtn.textContent = prevLabel;
      }
    }
    return;
  }

  // Fallback when WEB3FORMS_ACCESS_KEY is not yet configured: open pre-filled email draft
  const body = encodeURIComponent(buildRequestText(lead));
  setFormFeedback(`Ouverture de votre messagerie vers ${CONTACT_EMAIL}…`);
  window.location.href = `mailto:${CONTACT_EMAIL}?subject=${encodeURIComponent(subject)}&body=${body}`;
}

function prefillRequestAndScroll(siretOrTerm) {
  state.requestedSiret = siretOrTerm || "";
  const target = document.getElementById("audit-request-box");
  if (target) {
    target.scrollIntoView({ behavior: "smooth" });
  }
  const firstInput = document.getElementById("contact-first-name");
  if (firstInput) {
    firstInput.focus();
  }
}

function renderMissingBanner() {
  const banner = document.getElementById("missing-siret-banner");
  if (!banner) {
    return;
  }
  const trimmed = state.query.trim();
  const digits = trimmed.replace(/\s+/g, "");
  const looksLikeId = /^\d{9,14}$/.test(digits);

  if (state.filtered.length > 0 || !trimmed) {
    banner.hidden = true;
    banner.replaceChildren();
    return;
  }

  banner.hidden = false;
  const label = looksLikeId ? `SIRET ${digits}` : `« ${trimmed} »`;
  const body = el(
    "p",
    { class: "missing-banner-body" },
    `${label} ne figure pas dans cet extrait public de ${state.records.length} dossiers. Vérifiez vos propres SIRET sur les 56 886 sites métropolitains.`
  );
  const actionsWrap = el("div", { class: "missing-banner-actions" });
  const portalLink = el(
    "a",
    {
      href: "https://app.vigilsite.com/connexion?source=sandbox_missing_siret",
      class: "btn-primary",
    },
    "Vérifier gratuitement (5 SIRET) →"
  );
  const actionBtn = el("button", { type: "button", class: "btn-secondary" }, "Nous contacter");
  actionBtn.addEventListener("click", () => prefillRequestAndScroll(looksLikeId ? digits : trimmed));
  actionsWrap.append(portalLink, actionBtn);
  banner.replaceChildren(body, actionsWrap);
}

/**
 * Update the global filtered establishment counter across all sandbox views.
 */
function renderResultCount() {
  const countEl = document.getElementById("result-count");
  if (countEl) {
    countEl.textContent = `${state.filtered.length} / ${state.records.length} établissement${state.records.length > 1 ? "s" : ""}`;
  }
}

/**
 * Render filtered site list enforcing a strict max-2-tag budget per row.
 */
function renderSiteList() {
  const listEl = document.getElementById("site-list");
  renderResultCount();
  if (!listEl) {
    return;
  }

  const items = state.filtered.map((rec) => {
    const li = el("li", { class: "site-list-item" });
    const isSelected = rec.site_id === state.selectedSiteId;
    const btn = el("button", {
      type: "button",
      class: isSelected ? "site-row-btn is-selected" : "site-row-btn",
    });

    const top = el("div", { class: "site-row-top" });
    top.append(
      el("span", { class: "site-row-name" }, rec.establishment_name),
      el("span", { class: "site-row-date" }, rec.act_date || "")
    );

    const loc = rec.location || {};
    const sub = el(
      "div",
      { class: "site-row-sub" },
      `${rec.siret || "N/A"} · ${loc.municipality || ""} (${loc.department || "?"})`
    );

    const badges = el("div", { class: "badge-row" });
    const cls = rec.classification || {};
    const rubriques = cls.rubriques || [];
    const primaryTag = rubriques.includes("1510")
      ? "Entrepôt 1510"
      : cls.seveso_status === "SEUIL_HAUT"
        ? "Seveso"
        : cls.is_ied
          ? "IED"
          : REGIME_LABELS_FR[cls.regime] || "ICPE";
    badges.append(el("span", { class: "badge" }, primaryTag));

    const enfCode = rec.enforcement_status && rec.enforcement_status.code;
    if (enfCode === "LIFTED") {
      badges.append(buildOkStatusBadge("Levée publiée"));
    } else if (enfCode === "SANCTIONED") {
      badges.append(el("span", { class: "badge badge-danger" }, "Sanction"));
    } else if (rec.financial_exposure && rec.financial_exposure.suspension_risk) {
      badges.append(el("span", { class: "badge badge-danger" }, "Suspension"));
    } else if (enfCode === "OVERDUE") {
      badges.append(el("span", { class: "badge badge-warn" }, "Échéance dépassée"));
    } else if (rec.source_pdf_is_scanned) {
      badges.append(el("span", { class: "badge badge-warn" }, `Scan ${rec.source_pdf_pages || "?"}p`));
    } else {
      badges.append(buildOkStatusBadge(`Natif ${rec.source_pdf_pages || "?"}p`));
    }

    btn.append(top, sub, badges);
    btn.addEventListener("click", () => {
      state.selectedSiteId = rec.site_id;
      renderAllViews();
    });
    li.append(btn);
    return li;
  });

  listEl.replaceChildren(...items);
}

/**
 * Render the 4-tile longitudinal statistics strip for a SIRET dossier.
 * Gracefully returns null when neither site_stats nor enforcement_status is present.
 * @param {Record<string, any>} rec
 * @returns {HTMLElement | null}
 */
function renderSiteStatsStrip(rec) {
  const stats = rec.site_stats && typeof rec.site_stats === "object" ? rec.site_stats : null;
  const enf =
    rec.enforcement_status && typeof rec.enforcement_status === "object"
      ? rec.enforcement_status
      : null;
  if (!stats && !enf) {
    return null;
  }

  const grid = el("div", {
    class: "site-stats-grid",
    role: "region",
    "aria-label": "Statistiques réglementaires du SIRET",
  });

  const makeTile = (label, value, sub, valueExtraClass = "") => {
    const tile = el("div", { class: "stat-tile" });
    tile.append(
      el("span", { class: "stat-tile-label" }, label),
      el("span", { class: valueExtraClass ? `stat-tile-value ${valueExtraClass}` : "stat-tile-value" }, value),
      el("span", { class: "stat-tile-sub" }, sub)
    );
    return tile;
  };

  // Tile 1: Inspections DREAL
  const inspTotal = stats && typeof stats.inspections_total === "number" ? stats.inspections_total : null;
  const inspValue = inspTotal !== null ? formatFrNumber(inspTotal) : "—";
  const inspSub =
    stats && stats.last_inspection_date
      ? `Dernière : ${stats.last_inspection_date}`
      : stats && typeof stats.inspections_2025_2026 === "number"
        ? `${formatFrNumber(stats.inspections_2025_2026)} en 2025–2026`
        : "Aucun rapport publié";

  // Tile 2: Actes publiés
  const actsTotal = stats && typeof stats.acts_total === "number" ? stats.acts_total : null;
  const actsValue = actsTotal !== null ? formatFrNumber(actsTotal) : "—";
  const apmdCount = stats && typeof stats.apmd_total === "number" ? stats.apmd_total : 1;
  const liftCount = stats && typeof stats.lifting_total === "number" ? stats.lifting_total : 0;
  const sancCount = stats && typeof stats.sanction_total === "number" ? stats.sanction_total : 0;
  const actsSub = `${formatFrNumber(apmdCount)} APMD · ${formatFrNumber(liftCount)} levée${liftCount > 1 ? "s" : ""} · ${formatFrNumber(sancCount)} sanction${sancCount > 1 ? "s" : ""}`;

  // Tile 3: Statut de conformité
  const enfCode = enf ? String(enf.code || "OPEN") : "OPEN";
  const enfLabel =
    (enf && enf.label_fr) ||
    (enf && ENFORCEMENT_FALLBACK_LABELS_FR[enfCode]) ||
    ACT_TYPE_LABELS_FR[rec.act_type] ||
    "En cours";
  const statusTone =
    enfCode === "LIFTED"
      ? "is-status is-ok"
      : enfCode === "SANCTIONED"
        ? "is-status is-danger"
        : enfCode === "OVERDUE"
          ? "is-status is-warn"
          : "is-status is-brand";
  const deadlineText = (enf && enf.earliest_deadline_date) || earliestDeadlineLabel(rec);
  const statusSub =
    enfCode === "SANCTIONED" && enf && enf.sanction_date
      ? `Sanction le ${enf.sanction_date}`
      : `Échéance : ${deadlineText}`;

  // Tile 4: Analyse OCR
  const ocrCount =
    stats && typeof stats.ocr_documents_count === "number" ? stats.ocr_documents_count : 1;
  const ocrValue = `${formatFrNumber(ocrCount)} PDF analysé${ocrCount > 1 ? "s" : ""}`;
  const ocrSub =
    stats && typeof stats.latest_inspection_major_nc === "number"
      ? `${formatFrNumber(stats.latest_inspection_major_nc)} NC majeure${stats.latest_inspection_major_nc > 1 ? "s" : ""} au dernier contrôle`
      : "Extraction structurée 2025–2026";

  const statusTile = makeTile("Statut de conformité", enfLabel, statusSub, statusTone);
  const safeEvidenceUrl = sanitizeGeorisquesUrl(enf && enf.evidence_pdf_url);
  if (safeEvidenceUrl && (enfCode === "LIFTED" || enfCode === "SANCTIONED")) {
    statusTile.append(
      el(
        "a",
        {
          href: safeEvidenceUrl,
          target: "_blank",
          rel: "noopener noreferrer",
          class: "stat-tile-link",
        },
        "PDF justificatif →"
      )
    );
  }

  grid.append(
    makeTile("Inspections DREAL", inspValue, inspSub),
    makeTile("Actes publiés", actsValue, actsSub),
    statusTile,
    makeTile("Analyse OCR", ocrValue, ocrSub)
  );
  return grid;
}

/**
 * Resolve CSS semantic type suffix for a timeline entry marker.
 * @param {string | null | undefined} actType
 * @returns {string}
 */
function resolveTimelineTypeKey(actType) {
  if (actType === "APMD_FORMAL_NOTICE") {
    return "apmd";
  }
  if (actType === "LIFTING_ORDER") {
    return "lifting";
  }
  if (actType === "SANCTION_FINE_OR_SUSPENSION") {
    return "sanction";
  }
  if (actType === "INSPECTION_REPORT") {
    return "inspection";
  }
  return "other";
}

/**
 * Build a single <li> node for the reverse-chronological regulatory timeline.
 * @param {Record<string, any>} entry
 * @returns {HTMLElement}
 */
function buildTimelineItem(entry) {
  const typeKey = resolveTimelineTypeKey(entry.act_type);
  const li = el("li", { class: `timeline-item is-type-${typeKey}` });
  li.append(el("span", { class: "timeline-marker", "aria-hidden": "true" }));

  const head = el("div", { class: "timeline-item-head" });
  const metaLeft = el("div", { class: "timeline-item-meta" });
  metaLeft.append(
    el("span", { class: "timeline-date" }, entry.date || "Date N/A"),
    buildActTypeBadge(entry.act_type)
  );
  head.append(metaLeft);

  const linksRight = el("div", { class: "timeline-item-links" });
  if (typeof entry.source_pdf_pages === "number" && entry.source_pdf_pages > 0) {
    linksRight.append(el("span", { class: "timeline-pages" }, `${entry.source_pdf_pages}p`));
  }
  const safePdfUrl = sanitizeGeorisquesUrl(entry.source_pdf_url);
  if (safePdfUrl) {
    linksRight.append(
      el(
        "a",
        {
          href: safePdfUrl,
          target: "_blank",
          rel: "noopener noreferrer",
          class: "timeline-pdf-link",
        },
        "PDF →"
      )
    );
  }
  if (linksRight.childNodes.length > 0) {
    head.append(linksRight);
  }
  li.append(head);

  const actLabel = ACT_TYPE_LABELS_FR[entry.act_type] || "";
  if (
    typeof entry.title === "string" &&
    entry.title.trim() &&
    normalizeText(entry.title) !== normalizeText(actLabel)
  ) {
    li.append(el("p", { class: "timeline-title" }, entry.title.trim()));
  }

  const ocrBox = buildTimelineOcrBox(entry);
  if (ocrBox) {
    li.append(ocrBox);
  }

  return li;
}

/**
 * Render the reverse-chronological regulatory timeline section for a SIRET.
 * Displays the 6 most recent events directly and folds older entries in a native <details>.
 * @param {Record<string, any>} rec
 * @returns {HTMLElement | null}
 */
function renderSiteTimeline(rec) {
  const sorted = getSortedTimeline(rec);
  if (!sorted.length) {
    return null;
  }

  const section = el("section", { class: "detail-section" });
  section.append(
    el(
      "h4",
      { class: "detail-section-heading" },
      `Chronologie réglementaire du SIRET (${sorted.length})`
    )
  );

  const recentList = el("ol", { class: "site-timeline" });
  for (const entry of sorted.slice(0, 6)) {
    recentList.append(buildTimelineItem(entry));
  }
  section.append(recentList);

  if (sorted.length > 6) {
    const older = sorted.slice(6);
    const drawer = el("details", { class: "detail-drawer timeline-older-drawer" });
    const olderLabel =
      older.length === 1
        ? "Voir 1 acte antérieur"
        : `Voir les ${older.length} actes antérieurs`;
    drawer.append(el("summary", { class: "detail-drawer-toggle" }, olderLabel));
    const drawerBody = el("div", { class: "detail-drawer-body" });
    const olderList = el("ol", { class: "site-timeline is-nested" });
    for (const entry of older) {
      olderList.append(buildTimelineItem(entry));
    }
    drawerBody.append(olderList);
    drawer.append(drawerBody);
    section.append(drawer);
  }

  return section;
}

/**
 * Build a scrollable 1px table wrapper for an array of detailed ICPE rubrique entries.
 * @param {Array<Record<string, any>>} rows
 * @returns {HTMLElement}
 */
function buildRubriquesTableWrap(rows) {
  const wrap = el("div", { class: "table-wrap" });
  const table = el("table", { class: "rubriques-table" });
  const thead = el("thead");
  const headTr = el("tr");
  for (const col of ["Rubrique", "Activité / Substance", "Régime", "Capacité / Surface", "Date"]) {
    headTr.append(el("th", {}, col));
  }
  thead.append(headTr);

  const tbody = el("tbody");
  for (const rub of rows) {
    const tr = el("tr");
    const codeLabel = `${rub.code || "—"}${rub.alinea ? `-${rub.alinea}` : ""}`;
    const regimeTd = el("td");
    regimeTd.append(
      el("span", { class: "badge" }, REGIME_LABELS_FR[rub.regime] || rub.regime || "—")
    );
    tr.append(
      el("td", { class: "mono-cell" }, codeLabel),
      el("td", {}, rub.nature || "—"),
      regimeTd,
      el("td", { class: "mono-cell" }, formatRubriqueCapacity(rub)),
      el("td", { class: "mono-cell" }, rub.status_date || "—")
    );
    tbody.append(tr);
  }

  table.append(thead, tbody);
  wrap.append(table);
  return wrap;
}

/**
 * Render the quantified ICPE rubriques table section for a SIRET dossier.
 * Shows top 6 inline and folds additional rows inside a native <details> toggle.
 * @param {Record<string, any>} rec
 * @returns {HTMLElement | null}
 */
function renderRubriquesTable(rec) {
  const rubriques = Array.isArray(rec.rubriques_detailed)
    ? rec.rubriques_detailed.filter((r) => r && typeof r === "object")
    : [];
  if (!rubriques.length) {
    return null;
  }

  const section = el("section", { class: "detail-section" });
  section.append(
    el(
      "h4",
      { class: "detail-section-heading" },
      `Rubriques ICPE et capacités autorisées (${rubriques.length})`
    )
  );
  section.append(buildRubriquesTableWrap(rubriques.slice(0, 6)));

  if (rubriques.length > 6) {
    const extra = rubriques.slice(6);
    const drawer = el("details", { class: "detail-drawer rubriques-more-drawer" });
    const extraLabel =
      extra.length === 1
        ? "Voir 1 autre rubrique"
        : `Voir les ${extra.length} autres rubriques`;
    drawer.append(el("summary", { class: "detail-drawer-toggle" }, extraLabel));
    const drawerBody = el("div", { class: "detail-drawer-body" });
    drawerBody.append(buildRubriquesTableWrap(extra));
    drawer.append(drawerBody);
    section.append(drawer);
  }

  return section;
}

function renderSiteDetail() {
  const container = document.getElementById("site-detail");
  if (!container) {
    return;
  }
  const selected =
    state.filtered.find((r) => r.site_id === state.selectedSiteId) || state.filtered[0] || null;

  if (!selected) {
    container.replaceChildren(
      el("p", { class: "detail-empty" }, "Aucun SIRET sélectionné. Effacez vos filtres.")
    );
    return;
  }

  state.selectedSiteId = selected.site_id;
  const loc = selected.location || {};
  const cls = selected.classification || {};
  const fin = selected.financial_exposure || {};
  const profile = selected.site_profile || {};
  const ncs = selected.non_conformities || [];

  const header = el("div", { class: "detail-header" });
  const headerLeft = el("div");
  const pdfLabel = selected.source_pdf_is_scanned
    ? `Scan ${selected.source_pdf_pages || "?"}p`
    : `Natif ${selected.source_pdf_pages || "?"}p`;
  const metaParts = [
    `SIRET ${selected.siret || "N/A"}`,
    `${loc.municipality || ""} (${loc.department || "?"})`,
    selected.act_date || "",
    pdfLabel,
  ].filter(Boolean);
  if (typeof profile.activity_status === "string" && profile.activity_status.trim()) {
    metaParts.push(profile.activity_status.trim());
  }

  headerLeft.append(
    el("h3", { class: "detail-title" }, selected.establishment_name),
    el("p", { class: "detail-meta-line" }, metaParts.join(" · "))
  );

  // Clean header tag row (max 4 crisp tags)
  const badgeRow = el("div", { class: "badge-row" });
  const headerTags = [];
  const statusBadge = buildEnforcementStatusBadge(selected.enforcement_status);
  if (statusBadge) {
    headerTags.push(statusBadge);
  } else {
    headerTags.push(
      el("span", { class: "badge badge-brand" }, ACT_TYPE_LABELS_FR[selected.act_type] || "Arrêté ICPE")
    );
  }
  if (profile.is_national_priority) {
    headerTags.push(el("span", { class: "badge" }, "Priorité nationale"));
  }
  if (cls.seveso_status && SEVESO_LABELS_FR[cls.seveso_status]) {
    headerTags.push(el("span", { class: "badge badge-danger" }, SEVESO_LABELS_FR[cls.seveso_status]));
  }
  if (fin.suspension_risk) {
    headerTags.push(el("span", { class: "badge badge-danger" }, "Risque suspension"));
  } else if (fin.administrative_fine_eur) {
    headerTags.push(
      el("span", { class: "badge badge-danger" }, `Amende ${formatEur(fin.administrative_fine_eur)}`)
    );
  }
  badgeRow.append(...headerTags.slice(0, 4));
  headerLeft.append(badgeRow);
  header.append(headerLeft);

  const safePdfUrl = sanitizeGeorisquesUrl(selected.source_pdf_url);
  if (safePdfUrl) {
    header.append(
      el(
        "a",
        {
          href: safePdfUrl,
          target: "_blank",
          rel: "noopener noreferrer",
          class: "btn-primary",
        },
        "PDF officiel"
      )
    );
  }

  const ncSection = el("section", { class: "detail-section" });
  const ncHeading = el(
    "h4",
    { class: "detail-section-heading" },
    `Motifs extraits (${ncs.length})`
  );
  const ncList = el("div", { class: "nc-list" });
  for (const nc of ncs) {
    const card = el("div", { class: "nc-card" });
    const top = el("div", { class: "nc-card-top" });
    const leftBadges = el("div", { class: "badge-row" });
    const sevClass =
      nc.severity === "CRITICAL"
        ? "badge badge-danger"
        : nc.severity === "MAJOR"
          ? "badge badge-warn"
          : "badge";
    leftBadges.append(
      el("span", { class: sevClass }, SEVERITY_LABELS_FR[nc.severity] || nc.severity),
      buildCategoryBadge(nc.category)
    );
    const pageBadge = el(
      "span",
      { class: "badge" },
      `${formatDeadline(nc)} · p. ${nc.source_pdf_page || "?"}`
    );
    top.append(leftBadges, pageBadge);
    card.append(top, el("p", { class: "nc-summary" }, nc.summary));
    if (nc.referenced_article) {
      card.append(el("div", { class: "nc-foot" }, `Réf. : ${nc.referenced_article}`));
    }
    ncList.append(card);
  }
  ncSection.append(ncHeading, ncList);

  // Progressive disclosure drawer for verbatim quote and ICPE metadata
  const drawer = el("details", { class: "detail-drawer" });
  drawer.append(
    el("summary", { class: "detail-drawer-toggle" }, "Voir l'extrait verbatim et les métadonnées ICPE")
  );
  const drawerBody = el("div", { class: "detail-drawer-body" });
  if (selected.verbatim_excerpt) {
    drawerBody.append(
      el("blockquote", { class: "verbatim-box" }, `« ${selected.verbatim_excerpt} »`)
    );
  }
  const facts = el("dl", { class: "detail-facts" });
  const sirenParts = [selected.siren || "N/A"];
  if (selected.parent_group_name) {
    sirenParts.push(selected.parent_group_name);
  }
  if (profile.naf_code) {
    sirenParts.push(`NAF ${profile.naf_code}`);
  }
  const aiotParts = [selected.site_id, selected.georisques_date_maj || "N/A"];
  if (profile.dreal_service) {
    aiotParts.push(profile.dreal_service);
  }
  const factPairs = [
    ["SIREN / Groupe", sirenParts.join(" · ")],
    ["Rubriques ICPE", (cls.rubriques || []).slice(0, 8).join(", ") || "N/A"],
    ["AIOT / MÀJ Géorisques", aiotParts.join(" · ")],
  ];
  for (const [label, value] of factPairs) {
    const cell = el("div", { class: "fact-cell" });
    cell.append(el("dt", {}, label), el("dd", {}, value));
    facts.append(cell);
  }
  drawerBody.append(facts);
  drawer.append(drawerBody);

  const children = [header];
  const statsStrip = renderSiteStatsStrip(selected);
  if (statsStrip) {
    children.push(statsStrip);
  }
  const aiSummaryCard = buildAiSummaryCard(selected);
  if (aiSummaryCard) {
    children.push(aiSummaryCard);
  }
  children.push(ncSection);
  const timelineSection = renderSiteTimeline(selected);
  if (timelineSection) {
    children.push(timelineSection);
  }
  const rubriquesSection = renderRubriquesTable(selected);
  if (rubriquesSection) {
    children.push(rubriquesSection);
  }
  children.push(drawer);

  container.replaceChildren(...children);
}

/**
 * Create an SVG element safely via createElementNS (zero raw markup injection).
 * @param {string} tag
 * @param {Record<string, string | number>} [attrs]
 * @param {string | null} [text]
 * @returns {SVGElement}
 */
function svgEl(tag, attrs = {}, text = null) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [key, val] of Object.entries(attrs)) {
    node.setAttribute(key, String(val));
  }
  if (text !== null) {
    node.textContent = text;
  }
  return node;
}

/**
 * Convert WGS84 (lat, lon) to Web Mercator world pixel coordinates at integer zoom z.
 * @param {number} lat
 * @param {number} lon
 * @param {number} z
 * @returns {{ x: number, y: number }}
 */
function latLonToWorldPx(lat, lon, z) {
  const n = Math.pow(2, z);
  const clampedLat = Math.max(-85.0511, Math.min(85.0511, lat));
  const latRad = (clampedLat * Math.PI) / 180;
  return {
    x: ((lon + 180) / 360) * n * TILE_SIZE,
    y:
      ((1 - Math.log(Math.tan(latRad) + 1 / Math.cos(latRad)) / Math.PI) / 2) *
      n *
      TILE_SIZE,
  };
}

/**
 * Inverse Web Mercator projection from world pixel coordinates back to WGS84 (lat, lon).
 * @param {number} wx
 * @param {number} wy
 * @param {number} z
 * @returns {{ lat: number, lon: number }}
 */
function worldPxToLatLon(wx, wy, z) {
  const worldSize = Math.pow(2, z) * TILE_SIZE;
  const lon = (wx / worldSize) * 360 - 180;
  const latRad = Math.atan(Math.sinh(Math.PI * (1 - (2 * wy) / worldSize)));
  return {
    lat: (latRad * 180) / Math.PI,
    lon,
  };
}

function clampMapCenter() {
  state.mapCenterLat = Math.max(41.0, Math.min(51.5, state.mapCenterLat));
  state.mapCenterLon = Math.max(-5.8, Math.min(10.2, state.mapCenterLon));
}

/**
 * Compute an overview zoom that fits 100% of Metropolitan France + Corsica inside any viewport width.
 * @param {number} width
 * @param {number} height
 * @returns {number}
 */
function getResponsiveDefaultZoom(width, height) {
  const fitW = Math.log2(Math.max(180, width) / 10.8);
  const fitH = Math.log2(Math.max(220, height) / 11.4);
  const computed = Math.min(DEFAULT_MAP_VIEW.zoom, fitW, fitH);
  return Math.max(DEFAULT_MAP_VIEW.minZoom, Math.round(computed * 20) / 20);
}

function resetMapView() {
  const wrapEl = document.getElementById("map-canvas-wrap");
  const width = Math.max(280, Math.round((wrapEl && wrapEl.clientWidth) || 640));
  const height = Math.max(280, Math.round((wrapEl && wrapEl.clientHeight) || 520));
  state.mapCenterLat = DEFAULT_MAP_VIEW.centerLat;
  state.mapCenterLon = DEFAULT_MAP_VIEW.centerLon;
  state.mapZoom = getResponsiveDefaultZoom(width, height);
  state.mapUserZoomed = false;
}

function focusMapOnRecord(rec, zoom = 10) {
  if (!rec || !rec.location) {
    return;
  }
  const { latitude, longitude } = rec.location;
  if (typeof latitude === "number" && typeof longitude === "number") {
    state.mapCenterLat = latitude;
    state.mapCenterLon = longitude;
    state.mapZoom = Math.max(DEFAULT_MAP_VIEW.minZoom, Math.min(DEFAULT_MAP_VIEW.maxZoom, zoom));
    state.mapUserZoomed = true;
    clampMapCenter();
  }
}

/**
 * Retrieve or create a cached SVG <image> node for a CARTO Positron Retina tile.
 * @param {number} z
 * @param {number} tx
 * @param {number} ty
 * @returns {SVGElement}
 */
function getCartoTileImage(z, tx, ty) {
  const n = Math.pow(2, z);
  const wrappedTx = ((tx % n) + n) % n;
  const key = `${z}/${wrappedTx}/${ty}`;
  let img = tileCache.get(key);
  if (!img) {
    const host = CARTO_HOSTS[(Math.abs(wrappedTx) + Math.abs(ty)) % CARTO_HOSTS.length];
    const tileUrl = `https://${host}/light_all/${z}/${wrappedTx}/${ty}@2x.png?key=${CARTO_BASEMAPS_KEY}`;
    img = svgEl("image", {
      class: "map-tile",
      href: tileUrl,
      width: TILE_SIZE,
      height: TILE_SIZE,
      preserveAspectRatio: "none",
    });
    tileCache.set(key, img);
  }
  return img;
}

/**
 * Apply bounded deterministic repulsion so dense clusters remain individually clickable
 * while staying within 11px of their true projected coordinates.
 * @param {Array<{ rec: Record<string, any>, x: number, y: number, ox: number, oy: number }>} points
 * @param {number} zoom
 */
function spreadCloseMarkers(points, zoom) {
  const minDist = zoom <= 6 ? 7.5 : 9.5;
  const maxShift = 11;
  for (let iter = 0; iter < 5; iter += 1) {
    for (let i = 0; i < points.length; i += 1) {
      for (let j = i + 1; j < points.length; j += 1) {
        const dx = points[j].x - points[i].x;
        const dy = points[j].y - points[i].y;
        const dist = Math.hypot(dx, dy);
        if (dist < minDist) {
          const angle = dist > 0.01 ? Math.atan2(dy, dx) : ((i + j) % 6) * (Math.PI / 3);
          const push = (minDist - dist) / 2;
          points[i].x -= Math.cos(angle) * push;
          points[i].y -= Math.sin(angle) * push;
          points[j].x += Math.cos(angle) * push;
          points[j].y += Math.sin(angle) * push;
        }
      }
    }
    for (const pt of points) {
      const sdx = pt.x - pt.ox;
      const sdy = pt.y - pt.oy;
      const shift = Math.hypot(sdx, sdy);
      if (shift > maxShift) {
        pt.x = pt.ox + (sdx / shift) * maxShift;
        pt.y = pt.oy + (sdy / shift) * maxShift;
      }
    }
  }
}

/**
 * Render the selected site's compact summary beside the France map.
 * @param {Record<string, any> | null} selected
 */
function renderMapDetailPanel(selected) {
  const panel = document.getElementById("map-site-detail");
  if (!panel) {
    return;
  }
  if (!selected) {
    panel.replaceChildren(
      el("p", { class: "detail-empty" }, "Aucun établissement géolocalisé pour ces filtres.")
    );
    return;
  }

  const loc = selected.location || {};
  const cls = selected.classification || {};
  const fin = selected.financial_exposure || {};
  const profile = selected.site_profile || {};
  const stats = selected.site_stats && typeof selected.site_stats === "object" ? selected.site_stats : null;
  const ncs = selected.non_conformities || [];
  const latestOcr = getLatestOcrTimelineEntry(selected);

  const title = el("h3", { class: "detail-title" }, selected.establishment_name);
  const meta = el(
    "p",
    { class: "detail-meta-line" },
    `SIRET ${selected.siret || "N/A"} · ${loc.municipality || ""} (${loc.department || "?"}) · ${selected.act_date || ""}`
  );

  const coordsText =
    typeof loc.latitude === "number" && typeof loc.longitude === "number"
      ? `GPS ${loc.latitude.toFixed(4)}° N, ${loc.longitude.toFixed(4)}° E`
      : "GPS non précisé";
  const coords = el("p", { class: "map-coords-line" }, coordsText);

  // Compact 1-line longitudinal summary strip when Level 1 site_stats exists
  let miniStatsEl = null;
  if (stats) {
    const inspCount = typeof stats.inspections_total === "number" ? stats.inspections_total : 0;
    const actsCount = typeof stats.acts_total === "number" ? stats.acts_total : 0;
    const rubCount = Array.isArray(selected.rubriques_detailed)
      ? selected.rubriques_detailed.length
      : Array.isArray(cls.rubriques)
        ? cls.rubriques.length
        : 0;
    miniStatsEl = el(
      "p",
      { class: "map-mini-stats" },
      `${formatFrNumber(inspCount)} inspection${inspCount > 1 ? "s" : ""} · ${formatFrNumber(actsCount)} acte${actsCount > 1 ? "s" : ""} · ${formatFrNumber(rubCount)} rubrique${rubCount > 1 ? "s" : ""}`
    );
  }

  const badges = el("div", { class: "badge-row" });
  const mapTags = [];
  const statusBadge = buildEnforcementStatusBadge(selected.enforcement_status);
  if (statusBadge) {
    mapTags.push(statusBadge);
  } else {
    mapTags.push(
      el("span", { class: "badge badge-brand" }, ACT_TYPE_LABELS_FR[selected.act_type] || "Arrêté ICPE")
    );
  }
  if (profile.is_national_priority) {
    mapTags.push(el("span", { class: "badge" }, "Priorité nationale"));
  }
  if (cls.seveso_status && SEVESO_LABELS_FR[cls.seveso_status]) {
    mapTags.push(el("span", { class: "badge badge-danger" }, SEVESO_LABELS_FR[cls.seveso_status]));
  }
  if (fin.suspension_risk) {
    mapTags.push(el("span", { class: "badge badge-danger" }, "Risque suspension"));
  }
  badges.append(...mapTags.slice(0, 4));

  const ncHeading = el(
    "h4",
    { class: "detail-section-heading" },
    `Motifs extraits (${ncs.length})`
  );
  const ncList = el("div", { class: "nc-list" });
  const visibleNcs = latestOcr ? ncs.slice(0, 2) : ncs.slice(0, 3);
  for (const nc of visibleNcs) {
    const card = el("div", { class: "nc-card" });
    const top = el("div", { class: "nc-card-top" });
    top.append(
      buildCategoryBadge(nc.category),
      el("span", { class: "badge" }, `${formatDeadline(nc)} · p. ${nc.source_pdf_page || "?"}`)
    );
    card.append(top, el("p", { class: "nc-summary" }, nc.summary));
    ncList.append(card);
  }

  // Optional 1-card Level 2 OCR highlight for recent 2025-2026 inspection/lifting/sanction
  const ocrPreviewNodes = [];
  if (latestOcr) {
    const summaryNodes = buildOcrSummaryNodes(latestOcr);
    if (summaryNodes.length > 0) {
      ocrPreviewNodes.push(
        el("h4", { class: "detail-section-heading" }, "Dernier contrôle / suivi OCR")
      );
      const previewCard = el("div", { class: "map-ocr-preview" });
      const previewHead = el("div", { class: "map-ocr-preview-head" });
      const leftMeta = el("div", { class: "timeline-item-meta" });
      leftMeta.append(
        el("span", { class: "timeline-date" }, latestOcr.date || ""),
        buildActTypeBadge(latestOcr.act_type)
      );
      previewHead.append(leftMeta);
      const safeOcrUrl = sanitizeGeorisquesUrl(latestOcr.source_pdf_url);
      if (safeOcrUrl) {
        previewHead.append(
          el(
            "a",
            {
              href: safeOcrUrl,
              target: "_blank",
              rel: "noopener noreferrer",
              class: "timeline-pdf-link",
            },
            "PDF →"
          )
        );
      }
      previewCard.append(previewHead, ...summaryNodes);
      ocrPreviewNodes.push(previewCard);
    }
  }

  const actions = el("div", { class: "map-detail-actions" });
  const openBtn = el(
    "button",
    {
      type: "button",
      class: "btn-primary",
      "aria-label": "Ouvrir la fiche complète du SIRET",
    },
    "Fiche complète"
  );
  openBtn.addEventListener("click", () => {
    state.selectedSiteId = selected.site_id;
    switchView("risk");
  });
  actions.append(openBtn);

  const safePdfUrl = sanitizeGeorisquesUrl(selected.source_pdf_url);
  if (safePdfUrl) {
    actions.append(
      el(
        "a",
        {
          href: safePdfUrl,
          target: "_blank",
          rel: "noopener noreferrer",
          class: "btn-secondary",
        },
        "PDF officiel"
      )
    );
  }

  const panelChildren = [title, meta, coords];
  if (miniStatsEl) {
    panelChildren.push(miniStatsEl);
  }
  panelChildren.push(badges);
  const aiSummaryCard = buildAiSummaryCard(selected);
  if (aiSummaryCard) {
    panelChildren.push(aiSummaryCard);
  }
  panelChildren.push(ncHeading, ncList, ...ocrPreviewNodes, actions);
  panel.replaceChildren(...panelChildren);
}

/**
 * Render the interactive CARTO Positron Retina slippy map synced with current filters.
 */
function renderFranceMap() {
  const svg = document.getElementById("france-map-svg");
  const wrapEl = document.getElementById("map-canvas-wrap");
  const readoutEl = document.getElementById("map-hover-readout");
  const countEl = document.getElementById("map-visible-count");
  const fireLegendEl = document.getElementById("legend-fire-count");
  const waterLegendEl = document.getElementById("legend-water-count");
  const wasteLegendEl = document.getElementById("legend-waste-count");
  const adminLegendEl = document.getElementById("legend-admin-count");
  if (!svg) {
    return;
  }

  const width = Math.max(280, Math.round((wrapEl && wrapEl.clientWidth) || 640));
  const height = Math.max(280, Math.round((wrapEl && wrapEl.clientHeight) || 520));
  svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
  if (!state.mapUserZoomed) {
    state.mapZoom = getResponsiveDefaultZoom(width, height);
  }

  const geoRecords = state.filtered.filter((rec) => {
    const loc = rec.location || {};
    return typeof loc.latitude === "number" && typeof loc.longitude === "number";
  });

  const selected =
    geoRecords.find((r) => r.site_id === state.selectedSiteId) || geoRecords[0] || null;

  // Keep legend category counts grounded against current search (independent of category chip)
  const searchPool = state.records.filter((rec) => {
    const loc = rec.location || {};
    return (
      typeof loc.latitude === "number" &&
      typeof loc.longitude === "number" &&
      matchesSearchQuery(rec, state.query)
    );
  });
  const catCounts = { fire: 0, water: 0, waste: 0, admin: 0 };
  for (const rec of searchPool) {
    for (const key of getRecordMapCategories(rec)) {
      catCounts[key] += 1;
    }
  }

  if (countEl) {
    countEl.textContent = `${geoRecords.length} établissement${geoRecords.length > 1 ? "s" : ""} géolocalisé${geoRecords.length > 1 ? "s" : ""}`;
  }
  if (fireLegendEl) {
    fireLegendEl.textContent = `Incendie (${catCounts.fire})`;
  }
  if (waterLegendEl) {
    waterLegendEl.textContent = `Eau / Air (${catCounts.water})`;
  }
  if (wasteLegendEl) {
    wasteLegendEl.textContent = `Déchets (${catCounts.waste})`;
  }
  if (adminLegendEl) {
    adminLegendEl.textContent = `Régularisation (${catCounts.admin})`;
  }
  document.querySelectorAll(".legend-item[data-legend-filter]").forEach((btn) => {
    btn.classList.toggle("is-active", btn.dataset.legendFilter === state.activeFilter);
  });
  if (readoutEl) {
    readoutEl.textContent = selected
      ? `${selected.establishment_name} · ${selected.location?.municipality || ""} (${selected.location?.department || "?"})`
      : "Cliquez sur un point pour afficher l'arrêté correspondant";
  }

  const z = state.mapZoom;
  const zTile = Math.max(5, Math.min(DEFAULT_MAP_VIEW.maxZoom, Math.ceil(z)));
  const n = Math.pow(2, zTile);
  const tileRenderSize = TILE_SIZE * Math.pow(2, z - zTile);
  const centerPx = latLonToWorldPx(state.mapCenterLat, state.mapCenterLon, z);
  const originX = centerPx.x - width / 2;
  const originY = centerPx.y - height / 2;

  const layers = [];

  // 1. Offline-resilient subtle France vector underlay (covered seamlessly by CARTO tiles online)
  const landGroup = svgEl("g", { class: "map-land-layer", "aria-hidden": "true" });
  for (const poly of [FRANCE_MAINLAND_POLY, CORSICA_POLY]) {
    const pts = poly
      .map(([lon, lat]) => {
        const wp = latLonToWorldPx(lat, lon, z);
        return `${(wp.x - originX).toFixed(1)},${(wp.y - originY).toFixed(1)}`;
      })
      .join(" ");
    landGroup.append(svgEl("polygon", { class: "map-land", points: pts }));
  }
  layers.push(landGroup);

  // 2. Live CARTO Positron Retina (@2x) XYZ basemap tiles scaled smoothly for fractional zoom
  const tilesGroup = svgEl("g", { class: "map-tiles-layer", "aria-hidden": "true" });
  const minTx = Math.floor(originX / tileRenderSize);
  const maxTx = Math.floor((originX + width) / tileRenderSize);
  const minTy = Math.floor(originY / tileRenderSize);
  const maxTy = Math.floor((originY + height) / tileRenderSize);
  const drawSize = (tileRenderSize + 0.5).toFixed(2);

  for (let ty = minTy; ty <= maxTy; ty += 1) {
    if (ty < 0 || ty >= n) {
      continue;
    }
    for (let tx = minTx; tx <= maxTx; tx += 1) {
      const tileImg = getCartoTileImage(zTile, tx, ty);
      tileImg.setAttribute("x", (tx * tileRenderSize - originX).toFixed(2));
      tileImg.setAttribute("y", (ty * tileRenderSize - originY).toFixed(2));
      tileImg.setAttribute("width", drawSize);
      tileImg.setAttribute("height", drawSize);
      tilesGroup.append(tileImg);
    }
  }
  layers.push(tilesGroup);

  // 3. Site markers (repel co-located points only at low overview zoom levels z <= 8)
  const projected = geoRecords.map((rec) => {
    const wp = latLonToWorldPx(rec.location.latitude, rec.location.longitude, z);
    const px = wp.x - originX;
    const py = wp.y - originY;
    return { rec, x: px, y: py, ox: px, oy: py };
  });
  if (z <= 8) {
    spreadCloseMarkers(projected, z);
  }

  projected.sort((a, b) => {
    const aSel = selected && a.rec.site_id === selected.site_id ? 1 : 0;
    const bSel = selected && b.rec.site_id === selected.site_id ? 1 : 0;
    return aSel - bSel;
  });

  const markersGroup = svgEl("g", { class: "map-markers-layer" });
  for (const item of projected) {
    if (item.x < -20 || item.x > width + 20 || item.y < -20 || item.y > height + 20) {
      continue;
    }
    const rec = item.rec;
    const catKey = resolveMarkerCategory(rec, state.activeFilter);
    const isCritical = Boolean(rec.financial_exposure && rec.financial_exposure.suspension_risk);
    const isSelected = Boolean(selected && rec.site_id === selected.site_id);
    const loc = rec.location || {};
    const cx = item.x.toFixed(1);
    const cy = item.y.toFixed(1);
    const classes = ["map-marker", `is-cat-${catKey}`];
    if (isCritical) {
      classes.push("is-critical");
    }
    if (isSelected) {
      classes.push("is-selected");
    }

    const label = `${rec.establishment_name} — ${loc.municipality || ""} (${loc.department || "?"}) · SIRET ${rec.siret || "N/A"}`;
    const g = svgEl("g", {
      class: classes.join(" "),
      tabindex: "0",
      role: "button",
      "aria-label": label,
    });
    g.append(svgEl("title", {}, label));

    if (isSelected) {
      g.append(svgEl("circle", { class: "map-marker-halo", cx, cy, r: 12.5 }));
    }
    g.append(
      svgEl("circle", { class: "map-marker-hit", cx, cy, r: 9.5 }),
      svgEl("circle", {
        class: "map-marker-dot",
        cx,
        cy,
        r: isSelected ? 7 : 5,
      })
    );

    const activate = () => {
      if (state.mapSuppressClick) {
        return;
      }
      state.selectedSiteId = rec.site_id;
      renderAllViews();
    };
    g.addEventListener("click", activate);
    g.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        state.mapSuppressClick = false;
        activate();
      }
    });
    g.addEventListener("mouseenter", () => {
      if (readoutEl) {
        readoutEl.textContent = label;
      }
    });
    g.addEventListener("mouseleave", () => {
      if (readoutEl && selected) {
        readoutEl.textContent = `${selected.establishment_name} · ${selected.location?.municipality || ""} (${selected.location?.department || "?"})`;
      }
    });

    markersGroup.append(g);
  }
  layers.push(markersGroup);

  svg.replaceChildren(...layers);
  renderMapDetailPanel(selected);
}

function renderPortfolioTable() {
  const tbody = document.getElementById("portfolio-tbody");
  const summary = document.getElementById("portfolio-summary");
  const filteredCount = state.filtered.length;
  if (summary) {
    summary.textContent =
      filteredCount === state.records.length
        ? `${filteredCount} établissement${filteredCount > 1 ? "s" : ""} filtré${filteredCount > 1 ? "s" : ""}`
        : `${filteredCount} établissement${filteredCount > 1 ? "s" : ""} filtré${filteredCount > 1 ? "s" : ""} sur ${state.records.length}`;
  }
  if (!tbody) {
    return;
  }

  const rows = state.filtered.map((rec) => {
    const tr = el("tr");
    const loc = rec.location || {};
    const ncs = rec.non_conformities || [];
    const cats = [...new Set(ncs.map((n) => CATEGORY_LABELS_FR[n.category] || n.category))];
    const stats = rec.site_stats && typeof rec.site_stats === "object" ? rec.site_stats : null;

    const nameTd = el("td");
    const nameBtn = el(
      "button",
      { type: "button", class: "table-name-btn" },
      `${rec.establishment_name} (${loc.department || "?"})`
    );
    nameBtn.addEventListener("click", () => {
      state.selectedSiteId = rec.site_id;
      switchView("risk");
    });
    nameTd.append(nameBtn);

    const siretTd = el("td", { class: "mono-cell" }, rec.siret || "N/A");

    const statusTd = el("td");
    const statusBadge = buildEnforcementStatusBadge(rec.enforcement_status);
    if (statusBadge) {
      statusTd.append(statusBadge);
    } else {
      statusTd.textContent = "—";
    }

    const inspTd = el(
      "td",
      { class: "mono-cell" },
      stats && typeof stats.inspections_total === "number"
        ? formatFrNumber(stats.inspections_total)
        : "—"
    );

    const dateTd = el("td", { class: "mono-cell" }, rec.act_date || "");
    const catsTd = el("td", {}, cats.join(" · ") || "—");
    const dlTd = el("td", { class: "mono-cell" }, earliestDeadlineLabel(rec));

    const srcTd = el("td");
    const safeUrl = sanitizeGeorisquesUrl(rec.source_pdf_url);
    if (safeUrl) {
      srcTd.append(
        el(
          "a",
          { href: safeUrl, target: "_blank", rel: "noopener noreferrer", class: "table-link" },
          "PDF →"
        )
      );
    } else {
      srcTd.textContent = "—";
    }

    tr.append(nameTd, siretTd, statusTd, inspTd, dateTd, catsTd, dlTd, srcTd);
    return tr;
  });

  tbody.replaceChildren(...rows);
}

function buildDevPayload(rec, format) {
  if (!rec) {
    return "// Aucun SIRET sélectionné.";
  }
  const latestOcrEvent = buildLatestOcrSnippet(rec);
  if (format === "webhook") {
    return JSON.stringify(
      {
        event_id: `evt_icpe_${rec.site_id}_${rec.act_date}`,
        event_type: "icpe.apmd.detected",
        delivered_at: rec.extracted_at,
        portfolio_match: {
          siret: rec.siret,
          siren: rec.siren,
          establishment_name: rec.establishment_name,
        },
        enforcement_status: rec.enforcement_status || null,
        site_stats: rec.site_stats || null,
        risk_summary: {
          act_type: rec.act_type,
          act_date: rec.act_date,
          non_conformity_count: (rec.non_conformities || []).length,
          suspension_risk: Boolean(rec.financial_exposure && rec.financial_exposure.suspension_risk),
          earliest_deadline: earliestDeadlineLabel(rec),
          source_pdf_url: sanitizeGeorisquesUrl(rec.source_pdf_url) || null,
        },
        latest_ocr_event: latestOcrEvent,
        non_conformities: rec.non_conformities,
        source_attribution: "Données publiques MTE / DREAL et DINUM (Licence Ouverte Etalab v2.0)",
        disclaimer: "Synthèse automatisée à titre indicatif : seul l'arrêté PDF officiel fait foi.",
      },
      null,
      2
    );
  }
  if (format === "mcp") {
    return JSON.stringify(
      {
        mcp_tool_call: {
          name: "lookup_icpe_by_siret",
          arguments: {
            siret: rec.siret,
            include_timeline: true,
            include_rubriques_detailed: true,
          },
        },
        mcp_tool_response: {
          site_id: rec.site_id,
          establishment_name: rec.establishment_name,
          regime: rec.classification ? rec.classification.regime : null,
          seveso_status: rec.classification ? rec.classification.seveso_status : null,
          site_profile: rec.site_profile || null,
          enforcement_status: rec.enforcement_status || null,
          site_stats: rec.site_stats || null,
          latest_ocr_event: latestOcrEvent,
          latest_enforcement_act: {
            act_type: rec.act_type,
            act_date: rec.act_date,
            source_pdf_is_scanned: rec.source_pdf_is_scanned,
            source_pdf_url: sanitizeGeorisquesUrl(rec.source_pdf_url) || null,
            non_conformities: rec.non_conformities,
          },
        },
      },
      null,
      2
    );
  }
  return JSON.stringify(
    {
      ...rec,
      site_stats: rec.site_stats || null,
      enforcement_status: rec.enforcement_status || null,
      latest_ocr_event: latestOcrEvent,
    },
    null,
    2
  );
}

function renderDevPanel() {
  const selected =
    state.filtered.find((r) => r.site_id === state.selectedSiteId) || state.filtered[0] || null;
  const titleEl = document.getElementById("dev-site-title");
  const outputEl = document.getElementById("dev-code-output");
  if (titleEl) {
    titleEl.textContent = selected
      ? `${selected.establishment_name} · ${selected.siret || "N/A"}`
      : "Aucun SIRET sélectionné";
  }
  if (outputEl) {
    outputEl.textContent = buildDevPayload(selected, state.activeDevFormat);
  }
}

/**
 * Render only the currently active sandbox panel so hidden tabs stay empty in the initial DOM.
 */
function renderActiveView() {
  if (state.activeView === "map") {
    renderFranceMap();
  } else if (state.activeView === "risk") {
    renderSiteList();
    renderSiteDetail();
  } else if (state.activeView === "portfolio") {
    renderPortfolioTable();
  } else if (state.activeView === "dev") {
    renderDevPanel();
  }
}

function renderAllViews() {
  state.filtered = state.records.filter(
    (rec) => matchesQuickFilter(rec, state.activeFilter) && matchesSearchQuery(rec, state.query)
  );
  if (
    state.filtered.length > 0 &&
    !state.filtered.some((rec) => rec.site_id === state.selectedSiteId)
  ) {
    state.selectedSiteId = state.filtered[0].site_id;
  }

  renderResultCount();
  renderMissingBanner();
  renderActiveView();
}

function switchView(viewName) {
  state.activeView = viewName;
  const views = ["map", "risk", "portfolio", "dev"];
  for (const name of views) {
    const panel = document.getElementById(`panel-${name}`);
    const btn = document.getElementById(`tab-btn-${name}`);
    const isActive = name === viewName;
    if (panel) {
      panel.hidden = !isActive;
    }
    if (btn) {
      btn.classList.toggle("is-active", isActive);
      btn.setAttribute("aria-selected", String(isActive));
    }
  }
  if (state.records.length > 0) {
    renderActiveView();
  }
}

function downloadFilteredCsv() {
  const headers = [
    "site_id",
    "siret",
    "siren",
    "establishment_name",
    "department",
    "municipality",
    "regime",
    "seveso_status",
    "is_ied",
    "rubriques",
    "enforcement_status",
    "inspections_total",
    "act_type",
    "act_date",
    "source_pdf_pages",
    "source_pdf_is_scanned",
    "non_conformity_count",
    "categories",
    "earliest_deadline",
    "suspension_risk",
    "source_pdf_url",
  ];
  const lines = [headers.join(",")];
  for (const rec of state.filtered) {
    const loc = rec.location || {};
    const cls = rec.classification || {};
    const stats = rec.site_stats && typeof rec.site_stats === "object" ? rec.site_stats : null;
    const enf =
      rec.enforcement_status && typeof rec.enforcement_status === "object"
        ? rec.enforcement_status
        : null;
    const ncs = rec.non_conformities || [];
    const cats = [...new Set(ncs.map((n) => n.category))].join("|");
    const row = [
      rec.site_id,
      rec.siret,
      rec.siren,
      rec.establishment_name,
      loc.department,
      loc.municipality,
      cls.regime,
      cls.seveso_status,
      cls.is_ied,
      (cls.rubriques || []).join("|"),
      enf ? enf.label_fr || ENFORCEMENT_FALLBACK_LABELS_FR[enf.code] || "" : "",
      stats && typeof stats.inspections_total === "number" ? stats.inspections_total : "",
      rec.act_type,
      rec.act_date,
      rec.source_pdf_pages,
      rec.source_pdf_is_scanned,
      ncs.length,
      cats,
      earliestDeadlineLabel(rec),
      Boolean(rec.financial_exposure && rec.financial_exposure.suspension_risk),
      sanitizeGeorisquesUrl(rec.source_pdf_url) || "",
    ];
    lines.push(row.map(sanitizeCsvCell).join(","));
  }
  const blob = new Blob(["\uFEFF" + lines.join("\n")], { type: "text/csv;charset=utf-8;" });
  const objectUrl = URL.createObjectURL(blob);
  const link = el("a", { href: objectUrl, download: "vigilsite_sandbox_export.csv" });
  document.body.append(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(objectUrl);
}

async function copyTextToClipboard(text, buttonEl, feedbackMessage) {
  const feedbackEl = document.getElementById("copy-feedback");
  try {
    await navigator.clipboard.writeText(text);
    if (feedbackEl) {
      feedbackEl.textContent = feedbackMessage;
    }
    const prev = buttonEl.textContent;
    buttonEl.textContent = "Copié";
    window.setTimeout(() => {
      buttonEl.textContent = prev;
    }, 1800);
  } catch {
    if (feedbackEl) {
      feedbackEl.textContent = `Copie manuelle requise — contactez ${CONTACT_EMAIL}.`;
    }
  }
}

function wireMapInteractions() {
  const svg = document.getElementById("france-map-svg");
  const zoomInBtn = document.getElementById("map-zoom-in");
  const zoomOutBtn = document.getElementById("map-zoom-out");
  const resetBtn = document.getElementById("map-reset-btn");

  if (zoomInBtn) {
    zoomInBtn.addEventListener("click", () => {
      state.mapZoom = Math.min(DEFAULT_MAP_VIEW.maxZoom, Math.floor(state.mapZoom + 0.45) + 1);
      state.mapUserZoomed = true;
      renderFranceMap();
    });
  }
  if (zoomOutBtn) {
    zoomOutBtn.addEventListener("click", () => {
      state.mapZoom = Math.max(DEFAULT_MAP_VIEW.minZoom, Math.ceil(state.mapZoom - 0.45) - 1);
      state.mapUserZoomed = true;
      renderFranceMap();
    });
  }
  if (resetBtn) {
    resetBtn.addEventListener("click", () => {
      resetMapView();
      renderFranceMap();
    });
  }

  if (!svg) {
    return;
  }

  svg.addEventListener(
    "wheel",
    (event) => {
      event.preventDefault();
      const nextZoom =
        event.deltaY < 0
          ? Math.min(DEFAULT_MAP_VIEW.maxZoom, Math.floor(state.mapZoom + 0.45) + 1)
          : Math.max(DEFAULT_MAP_VIEW.minZoom, Math.ceil(state.mapZoom - 0.45) - 1);
      if (nextZoom !== state.mapZoom) {
        state.mapZoom = nextZoom;
        state.mapUserZoomed = true;
        renderFranceMap();
      }
    },
    { passive: false }
  );

  let isDragging = false;
  let hasDragged = false;
  let startX = 0;
  let startY = 0;
  let startCenterPx = null;

  svg.addEventListener("pointerdown", (event) => {
    if (event.button !== 0) {
      return;
    }
    isDragging = true;
    hasDragged = false;
    state.mapSuppressClick = false;
    startX = event.clientX;
    startY = event.clientY;
    startCenterPx = latLonToWorldPx(state.mapCenterLat, state.mapCenterLon, state.mapZoom);
  });

  window.addEventListener("pointermove", (event) => {
    if (!isDragging || !startCenterPx) {
      return;
    }
    const dx = event.clientX - startX;
    const dy = event.clientY - startY;
    // Ignore micro-jitter (< 4px) so marker clicks are never swallowed by DOM re-render
    if (!hasDragged && Math.hypot(dx, dy) <= 4) {
      return;
    }
    if (!hasDragged) {
      hasDragged = true;
      state.mapSuppressClick = true;
      state.mapUserZoomed = true;
      svg.classList.add("is-dragging");
    }
    const next = worldPxToLatLon(startCenterPx.x - dx, startCenterPx.y - dy, state.mapZoom);
    state.mapCenterLat = next.lat;
    state.mapCenterLon = next.lon;
    clampMapCenter();
    renderFranceMap();
  });

  const endDrag = () => {
    if (!isDragging) {
      return;
    }
    isDragging = false;
    hasDragged = false;
    startCenterPx = null;
    svg.classList.remove("is-dragging");
    window.setTimeout(() => {
      state.mapSuppressClick = false;
    }, 0);
  };
  window.addEventListener("pointerup", endDrag);
  window.addEventListener("pointercancel", endDrag);
  window.addEventListener("resize", () => {
    if (state.activeView === "map") {
      renderFranceMap();
    }
  });
}

function wireEventListeners() {
  const searchInput = document.getElementById("search-input");
  if (searchInput) {
    searchInput.addEventListener("input", (event) => {
      state.query = event.target.value;
      renderAllViews();
      if (state.filtered.length === 1) {
        focusMapOnRecord(state.filtered[0], 10);
        renderFranceMap();
      } else if (!state.query.trim()) {
        resetMapView();
        renderFranceMap();
      }
    });
  }

  const clearSearchBtn = document.getElementById("clear-search-btn");
  if (clearSearchBtn) {
    clearSearchBtn.addEventListener("click", () => {
      resetSandboxFilters();
      renderAllViews();
    });
  }

  const applyQuickFilter = (filterCode) => {
    if (filterCode === "ALL") {
      state.query = "";
      resetMapView();
    }
    state.activeFilter = filterCode;
    document.querySelectorAll(".filter-chip").forEach((btn) => {
      btn.classList.toggle("is-active", btn.dataset.filter === filterCode);
    });
    renderAllViews();
  };

  document.querySelectorAll(".filter-chip").forEach((chip) => {
    chip.addEventListener("click", () => {
      applyQuickFilter(chip.dataset.filter || "ALL");
    });
  });

  document.querySelectorAll(".legend-item[data-legend-filter]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.dataset.legendFilter || "ALL";
      applyQuickFilter(state.activeFilter === target ? "ALL" : target);
    });
  });

  const presetsContainer = document.getElementById("preset-buttons");
  if (presetsContainer) {
    PRESET_QUERIES.forEach((preset, idx) => {
      if (idx > 0) {
        presetsContainer.append(el("span", { class: "preset-sep", "aria-hidden": "true" }, "·"));
      }
      const btn = el("button", { type: "button", class: "preset-link" }, preset.label);
      btn.addEventListener("click", () => {
        state.query = "";
        state.activeFilter = "ALL";
        if (searchInput) {
          searchInput.value = preset.query;
        }
        document.querySelectorAll(".filter-chip").forEach((chip) => {
          chip.classList.toggle("is-active", chip.dataset.filter === "ALL");
        });
        const match = state.records.find((rec) =>
          normalizeText(rec.establishment_name || "").includes(normalizeText(preset.query))
        );
        if (match) {
          state.selectedSiteId = match.site_id;
          focusMapOnRecord(match, 9);
        }
        renderAllViews();
      });
      presetsContainer.append(btn);
    });
  }

  wireMapInteractions();

  document.querySelectorAll(".tab-btn").forEach((tab) => {
    tab.addEventListener("click", () => {
      switchView(tab.dataset.view || "risk");
    });
  });

  document.querySelectorAll(".subtab-btn").forEach((subtab) => {
    subtab.addEventListener("click", () => {
      state.activeDevFormat = subtab.dataset.devFormat || "json";
      document.querySelectorAll(".subtab-btn").forEach((btn) => {
        btn.classList.toggle("is-active", btn === subtab);
      });
      renderDevPanel();
    });
  });

  document.getElementById("export-csv-btn").addEventListener("click", downloadFilteredCsv);

  document.getElementById("copy-dev-btn").addEventListener("click", (event) => {
    const codeText = document.getElementById("dev-code-output").textContent || "";
    copyTextToClipboard(codeText, event.currentTarget, "Payload copié");
  });

  const contactForm = document.getElementById("contact-form");
  if (contactForm) {
    contactForm.addEventListener("submit", handleContactSubmit);
  }
}

async function init() {
  const footerYearEl = document.getElementById("footer-year");
  if (footerYearEl) {
    footerYearEl.textContent = String(new Date().getFullYear());
  }
  state.urlContext = readUrlContext();
  applyUrlContextToForm(state.urlContext);
  initMobileDrawer();
  wireEventListeners();
  applyUrlContextToSandbox(state.urlContext);
  try {
    const response = await fetch(DATA_URL, { cache: "no-store" });
    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }
    const bundle = await response.json();
    state.records = Array.isArray(bundle.records) ? bundle.records : [];
    state.selectedSiteId = state.records[0] ? state.records[0].site_id : null;
    state.heroRecords = selectHeroRecords();
    state.heroIndex = 0;
    renderHeroProof(state.heroRecords[0] || null);
    startHeroRotation();
    initPortalTour();
    renderAllViews();
    if (state.activeView === "map") {
      if (state.query && state.filtered.length === 1) {
        focusMapOnRecord(state.filtered[0], 10);
      }
      window.requestAnimationFrame(renderFranceMap);
    }
  } catch {
    const errorBanner = document.getElementById("load-error-banner");
    errorBanner.hidden = false;
    errorBanner.textContent =
      "Impossible de charger ./data/sample_250.json. Servez la sandbox via un serveur HTTP local.";
  }
}

document.addEventListener("DOMContentLoaded", init);
