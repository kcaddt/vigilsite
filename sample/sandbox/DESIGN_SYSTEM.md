# VigilSite V0 — Design System & Landing Page Specification

**Status:** Locked Specification (Ready for Phase 3 V0 Sandbox Refactor)  
**Scope:** Visual architecture, CSS token system, component specifications, and adaptation plan for the static V0 discovery landing page + embedded live sandbox (`niches/01-vigilsite-icpe/sample/sandbox/`).  
**Locked Choices:**
- **Accent:** Forest Green (`#143D2B`) — Cortea-inspired institutional audit/environmental register (`12.6:1` WCAG AAA contrast on `#FFFFFF`).
- **Typography:** Self-hosted **Plus Jakarta Sans Variable** (distinctive geometric sans-serif for `H1`/`H2` display & wordmark) + **Inter Variable** (body/UI) + **JetBrains Mono Variable** (technical IDs, dates, page citations, and JSON/Webhook/MCP blocks only).
- **Hard Constraints:** Static HTML/CSS/Vanilla JS only · Zero backend · Zero external CDNs (`default-src 'self'`, `font-src 'self'`) · Zero unsafe DOM sinks ([test_sandbox_security.py](../../tests/test_sandbox_security.py) compliant) · Zero personal PII.

---

## 1. Reference Synthesis & Trade-Off Reconciliation

The six source references (`Linear`, `Resend`, `Cortea`, `Symmetry`, `Replay`, `Harvey`) span three distinct visual families (dark-mode developer tools, serif institutional prestige, and soft pastel workspace UI). Merging them uncritically creates visual dissonance. Every element below is explicitly extracted or rejected.

| Reference | Core Visual Signal | Extract for VigilSite V0 | Explicitly Reject |
|---|---|---|---|
| **Linear** | Precision hairline architecture | `1px` exposed grids, tight headline tracking (`-0.03em`), `tabular-nums`, extreme layout restraint | Dark-mode `#08090A` canvas, radial glows, cinematic scroll effects |
| **Resend** | Data/code as primary visual | Live structured JSON / API payload directly visible above the fold as concrete proof | Pitch-black chrome, neon syntax accents |
| **Harvey** | Institutional legal authority | High whitespace ratio, monochrome discipline, calm declarative copy with zero startup hype | Editorial serif display font (excluded by single sans-serif lock), glossy dark hero photography |
| **Cortea** | Audit & compliance credibility | Forest-green institutional anchor, "Principles of Traceability" structured band, regulated-industry vocabulary (articles, deadlines, citations) | Serif headlines, sweeping decorative curves, pastel greens |
| **Replay** | Financial / asset-grade data framing | Modular comparative blocks framing unstructured regulatory records as quantified risk capital | Multi-page marketing complexity |
| **Symmetry** | Workflow clarity (`input -> output`) | Clean visual progression from raw source to structured output, generous vertical breathing room | Warm cream canvas (`#F5F3F2`), multi-color pastel badges, floating isometric cards, soft shadows |

### Compensating for Single Sans-Serif on White Canvas
Dropping Harvey/Cortea's serif headlines in favor of a single sans-serif on `#FFFFFF` removes the easiest shortcut to institutional gravitas. To prevent degradation into generic SaaS boilerplate, V0 enforces four strict mechanisms:
1. **Exposed `1px` architectural rails** (continuous hairline dividers instead of floating shadowed cards).
2. **Self-hosted variable sans-serif + monospace pairing** (real `Inter` bundled locally under `font-src 'self'`, never silently falling back to OS system fonts).
3. **Audit-grade proof density above the fold** (real APMD record with SIRET, L.171-8 signal, verbatim excerpt, and PDF page number).
4. **Strict "badge budget"** (maximum 2 compact rectangular tags per list row; zero `999px` rounded pills).

---

## 2. Audit of Current V0 Sandbox vs. Locked Spec

Five concrete gaps exist between the current [index.html](index.html) / [styles.css](styles.css) and this locked specification:

1. **Warm Beige Canvas (`#f5f4ef` / `#efede6`)**: Current palette reads as warm paper rather than crisp architectural white (`#FFFFFF` / `#F9F9FB`).
2. **Card Drop Shadows & Soft Radii**: `--shadow-card` and `10px` radii wrap KPI boxes, search panel, workspace panes, and CTA box. Must be replaced by flat `1px solid #E5E7EB` hairlines and `0px`–`6px` radii.
3. **Unbundled Fonts Under Strict CSP**: [styles.css](styles.css) declares `"Inter"`, but `font-src 'self'` blocks Google Fonts and no `.woff2` is bundled locally — visitors silently see `Segoe UI` / system sans.
4. **Pill & Badge Overload**: 7 `border-radius: 999px` filter pills + 5 preset buttons + multi-colored row badges create visual clutter before the user inspects a single record.
5. **Above-the-Fold Proof Buried**: On a `1440×900` laptop viewport, header + hero + 4 KPI cards + full search/filter/preset/tab box push the actual Before/After dossier and JSON payload below the fold.

---

## 3. Design Tokens (`:root` CSS Specification)

### 3.1 Color System (90% Neutrals / 8% Hairlines & Subtle Surfaces / 2% Accent)

> **Forest Green vs. Positive Status Disambiguation:** Because the brand accent is Forest Green (`#143D2B`), filled green status pills would visually collide with active brand controls. Interactive brand states own `--accent` / `--accent-tint`; positive/verified status signals (`--signal-ok`) MUST use a neutral `#FFFFFF` background with `#E5E7EB` hairline border and a `6px` status dot (`#15803D`) — never a filled green pill.

```css
:root {
  /* === Surfaces (Strict Light Mode) === */
  --bg-canvas: #ffffff;          /* Primary page canvas & main surfaces */
  --bg-subtle: #f9f9fb;          /* Secondary architectural bands, table headers */
  --bg-hover: #f3f4f6;           /* Interactive row / neutral button hover */
  --bg-code: #0d1117;            /* Strictly scoped to <pre> JSON/Webhook/MCP blocks */

  /* === Ink Hierarchy === */
  --ink-primary: #111111;        /* Headlines, primary values, strong labels */
  --ink-secondary: #4b5563;      /* Body prose, summaries, secondary table values */
  --ink-muted: #6b7280;          /* Metadata labels, table headers, disclaimers */
  --ink-subtle: #9ca3af;         /* Input placeholders, disabled states */
  --ink-on-accent: #ffffff;      /* Text on solid Forest Green CTAs */
  --ink-on-code: #e6edf3;        /* Primary monospace text inside <pre> */

  /* === Hairline Borders (1px Architecture) === */
  --border-hairline: #e5e7eb;    /* Default structural grid rails & dividers */
  --border-strong: #d1d5db;      /* Inputs, secondary buttons, framed proof shell */
  --border-dark: #111111;        /* High-contrast active tab underline / anchor */

  /* === Locked Single Brand Accent — Forest Green (WCAG AAA 12.6:1 on #FFF) === */
  --accent: #143d2b;             /* Primary CTAs, active links, selected indicator */
  --accent-hover: #0d2b1e;       /* Primary CTA hover */
  --accent-tint: #eef5f1;        /* Selected list row & active segmented filter fill */
  --accent-border: #c5ddd0;      /* Subtle hairline for active accent-tinted states */
  --accent-ring: rgba(20, 61, 43, 0.16); /* Accessible keyboard focus ring */

  /* === Desaturated Semantic Signals (Strictly Data-Only) === */
  --signal-critical-ink: #991b1b;
  --signal-critical-bg: #fef2f2;
  --signal-critical-border: #fecaca;

  --signal-warn-ink: #92400e;
  --signal-warn-bg: #fffbeb;
  --signal-warn-border: #fde68a;

  /* Neutral-surface OK signal to avoid collision with Forest Green brand accent */
  --signal-ok-dot: #15803d;
  --signal-ok-ink: #111111;
  --signal-ok-bg: #ffffff;
  --signal-ok-border: #e5e7eb;

  /* === Vivid Categorical Map Pin Palette (High-Visibility on CARTO Positron) === */
  --pin-fire: #ff2e4c;           /* Incendie / APSAD / Rétention */
  --pin-water: #0070ff;          /* Eau / Air / PFAS */
  --pin-waste: #00c853;          /* Déchets / Stockage */
  --pin-admin: #ff9500;          /* Régularisation / Bruit / Autre */

  /* === Geometry & Elevation (Zero Shadows, Zero Pills) === */
  --radius-none: 0px;            /* Grid cells, hairline metric strips, full-bleed bands */
  --radius-xs: 3px;              /* Inline data tags & status badges */
  --radius-sm: 4px;              /* Buttons, inputs, segmented controls */
  --radius-md: 6px;              /* Maximum radius: Hero proof frame & workspace shell */
  --shadow-none: none;

  /* === Typography === */
  --font-display: "Plus Jakarta Sans", "Inter", -apple-system, BlinkMacSystemFont, sans-serif;
  --font-sans: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  --font-mono: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;

  /* === Spacing & Layout === */
  --container-max: 1200px;
  --gutter-x: 24px;
  --space-1: 4px;
  --space-2: 8px;
  --space-3: 12px;
  --space-4: 16px;
  --space-6: 24px;
  --space-8: 32px;
  --space-12: 48px;
  --space-16: 64px;
  --space-20: 80px;
}
```

### 3.2 Typography Scale & Self-Hosted Font Rule

- **Primary Sans-Serif:** **Inter Variable** (`assets/fonts/InterVariable.woff2`, SIL OFL). Enable `font-feature-settings: "cv05" 1;` globally and `font-variant-numeric: tabular-nums;` on all tables, dates, and KPIs.
- **Technical Monospace (Data & Code Only):** **JetBrains Mono Variable** (`assets/fonts/JetBrainsMono-Variable.woff2`, SIL OFL). Strictly limited to `SIRET`, `AIOT`, ISO dates, page citations (`p. 2`), KPI metrics, eyebrows, and `<pre>` payloads. Never use monospace for prose paragraphs.
- **CSP Rule:** Load exclusively via local `@font-face` rules (`url("./assets/fonts/...") format("woff2")`) with `font-display: swap;`. Zero third-party font CDNs.

| Token / Role | Font Family | Size | Weight | Line Height | Letter Spacing | Usage |
|---|---|---|---|---|---|---|
| `display-h1` | Inter | `clamp(28px, 3.2vw, 40px)` | `600` | `1.12` | `-0.03em` | Single page H1 (max 2–3 lines) |
| `section-h2` | Inter | `22px` | `600` | `1.25` | `-0.02em` | Section titles & detail dossier heading |
| `block-h3` | Inter | `15px` | `600` | `1.35` | `-0.01em` | Subsection headers, traceability columns |
| `lead` | Inter | `16px` | `400` | `1.55` | `-0.005em` | Hero subtitle (max `58ch`) |
| `body` | Inter | `14px` | `400` | `1.55` | `0` | Summaries, prose, non-conformity text |
| `ui-control` | Inter | `13px` | `500` | `1.2` | `0` | Buttons, tabs, filter items, table cells |
| `eyebrow` | JetBrains Mono | `11px` | `500` | `1.2` | `+0.08em` | Uppercase metadata tags above headings |
| `data-kpi` | JetBrains Mono | `24px` | `600` | `1.1` | `-0.02em` | Metric bar values (`tabular-nums`) |
| `data-meta` | JetBrains Mono | `12px` | `400` | `1.4` | `0` | SIRET, dates, rubriques, `p. X`, code |

---

## 4. Architectural Layout & Streamlined Single-Page Wireframe

To stay strictly aligned with `daas-labs` Lab Mode and keep reading friction minimal, V0 is a **single-page static experience** prioritizing immediate comprehension, low text density, and real OCR proof directly above the fold. Localized French UI copy is marked `[FR UI Copy]`.

```text
+-----------------------------------------------------------------------------+
| HEADER · MINIMAL TOPBAR (56px, #FFFFFF, 1px bottom hairline #E5E7EB)        |
| VIGILSITE  ·  Portail de données Géorisques                                 |
+-----------------------------------------------------------------------------+
| BAND 1 · HERO + PDF -> DATA DIAGRAM (Spacious 76–84px vertical rhythm)        |
| +-------------------------------+  +--------------------------------------+ |
| | NUMÉRISATION D'ARRÊTÉS PRÉF.  |  | [PDF] Arrêté Géorisques · 4p  [Scan] | |
| |                               |  |  ░░░░░░░░░░  (unstructured wireframe)| |
| | Une veille continue des       |  +--------------------------------------+ |
| | arrêtés ICPE, indexés par     |        | ↓ Extraction & indexation SIRET  |
| | SIRET.                        |  +--------------------------------------+ |
| | Plus de 3 800 mises en demeure|  | DONNÉES STRUCTURÉES    PDF source →  | |
| | et 25 000 inspections / an.   |  | SIRET    31963279000733              | |
| | Nous monitorons motifs/délais.|  | Site     ARKEMA Lacq (64)            | |
| | [Explorer 50 ↓] [Testez ...]  |  | Motif    [Incendie / APSAD]          | |
| +-------------------------------+  | Échéance Avant le 2026-12-31 · p. 3  | |
|                                    +--------------------------------------+ |
+-----------------------------------------------------------------------------+
| BAND 2 · USE CASES BY PROFESSION (#use-cases · 4-col 1px hairline strip)    |
| Bureaux SSP     | Assureurs/Court. | Foncières/Invest. | Avocats & SaaS EHS |
| Passif en 30s   | Incendie APSAD   | Audit par SIRET   | CSV / API / Webhook|
+-----------------------------------------------------------------------------+
| BAND 2.5 · VISUAL PER-SIRET SHOWCASE (#siret-overview · #FFFFFF)            |
| +---------------------------+  +------------------------------------------+ |
| | FICHE COMPLÈTE PAR SIRET  |  | [● Union (68) | ● Arkema | ● Duhamel]    | |
| | Tout le passif DREAL      |  | UNION INVESTMENT · SIRET · [● Levée ...] | |
| | d'un site, en une vue.    |  | [6 Insp.] [10 Actes] [6 OCR] [1,24M m³]  | |
| | [● Levée · Autorisation]  |  | 2026-06-23 · Levée       |  | 1510 · 1 240 100 m³  | |
| | 6 Insp. · 10 Actes        |  | 2026-04-15 · 0 NC maj.   |  | 1530 ·   530 000 m³  | |
| | Compteurs et statut       |  | Historique des contrôles |  | Rubriques et         | |
| |                           |  | et arrêtés               |  | capacités autorisées | |
| +---------------------------+  +--------------------------+  +----------------------+ |
| [Union Investment (68) | Arkema Lacq (64) | Duhamel Logistique (27)] · auto 4.5s      |
+-----------------------------------------------------------------------------+
| BAND 3 · STREAMLINED SANDBOX (#sandbox · 250 SIRET SUIVIS 2025–2026)        |
| Recherche par SIRET et monitoring de portefeuille                             |
| [ Rechercher un SIRET, une entreprise ou une ville… ]            [Effacer]    |
| [Tous | Incendie | Eau / Air | Déchets | Régularisation | Risque suspension]  |
| [Carte] [Recherche par SIRET] [Suivi multi-SIRET (CSV)] [Monitoring et API]   |
| +-------------------+-------------------------------------------------------+ |
| | Liste (1px rows)  | 4-tile Stats Strip (2x2 mobile), Motifs APMD,         | |
| | Max 2 tags / row  | Chronologie réglementaire (1px rail + OCR boxes),     | |
| |                   | Rubriques ICPE table, native <details> metadata       | |
| +-------------------+-------------------------------------------------------+ |
+-----------------------------------------------------------------------------+
| BAND 4 · TESTEZ SUR VOS DONNÉES (#audit-request-box · #F9F9FB) + FOOTER     |
| Tester sur votre cas d'usage | [Prénom|Nom] [Entreprise|Email] [Profil|Besoin]    |
| Données MTE/DREAL/DINUM (Etalab v2.0) · Seul l'arrêté PDF officiel fait foi |
+-----------------------------------------------------------------------------+
```

### Section-by-Section Rules
- **Header (Minimal Topbar):** Height `56px`, `#FFFFFF`, `border-bottom: 1px solid var(--border-hairline)`. Left-aligned inline `20px` Forest Green `V` monogram (`.brand-mark` matching `favicon.svg`) + uppercase tracked wordmark `VIGILSITE` + middle dot `·` + muted tagline `Veille réglementaire ICPE`; single understated typographic right-aligned link `Nous contacter →` (`#audit-request-box`, zero nav bar clutter, zero competing filled header button).
- **Band 1 (Hero + PDF-to-Data Diagram):** Generous spacing (`76px 0 84px`), grid `minmax(0, 1.18fr) minmax(0, 0.82fr)`, gap `44px`.
  - **Left column:** Mono eyebrow (`NUMÉRISATION D'ARRÊTÉS PRÉFECTORAUX`), locked 2-line H1 in `Plus Jakarta Sans` (`Une veille continue des arrêtés ICPE, indexés par SIRET`), 2-sentence lead (*« Plus de 25 000 inspections ICPE publiées chaque année en France. Nous monitorons les mises en demeure, motifs, délais et risques de suspension pour chaque établissement. »*), primary CTA (`Explorer des exemples ↓` -> `#sandbox`) + secondary CTA (`Tester sur votre cas d'usage` -> `#audit-request-box`).
  - **Right column (`#hero-proof-frame`):** Clean 2-node transformation diagram with zero prose walls — top scanned-PDF wireframe node (with subtle CSS OCR hairline scan beam) -> `1px` hairline connector (`↓ Extraction et indexation par SIRET` with synchronized downward pulse) -> bottom 5-row structured key-value card (`SIRET`, `Site`, `Acte`, `Motif clé`, `Échéance` + `PDF source →`) cycling gently every `5.5s` across 3 verified flagship records (`ARKEMA Lacq`, `LUBRIZOL FRANCE`, `ROQUETTE FRERES`, pause on hover/focus, manual 3-step switcher, `prefers-reduced-motion` compliant). Complements the full interactive sandbox below without duplicating it.
- **Band 2 (Use Cases by Profession `#use-cases`):** Full-bleed `#F9F9FB` band bounded top/bottom by `1px solid var(--border-hairline)`, 4 equal columns separated by `1px` vertical dividers (`Bureaux d'études SSP`, `Assureurs et courtiers`, `Foncières et investisseurs`, `Avocats et SaaS EHS`) with 1 short concrete sentence per role (~45 words total). Zero ampersands in French UI copy (`et` preferred everywhere).
- **Band 2.5 (Visual Per-SIRET Triptych Carousel `#siret-overview`):** Airy `#FFFFFF` architectural band (`padding: 88px 0` desktop / `64px 0` tablet / `56px 0` mobile, `border-bottom: 1px solid var(--border-hairline)`) positioned strictly between `#use-cases` and `#sandbox` to preview per-SIRET longitudinal intelligence in 3 seconds without dense miniature dashboards:
  - **Header & Borderless Switcher (`.overview-header-row`):** Full-width `.overview-header` (centered on mobile `<= 767px`) with mono eyebrow (`"FICHE COMPLÈTE PAR SIRET"`), `h2#siret-overview-heading` (`"Tout le passif DREAL d'un site à un seul endroit"`), and 1 concise lead sentence; directly underneath sits a slim centered borderless `.overview-switcher` (`role="tablist"`, Forest Green `2px` bottom underline on the active tab only, no button outline) switching manually or automatically every `4.5s` (`OVERVIEW_ROTATION_MS = 4500`, pause on hover/focus, disabled under `prefers-reduced-motion`) across 3 verified specimens (`"Union Investment (68)"` `0003013111` `LIFTED`, `"Arkema Lacq (64)"` `0005205103` `OPEN`, `"Duhamel Logistique (27)"` `0003900069` `OVERDUE`).
  - **3-Column Visual Triptych (`.overview-triptych`, `repeat(3, minmax(0, 1fr))` on desktop, `1fr` on tablet/mobile `<= 1023px`):** 3 spacious `.overview-pillar-card` articles whose `.overview-specimen` mini-cards (`#overview-specimen-stats`, `#overview-specimen-history`, `#overview-specimen-rubriques`, `min-height: 160px` on desktop for 0 CLS, `box-shadow: inset 2px 0 0 var(--accent)`) rotate in sync across all 3 verified SIRETs with pre-rendered non-JS fallback HTML for `Union Investment`:
    1. `"Compteurs et statut du site"` — verified status badge, DREAL inspection count, published acts count, and SIRET footer.
    2. `"Historique des contrôles et arrêtés"` — clean 3-step vertical timeline of inspections, formal notices, and lifting orders.
    3. `"Rubriques et capacités autorisées"` — quantified ICPE capacities / regimes and total rubriques footer.
- **Band 3 (Streamlined Sandbox `#sandbox`):** Unified `1px` frame (`radius: 6px`), eyebrow `[FR UI Copy]: EXEMPLE SUR 250 SIRET (2025–2026)`, titled `Recherche par SIRET et monitoring de portefeuille` with counters framed per establishment (`250 / 250 SIRET`, `250 SIRET géolocalisés`, `250 SIRET filtrés`) and a consumption-focused subtitle (`Consultez les arrêtés en ligne, exportez vos lots (Excel, Power BI, QGIS) ou branchez les alertes à vos outils (CRM, Teams, plateformes EHS) via API REST, Webhooks ou MCP (Claude, Copilot).`).
  - **Controls:** Single search input + 6 plain-French segmented filters (`Tous | Incendie | Eau / Air | Déchets | Régularisation | Risque suspension`) + 3 mono inline examples (`ARKEMA · LUBRIZOL · ROQUETTE`).
  - **Workflow Tabs:** Framed explicitly around the 4 buyer views with **`Carte` as the default initial tab**:
    - `Carte`: zero-JS-dependency Web Mercator slippy map over CARTO Positron Retina `light_all` tiles framed across all 13 metropolitan regions + Corsica at `z=5.45`, vivid categorical pins (`--pin-fire` `#FF2E4C`, `--pin-water` `#0070FF`, `--pin-waste` `#00C853`, `--pin-admin` `#FF9500`), interactive 4-category legend with live counts, pan/zoom/reset controls, offline France polygon underlay, and click-to-inspect side summary featuring verified `enforcement_status` + `Priorité nationale` badges, compact `.map-mini-stats` strip (`X inspections · Y actes · Z rubriques`), primary APMD motifs, optional 1-card Level 2 OCR highlight (`.map-ocr-preview`), and compact side-by-side **`"Fiche complète"`** + **`"PDF officiel"`** actions in `.map-detail-actions`.
    - `Recherche par SIRET` (Full Longitudinal Dossier): strictly French UI labels, max 4 header tags (`enforcement_status`, `Priorité nationale`, `Seveso`, `Risque suspension`), `site_profile.activity_status` in header meta, architectural 4-tile `.site-stats-grid` (2×2 on tablet/mobile `<= 1023px`), extracted APMD non-conformities, reverse-chronological `.site-timeline` vertical `1px` hairline rail (6 most recent acts inline + native `<details>` fold for older entries; structured `.timeline-ocr-box` cards for Level 2 OCR'd inspections, lifting orders, and sanctions; every external PDF link strictly allow-listed via `sanitizeGeorisquesUrl()`), quantified `.rubriques-table` inside horizontally scrollable `.table-wrap` (top 6 inline + `<details>` toggle), and collapsed verbatim/metadata drawer. All new Level 1/2 fields degrade gracefully when absent.
    - `Suivi multi-SIRET (CSV)`: 8 scannable columns (`Établissement`, `SIRET`, `Statut`, `Inspections`, `Date`, `Motifs`, `Échéance`, `PDF`) + Excel-safe UTF-8 BOM CSV export (including `enforcement_status` and `inspections_total`, formula-injection hardened via `sanitizeCsvCell`).
    - `Monitoring et alerting (API)`: live `icpe.apmd.detected` webhook alert payload (default), REST JSON (`schema.json`), and MCP tool contract — all enriched with `site_stats`, `enforcement_status`, and `latest_ocr_event`.
- **Band 4 (Lead Qualification Form `#audit-request-box` + Minimalist Legal Footer):** Full-bleed `#F9F9FB` band (`border-top: 1px solid var(--border-hairline)`) housing a white `1px`-bordered 2-column card (`Tester sur votre cas d'usage`, no raw email displayed) with 3 compact 2-column rows (`Prénom | Nom`, `Entreprise | Email`, `Profil | Besoin principal`) wired to **Web3Forms (`https://api.web3forms.com/submit`, CSP `connect-src`)** delivering directly to `lucien@vigilsite.com` (with clean `mailto:` fallback until `WEB3FORMS_ACCESS_KEY` is populated), followed by a crisp minimalist 2-row footer (`[V] © 2026 VIGILSITE. Tous droits réservés.` with dynamic `#footer-year` + `Confidentialité · Sources et licence` linking to static `confidentialite.html` and `sources.html`, over the 2-line Etalab v2.0 + official-PDF disclaimer).

---

## 5. Component Discipline & Anti-Slop Quality Gate

### 5.1 Strictly Prohibited Patterns
- **NO drop shadows** (`box-shadow` allowed strictly for `inset` 2px selection rails and `:focus-visible` keyboard rings).
- **NO `999px` rounded pills** anywhere (strictly `3px`–`4px` architectural rectangles).
- **NO decorative gradients, glowing borders, glassmorphism, or background shapes.**
- **NO stock photos, abstract 3D renders, or generic vector illustrations.**
- **NO fabricated customer logos, fake testimonials, or invented ROI percentages** (only display empirical metrics computed directly from `sample_250.json` and `probe_summary`).
- **NO multi-color badge soup** (strictly max 2 tags per list row; monochrome default tags).
- **NO filled green status boxes** that conflict with the `#143D2B` Forest Green interactive accent.

### 5.2 Accessibility, Motion & Responsive Breakpoints
- **Motion:** Crisp, mechanical transitions (`120ms ease` on border/color/background; `180ms ease` opacity fade on `.overview-card-body.is-fading`, disabled under `prefers-reduced-motion: reduce`). Zero bounce, zero scroll-jacking.
- **Keyboard Focus:** `:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }` on every interactive element.
- **Contrast Floor:** `>= 4.5:1` for text (WCAG 2.1 AA), `12.6:1` for `#143D2B` CTA on `#FFFFFF` (AAA).
- **Breakpoints:**
  - `>= 1024px`: 2-col Hero, 4-col Use-Case Strip, 2-col Band 2.5 `.overview-grid` with 4-col `.overview-kpi-grid`, flush Split-Pane Sandbox (`320px` / `1fr`).
  - `768px–1023px`: Stacked Hero (Proof Frame immediately beneath copy), 2×2 Use-Case Strip, stacked 1-col `.overview-grid` (retaining 4-col `.overview-kpi-grid`), 2×2 `.site-stats-grid`, Stacked Sandbox.
  - `< 768px` (verified down to `360px`): Single column, `16px` outer gutters, centered mobile intro copy with left-aligned `.overview-pillars`, 3-col wrapped `.overview-card-tabs` (`44px` min tap height), 2×2 `.overview-kpi-grid`, stacked `.overview-card-footer` with full-width `#overview-open-demo-btn`, horizontally scrollable tables & `<pre>` blocks, wrapping filter controls.

---

## 6. Phase 3 Implementation File Map

When executing the V0 refactor, keep all edits strictly inside `niches/01-vigilsite-icpe/` with zero new Python/JS runtime dependencies and full compliance with [test_sandbox_security.py](../../tests/test_sandbox_security.py):

| File | Action | Rationale & Exact Changes |
|---|---|---|
| `sample/sandbox/assets/fonts/InterVariable.woff2` | Create | Self-host SIL OFL variable Inter font (`font-src 'self'`). |
| `sample/sandbox/assets/fonts/JetBrainsMono-Variable.woff2` | Create | Self-host SIL OFL variable JetBrains Mono for IDs, KPIs, and JSON/MCP blocks. |
| `sample/sandbox/styles.css` | Modify | Apply locked `:root` tokens (`#FFFFFF`/`#F9F9FB`, `#111111`, `#143D2B` Forest Green, zero shadows, `0px`–`6px` radii); local `@font-face` rules; Hero + diagram, Band 2.5 `.siret-overview-band` / `.overview-card` / `.overview-kpi-grid` / `.overview-timeline` responsive styles (`1023px` & `767px`), flush split-pane sandbox, compact side-by-side `.map-detail-actions`, 4-tile `.site-stats-grid` (2×2 tablet/mobile), `.map-mini-stats` / `.map-ocr-preview`, `.site-timeline` vertical `1px` rail + `.timeline-ocr-box`, and scrollable `.rubriques-table`. |
| `sample/sandbox/index.html` | Modify | Preserve strict CSP; streamline Topbar; Hero diagram + 4-col use-case strip; Band 2.5 `#siret-overview` showcase with pre-rendered verified `UNION INVESTMENT` fallback; `250 SIRET` sandbox framing, updated Schema.org `Dataset` JSON-LD, and 8-column portfolio table (`Statut` + `Inspections`). |
| `sample/sandbox/app.js` | Modify | Pure safe DOM renderers (`el()`/`svgEl()`/`textContent`/`replaceChildren`, zero `innerHTML`) hydrating Hero proof, Band 2.5 3-SIRET showcase (`renderSiretOverview`, `initSiretOverview`, `openSiteInDemo`), interactive France map + side OCR preview + shortened `"Fiche complète"` CTA, full SIRET dossier (`renderSiteStatsStrip`, `renderSiteTimeline`, `renderRubriquesTable`), 8-column portfolio/CSV export, and enriched Webhook/JSON/MCP payloads from `sample_250.json`. |
| `tests/test_sandbox_security.py` | Verify / Extend | Confirm all existing CSP, zero-CDN, zero-DOM-sink, and zero-PII tests pass; assert bundled `.woff2` assets exist and `styles.css` contains zero remote `https://` font/CDN URLs. |

---

## 7. Wave 1 Static SEO, Editorial & Observatory Components (Option C Compact Inter)

All static French vertical pages (`/fr/solutions/*/`), developer pages (`/fr/api/`, `/fr/mcp/`), editorial guides (`/fr/guides/*/`), flagship data study (`/fr/etudes/barometre-apmd-icpe-2026/`), aggregated observatory hubs (`/fr/icpe/**`), and institutional `404.html` (`<body class="seo-page">`) use a compact `1040px` **100% `Inter`** typography system (`JetBrains Mono` strictly confined to `<pre><code>` / inline code tokens) reusing the locked `:root` Forest Green (`#143D2B`) hairline palette with zero JavaScript required for rendering, zero drop shadows, zero `999px` pills, zero remote URLs, and zero inline `style=` attributes:

- **Homepage & Unified 2-Line Footer:** Understated `Inter 13px` `.usecase-link` links inside Band 2 `.usecase-cell` columns (`Cas d'usage SSP →`, `Cas d'usage assurance →`, `Cas d'usage foncières →`, and dual `Avocats → · SaaS EHS →` inside `.usecase-links-row`, preserving the minimal topbar) + unified 2-line sans-serif `.site-footer` placing `.footer-directory` inline on `.footer-top` with `·` separators (`Inter 12px`, zero monospace, zero double border) and generous separation (`margin-top: 16px; padding-top: 16px; border-top: 1px solid`) above `.footer-note`.
- **Airy 2-Column Top Band & Breadcrumbs:** `.seo-main` (`padding: 36px 0 64px`), `.breadcrumb-nav`, `.breadcrumb-list` (`Inter 11.5px`, `aria-current="page"`), `.seo-top-band` (`minmax(0, 1.35fr) minmax(0, 0.95fr)`, `gap: 40px`, `padding-bottom: 32px` pairing `.seo-hero` beside the 2×2 `.seo-kpi-strip` on desktop, collapsing cleanly to `1fr` on tablet/mobile `<= 1023px`), `.seo-title` (`Inter` `clamp(24px, 2.3vw, 29px)`), `.seo-lead` (`14.5px`, `line-height: 1.6`), `.seo-meta-row` (`Inter 11.5px`), `.seo-kpi-value` (`Inter 19px` `600` `tabular-nums`), and `.seo-section` (`padding: 32px 0`).
- **Compact Editorial Prose, Tables & Code:** `.seo-section` (`padding: 18px 0`), `.seo-section-heading` (`Inter 16.5px`), `.seo-subsection-heading` (`Inter 14px`), `.prose-article` (`max-width: 82ch`, `13.5px`, `line-height: 1.55`), `.prose-list`, `.callout-rail` (`2px` Forest Green left border rail), compact `.data-table` (`Inter 11px` headers, `12.5px` cells) inside `.table-wrap`, `.code-card` + `.code-card-head` wrapping `.code-block`.
- **CSP-Safe Inline SVG Bar Charts:** `.bar-chart-card`, `.bar-chart-title` (`Inter 12px`), `.bar-chart-svg`, `.bar-svg-track`, `.bar-svg-fill`, `.bar-svg-fill-fire`, `.bar-svg-fill-warn`, `.bar-svg-fill-ok`, `.bar-svg-label`, `.bar-svg-val` (`Inter 11.5px tabular-nums`; pure SVG attributes + stylesheet classes, zero inline `style=`).
- **Hub Grids, Native FAQs & Conversion Band:** `.hub-card-grid` (`minmax(190px, 1fr)`), `.hub-card` (`.hub-card-eyebrow`, `.hub-card-title`, `.hub-card-meta` in `Inter`), zero-JS `<details>`/`.faq-list` (`.faq-item`, `.faq-summary` `Inter 13.5px`, `.faq-answer`), `.related-links-grid` + `.related-link-card`, and compact `.seo-cta-band` (`padding: 24px 0`, `.seo-cta-box`, `.seo-cta-copy`, `.seo-cta-actions`).
- **Edge Security & Cookieless Deep-Links:** Cloudflare Workers Static Assets `_headers` enforces route-scoped HTTP `Content-Security-Policy` (including `frame-ancestors 'none'`) and immutable font caching; `app.js` parses cookieless `?from=`, `?filter=`, `?tab=`, `?q=`, `?profil=`, `?besoin=`, and `?utm_*` strictly in memory for sandbox pre-filtering and Web3Forms / `mailto:` lead attribution.
