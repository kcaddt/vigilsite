# SEO & AI Search (GEO) Keyword Map — `01-vigilsite-icpe` (`VigilSite`)

- **Snapshot Date:** `2026-12-15`
- **Method:** Empirical French Google Suggest expansion (`seo_probe.py` across `49` seeds -> **`98` unique FR suggestions**, `0` errors; raw exports in gitignored `data/01-vigilsite-icpe/seo_suggestions.{json,csv}`) + live French SERP/PAA teardown + 2026 tool pricing verification.
- **Language Note:** Analysis is written in English per repository rules; all search queries, buyer questions, and metadata snippets are verbatim **localized French target-market copy**.

---

## 1. Key Strategic Takeaway (Why Generic SEO Fails in This Niche)

French ICPE search volume splits sharply into **two incompatible audiences**:
1. **High-volume, zero-WTP traffic (Avoid optimizing product/CTA for this):** Job seekers (`inspecteur icpe salaire`, `concours`, `recrutement`), single-site SMEs checking basic declaration status (`comment savoir si mon entreprise est classée icpe`), and non-France Francophone queries (`bruxelles`, `wallonie`).
2. **Low-volume, high-ARPA B2B intent (`300–2,500 EUR/mo` — Target aggressively):**
   - **Entity / SIRET & Data Lookup:** `icpe siret`, `recherche entreprise icpe`, `base nationale icpe`, `base icpe dreal`, `api georisques`, `georisque api v2`, `api icpe`, `icpe données sig`.
   - **Enforcement & Liability Monitoring:** `mise en demeure icpe`, `arrêté mise en demeure icpe`, `levée mise en demeure icpe`, `non respect mise en demeure icpe`, `sanction administrative icpe`, `suspension icpe`, `astreinte administrative icpe`, `mise en demeure icpe seine maritime` *(proves department-level enforcement lookup intent!)*.
   - **2026 Regulatory & Sector Spikes:** `icpe pfas`, `arrêté icpe pfas`, `redevance pfas icpe`, `icpe 1510`, `icpe protection incendie`, `cessation d'activité icpe attes`, `rapport de base icpe`, `audit icpe`.
   - **Continuous Monitoring:** `veille icpe`, `veille réglementaire icpe`, `notification icpe`.

---

## 2. Empirical French Keyword Clusters (`98` Live Suggestions Grouped by Intent)

### Cluster A — Entity Lookup, SIRET & National Database (`39` suggestions)
*Target Buyers: SSP consultancies, Insurers/Brokers, REITs, M&A Lawyers.*

| Verbatim French Queries (Google Suggest FR) | Signal / Opportunity |
|---|---|
| `recherche icpe`, `recherche entreprise icpe`, `recherche site icpe`, `georisques recherche icpe` | Core transactional lookup intent; `georisques.gouv.fr` dominates but lacks clean SIRET-first portfolio UX. |
| `icpe siret`, `savoir si une entreprise est icpe`, `savoir si un site est icpe` | High-intent B2B verification query; Géorisques separates AIOT identifiers from SIRENE corporate graphs. |
| `base icpe`, `base nationale icpe`, `base icpe dreal`, `base icpe georisque`, `georisques base installations classées` | Buyers actively look for a unified national ICPE database rather than browsing 101 prefecture websites. |
| `trouver un arrêté préfectoral icpe`, `arrêté préfectoral complémentaire icpe`, `arrêté préfectoral autorisation icpe`, `arrêté préfectoral d exploitation icpe`, `georisques rapport icpe`, `géorisques icpe carte` | Direct proof that buyers hunt for individual prefectural acts (`APC`, `APA`, inspection reports) and map views. |

### Cluster B — API, Bulk Data & GIS Integration (`13` suggestions)
*Target Buyers: EHS/ESG/KYB SaaS CTOs, SSP GIS Analysts, Data Teams.*

| Verbatim French Queries (Google Suggest FR) | Signal / Opportunity |
|---|---|
| `api georisques`, `georisques api`, `georisque api v2`, `georisques gouv fr api`, `api icpe` | Direct developer/SaaS intent. Note **`georisque api v2`** appearing in autocomplete (confirming developer friction around v2 auth & raw PDF URLs). |
| `données icpe`, `data icpe`, `base de données icpe géorisques`, `base données icpe`, `géorisques icpe base de données` | Bulk dataset demand for internal pipelines, Power BI, and Excel underwriting bordereaux. |
| `icpe données sig` | Validates **QGIS / GIS** workflow among French SSP consultancies and real-estate analysts. |

### Cluster C — Enforcement (`APMD`), Sanctions, Fire (`1510`), SSP & PFAS (`43` suggestions)
*Target Buyers: Insurers/Brokers, Environmental/M&A Lawyers, SSP Consultancies, Logistics REITs.*

| Verbatim French Queries (Google Suggest FR) | Signal / Opportunity |
|---|---|
| `mise en demeure icpe`, `arrêté mise en demeure icpe`, `levée mise en demeure icpe`, `non respect mise en demeure icpe` | High-stakes legal & underwriting intent. Notice **`levée mise en demeure icpe`**: buyers want to track *both* issuance and resolution/lifting of an APMD! |
| `mise en demeure icpe seine maritime` | **Major programmatic SEO proof:** buyers search enforcement notices **by French department** (e.g., `76` Seine-Maritime / Lubrizol corridor). |
| `sanction administrative icpe`, `sanction icpe`, `suspension icpe`, `astreinte administrative icpe`, `rapport inspection dreal` | Direct match to VigilSite's `L.171-8` suspension & fine extraction fields. |
| `icpe pfas`, `arrêté icpe pfas`, `am pfas icpe`, `redevance pfas icpe`, `réglementation pfas icpe` | Strong 2025–2026 enforcement wave; worth keeping explicit in metadata and `llms.txt`. |
| `icpe 1510`, `icpe protection incendie`, `audit icpe`, `rapport de base icpe`, `cessation d'activité icpe attes`, `icpe cessation partielle d activité` | Core insurance (`1510` fire), IED baseline (`rapport de base`), and brownfield/SSP (`ATTES`) vocabulary. |

### Cluster D — Continuous Monitoring & Alerting (`3` suggestions)
*Target Buyers: Multi-site EHS teams, Brokers, Asset Managers.*

| Verbatim French Queries (Google Suggest FR) | Signal / Opportunity |
|---|---|
| `veille icpe`, `veille réglementaire icpe`, `notification icpe` | Incumbents (`Red-on-line`, `Tennaxia`, `Apave`, `Socotec`, `Conformis`) own generic *regulatory text* monitoring; almost nobody owns **SIRET-level prefectural enforcement (`APMD`) alerting** (`Explore` is the main territorial competitor, sold via heavy sales cycles). |

### Negative Keywords / Non-Target Noise (Do NOT Optimize For)
- **Careers:** `inspecteur icpe salaire`, `inspecteur icpe concours`, `inspecteur icpe emploi`, `inspecteur icpe recrutement`.
- **Non-France:** `liste installations classées bruxelles`, `liste installations classées wallonie`, `permis d'environnement`.
- **Single-site micro-SME Declaration:** `base de données icpe déclaration`, `comment savoir si mon entreprise est classée icpe` (informational only; never pitch `300+ EUR/mo` API subscriptions here).

---

## 3. Top Buyer Questions (SERP PAA & AI Search / GEO Probing)

Synthesized from live French SERP & People Also Ask patterns across our 5 buyer archetypes:

| Question (Localized French) | Primary Archetype | Current Gap in SERP / AI Answers |
|---|---|---|
| *Comment savoir si une entreprise (SIRET) est classée ICPE ou Seveso ?* | Insurers, REITs, SaaS | Géorisques requires manual lookup site-by-site and does not cleanly resolve SIRET -> SIREN -> holding group. |
| *Où trouver les arrêtés de mise en demeure (APMD) et sanctions ICPE d'un établissement ?* | Lawyers, Insurers, SSP | Scattered across Géorisques PDFs (94% scanned images) and 101 departmental RAA portals. |
| *Comment suivre automatiquement les nouveaux arrêtés préfectoraux ICPE sur un portefeuille de sites ?* | Brokers, REITs, EHS SaaS | Incumbents monitor national legal texts (`AM`), not structured OCR alerts per SIRET via Webhook/API/MCP. |
| *Comment exploiter l'API Géorisques (v1/v2) et croiser les données ICPE avec le SIRET ou QGIS ?* | SaaS CTOs, SSP GIS | Official API returns unstructured scanned PDF links without extracted motifs, deadlines, or `L.171-8` flags. |
| *Quelles sont les sanctions en cas de non-respect d'une mise en demeure ICPE (article L.171-8) ?* | Lawyers, Insurers, REITs | Law firm blogs explain theory, but nobody surfaces live structured `L.171-8` suspension risks across France. |
| *Comment vérifier le passif ICPE (rubrique 1510 incendie, SSP, cessation d'activité) en due diligence ?* | SSP, REITs, M&A Lawyers | Phase 1 audits still rely on manual PDF downloads and reading scans page-by-page. |

---

## 4. Competitor SERP Map & Structural Positioning Gap

| Competitor Category | Key French SERP Players | What They Own | Structural Gap VigilSite Exploits |
|---|---|---|---|
| **Public Portals** | `georisques.gouv.fr`, `data.gouv.fr`, `*.gouv.fr` (prefectures) | Raw authority, official PDFs, bulk CSVs | Unstructured scanned PDFs (`94%`), no motif/deadline extraction, no portfolio alerting or webhooks. |
| **EHS Regulatory Watch SaaS** | `red-on-line.fr`, `tennaxia.com`, `apave.com`, `socotec.fr`, `conformis.fr`, `cebios.fr`, `qse-veille.fr` | Generic national regulatory compliance (`ISO 14001`, `AM`) for an operator's *own* sites | Built for internal QHSE managers, NOT external multi-SIRET portfolio monitoring (insurers/funds/SSP) or developer API/MCP. |
| **Territorial Intelligence** | `explore.fr` | Prefectural monitoring & public inquiries | Traditional enterprise SaaS / sales-led model; no transparent open-data SEO portal or self-serve JSON/MCP API. |
| **Environmental Law Blogs** | `green-law-avocat.fr`, `gossement-avocats.com`, `village-justice.com`, `piloteicpe.fr` | Legal doctrine on contesting APMDs & `L.171-8` procedures | Pure editorial text; zero live database or searchable enforcement dataset. |
| **Corporate Data SEO** | `pappers.fr`, `societe.com` | Programmatic SIRET/SIREN entity pages | Strong corporate graph, no deep OCR extraction of DREAL ICPE enforcement orders. |

---

## 5. Budgeted Tooling Options (Volume Calibration & Ongoing Tracking)

> **Lab Mode Rule:** Do NOT pay for `130–140 USD/mo` suites (`Semrush`, `Ahrefs`) before Day-14 `GO_GRADUATE`. Start with Scenario A (`0 EUR`) and optionally run a **single 1-month Scenario B sprint (`~74 EUR HT`)** only if you want exact French monthly volumes and full competitor keyword exports now.

| Scenario | Tools Included | Estimated Budget (`2026`) | What It Unlocks | When to Spend |
|---|---|---:|---|---|
| **A — Lean Baseline** *(Already Active)* | `seo_probe.py` (Google Suggest FR) + **Google Search Console** + **Google Ads Keyword Planner** + **AlsoAsked Free** (`3/day`) + **Haloscan Free** (`50–100` lookups) | **`0 EUR`** | Live FR autocomplete (`98` queries collected), real impression tracking on `vigilsite.com`, competitor spot-checks, and buyer verbatim from `15` discovery calls. | **Now (Days 1–14)** — Connect GSC to `vigilsite.com` immediately (5 min via Cloudflare DNS TXT). |
| **B — Targeted FR Calibration Sprint** *(Optional 1-month burst)* | **Haloscan Starter** (`59 EUR HT`, 1 month, cancel anytime, API included) + **AlsoAsked Basic** (`~15 EUR`, 1 month / `100` PAA credits) | **`~74 EUR HT`** *(one-off, no annual lock-in)* | Exact FR search volumes across long-tail ICPE terms, full keyword gap exports for `piloteicpe.fr` / `explore.fr` / `georisques.gouv.fr/risques/installations` / `red-on-line.fr`, and full CSV PAA trees for top 20 seed queries. | **Optional now** (or right after 5–8 discovery calls confirm top buyer vocabulary). |
| **C — Programmatic Scale API** *(Post-Validation Only)* | **DataForSEO API** (`50 USD` min prepaid credit, no expiration; `$1` free test credit) | **`~45 EUR`** *(pay-as-you-go)* | Programmatic batch scoring of hundreds of `/fr/icpe/rubrique/...`, `/fr/icpe/departement/...`, and `/fr/icpe/siret/...` templates via Python scripts. | **Only after `GO_GRADUATE`** (MVP SEO buildout). |

---

## 6. Action Plan: Wave 1 Gap Alignment & Post-`GO_GRADUATE` Blueprint

### Already Live in Wave 1 (`origin/main` as of `2026-12-15`)
- Homepage `<title>` (`VIGILSITE · Veille ICPE et mises en demeure par SIRET`), `250` enriched SIRET dossiers (`sample_250.json`), `32` Observatoire ICPE hubs (`/fr/icpe/`), `5` vertical solution pages (`/fr/solutions/...`), `4` pillar guides (`/fr/guides/...`), API & MCP previews (`/fr/api/`, `/fr/mcp/`), `data.gouv.fr` tidy CSVs, and `IndexNow`.

### Phase 1 — Targeted Option A Follow-Ups (Deferred for Later Implementation)
1. **High-signal empirical terms not yet explicitly captured in Wave 1 pages / `llms.txt`:**
   - **`levée mise en demeure icpe`** and **`non respect mise en demeure icpe`** (strengthen longitudinal lifting/overdue status angle in `/fr/guides/mise-en-demeure-icpe-l171-8/` and `llms.txt`).
   - **`georisque api v2`**, **`base nationale icpe`**, and **`icpe données sig`** (reinforce `/fr/guides/api-georisques-pdf-scannes-ocr/` and `/fr/api/` for SaaS CTOs & QGIS analysts).
   - **`icpe pfas`**, **`arrêté icpe pfas`**, **`redevance pfas icpe`**, **`cessation d'activité icpe attes`**, and **`rapport de base icpe`** (high-intent 2026 SSP & industrial risk triggers for `/fr/solutions/bureaux-etudes-ssp/` and `/fr/guides/audit-icpe-due-diligence-ssp-ma/`).
   - Add a concise **`Common Questions (FR)`** Q&A block to `llms.txt` targeting `OAI-SearchBot`, `Claude-SearchBot`, and `PerplexityBot` *(keep zero hidden `FAQPage` JSON-LD in HTML pages under Option A)*.
2. **Manual 5-min Action (User):** Verify `https://vigilsite.com` in **Google Search Console** (Cloudflare DNS TXT) and submit `https://vigilsite.com/sitemap.xml`.

### Phase 2 — Post-`GO_GRADUATE` Programmatic SEO Scale (Do NOT Build Before Day-14)
Once `>= 3` priced LOIs / paid pilots pass, scale Wave 1 hubs into full programmatic public pages on `vigilsite.com`:
1. `/fr/icpe/siret/<siret>` — `~41,000` Autorisation/Enregistrement establishments (captures `[Company] + ICPE`, `recherche entreprise icpe`, `icpe siret`).
2. `/fr/icpe/departement/<dept-slug>` — Full `101` departmental enforcement feeds (captures `mise en demeure icpe seine maritime`, `arrêté préfectoral icpe <département>`).
3. `/fr/icpe/rubrique/<code-slug>` — Expanded high-risk rubriques (`1510`, `271x`, `4xxx`, PFAS) with live APMD statistics & compliance deadlines.
