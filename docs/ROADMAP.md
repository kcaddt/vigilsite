# VigilSite (`vigilsite.com` · `app.vigilsite.com`) — Product & Data Moat Roadmap

**Status:** Active Strategic & Engineering Roadmap  
**Last Updated:** December 29, 2026  
**Governing Constraints:** [`GEMINI.md`](../GEMINI.md) (`< 10 EUR/mo` Canary cap, Product Scope Lock, Day-90/120 `GO_GRADUATE` gate at `>= 3` paid pilots/LOIs `>= 900 EUR/yr`), [`docs/CONTEXT_AND_ARCHITECTURE.md`](CONTEXT_AND_ARCHITECTURE.md), and [`docs/COMPETITIVE_MOAT_AND_DATA_SOURCES.md`](COMPETITIVE_MOAT_AND_DATA_SOURCES.md).

---

## 1. Current Production Baseline (Lot 4A / Pre-Lot 4B)

Before prioritizing new engineering work, all roadmap items anchor strictly to the verified production state as of December 29, 2026:

- **Live Coverage:** `58,160` French ICPE `Autorisation` + `Enregistrement` sites indexed in read-only SQLite FTS5 (`catalog.sqlite.gz`), with `2025+` enforcement PDFs mirrored privately in `gs://vigilsite-lakehouse/pdfs/`.
- **Locked OCR & Mirror Policy:**
  - `ocr_scope = "enforcement-only"` ([`src/vigilsite/pipeline/pdf_mirror.py`](../src/vigilsite/pipeline/pdf_mirror.py), [`src/vigilsite/pipeline/daily_sync.py`](../src/vigilsite/pipeline/daily_sync.py)): Gemini Helium (`LOW`) extracts structured prescriptions, deadlines, legal articles, page anchors, and `L.171-8 II` suspension cues strictly from the 5 enforcement categories (`apmd`, `levee`, `urgence`, `conservatoire`, `sanction`).
  - **DREAL Inspection Reports (`INSPECTION_REPORT`):** Currently indexed as **timeline metadata only** (date, count `inspections_total`, official PDF link; mirrored in GCS under `mirror_scope = "s1"` only for `2025+` inspections on sites that already have a recent enforcement act or active watchlist entry, with `ocr_status = "NOT_SELECTED"`). *(The 250-site showcase `sample_250.json` retains legacy Level-2 inspection summaries, whereas the 58,160-site national catalog intentionally omitted LLM inspection OCR to control backfill cost.)*
- **Immediate Pre-Roadmap Gate:** Complete **Lot 4B** (fill LCEN editor fields in `/mentions-legales` and clear `ALLOWED_LOGIN_DOMAINS`) to open `app.vigilsite.com` publicly **before** building any new pipeline feature.

---

## 2. Priority Enhancement `H0-S02` — DREAL Inspection Report Intelligence

> **Priority Rank:** `#1` across 65 evaluated open and commercial sources (**`85.0 / 100`** in [`docs/COMPETITIVE_MOAT_AND_DATA_SOURCES.md`](COMPETITIVE_MOAT_AND_DATA_SOURCES.md)).  
> **Scope-Lock Eligibility:** Pure **`H0`** — uses strictly existing official **API Géorisques** DREAL inspection PDFs (zero external third-party data sources, zero LLM spend in Phase 1, preserves `< 10 EUR/mo` Canary cap).  
> **Sequencing Rule:** Do **not** delay Lot 4B launch. Ship Phase 1 (`~2–3` engineering days) right after Lot 4B opens or upon first outbound/PLG validation signals.

### 2.1 Strategic Rationale

- **From Reactive to Predictive (`2–6` Months Early Warning):** Today, a site inspected yesterday whose DREAL report explicitly recommends a formal notice (`PROPOSED_APMD`) still appears as neutral `Aucune APMD active` until the Prefect signs and publishes the APMD `2–6` months later.
- **~7× Event Density & Churn Reduction:** France publishes `~25,900` DREAL inspections/year vs. `~3,800` APMDs/year. Watchlists of `25–100` SIRETs (`Essentiel` / `Portefeuille`) can go months without an APMD while accumulating material inspection findings; surfacing high-signal inspection follow-ups directly reduces "silent-tool" churn.
- **PLG Free CSV Diagnostic Lift (`/fr/diagnostic-icpe/`):** Prospects uploading a 50-SIRET CSV with `0` active APMDs currently see zero exposure even when `10+` sites were recently inspected and `2–3` carry `PROPOSED_APMD`. Adding aggregate inspection-signal counters increases conversion without relaxing `k >= 10` anti-oracle protections.
- **Defensible Moat vs. `Explore.fr` and `Pappers`:** Neither incumbent builds a SIRET-keyed longitudinal state machine linking `Inspection -> PROPOSED_APMD -> APMD -> Lifting -> Sanction` alongside allowlisted control bodies and SSP consultancies.

---

### 2.2 Two-Phase Technical Architecture

| Phase | Horizon & Gate | Ingestion Mechanism | Coverage | Direct Infra / LLM Cost | Storage Footprint |
|---|---|---|---|---|---|
| **Phase 1 — Native `pdftotext` Streaming** | **`H0`** (Post-Lot 4B, Pre-`GO_GRADUATE` Safe) | Stream new `INSPECTION_REPORT` PDFs in RAM during incremental `dateMaj` runs (`~500` inspections/wk nationally) using `poppler-utils` already packaged in [`Dockerfile.job`](../Dockerfile.job); gate native text with `is_readable_native_text(min_chars=100, min_alpha_ratio=0.50)` to catch the `6.8%` corrupted-CMap PDFs; run deterministic regex + closed corporate allowlist extraction. | **`73.7%`** readable native-text PDFs; **`26.3%`** scanned/corrupted-CMap explicitly flagged `UNREADABLE_SCANNED`. | **`0 EUR` LLM**; marginal Cloud Run Job CPU stays **`< 10 EUR/mo`**. | Zero bulk GCS archiving required for clean sites (`mirror_scope="s1"` stays intact; persist only compact structured JSON in `sites_state.json.gz` / `catalog.sqlite`). |
| **Phase 2 — Selective Hybrid LLM (`s1-full`)** | **`H1`** (Post-`GO_GRADUATE` Revenue-Backed) | Keep `0 EUR` `pdftotext` for the `73.7%` native-text majority; route **only** the `26.3%` scanned/corrupted-CMap inspection PDFs through `gemini-helium` (`LOW`) strictly on watched workspaces or enforcement-flagged sites (`s1-full` scoped). | **`~98%`** on watched / priority sites. | **`~3–6 EUR/mo`** incremental *(skip `~120–250 USD` national historical 2025–2026 backfill unless justified by Track 2 OEM contract)*. | GCS mirror remains bounded to watched + enforcement sites. |

> **Architectural Clarification (`mirror_scope="s1"`):** Because current production mirrors inspection PDFs into GCS only when a site *already* has a `2025+` enforcement act or active watchlist entry, **Phase 1 MUST parse newly published inspection PDFs transiently in memory during `daily_sync.py`** (or optionally on a bounded `2025+` streaming backfill) so `PROPOSED_APMD` is detected **before** a clean site receives its first APMD.

---

### 2.3 Exact Functional Impact Across VigilSite Surfaces

| Surface & Code Anchor | Current Behavior (`enforcement-only`) | Planned Enhancement (`H0-S02` Phase 1 -> Phase 2) |
|---|---|---|
| **1. Domain Model & Public Schema** ([`src/vigilsite/domain/models.py`](../src/vigilsite/domain/models.py), [`sample/schema.json`](../sample/schema.json)) | `SiteSummary` carries only APMD/sanction `status_code`; `TimelineEvent` carries `inspector_followup` / `major_non_conformities_count` / `themes` (all `None` in national prod). | Additive, backward-compatible `InspectionIntelligence` DTO on `SiteDossier` (`latest_inspection_date`, `latest_inspection_parse_status`: `PARSED_NATIVE \| PARSED_OCR \| UNREADABLE_SCANNED \| NONE`, `latest_inspector_followup`: `PROPOSED_APMD \| ADMIN_FOLLOWUP \| COMPLIANT \| UNKNOWN`, `proposed_apmd_detected_at`, `repeat_inspection_velocity_24m`, `cited_control_bodies`, `cited_ssp_consultancies`) + compact `has_proposed_apmd` / `latest_inspection_followup` fields on `SiteSummary`. |
| **2. Portfolio Table & Filters** ([`src/vigilsite/web/templates/portfolio.html`](../src/vigilsite/web/templates/portfolio.html), [`src/vigilsite/services/portfolio_service.py`](../src/vigilsite/services/portfolio_service.py)) | Sites with no `2025+` APMD show `Aucune APMD active` regardless of recent adverse DREAL inspections. | Display a **secondary non-binding early-warning cue** (`APMD proposée (inspection)` / `Suites DREAL`) alongside `Aucune APMD active` (never overwriting the statutory APMD status); add quick filter `Contrôles à suites`; upgrade `URGENCY` sort order to `SANCTIONED > OVERDUE > OPEN > PROPOSED_APMD > LIFTED > NONE`. |
| **3. Site Dossier View** ([`src/vigilsite/web/templates/dossier.html`](../src/vigilsite/web/templates/dossier.html)) | Chronology renders date, badge, title, and PDF link; `ev.summary` slot at line 356 is empty in national prod; `ai_summary` reflects APMD acts only. | Populate chronology rows with structured follow-up badges (`Proposition d'APMD`, `Suites administratives`, `PDF scanné non analysé`), render an allowlisted **Tiers techniques cités** context row (`Apave`, `Bureau Veritas`, `Antea`, `Ginger Burgeap`, etc.) on the 4/12 right rail, and feed parsed inspection follow-ups into `compute_site_history_fingerprint()` so enforcement-site AI syntheses capture follow-up inspection outcomes. |
| **4. Daily J+1 & Weekly Email Digests** ([`src/vigilsite/pipeline/digest_dispatcher.py`](../src/vigilsite/pipeline/digest_dispatcher.py)) | `has_daily_digest_trigger()` fires only on new prefectural acts (`act_date >= J-2`) or critical APMD deadlines (`<= 7d` / `== 30d` / overdue). | Add a **strictly high-signal trigger** when a newly published inspection (`date >= J-2`) yields `PROPOSED_APMD` or `ADMIN_FOLLOWUP` with major non-conformities (**never** fire J+1 alerts on `COMPLIANT` / routine visits to prevent alert fatigue). Include a dedicated summary line in Monday weekly digests. |
| **5. Free CSV Diagnostic & CSV Exports** ([`src/vigilsite/services/csv_import_service.py`](../src/vigilsite/services/csv_import_service.py), [`portfolio_service.py`](../src/vigilsite/services/portfolio_service.py)) | Free CSV diagnostic reports matched ICPEs + APMD/overdue/L.171-8 counts (`k >= 10`); Sites CSV exports APMD fields only. | Extend `FreeCsvDiagnosticReport` (strictly gated by the same `k >= 10` k-anonymity invariant) with `inspected_2025_2026_count` and `proposed_apmd_count`. Append 3 non-breaking columns to Sites CSV (`derniere_inspection_date`, `suite_inspection`, `tiers_techniques_cites`). Keep **Deadlines CSV** untouched (enforceable APMD deadlines only). |
| **6. SQLite FTS5 Search & OEM API / MCP** ([`src/vigilsite/catalog/builder.py`](../src/vigilsite/catalog/builder.py)) | `sites_fts` indexes site identity, rubriques, and APMD non-conformities only. | Index structured inspection follow-up tokens and allowlisted corporate third parties in `sites_fts`; expose `inspection_intelligence` cleanly in Track 2 OEM JSON/Webhook payloads (`100% Etalab v2.0`). |
| **7. Storefront Copy Precision (Optional Pre-`H0-S02`)** ([`sample/sandbox/index.html`](../sample/sandbox/index.html)) | `/fr/tarifs/` and `/fr/solutions/*` explicitly clarify `OCR sur arrêtés de police ; inspections indexées par date`, whereas the homepage Hero (`25 000 inspections`) could be misread by fast skimmers. | Until `H0-S02` ships, optionally add a concise 1-line scope qualifier on `index.html` matching `/fr/tarifs/`; once `H0-S02` Phase 1 ships, update copy to accurately reflect `détection automatique des propositions d'APMD sur rapports DREAL texte natif`. |

---

### 2.4 Non-Negotiable Legal, Zero-PII & Quality Guardrails for `H0-S02`

1. **Zero False-Negative "RAS" on Unreadable PDFs (`26.3%`):** Any inspection PDF failing `is_readable_native_text()` MUST carry `parse_status = "UNREADABLE_SCANNED"` and render explicitly as `PDF scanné (non analysé — consulter l'original)` in UI and CSV — never `Aucune suite` or `COMPLIANT`.
2. **Strict Zero-PII Enforcement:** DREAL inspection reports frequently contain full names of inspectors, plant directors, EHS managers, and field consultants. Phase 1 MUST **never store or render raw PDF text snippets** — emit strictly typed enums/booleans/counts and match third-party organizations exclusively against a **closed corporate allowlist** (`Apave`, `Bureau Veritas`, `Dekra`, `Socotec`, `SGS`, `Ginger Burgeap`, `Antea`, `TAUW`, `Artelia`, `AECOM`, `Eurofins`, etc.) verified by Zero-PII unit tests.
3. **Statutory Safe-Harbor Separation:** Never treat an inspector's `PROPOSED_APMD` as a legally binding `APMD_FORMAL_NOTICE` (`OPEN` / `OVERDUE`). Maintain separate badges, separate CSV columns, and keep the Deadlines calendar strictly scoped to signed prefectural orders.
4. **Cross-DREAL Regression Suite (TDD):** Before enabling in production, validate deterministic regex precision/recall (`>= 95%` precision on `PROPOSED_APMD`, `0` false positives on boilerplate headers or *solvants*/*OTNOC* phrasing) against a stratified test fixture covering all **13 metropolitan DREAL templates** plus known corrupted-`ToUnicode`-CMap PDFs.

---

## 3. Priority Enhancement `H0-SEO` — Programmatic SIRET Pages ("Teaser Public SEO -> Paywall OCR")

> **Horizon & Gate:** **Pre-`GO_GRADUATE` (`H0`, Post-Lot 4B Only)** for **Pilot (`500` pages)** and gated **Scale 1 (`~4,500` pages)**; **Scale 2 (`~50,000+` sites)** remains strictly **Post-`GO_GRADUATE` (`H1`/`H2`)**.  
> **Scope-Lock & Budget Compliance:** Uses strictly existing pre-indexed **API Géorisques** metadata in `catalog.sqlite` (`0 EUR` external data license, `0` live OCR calls, `~0 EUR` marginal compute via Cloudflare edge cache `s-maxage=86400`).  
> **Hard Prerequisite (Zero Delay to Lot 4B):** Never ship before **Lot 4B** lifts `ALLOWED_LOGIN_DOMAINS=vigilsite.com` (public teaser CTAs are dead links while external corporate login is closed).

### 3.1 Strategic Rationale & Risk Trade-Off (Why Pre-`GO_GRADUATE` for Pilot `500`)

- **Why Run a Bounded Pilot Before Day-90:** Generic French BOFU ICPE search volume is micro-niche (`~170–200` searches/mo), whereas nominative establishment queries (`"<Plant Name> ICPE"`, `"<Company> mise en demeure DREAL"`, `"<SIRET> ICPE"`, `"<Site> Seveso"`) face near-zero competition (`Géorisques` SPA pages rank poorly on nominative queries and `Pappers` currently has `0` ICPE endpoints). Because a new domain needs `4–12` weeks to index in Google, deferring even a `500`-page pilot until after Day 90 guarantees zero empirical long-tail PLG signal during the `90–120` day Canary window.
- **Why Cap Pre-Gate Strictly at `500` -> `~4,500` High-Density Sites:** Publishing `54,600+` near-empty clean pages (`0` APMD) on a young `DR ~0` domain risks Google *Scaled Content Abuse* penalties and crawl-budget dilution across the `94` existing pillar pages.

### 3.2 Exact Public vs. Locked Server-Side Boundary (Zero Fake CSS Blur)

> **Non-Negotiable Anti-Scraping Invariant:** Locked OCR fields MUST **never** be emitted in the public HTML DOM, inline JSON scripts, or hidden elements blurred via CSS. The server renders strictly public metadata + aggregate teaser counts + empty structural placeholder cards.

| Dossier Component | Public SEO Page (`/fr/icpe/siret/<siret>/`) | Locked Inside `app.vigilsite.com` (`5 SIRET` Free / Paid) | Rationale |
|---|---|---|---|
| **Corporate Identity & Site Metadata** | Legal-entity name (`personne morale` only), `SIRET`, `Code AIOT`, city/dept, `Autorisation`/`Enregistrement`, `Seveso`, `IED`, DREAL service | Identical | Captures exact nominative search intent with zero RGPD exposure. |
| **Authorized ICPE Rubriques** | Full table of published rubrique codes, regimes, and authorized quantities (`1510`, `2925`, `m³`, `t`) | Identical | High unique technical density per page (anti-*thin content*) + clean internal links to `/fr/icpe/rubrique/<code>/`. |
| **Enforcement Activity & Lifecycle Status** | **Factual teaser only:** `X` inspections, `Y` acts, `"1 arrêté de mise en demeure publié le DD/MM/YYYY (PDF scanné de N pages) · K prescriptions identifiées · Thème : <Macro Category>"`. **Never display public `"Échéance dépassée"` or `"Suspension L.171-8 II"` accusations on unauthenticated pages.** | Consolidated status (`OVERDUE`/`OPEN`/`LIFTED`/`SANCTIONED`), exact deadline dates, overdue days | Proves concrete OCR value without cannibalizing the `5 SIRET` paywall **and** eliminates public defamation/staleness risk in Google Search snippets. |
| **Extracted Prescriptions, `L.171-8 II` & AI Synthesis** | **Omitted from DOM** — generic locked preview cards (`Échéances calculées : réservé`, `Mention L.171-8 II : réservé`, `Synthèse IA : réservé`) | Full OCR prescription summaries, cited legal articles, `L.171-8 II` flag, fine/astreinte amounts, `ai_summary` | Prevents `5 SIRET` paywall bypass and bulk OCR harvesting by competitors (`Pappers`, `Explore.fr`). |
| **Chronology & PDF Links** | Skeleton timeline (`Date · Act Type` only) + single attribution link to the general official **Géorisques establishment page** (`Etalab v2.0` compliance) | Inspection/act summaries, fast private GCS mirrored PDFs anchored `#page=N`, email alerts, CSV exports | Preserves public-data access transparency while monetizing extraction, deadlines, alerts, and multi-SIRET workflows. |

### 3.3 Conversion Tunnel, Architecture & Legal/RGPD Guardrails

1. **Deep-Link Conversion Funnel (`CWE-601` Safe):**
   - Primary CTA: `Débloquer les prescriptions, échéances et la synthèse (gratuit)` -> `https://app.vigilsite.com/connexion?source=siret_teaser&site_id=<site_id>` (validated strictly server-side against `SITE_ID_PATTERN` + `catalog_repo.get_site_dossier(site_id)` existence; never arbitrary URLs).
   - Post-login: pre-proposes the target site for 1-click watchlist addition (`1 / 5 SIRET`), letting the existing `5 SIRET` + `2 swaps / 30d` shield naturally convert recurring buyers to `Essentiel` (`75 EUR/mo`).
   - Secondary CTA: routes multi-site visitors directly to `/fr/diagnostic-icpe/` (Free CSV Diagnostic up to `500` SIRETs).
2. **Zero-Static-File SSR + Cloudflare Edge Cache Architecture:**
   - Keep `vigilsite.com` `100%` static on Cloudflare Workers Static Assets (avoiding the `20,000`-file Free cap and Git bloat).
   - Route `/fr/icpe/siret/*` and `/sitemap-siret-*.xml` via Cloudflare proxy to a read-only public SSR route on `vigilsite-app` (FastAPI + Jinja2 reading the in-RAM `catalog.sqlite`), cached at Cloudflare edge with `Cache-Control: public, max-age=3600, s-maxage=86400, stale-while-revalidate=3600`.
   - Enforce `HTML-only` responses (zero unauthenticated JSON API), Cloudflare WAF rate limits, and zero on-demand OCR.
3. **Google Search & Legal/RGPD Compliance:**
   - **Mandatory Sole-Proprietor (`EI`) Exclusion (RGPD Blocker):** Before publishing any SIRET page, filter out `nature_juridique == "1000"` (natural persons) offline via free DINUM / SIRENE verification and return `404` / omit from sitemap. *(Note: `catalog.sqlite` does not yet persist `nature_juridique`; adding a boolean `is_legal_entity` flag during offline catalog builds is a hard prerequisite for Pilot `500`.)*
   - **Zero Cloaking + Structured Markup:** Serve identical HTML to Googlebot and anonymous visitors; mark locked preview containers with Google's official `WebPage.hasPart` (`WebPageElement`, `isAccessibleForFree: false`).
   - **Duplicate-SIRET Handling & Freshness Safe Harbor:** Canonicalize `1:1` SIRETs at `/fr/icpe/siret/<siret>/` (disambiguating shared-SIRET establishments by `code_aiot`); include a visible `"Signaler un arrêté de levée ou une mise à jour"` link paired with a standard `CRPA art. L.321-1` / corporate-only legal response template; rely on `vigilsite-sync-job` + `24h` edge TTL so lifting orders propagate within `<= 24h`.

### 3.4 Gated Rollout Sequence

| Stage | Timing | Page Volume | Selection Criteria | Promotion Gate |
|---|---|---|---|---|
| **Pilot `500`** | **Pre-`GO_GRADUATE` (`H0`, Post-Lot 4B)** | **`500` pages** | Top `500` verified `personne morale` **Seveso / IED / `1510`** sites with `2025–2026` APMD, tracked via isolated `sitemap-siret-1.xml`. | `4–6` weeks GSC observation: `> 60%` indexed, measurable pro signups (`source=siret_teaser`), zero pillar-page ranking drop, manageable operator rectification volume. |
| **Scale 1** | **Pre-`GO_GRADUATE` (`H0`, Conditional)** | **`~4,500` pages** | All verified `personne morale` sites with `2025–2026` enforcement (`3,544`) + all `Seveso` sites (`~1,300`). | Verified B2B signup-to-pilot attribution and stable crawl health. |
| **Scale 2** | **Post-`GO_GRADUATE` (`H1`/`H2`)** | **`~50,000+` pages** | Full metropolitan `A + E` corporate catalog (excluding `nature_juridique == "1000"`). | Domain authority (`DR`) + proven paid conversion; otherwise leave clean sites inside authenticated portal search only. |

---

## 4. Multi-Horizon Product & Data Moat Roadmap (`H0 -> H1 -> H2`)

Full competitive benchmarks, empirical 10-SIRET probe data, 65-source scores, and red-team counter-arguments are documented in [`docs/COMPETITIVE_MOAT_AND_DATA_SOURCES.md`](COMPETITIVE_MOAT_AND_DATA_SOURCES.md).

| Phase | Entry Gate / Budget | Planned Deliverables | Primary ICP Unlock |
|---|---|---|---|
| **Now — Lot 4B Public Launch** | Complete LCEN `/mentions-legales` fields; clear `ALLOWED_LOGIN_DOMAINS` (`< 10 EUR/mo`) | Open `app.vigilsite.com` publicly, run **Day-45 Distribution Check** (GSC indexation, `data.gouv.fr` edition, outbound campaign + `discovery/founder_event_digest.py`), gather real buyer feedback in `discovery/INTERVIEW_LOG.md`. | All 5 ICPs (validation) |
| **`H0` — Post-Lot 4B Quick Wins** *(Pre-Gate Safe)* | Lot 4B live + `ALLOWED_LOGIN_DOMAINS=""` (`0 EUR` LLM, `< 10 EUR/mo`) | 1. **`H0-SEO` Pilot (`500` -> conditional `~4,500` pages):** Ship SSR + Cloudflare-cached `/fr/icpe/siret/<siret>/` Teaser -> Paywall OCR pages (`personne morale` verified, isolated `sitemap-siret-1.xml`) to unlock nominative long-tail PLG acquisition inside the 90–120d Canary window.<br>2. **`H0-S02` Phase 1:** Ship DREAL inspection native-text streaming (`PROPOSED_APMD` + allowlisted control bodies/SSPs + J+1 high-signal alerts + enriched Free CSV diagnostic).<br>3. Stage `H0*` (`S03` InfoSols, `S04` NatCat, `S19` DINUM/GLEIF) off-portal unless Scope Lock is explicitly lifted. | All 5 ICPs (organic PLG + SSP/Insurers/OEM depth) |
| **`GO / KILL` GATE** *(Day 90; max Day 120)* | **`>= 3` paid pilots or priced LOIs at `>= 900 EUR/yr` (`>= 90 EUR/mo`)** | **Pass (`GO_GRADUATE`):** Lift Scope Lock, enable billing, launch `H1` sprints.<br>**Fail (`NO_GO_KILL`):** Halt crons, archive repo, log post-mortem in `daas-labs`. | Commercial Validation |
| **`H1` — France Compound Enforcement Graph** *(Months 4–9)* | Post-`GO_GRADUATE`; **`0 EUR` 3rd-party license COGS** (`100% Etalab v2.0 / CC0`) | - **Sprint 1:** Activate `H0*` (`S03` InfoSols, `S04` NatCat, `S19` DINUM finances + GLEIF with hard `personne physique` strip); ship **`S18` BODACC** (*Orphan Polluted Site Alarm* — strip liquidator PII) + **`S14` IGN Cadastre (`idu`) bundled with `S13` DGFiP Personnes Morales** (*Landlord vs. 3PL Tenant Matrix*, mandatory `EURL/SASU` disclaimer).<br>- **Sprint 2:** **`S16` Sitadel** (demolition/extension triggers), **`S21` Hub'Eau ADES/Naïades PFAS** (mandatory non-causal safe harbor), **`S15` GPU PLU**; optional **`H0-S02` Phase 2** selective hybrid LLM on watched sites.<br>- **Sprint 3:** **`S10` Open Data Justice Admin XML** + **`S11` Judilibre PISTE** (mandatory criminal `Art. L.10 CJA` / `L.111-13 COJ` magistrate strip), **`S05` GEREP/IREP**, **`S22` Trackdéchets**, monitor **`S01` Arrêtify** bulk HTML rollout. | Insurers, Logistics REITs, SSP, Env/M&A Law, **Track 2 Tier A Reverse-OEM** (`Provigis`, `Once For All`, `Prewave`, `EcoVadis`, `Infolegale`, `Ellisphere`, `BlueKanGo`, `Lefebvre Dalloz`) |
| **`H2` — Enterprise BYOK & EU `IED 2.0` Scale** *(Months 10–18)* | **`>= 100k EUR ARR`** or funded Track 2 OEM anchor | - **Track 1 `Entreprise` BYOK Vault** (strictly quarantined from Track 2 OEM): customer-supplied keys for `Infolegale`, `Altares`, `Ellisphere`, `Creditsafe`, `JBA Flood`, `Explore CRE`, `EcoVadis`, optional `Pappers` Track-1 litigation; optional `Sentinel Hub Basic` (`~999 EUR/yr`) only after free CDSE `10k PU/mo` proof.<br>- **EU Phase 2:** Mirror **`S26` EEA Industrial Emissions Portal** bulk spine; empirical notice-density audit and launch **`S28` Netherlands (`Omgevingswet` SRU 2.0)** first, followed by **`S31` Belgium** & **`S29` Spain** (`S32` Germany 16 Länder deferred until team > 1). | Pan-EU Insurers, Pan-EU Logistics REITs, Global Supply-Chain OEMs (`15k–24k+ EUR/yr`) |

---

## 5. Explicit Non-Goals & Rejected Traps (Do Not Build)

- **Wholesale paid commercial data resale (`0 / 33` approved in H0/H1):** Destroys Scenario R gross margins (`Pappers` financial scores, `Infogreffe` paid API, `Moody's Orbis`, `Verisk`, `RMS`, `Kayrros`, `Trucost`) and breaks Track 2 OEM legality.
- **Statutorily barred or ToS-prohibited sources (`C4 = 0`):** Never ingest `CEREMA Fichiers Fonciers / MAJIC` (barred to private SaaS under `LPF L.107 A/B`), `RBE / UBO` (CJEU *Sovim* + Zero-PII), `GIDAF`, `DREETS`, `COFRAC` directory (`C-762/19`), or liquidated `namR`.
- **High-maintenance / low-signal open traps:** Never scrape `101` departmental `RAA` websites (`S09`) or attempt to index `~450k` ICPE `Régime D` declarations (`S08`, verified `0` results on API Géorisques v1).
- **Early OEM pitches to conflicted rivals:** Do not pitch Track 2 OEM API early to `Explore.fr` / `SocieteInfo` (`Groupe Intescia`, active ICPE *mises en demeure* rival) or `Red-on-line` (`Infopro Digital`, high build-in-house risk).
- **Pre-`GO_GRADUATE` scope bloat:** No Stripe billing, no free self-serve API keys, no RBAC, no collaborative notes/remediation workflows, no custom PDF report builders, no maps inside `app.vigilsite.com`, and zero user-triggered live OCR.
