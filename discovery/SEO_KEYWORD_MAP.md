# SEO & AI Search (GEO) Keyword Map — `01-vigilsite-icpe` (`VigilSite`)

- **Snapshot Date:** `2026-12-16` *(reconciled against `HEAD` `8457783` and `sample_250.json` snapshot `2026-12-11T15:26:11Z`; primary APMDs `2025-01-21` to `2026-12-07`)*
- **Lifecycle Status:** `READY_14D_VALIDATION` — `6` elapsed days since `vigilsite.com` registration on `2026-12-10` (**Day 7** inclusive); **`0` sent, `0` replies, `0/15` interviews, `0` priced LOIs** in `INTERVIEW_LOG.md`.
- **Method:** Reproducible French Google Suggest expansion (`seo_probe.py` across `49` seeds -> **`98` unique FR suggestions**, `0` errors, `question_count=3`; run `2026-12-16T10:04:36Z` post-classifier fix; raw exports written to gitignored `data/01-vigilsite-icpe/seo_suggestions.{json,csv}` — regenerate via `uv run --no-sync python niches/01-vigilsite-icpe/discovery/seo_probe.py` on a fresh clone) + `16`-query French `search_web` grounding check + `2026-12-16` regulatory/pricing verification.
- **Volume Caveat:** Google Suggest returns query existence only — **zero monthly search volumes, zero CTRs, and zero keyword difficulty**.
- **Language Note:** Analysis is written in English per repository rules; all search queries, buyer questions, and metadata snippets are verbatim **localized French target-market copy**.

> **Lab Mode Priority Gate:** Organic SEO on a `DR 0` domain compounds over **`3–9+` months**, while `vigilsite.com` is on Day 7 of a 14-day sprint with `0/15` interviews. **Do not** build Phase 2 templates or expand HTML pages before Day-14 `GO_GRADUATE` (`>= 15` interviews, `>= 60%` recurring `< 12m` pain, `>= 3` signed priced LOIs/pilots at `>= 300 EUR/mo` or `>= 1,500 EUR/yr`, `< 6` weeks solo MVP).

---

## 1. Key Strategic Takeaway (Audience Split & Scope Boundaries)

French ICPE search demand splits into **two incompatible audiences**:
1. **Zero-WTP / out-of-scope traffic (do not optimize product CTAs for this):** Job seekers (`inspecteur icpe salaire`, `concours`, `recrutement`, `emploi`), non-France Francophone queries (`bruxelles`, `wallonie`, `permis d'environnement`), single-site micro-SME regime `D` (`déclaration`) lookups and teleprocedures (`comment savoir si mon entreprise est classée icpe`, `en ligne`), and URL junk.
2. **Narrow, multi-site B2B intent *(pricing `199–2,500 EUR/mo` is an unvalidated working estimate; LOI gate `>= 300 EUR/mo` or `>= 1,500 EUR/yr`; target blended ARPA `~450 EUR/mo` — `0/15` interviews completed as of `2026-12-16`)***:
   - **Focus first on thin-competition enforcement/lookup wedges (Clusters C & A):** `levée mise en demeure icpe`, `non respect mise en demeure icpe`, `mise en demeure icpe`, `mise en demeure icpe seine maritime`, `sanction administrative icpe`, and `icpe siret`.
   - **Avoid "aggressive" targeting on `*.gouv.fr` monopolies or mismatched head terms:** `api georisques`, `base nationale icpe`, `icpe données sig`, `veille icpe`, and `veille réglementaire icpe` rate `Near-Zero` for 6-month `DR 0` winnability (see Section 6). Exclude `redevance pfas icpe` (water-agency tax, `L.213-10-2-1`) and `cessation d'activité icpe attes` (certified SSP closure workflow, `R.512-39-1`) as non-APMD workflows.
   - **Wave 1 vs Wave 2 honesty:** Wave 1 is a **static** `2026-12-11` pilot-preview snapshot (`250` establishments / `246` unique SIRETs; `openapi.json` and `mcp-tools.json` carry `x-status: pilot-preview`). Live daily polling, portfolio webhooks, self-serve API keys, and hosted MCP are **Wave 2 post-`GO_GRADUATE` targets**, not yet shipped.

---

## 2. Empirical French Keyword Inventory (`98` Live Suggestions: `79` Clean / `19` Noise)

All `98` verbatim suggestions from the `2026-12-16T10:04:36Z` post-fix `seo_probe.py` run are accounted for below (`79` B2B-relevant = `80.6%`, `19` primary non-target noise = `19.4%`; `0` silent omissions). Note: `19/49` default seeds (`38.8%`) returned `0` suggestions, and `15/98` (`15.3%`) are `cessation` variants (including `3` `activité` / `d activité` near-duplicate pairs, omitted vs retained `d `). Noise sensitivity: `15` narrow (`83` clean) / **`19` primary (`79` clean)** / `24` strict (`74` clean, adding `5` borderline educational/official-navigational queries).

| Intent Bucket (Post-Fix `seo_probe.py`) | Total (`98`) | Clean (`79`) | Noise (`19`) | `is_question=True` (`3`) |
|---|---:|---:|---:|---:|
| **Cluster A — `lookup_siret`** | `35` | `29` | `6` | `2` (`savoir si ...`) |
| **Cluster B — `api_data_mcp`** | `14` | `13` | `1` | `0` |
| **Cluster C — `compliance_risk_apmd`** | `45` | `34` | `11` | `0` |
| **Cluster D — `monitoring_tooling`** | `3` | `3` | `0` | `0` |
| **Cluster E — `question_informational`** | `1` | `0` | `1` | `1` (`comment savoir ...`) |
| **Total** | **`98`** | **`79`** | **`19`** | **`3`** |

### Cluster A — Entity Lookup, SIRET & Registries (`29` clean / `35` total)
*Target Buyers: SSP consultancies, Insurers/Brokers, REITs, M&A Lawyers.*

| Verbatim Clean French Queries (`29/29`) | Signal & Caveat |
|---|---|
| `recherche icpe`, `recherche entreprise icpe`, `recherche site icpe`, `georisques recherche icpe`, `georisques site icpe`, `georisques icpe`, `georisques gouv icpe`, `georisques installations classées`, `georisques rapport icpe`, `géorisques icpe carte` | Core institutional domains (`*.gouv.fr`, `insee.fr`) dominate (`57–75%` unique domains). `georisques gouv icpe` is borderline navigational. |
| `icpe siret`, `savoir si une entreprise est icpe`, `savoir si un site est icpe` | Highest-intent lookup subset. Note: both `API Géorisques v1` and `v2` already accept direct `siret` filters (v2 accepts a list); VigilSite differentiates on batch OCR and monitoring. |
| `base icpe`, `base nationale icpe`, `base icpe dreal`, `base icpe georisque`, `georisques base icpe`, `georisques base installations classées`, `icpe base des installations classées`, `liste installations classées`, `liste installations classées icpe`, `liste installations classées pour la protection de l environnement` | Buyers seek a unified registry across France's `96` metropolitan departments (`101` nationwide including `5` DROMs). `base nationale icpe` is `Near-Zero` winnability (`6/7` `*.gouv.fr` slots). |
| `trouver un arrêté préfectoral icpe`, `arrêté préfectoral icpe`, `arrêté préfectoral autorisation icpe`, `arrêté préfectoral complémentaire icpe`, `arrêté préfectoral d enregistrement icpe`, `arrêté préfectoral d exploitation icpe` | Confirms lookup demand for individual prefectural acts (`APA`, `APC`, `APE`). How-to queries face heavy AI Overview absorption. |

### Cluster B — API, Bulk Data & GIS Integration (`13` clean / `14` total)
*Target Buyers: EHS/ESG/KYB SaaS CTOs, Data Teams, SSP GIS Analysts.*

| Verbatim Clean French Queries (`13/13`) | Signal & Caveat |
|---|---|
| `api georisques`, `georisques api`, `georisque api v2`, `georisques gouv fr api`, `api icpe` | Developer/SaaS intent. Autocomplete alone does not prove friction, though `API Géorisques v2` requires a Bearer token (`HTTP 401` unauthenticated; Cerbère/FranceConnect, `1 yr`, `20 req/s` vs v1 `5 req/s`) and still omits structured non-conformity/deadline/sanction fields. **Moat-risk check:** v2 documents `Accept: text/html` on `GET /api/v2/installations_classees/{codeAiot}/documents/{uuid}` alongside PDF/ZIP; actual HTML share vs scanned PDFs is `unverified` without a token. |
| `données icpe`, `data icpe`, `géorisques données icpe`, `base données icpe`, `base de données icpe géorisques`, `géorisques icpe base de données`, `icpe base de données` | Bulk dataset demand for pipelines, BI, and underwriting tables. Pure `*.gouv.fr` monopoly on head terms. |
| `icpe données sig` | Qualitative GIS signal, **out of Wave 1 scope**: Wave 1 ships zero native GIS formats (GeoJSON/Shapefile/GPKG/WFS/PostGIS), and even `vigilsite_sandbox_export.csv` omits `latitude`/`longitude` (only `sample_250.json` carries coordinates on `250/250`). |

### Cluster C — Enforcement (`APMD`), Sanctions, Fire (`1510`), SSP & PFAS (`34` clean / `45` total)
*Target Buyers: Insurers/Brokers, Environmental/M&A Lawyers, SSP Consultancies, Logistics REITs.*

| Verbatim Clean French Queries (`34/34`) | Signal & Caveat |
|---|---|
| `mise en demeure icpe`, `arrêté mise en demeure icpe`, `levée mise en demeure icpe`, `non respect mise en demeure icpe` | Best-fitting thin-competition wedge (`vigilsite.com` already cited in `search_web` grounding on `mise en demeure` and `levée`). Caveat: mixes single-site operators trying to close their own APMD with multi-site portfolio buyers. Never equate `OVERDUE` (`170/250`) with proven `non-respect`. |
| `mise en demeure icpe seine maritime` | Single qualitative signal of department-level enforcement search. Department `76` (Lubrizol/Le Havre) is an outlier — do not extrapolate demand across all `96` metropolitan departments without volume data. |
| `sanction administrative icpe`, `sanction icpe`, `suspension icpe`, `astreinte administrative icpe`, `inspection icpe`, `inspection icpe dreal`, `rapport inspection dreal`, `base aria icpe`, `liste des installations classées soumises à garanties financières` | Maps to `L.171-8` extraction schema. Wave 1 `sample_250.json` holds `60/250` (`24.0%`) `suspension_risk`, `3/250` in-text fines (`6,000`/`10,000`/`15,000 EUR`), `0` `daily_astreinte_eur`, and **`0` post-APMD sanction orders** (`1` pre-/same-date sanction order in timeline). Route `suspension icpe` to `/fr/guides/mise-en-demeure-icpe-l171-8/` (not the `noindex` `regularisation-suspension` hub). |
| `icpe pfas`, `arrêté icpe pfas`, `am pfas icpe`, `réglementation pfas icpe`, `redevance pfas icpe` | Separate the two intents: `PFAS` APMD/inspection mentions appear on `6/250` sites (`6/544` NCs, `1.1%`) in `PFAS_HAZARDOUS_SUBSTANCES` and `15/250` sites matching literal `\bpfas\b` including L2 timeline OCR (union `16/250`; canonical owner: `/fr/icpe/motif/eau-air-pfas/`). By contrast, `redevance pfas icpe` is a **water-agency tax** (`Loi 2025-188`, LFI 2026 `L.213-10-2-1`, Décret `2026-545`, effective `2026-09-01`, `Autorisation` ICPEs `> 100 g/yr` across `28` PFAS, `100 EUR / 100 g`, `0/250` in sample) — **rejected out of scope**. |
| `icpe 1510 legifrance`, `icpe protection incendie`, `audit icpe`, `audit icpe définition`, `rapport de base icpe` | *(Note: the seed `icpe 1510` returned only `icpe 1510 legifrance`, borderline navigational; `audit icpe définition` is borderline educational.)* `rapport de base icpe` (`L.515-30` / `R.515-59`) appears on `3/250` sites in sample. |
| `cessation activité icpe`, `icpe cessation d activité`, `icpe cessation partielle d activité`, `cessation activité icpe autorisation`, `cessation d activité icpe autorisation`, `cessation activité icpe enregistrement`, `cessation d activité icpe enregistrement`, `cessation d activité icpe procédure`, `cessation d activité icpe code de l environnement`, `cessation d'activité icpe attes` | `10` clean cessation rows (`14/250` sites in sample mention cessation). `procédure` and `code de l environnement` are borderline educational. `ATTES` (`ATTES-SECUR`/`MEMOIRE`/`TRAVAUX`, `R.512-39-1`/`R.512-46-25`/`R.512-66-1`, `NF X31-620`) is a certified SSP decommissioning workflow — **rejected out of scope** as a target keyword. |

### Cluster D — Continuous Monitoring & Alerting (`3` clean / `3` total)
*Target Buyers: Multi-site EHS teams, Brokers, Asset Managers.*

| Verbatim Clean French Queries (`3/3`) | Signal & Caveat |
|---|---|
| `veille icpe`, `veille réglementaire icpe`, `notification icpe` | **Saturated / wrong wedge (`Near-Zero` winnability).** Enterprise TIC/EHS incumbents (`bureauveritas.fr`, `socotec.fr`, `tennaxia.com`, `red-on-line.fr`, `groupe-qualiconsult.fr`, `groupe-novallia.com`, `conformis.fr`) own national *regulatory text* watch for an operator's own sites — not external multi-SIRET APMD enforcement alerting. *(Note: `veille réglementaire icpe` currently appears on-site only in the `<header>` tagline across all `48` HTML pages + `1×` in `llms.txt`.)* |

### Cluster E — `question_informational` (`0` clean / `1` total)
- `comment savoir si mon entreprise est classée icpe` — classified as `single_site_sme` noise (see below). Two additional `is_question=True` queries (`savoir si une entreprise est icpe`, `savoir si un site est icpe`) remain transactional in Cluster A.

### Negative Keywords / Non-Target Noise (`19/19` — Do NOT Optimize For)
- **Careers (`4`):** `inspecteur icpe salaire`, `inspecteur icpe concours`, `inspecteur icpe emploi`, `inspecteur icpe recrutement`.
- **Inspector role (`2`):** `inspecteur icpe`, `inspecteur icpe dreal`.
- **Non-France / Belgium (`4`):** `liste installations classées bruxelles`, `liste des installations classées bruxelles environnement`, `liste installations classées wallonie`, `liste des installations classées permis d'environnement`.
- **Regime `D` / `déclaration` (`6`):** `arrêté préfectoral icpe déclaration`, `base de données icpe déclaration`, `cessation activité icpe déclaration`, `cessation activité icpe soumise à déclaration`, `cessation d activité icpe soumise à déclaration`, `icpe cessation d activité déclaration`.
- **Single-site SME / teleprocedure (`2`):** `comment savoir si mon entreprise est classée icpe`, `cessation d activité icpe en ligne`.
- **Navigational URL junk (`1`):** `https www georisques icpe`.

### Diagnostic Note: 18-Seed Expansion & `MCP` Acronym Collision
A one-shot read-only check of `18` omitted seeds (`2026-12-16`, `0` errors; `DEFAULT_SEEDS` kept at `49`) yielded `44` net-new suggestions — **`36/44` (`81.8%`)** from `6` rubriques (`2714`, `2713`, `2712`, `2921`, `2515`, `4510`, incl. `3` `déclaration` noise), plus `consignation icpe`, `amende administrative icpe`, `d9a icpe`, `data gouv icpe`, `aida ineris icpe 1510`, `aida ineris nomenclature icpe`, `aida ineris rubrique icpe`, and `mcp icpe` (`1`). `georisques mcp` returned **`0`**. **`mcp icpe` collides with EU Directive (UE) 2015/2193** (*Medium Combustion Plant*, rubriques `2910`/`3110`, `1–50 MW`) — never cite bare `mcp icpe` as Model Context Protocol demand (`seo_probe.py` requires explicit developer/AI context such as `serveur mcp icpe`).

---

## 3. Top Buyer Questions (Synthesized for Discovery & GEO)

Synthesized from the `5` buyer archetypes (not raw `seo_probe.py` output — `seo_probe.py` returned only `3` questions above):

| Question (Localized French) | Primary Archetype | Verified Gap & Wave 1 Honesty |
|---|---|---|
| *Comment savoir si une entreprise (SIRET) est classée ICPE ou Seveso ?* | Insurers, REITs, SaaS | Géorisques filters by `siret`, but lacks SIREN/holding graphs. In Wave 1, `parent_group_name` is populated on only **`58/250` (`23.2%`)** records (no automated equity tree yet). |
| *Où trouver les arrêtés de mise en demeure (APMD) et sanctions ICPE d'un établissement ?* | Lawyers, Insurers, SSP | Scattered across Géorisques PDFs (**`90.4%`** = `226/250` scanned primary APMDs; `4.00` mean pages; upstream probe **`90.08%`** = `236/262`, `4.02` mean pages; inspection reports are mostly native text) and `96` metropolitan (`101` total) departmental RAA portals. |
| *Comment suivre automatiquement les nouveaux arrêtés préfectoraux ICPE sur un portefeuille de sites ?* | Brokers, REITs, EHS SaaS | Incumbents track national legal texts (`AM`). Automated per-SIRET Webhook/API/MCP alerting is VigilSite's **Wave 2** target (Wave 1 is a static pilot-preview snapshot). |
| *Comment exploiter l'API Géorisques (v1/v2) et croiser les données ICPE avec le SIRET ?* | SaaS CTOs, Data Teams | Neither v1 (`5 req/s`, open) nor v2 (`20 req/s`, Bearer token) returns structured motifs, deadlines, or `L.171-8` flags. Verify v2 `Accept: text/html` APMD coverage before building OCR at scale. |
| *Quelles sont les sanctions en cas de non-respect d'une mise en demeure ICPE (article L.171-8) ?* | Lawyers, Insurers, REITs | Law-firm blogs cover doctrine. Wave 1 indexes `60/250` (`24.0%`) `suspension_risk` flags and `170/250` (`68.0%`) `OVERDUE` (*échéance dépassée sans levée publiée*, not proven non-compliance); `0` post-APMD sanction orders in sample. |
| *Comment vérifier le passif ICPE (rubrique 1510 incendie, SSP, cessation d'activité) en due diligence ?* | SSP, REITs, M&A Lawyers | Manual PDF inspection dominates Phase 1 audits. VigilSite flags mentions inside APMD/DREAL acts; it does **not** issue `ATTES` certificates or host full `rapport de base` (`R.515-59`) studies. |

---

## 4. Competitor SERP Map & Ecosystem (`Verified 2026-12-16`)

| Competitor Category | Active Players (`2026-12-16`) | What They Own | Structural Gap VigilSite Targets |
|---|---|---|---|
| **Public Portals & Official MCP** | `georisques.gouv.fr`, `errial.georisques.gouv.fr` *(replaced retired `kelrisks.beta.gouv.fr`)*, `aida.ineris.fr`, `annuaire-entreprises.data.gouv.fr`, `data.gouv.fr` *(incl. official experimental MCP `mcp.data.gouv.fr/mcp`, `datagouv/datagouv-mcp`, zero auth, launched `2026-02-25`)* | Authority, official PDFs/APIs, nomenclature (`R.511-9`), free ERP, bulk CSVs, and generic catalog MCP | No structured extraction of APMD motifs, deadlines, or `L.171-8` risk; no portfolio webhooks. VigilSite's MCP differentiation must be **structured APMD OCR fields**, not generic open-data MCP access. |
| **Territorial Intelligence *(Closest Direct)*** | `explore.fr` (`Territoire 360` / `ICPE-France`) | Public ICPE decisions incl. APMDs & sanctions, full-text search, commercial-watch alerts | Sales-led enterprise model; no transparent open-data preview or self-serve developer API/MCP. |
| **EHS / TIC Regulatory Watch SaaS** | `red-on-line.fr` *(absorbed `qse-veille.fr`, Echoline & Notisum, announced `2026-04-13`; `qse-veille.fr` DNS failed)*, `tennaxia.com`, `bureauveritas.fr`, `socotec.fr`, `apave.com`, `preventeo.com`, `conformis.fr`, `cebios.fr`, `groupe-novallia.com`, `groupe-qualiconsult.fr`, `enviroveille.com` (CCI) | Internal national regulatory compliance (`ISO 14001`, `AM`) for an operator's own sites | Built for internal QHSE teams, not external multi-SIRET portfolio monitoring (insurers/funds/SSP) or OEM API feeds. |
| **SME ICPE Compliance Services** | `piloteicpe.fr` *(not a law blog)* | Free action plan generated from Géorisques inspection reports + paid SME coordination after DREAL inspections/APMDs | Single-site operator remediation, not multi-SIRET portfolio risk feeds or APIs. |
| **Real-Estate Risk / ERP Vendors** | `preventimmo.septeo.com` *(ex-Kinaxia)*, `nota-risques-urba.fr` *(note: `e-risques.fr` returned DNS `NXDOMAIN`)* | Transactional ERP reports for notaries/real estate (with liability guarantees) | Per-transaction proximity checks, not continuous APMD OCR monitoring. |
| **Environmental Law Blogs & Legaltech** | `green-law-avocat.fr`, `gossement-avocats.com`, `village-justice.com`, `swim.legal` | Legal doctrine on `L.171-8` procedures & contestation | Editorial text; no structured searchable enforcement dataset. |
| **Corporate Data SEO** | `pappers.fr`, `societe.com`, `infogreffe.fr` | Programmatic SIRET/SIREN, financial, RCS/BODACC data | No deep OCR extraction of DREAL ICPE enforcement orders (`site:pappers.fr` showed no indexed ICPE listings on `2026-12-16`). |

*Note: `4` carried-over baseline domains (`apave.com`, `green-law-avocat.fr`, `gossement-avocats.com`, `societe.com`) were not individually HTTP-checked on `2026-12-16` in the live audit (`kw_audit_serp.json`).*

---

## 5. Budgeted Tooling Options (`Verified 2026-12-16`)

> **Lab Mode Rule (Approved Option `2A`):** Spend **`0 EUR`** before Day-14 `GO_GRADUATE`. Reference benchmarks: `Semrush` renamed legacy `Pro` to **`SEO`** (`€134/mo` / `$139/mo`, no AI tracking; `Starter SEO + AI Search` is `€190/mo` / `$199/mo`); `Ahrefs Lite` is `$129/mo` (`€1,190/yr` annual, `1,000` credits/user/mo, API+MCP; also `Starter` at `€27/mo` / `$29/mo`).

| Scenario | Tools Included | Verified Budget (`2026-12-16`) | What It Unlocks & Limits | When to Spend |
|---|---|---:|---|---|
| **A — Lean Baseline** *(Active — Option `2A`)* | `seo_probe.py` (Google Suggest FR) + **Google Search Console** + **Bing Webmaster Tools** + **Google Ads Keyword Planner** + **AlsoAsked Free** + **Haloscan Free** | **`0 EUR`** | Live FR autocomplete (`98` queries), real impression/click tracking, and verbatim from `>= 15` calls. **Caveats:** unspent Keyword Planner returns broad **`~10×` buckets** (`10–100`, `100–1K`; exact spend threshold `unverified`); AlsoAsked help center cites `3/day` (pricing header cites free monthly credits, exact cap `unverified`); Haloscan Free is commonly reported as `50` kw + `25` site/mo (`unverified` directly on SPA, no API). | **Now (Days 1–14).** |
| **B — Targeted FR Calibration Sprint** *(Deferred)* | **Haloscan Starter** (`59 EUR HT/mo`, API incl.) + **AlsoAsked Lite** (**`27 EUR HT/mo`** / `$29/mo`, `300` credits — *required for CSV & Deep search; `Basic` at `14 EUR HT` is PNG-only -> `73 EUR HT`*) | **`86 EUR HT`** *(one-off 1 month)* | Granular FR volumes, competitor keyword gaps (`explore.fr`, `piloteicpe.fr`, `georisques.gouv.fr`, `red-on-line.fr`), and CSV PAA exports. | **Post-`GO_GRADUATE`** *(or only after `>= 5–8` calls confirm vocabulary)*. |
| **C — Programmatic Scale API** *(Deferred)* | **DataForSEO API** (`$50 USD` min prepaid deposit, never expires; `$1` test credit) | **`~45 EUR`** *(FX-dependent)* | Batch-scoring `/fr/icpe/rubrique/<code-slug>/`, `/fr/icpe/departement/<dept-slug>/`, and `/fr/icpe/siret/<siret>/` templates. | **Only after `GO_GRADUATE`.** |

---

## 6. Critical Value & Expected Performance (`Working Estimate — Uncalibrated`)

### 6.1 Winnability Reality (`16`-Query FR `search_web` Grounding Check, `2026-12-16`)
*Caveat: measured via `search_web` grounding citations, not raw `google.fr` 10-blue-links.* Distribution: **`High=2`** (`levée mise en demeure icpe`, `mise en demeure icpe seine maritime`), **`Medium=4`** (`icpe siret`, `mise en demeure icpe`, `non respect mise en demeure icpe`, `sanction administrative icpe`), **`Low=5`**, **`Near-Zero=5`** (`base nationale icpe`, `api georisques`, `icpe données sig`, `veille icpe`, `veille réglementaire icpe`). `vigilsite.com` already surfaced in `4/16` grounding responses (`[1]`, `[2]`, `[3]`, `[5]`), confirming a thin-content gap — **not** top-3 organic rank.

| Cluster | Institutional Lock-In | Buyer WTP Fit | 6-Mo `DR 0` Winnability | AI-Citation (GEO) Wedge |
|---|---:|---:|---:|---:|
| **A — Lookup / SIRET** | `High` (`57–75%` unique) | `Medium–High` | `Low` (`icpe siret`: `Medium`) | `Medium` |
| **B — API / Data / GIS** | `High` (`67–100%` unique) | `High` (SaaS OEM) | `Near-Zero` (`v2`: `Low`) | `Medium` |
| **C — Enforcement / SSP / Fire** | `Low–Medium` (`22–50%` unique) | `Medium` *(mixed)* | `Medium–High` (APMD) / `Low` (1510/tax) | `High` |
| **D — Monitoring** | `Low` (`25–31%` unique) | `Low` *(wrong wedge)* | `Near-Zero` | `Low` |

- **Industry ramp & zero-click drag:** Only `1.74%` of `1M` newly published pages reached Google's top 10 in `1` year (`72.9%` of top-10 pages are `> 3` yrs old; Ahrefs `2025-05`, mod `2026-08`). Google launched **AI Overviews in France on `2026-07-22`**; Ahrefs (`2026-02`) reports `-58%` pos-1 CTR with AIO, and Pew (`2025-07`) reports `8%` traditional link clicks vs `15%` without (`1%` inside the AI summary).

### 6.2 Inverse Break-Even Math (`Working Estimate — Uncalibrated`)
Reaching **`10,000 EUR MRR`** at `300–450 EUR/mo` ARPA requires **`23` customers** at `450 EUR/mo` (`ceil(10000/450)=23`; `10,350 EUR`) or **`34` customers** at `300 EUR/mo` (`ceil(10000/300)=34`; `10,200 EUR`). Below are the **minimum qualified monthly B2B visits** required to yield paid customers under stated, uncalibrated assumptions:

| Assumed Visit-to-Demo | Assumed Demo-to-Paid | Net Visit-to-Paid | Visits / **1** Cust/mo | Visits / **3** Cust/mo |
|---:|---:|---:|---:|---:|
| `0.5%` | `10%` | `0.050%` | `2,000` | `6,000` |
| `1.0%` | `15%` | `0.150%` | `667` | `2,000` |
| `1.0%` | `20%` | `0.200%` | `500` | `1,500` |
| `1.5%` | `20%` | `0.300%` | `334` | `1,000` |
| `2.0%` | `25%` | `0.500%` | `200` | `600` |

At `1–3` customers/mo (post `3–9+` mo ramp, `0%` churn), `10k EUR MRR` takes `8–34` months. By contrast, hitting the Day-14 `50`-prospect outbound gate (`15/50` interviews, `3/15` LOIs) yields **`3` customers (`900–1,350 EUR/mo`)** inside `7–14` days — equal to `600–6,000` qualified monthly visits above.

---

## 7. Action Plan & Disposition Table (`HEAD` `8457783`)

### 7.1 Already Live in Wave 1 (`2026-12-16`)
- **`47` HTML files (`43` generated `/fr/` pages):** **`36` indexed canonical URLs** in `sitemap.xml` (`/` with `<title>` `VIGILSITE · Veille ICPE et mises en demeure par SIRET`, `/sources`, `/confidentialite`, plus `33` `/fr/` pages) + **`10` navigable `noindex, follow` `/fr/` hubs** (`9` departments with `6–7` sites + `/fr/icpe/motif/regularisation-suspension/`) + `404.html` (`noindex, follow`). Retired `/fr/guides/api-georisques-pdf-scannes-ocr/` redirects `301` to `/fr/solutions/saas-ehs-esg/` via `sandbox/_redirects`.
- **Observatory (`32` hubs = `22` indexed / `10` `noindex, follow`):** `/fr/icpe/` master (`1`) + motifs (`3/4` indexed) + rubriques (`10/10` indexed) + departments (`8/17` indexed with `N >= 8`, incl. `/fr/icpe/departement/76-seine-maritime/`).
- **Editorial, developer & data assets:** `/fr/etudes/barometre-apmd-icpe-2026/` (*Étude exploratoire*), `5` vertical pages (`/fr/solutions/<slug>/`), `3` pillar guides (`/fr/guides/<slug>/`), `/fr/api/`, `/fr/mcp/`, `robots.txt`, `sitemap.xml`, `llms.txt`, `/schemas/*.json` (`pilot-preview`), `sample_250.json` (**`250` establishments / `246` unique SIRETs**; `248` populated 14-digit SIRETs, format-checked, not Luhn-verified; `2` shared pairs; `2` missing; `6` SIRENE `1000` sole-proprietor names redacted), and `5` `data.gouv.fr`-ready tidy CSVs hosted at `vigilsite.com/data/datagouv/*.csv` *(note: `growth/datagouv/REUTILISATION_SUBMISSION.md` is an **unpublished draft** — not yet live on `data.gouv.fr`)*. *(Prefix paths `/fr/solutions/`, `/fr/guides/`, `/fr/icpe/rubrique/`, `/fr/icpe/departement/`, `/fr/icpe/siret/` have no `index.html` and return `404` directly.)*
- **FAQ & JSON-LD:** `43/48` HTML pages (`34` indexed `/fr/` = `100` Q&As + `9` `noindex` departments = `18` Q&As; **`118` Q&As total**) already render visible `<details class="faq-item">` paired 1:1 with `FAQPage` JSON-LD (`0` hidden/mismatched).
- **Search Console / IndexNow (verified live `2026-12-15/16`):** GSC Domain Property `vigilsite.com` verified (`TEST LIVE URL` green on `/fr/api/`); Bing Webmaster Tools verified via Cloudflare `DNS only` `CNAME` (`9ead5e7b474bea4a5278ed89dd006205 -> verify.bing.com`); IndexNow key `39a3e3a631f5877505449bb18de08086.txt` committed (`85e09c4`) and live (`HTTP 200`), post-`8457783` `47`-URL batch (`37` canonical + `10` `noindex, follow`) accepted (`HTTP 200`). Only an optional GSC `sitemap.xml` resubmission (`47 -> 37`) remains (see [SEO_OPERATIONS_RUNBOOK.md](../growth/SEO_OPERATIONS_RUNBOOK.md)).

### 7.2 Audited Disposition Table (One Canonical URL per Surviving Term)

| Item | Verdict | Single Canonical URL | Rationale / Action |
|---|---|---|---|
| `levée mise en demeure icpe` | `ALREADY_DONE` | `/fr/guides/mise-en-demeure-icpe-l171-8/` | Covered in title/meta/H1/H2/FAQ (`15` hits); cited `[1]` in grounding. |
| `non respect mise en demeure icpe` | `EXECUTE_NOW_TINY` | `/fr/guides/mise-en-demeure-icpe-l171-8/` | Optional `~10 min` phrasing reinforcement (`1×` in table cell today); never equate `OVERDUE` with proven `non-respect`. |
| `georisque api v2` | `DEFER_POST_GO` | `/fr/solutions/saas-ehs-esg/` | Retired redundant `/fr/guides/api-georisques-pdf-scannes-ocr/` (`301` -> `/fr/solutions/saas-ehs-esg/`); do not claim `v1` vs `v2` parity until `v2` (`Accept: text/html`) is tested with an authenticated token. |
| `base nationale icpe` | `DEFER_POST_GO` | `/fr/icpe/` | `Near-Zero` winnability (`6/7` `*.gouv.fr` slots). Reference official upstream Géorisques registry only — never call the `250`-site sample a national DB. |
| `icpe données sig` | `REJECT_OUT_OF_SCOPE` | *(None)* | `0` native GIS exports in Wave 1; sandbox CSV omits lat/lon. Revisit only if Wave 2 ships PostGIS/GeoJSON/lat-lon CSV. |
| `icpe pfas` | `ALREADY_DONE` | `/fr/icpe/motif/eau-air-pfas/` | Dedicated indexed hub (`14` hits, title/meta/H1/H2/FAQ). Do not split onto SSP/DD pages. |
| `arrêté icpe pfas` | `ALREADY_DONE` | `/fr/icpe/motif/eau-air-pfas/` | `AM du 20 juin 2023` cited `4×`. Head intent is national text on Légifrance/AIDA INERIS. |
| `redevance pfas icpe` | `REJECT_OUT_OF_SCOPE` | *(None)* | Water-agency tax (`L.213-10-2-1`), not APMD enforcement; `0` hits across site/sample. |
| `cessation d'activité icpe attes` | `REJECT_OUT_OF_SCOPE` | *(None)* | Certified SSP closure workflow (`NF X31-620`, `R.512-39-1`), not APMD enforcement; `0` strict `\bATTES\b` on site. |
| `rapport de base icpe` | `ALREADY_DONE` | `/fr/guides/audit-icpe-due-diligence-ssp-ma/` | Covered in H2 #4 + FAQ #2 + `R.515-59` (`3/250` sites). |
| `llms.txt` `Common Questions (FR)` + `PFAS` / `v1/v2` / `non-respect` links | `EXECUTE_NOW_TINY` | `/llms.txt` | Optional `~15 min` Markdown-only update (keep 1:1 visible `FAQPage` JSON-LD parity on HTML; never add hidden JSON-LD). |
| GSC / Bing / IndexNow setup | `ALREADY_DONE` | `https://vigilsite.com/sitemap.xml` | Verified live; only optional 1-min GSC sitemap resubmission (`47 -> 37`) remains. |
| Scenario B (`86 EUR HT`) & C (`~45 EUR`) | `DEFER_POST_GO` | *(Research only)* | Frozen under Option `2A` (`0 EUR`) until `GO_GRADUATE`. |
| Phase 2 `/fr/icpe/siret/<siret>/` | `DEFER_POST_GO` | `/fr/icpe/siret/<siret>/` | Strictly gated below. |
| Phase 2 `/fr/icpe/departement/<dept-slug>/` | `DEFER_POST_GO` | `/fr/icpe/departement/<dept-slug>/` | Strictly gated below. |
| Phase 2 `/fr/icpe/rubrique/<code-slug>/` | `DEFER_POST_GO` | `/fr/icpe/rubrique/<code-slug>/` | Strictly gated below. |

### 7.3 Phase 2 — Post-`GO_GRADUATE` Programmatic SEO Blueprint (Do NOT Build Before Day-14)
Unlock **only** after passing all `4` Day-14 `GO_GRADUATE` gates (`>= 15` interviews from `50+` contacts, `>= 60%` recurring `< 12m` pain, `>= 3` signed priced LOIs/pilots at `>= 300 EUR/mo` or `>= 1,500 EUR/yr`, `< 6` weeks solo MVP) **and** testing `API Géorisques v2` `Accept: text/html` APMD share with an authenticated token:
1. `/fr/icpe/siret/<siret>/` — `~41,000` Autorisation/Enregistrement establishments (MTE 2025: `18,370 + 22,530 = 40,900`). **Mandatory Stage 4 guardrails ([SEO_OPERATIONS_RUNBOOK.md](../growth/SEO_OPERATIONS_RUNBOOK.md) Section 6.2):** verified OCR extraction + daily Géorisques sync (`<= 24h` lifting-order reflection to mitigate staleness/reputational liability), SIRENE `nature_juridique` `1000` sole-proprietor GDPR exclusion, Google Scaled Content Abuse controls, and **Cloudflare hosting constraint** (`Workers Static Assets` Free caps at **`20,000`** files/version — fails by `2.05×`; Paid `$5/mo` caps at **`100,000`** files/version with Wrangler `>= 4.34.0`, fitting `41k` only if `< 3` static files per SIRET; use dynamic SSR + edge caching for multi-asset or larger scale).
2. `/fr/icpe/departement/<dept-slug>/` — Up to **`96` metropolitan departments** (`101` nationwide only if the `5` DROMs are explicitly ingested), gated by minimum site density to prevent thin `noindex` pages.
3. `/fr/icpe/rubrique/<code-slug>/` — Expand beyond the `10` indexed Wave 1 rubriques (e.g., `2712`) with enforcement/APMD statistics rather than duplicating `aida.ineris.fr` threshold sheets.
