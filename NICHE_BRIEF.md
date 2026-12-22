# Niche Brief — `D1` (`01-vigilsite-icpe` / `VigilSite`)

- **Priority:** `#1` (Weighted Score: **4.39 / 5**)
- **Status:** `CANARY_PLG_90D` *(standalone repo `kcaddt/vigilsite`, spun out from `daas-labs` `2026-12-22`; 90–120 day Canary PLG validation window)*
- **Target Brand:** `vigilsite.com` *(RDAP-free `.com` + `.fr` verified `2026-12-10`; alt: `kartorisk.com` for map-led SEO)*
- **Launch Scope:** **France first** (`/fr/icpe/...`), Europe-ready schema (`country_code`, `regime`, `permit_doc`) for Phase 2 expansion (`IED 2.0`, Germany `BImSchG`, Spain `AAI`, Italy `AIA`).

---

## 1. Exact Data Product & Structural Moat

- **Underlying Open Data (France):** `~490,000–492,000` ICPE installations (`18,370` Autorisation, `22,530` Enregistrement, `1,299` Seveso, `6,364` IED — MTE 2025 official report), **`25,920` inspection visits/year** (2025, `+6%` YoY), and **`3,821` formal notices (*arrêtés de mise en demeure*, APMD)/year** (2024 Senate report) + prefectural authorization/complementary orders (`APC`).
- **Upstream Access & Legality:** `100%` Open Data under **French CRPA (art. L.321-1) + Licence Ouverte Etalab v2.0** via `API Géorisques v1/v2` (`https://www.georisques.gouv.fr/doc-api`, `5 req/s` on v1; PDF downloads on v2) + departmental `RAA` + free `recherche-entreprises.api.gouv.fr` (`7 req/s/IP`). **Zero upstream license fee; zero personal GDPR data** (legal entities & physical industrial establishments only; strip any incidental inspector/contact PII from PDFs).
- **The Unmet Gap:** `API Géorisques` exposes establishment metadata and links to raw **unstructured/scanned PDFs**. It does NOT extract structured non-conformities (fire safety/sprinklers, retention basins, PFAS/water/air discharge limits `VLE`), compliance deadlines, administrative fines/daily penalties (*astreintes*), nor does it resolve corporate parent graphs (`AIOT/S3IC <-> SIRET <-> SIREN <-> Holding Group <-> Cadastral Parcel`) or fire real-time portfolio webhooks.
- **2026 Catalysts:** `IED 2.0` (`Directive (EU) 2024/1785`, transposition July 1, 2026, fines up to `3%` turnover), tripled French administrative fines (*Loi Industrie Verte*), PFAS enforcement, and `Mistral OCR 4.1 Batch` (`2 USD / 1,000 pages`, `5 USD` schema-matched JSON).

---

## 2. Target Buyers & Honest Risk / Blind Spot

- **Target Buyers (Strictly Multi-Site / Portfolio / Intermediary):**
  1. Commercial Property / Environmental Liability Insurers & Industrial Brokers (`AXA XL`, `Allianz Commercial`, `Generali`, `Marsh`, `WTW/Gras Savoye`, `Verlingue`, `Diot-Siaci`).
  2. Environmental Due Diligence & Contaminated Land Consultancies (`SSP` — `Antea`, `Tauw`, `Ginger Burgeap`, `Artelia`, `Apave`, mid-size LNE-certified firms).
  3. Logistics & Industrial REITs / Brownfield Funds (`Argan`, `Prologis FR`, `Virtuo`, `Barjane`, `Brownfields`).
  4. EHS / ESG / CSRD / Supply-Chain Risk SaaS Vendors (`Conformis`, `BlueKanGo`, `Ecomundo`, KYB/ESG scoring platforms).
  5. Environmental & Industrial M&A Law Firms (`10–60` lawyers).
- **Critical Blind Spot to Test First:** Single-site SMEs will **never** pay `300–500 EUR/mo` for an API. Viability depends strictly on **recurring portfolio monitoring frequency** among multi-site buyers (insurers, funds, SSP consultancies, EHS SaaS).

---

## 3. Target Economics & Storage Baseline (Working Estimates — Validate in Interviews)

- **Pricing Structure Hypothesis:** Tiered SaaS/API + monitored SIRET portfolio webhooks (Free Sandbox `50 req/mo` -> Pro `199 EUR/mo` [`100` SIRET] -> Portfolio `590 EUR/mo` [`1,500` SIRET + webhooks] -> Enterprise/OEM `1,500–2,500 EUR/mo`). Conservative blended ARPA target: **`~450 EUR/mo`** (anchored on `OpenCorporates` `225–660 GBP/mo`, `Shovels.ai` `~599 USD/mo`, `Pappers` `30–1,400 EUR/mo`; exact segment WTP to validate).
- **Direct Operating Cost Estimate (ex-founder salary):** `~250–400 EUR/mo` fixed (PostgreSQL/PostGIS + R2/S3 + RC Pro/accounting) + `< 100 EUR/mo` ongoing OCR (`~30k` docs/yr × assumed `8` pages/doc = `240k` pages/yr at `2–5 USD/1k` pages — *measure true mean page count in 48h sample*).
- **Storage Sizing:** MVP (`~40k` PDFs) `~4–6 GB` hot DB + `~20–80 GB` cold R2/S3; Full France (`~300k` PDFs) `~20–30 GB` hot DB + `~150–600 GB` cold R2/S3; Annual France growth `~2 GB/yr` hot + `~20–80 GB/yr` cold.
- **Organic GTM Wedge:** Programmatic SEO pages for `~41,000` Autorisation/Enregistrement sites (`/fr/icpe/<slug>`) + public Seveso/APMD maps + open-source MCP server + outbound micro-audits on prospects' real sectors.

---

## 4. Pre-Committed Validation Gates (90–120 Day Canary PLG)

| Gate | `GO_GRADUATE` | `PIVOT` | `NO_GO_KILL` |
|---|---|---|---|
| **Day-45 Distribution Check** | GSC indexed, impressions rising, `>= 1–2` off-site pushes (`data.gouv.fr`, outbound, press) | Indexed but flat traffic -> add targeted outreach before Day 90 | Zero distribution executed (must fix visibility before judging demand) |
| **Canary Usage & Pain Signal** | Recurring corporate signups (`SIGNUP_PRO`), quota approaches (`>= 80%`), or concrete `< 12m` incident proof | Punctual audit usage only | Manual Géorisques deemed sufficient |
| **Willingness to Pay (Day 90–120)** | **`>= 3`** paid pilots or priced LOIs at **`>= 300 EUR/mo`** (or `>= 1,500 EUR/yr`) | `1–2` commitments or adjacent wedge | `0` paid commitments / LOIs by Day 120 |
| **Delivery Fit (`< 6w` solo MVP)** | Lightweight monitoring portal + email digest + CSV + API/Webhook/MCP | Specific SaaS connector | Heavy compliance workflow / RBAC or legal liability demanded |

**Post-Verdict Rule:** If `GO_GRADUATE`, enable billing/Stripe and scale full MVP inside `kcaddt/vigilsite`. If `NO_GO_KILL` at Day 90–120, halt crons, archive the repository, and record post-mortem learnings in `daas-labs/docs/memory/graveyard_and_traps.md`.
