# VigilSite — Empirical Context, Benchmarks & Lightweight Portal Architecture

Self-contained engineering and commercial reference distilled from `daas-labs` discovery research (`2026-12`) so fresh sessions inside `kcaddt/vigilsite` have full context without cross-repo dependencies.

---

## 1. Verified Upstream APIs, Legal Guardrails & Empirical Benchmarks

- **Legal Safe Harbor:** French CRPA (`art. L.321-1` et seq.) + **Licence Ouverte Etalab v2.0** explicitly authorize commercial reuse, transformation, and redistribution of MTE / DREAL / Géorisques public administrative data with source attribution and non-alteration of meaning. Never scrape private ToS-restricted databases (`C-762/19`).
- **Zero-PII Rule:** Strictly corporate/industrial installations (`SIRET`/`SIREN`/`AIOT`). Strip any incidental inspector or contact names/emails from raw PDFs before exposing them.
- **API Géorisques v1 (`https://georisques.gouv.fr/api/v1/installations_classees`):**
  - `100%` open (no API key, `5 req/s`); directly returns `siret`, `rubriques`, `inspections`, `documentsHorsInspection`, and `HTTP 200 application/pdf` links (`webappReport/ws/installations/...`).
  - `v2` returns `HTTP 401` (requires free registration).
  - **F5 BIG-IP Proxy Quirk:** Drops large chunked `v1` responses (`http.client.IncompleteRead` at `page_size=25`); strictly use `page_size=10`, `Connection: close`, and bounded retries.
- **DINUM Recherche d'entreprises (`https://recherche-entreprises.api.gouv.fr`):** Free, no key, `7 req/s/IP` (`30 req/s/ASN`). Passing an exact 9-digit SIREN or 14-digit SIRET ignores extra filter flags. Recursive `dirigeants` (`type_dirigeant == "personne morale"`, restricted to `Président`/`Gérant`/`Associé indéfiniment responsable`) + **GLEIF LEI API** (`CC0`) resolves corporate parents at `0 EUR` / `0 PII`.
- **Empirical OCR & Storage Measurements (`2026-12-10`, Vertex Express `gemini-3.5-flash`):**
  - `N=30` initial sample: `98.95%` SIRET fill rate, `83.33%` scanned image PDFs, mean `4.23` pages (`0.785 MB`), `0–11` days publication freshness (`act_date` vs `date_maj`).
  - `N=50` strict APMD scale-up: `98.36%` valid SIRET, **`94.0%` scanned image PDFs**, mean **`4.02` pages** (median `4.0`, `0.949 MB`).
  - With `thinkingConfig.thinkingBudget=256`, measured extraction cost was **`0.93 cents/PDF`** (`$0.2603` for `28` PDFs -> `~29 EUR/mo` On-Demand or `~14 EUR/mo` Batch at full France `40k` PDFs/yr; `< 3 EUR/mo` for incremental daily APMD deltas).
- **Pricing Comparable Anchors:** `Pappers` (`30–1,400 EUR/mo`, programmatic SEO -> B2B API), `Shovels.ai` (`~599 USD/mo`), `OpenCorporates` (`225–660 GBP/mo`), `Provigis` (`650–2,800 EUR/yr`), `Nota-Risques` (`~5.45 EUR` single ERP -> confirms mono-site retail is commoditized; target multi-site portfolios only).

---

## 2. Approved Lightweight Portal UX (`design/portal_mockup.html`)

The locked UX blueprint lives in [`design/portal_mockup.html`](../design/portal_mockup.html) (not deployed to `vigilsite.com`):

- **Visual Separation from Storefront:** Strict light mode faithful to `vigilsite.com` (`#FFFFFF` cards on `#F7F8FA` workspace canvas, `1px` `#E5E7EB` hairlines, zero drop shadows, zero `999px` pills), anchored by a **`236px` Forest Green (`#143D2B`) vertical sidebar** signaling an authenticated app shell (`app.vigilsite.com`) rather than a marketing page.
- **Core Features Prioritized (High Signal, Low Maintenance):**
  1. **Sidebar Quick Access + Free-Tier Quota Widget:** Live list of watched sites with status dots and deadline countdowns (`-34j`, `J-10`, `Levée`), Géorisques sync status, and visible **`5 SIRET`** free cap + non-billing *"Étendre le quota"* CTA.
  2. **Full-Width Scannable Portfolio Table (No Map):** Immediate operational triage by status (`Échéance dépassée` / `En cours` / `Levée`), motif, deadline countdown, `L.171-8` risk, CSV export, and locked batch CSV import trigger.
  3. **Dedicated Full-Page 2-Column DREAL Dossier View:** Clicking any site from Portfolio, Deadlines, or Sidebar opens a full-page view (`8/12` Prescriptions + Chronology, `4/12` Rubriques + Traceability) with context-aware **`← Retour au portefeuille` / `← Retour aux échéances`** button, breadcrumb, `Esc` shortcut, and `← Précédent / Suivant →` cycling.
  4. **Deadlines Calendar, Weekly Email Digest Preview & API/Webhooks Console:** Same backend serving both non-tech buyers (Monday digest + Excel export) and EHS/ESG SaaS buyers (`50 req/mo` free API key + locked Webhook/MCP extension trigger).
- **Explicit Exclusions Pre-`GO_GRADUATE`:** No map in the authenticated workspace, no Stripe/billing, no remediation task tracking/comments, no team RBAC, no custom PDF report builder, no user-triggered live OCR.

---

## 3. Lightweight Backend Architecture Options (Decision Pending)

> **Rejected Pattern — GCS as Transactional Database:** Do **NOT** use GCS JSON objects (or writable SQLite on GCS/Cloud Run) for user accounts, magic-link tokens, sessions, watchlists, or rate-limit counters. GCS has no multi-object transactions, no secondary search indexes, a ~1 write/sec per-object ceiling, and concurrent-write/corruption hazards on multi-instance Cloud Run. Reserve GCS strictly for immutable cold PDFs, daily batch archives, and read-only pre-built snapshots.

Two lean `< 3–10 EUR/mo` architectures remain open for selection before implementation:

| Option | Stack | Trade-Offs |
|---|---|---|
| **Option A — 100% Python & GCP (`marble-fund`)** | Static front on **Cloudflare** (`app.vigilsite.com`) + **Cloud Run** FastAPI (`europe-west1`, `min-instances=0`) + **Firestore Native** (`eur3`, permanent free tier: `1 GiB`, `50k` reads/d, `20k` writes/d, atomic transactions + native TTL) + **GCS** (`gs://vigilsite-lakehouse`, daily batch archive + compact read-only SQLite FTS5 downloaded to `/tmp` at boot) + **Cloud Run Jobs** (daily Géorisques/OCR sync + Monday Resend digest). | Reuses 100% of existing Python codebase (`uv`/`pytest`/`mypy`) and `marble-fund` patterns. Cold start `~1s`; spans 2 clouds (CF + GCP). |
| **Option B — Edge-Native Cloudflare + Python Batch** | Front + API + Auth + Watchlists + FTS5 Catalog in one **Cloudflare Worker** (`app.vigilsite.com`) backed by **Cloudflare D1** (serverless SQLite free tier: `5 GB`, `5M` reads/d, `100k` writes/d, zero pause, zero cold start, zero CORS) + a single **Cloud Run Job** (`marble-fund`) for daily Géorisques/Gemini OCR sync pushing new acts into D1 and archiving raw files on GCS. | Simplest HTTP runtime & true relational SQL at `$0` idle cost. Introduces TypeScript alongside Python in the repository. |

### Non-Negotiable V1 Security Invariants (Both Options)
1. **Passwordless Magic-Link Auth:** `256-bit` CSPRNG token stored as SHA-256 hash (`15 min` TTL, atomic single-use consume) issuing `__Host-session` (`HttpOnly; Secure; SameSite=Lax`) cookie + CSRF protection on all state-changing `POST` endpoints.
2. **Strict Tenant Isolation:** Client SIRET watchlists (insured portfolios, M&A targets) are commercially confidential; enforce server-side `user_id == session.user_id` on every watchlist read/write.
3. **Zero User-Triggered OCR:** All UI searches and API calls read strictly from the pre-indexed catalog; no user or bot can trigger Vertex/Gemini OCR calls.
