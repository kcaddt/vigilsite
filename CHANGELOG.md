# Changelog

All notable changes to **VigilSite** (`vigilsite.com` and `app.vigilsite.com`) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Added — Automated Event-Driven Outbound Engine (Options 1A + 2A + 3A)
- **Production Outbound Engine & Zero-EUR Enrichment (`src/vigilsite/outbound/`, `src/vigilsite/repositories/outbound_repo.py`)**:
  - Promoted the weekly founder outbound pipeline into `src/vigilsite/outbound/` (`models.py`, `signal_engine.py`, `enrichment.py`, `copy_generator.py`, `linter.py`, `service.py`, `cli.py`) packaged in `Dockerfile` with zero new Python dependencies and `0 EUR/mo` incremental infrastructure cost.
  - Added read-only `catalog.sqlite[.gz]` signal extraction reusing pre-extracted `gemini-helium` OCR metadata (`primary_category`, `deadline_date`, `suspension_risk`, `ncs_json`, `ai_summary`), strict `1`-slot-per-`site_id` multi-PDF deduplication (`extra_act_urls`), and the `operator_mismatch` legacy-SIRET guard (`CARTOL INDUSTRIE` / `HEULIEZ SAS` fix preserving `catalog_site_name` and preventing Angle A HQ misrouting); backported both guards to `discovery/founder_event_digest.py`.
  - Added rate-limited DINUM enrichment (`<= 4.5 req/s`, 30-day cached), passive Cloudflare DoH JSON MX gateway auditing (`MAILINBLACK`/`PROOFPOINT`/`MIMECAST` -> `LINKEDIN_FIRST`), deterministic zero-scraping LinkedIn People Search URLs, deterministic French copy synthesis (`Email T1`, `DM LinkedIn T1`, link-free `J+4` PLG follow-up, `J+10` breakup, safe RFC 3986 `mailto:` builder), the 9-rule `linter_v7` hard QA gate (zero T1 links, zero em/en-dashes, mandatory `ICPE` + `Géorisques` anchors, LinkedIn-only `"En parallèle de mon poste,"`, word budgets, zero private consultancy leakage, zero PII), and the pluggable `OutboundDraftSink` Protocol (`MailtoLinkSink` default for Option 2A; Phase B `GmailDraftSink`-ready).
  - Added `OutboundRepository` Protocol with `MemoryOutboundRepository` and transactional `FirestoreOutboundRepository` (`outbound_leads`, `outbound_accounts`, `outbound_state/weekly_cursor`, `outbound_dinum_cache/{siren}` inside Firestore `eur3` free tier).
- **Scheduled Dispatch, Curated Account Seeding & Fail-Closed Resend Guard (`digest_dispatcher.py`, `email_sender.py`, `outbound/cli.py`)**:
  - Extended `vigilsite-digest-job` (`python -m vigilsite.pipeline.digest_dispatcher`) with `--founder-outbound` and `--outbound-offline` flags reusing `/tmp` `catalog.sqlite` with atomic `founder:outbound:<YYYY-Www>` idempotency, closed-loop `SUPPRESSED_SIGNUP` suppression against active corporate `workspaces` and `SIGNUP_PRO` signals, and local CLI commands (`python -m vigilsite.outbound.cli run` and Option 3A `seed-accounts --csv` rejecting `@` for zero-PII Git hygiene).
  - Added Jinja2 auto-escaped `send_founder_outbound_briefing()` guarded by a fail-closed Resend founder-only allowlist (`OutboundPolicyError` before any HTTP call if `FOUNDER_ADMIN_EMAILS` is empty or recipient is non-founder).
- **Private Founder Outbound Cockpit (`/admin/outbound`, Option 1A)**:
  - Added `src/vigilsite/web/routes_outbound_admin.py`, `src/vigilsite/web/templates/admin/outbound.html`, `/admin` `Outbound` navigation link, and DOM-only `data-copy-target` clipboard buttons in `portal.js` (`require_founder_admin`, `require_csrf`, `X-Robots-Tag: noindex, nofollow`, `Cache-Control: no-store`, strict CSP, zero client SIRET exposure) featuring `File d'envoi`, `Relances dues` (`SENT_T1` -> `+4d`, `SENT_R1` -> `+6d`), `Tous`, and `Comptes cibles` tabs, `operator_mismatch`/MX/`[INTERNE — NE PAS PUBLIER]` alerts, RGPD lead hard-delete, and CLI-parity account upserts.
  - Documented Monday `07:50 Europe/Paris` Cloud Scheduler options, local CLI commands, architecture invariants, and the 10-minute founder runbook in `deploy/README_GCP.md` and `docs/CONTEXT_AND_ARCHITECTURE.md`.

### Added — Dedicated `/diagnostic` Page & Persisted Aggregate History
- **Dedicated `GET /diagnostic` Page & Removal of `#free-csv-diagnostic-modal`**: Replaced the popup diagnostic modal with a dedicated Proposition-A portal page (`src/vigilsite/web/templates/diagnostic.html`, linked permanently as `Diagnostic parc` under *Suivi et alertes* for both Free and paid tiers), featuring a collapsible upload/paste card (`5 000` SIRET / `2 MiB`), optional batch label, strict-CSP `<svg>` coverage bar, exposure percentages, stale-snapshot indicator, and clickable history table with CSRF-protected single-run deletion (`POST /diagnostic/{run_id}/supprimer`).
- **Zero-SIRET Persisted Diagnostic History (`diagnostic_runs`)**: Added `DiagnosticRunRecord` (enforcing `k >= 10` fail-closed invariant) and workspace-scoped CRUD (`create_diagnostic_run`, `list_diagnostic_runs`, `get_diagnostic_run`, `delete_diagnostic_run`) across `MemoryTenantRepository` and `FirestoreTenantRepository` (no retention TTL, strict IDOR ownership checks, full cascade purge on RGPD `delete_free_workspace_atomic`).
- **Direct Deep-Link Routing**: Updated `?next=diagnostic` (on `/connexion` and `/auth/verify`) to redirect directly to `/diagnostic` and kept `/?open=diagnostic` as a `303` redirect to `/diagnostic`.

### Changed — Diagnostic Page Layout B, Homepage S1+H3 & 5 000-SIRET Diagnostic Cap
- **Redesigned `/fr/diagnostic-icpe/` (Layout B Forest Green & CSP-Strict Animation)**: Replaced the split hero and static screenshot with a compact Forest Green (`#143D2B`) centered hero, a direct-visitor context box above the preview, a strict-CSP 3-step interactive animation (`sample/sandbox/assets/diagnostic.js`, pure CSS `data-step`/`data-scan`, zero `innerHTML`/inline styles, `prefers-reduced-motion`), a single-line progression header (`Du bilan agrégé au suivi nominatif`), an anonymized nominative preview, and 3-item JSON-LD `FAQPage` parity.
- **Homepage `S1` National Activity Metrics & `H3` Diagnostic Integration**: Reframed the national blind-spot section around verified 2025–2026 DREAL inspection & order activity across `56,886` metropolitan A+E sites (`40 %` / `90 %` / `64 %` / `4 500 €/j`), integrated the horizontal `H3` diagnostic card below the 4 KPIs, and added the `Diagnostic` topbar/drawer link across `vigilsite.com`, `/fr/tarifs/`, `sample/build_seo_pages.py`, and all 124 `/fr/` pages.
- **5 000-SIRET / 2 MiB Read-Only CSV Diagnostic Cap**: Raised `/api/csv/diagnostic` limits to `MAX_DIAGNOSTIC_CSV_ROWS = 5_000` and `MAX_DIAGNOSTIC_CSV_BYTES = 2 MiB` across `CsvImportService`, `MaxRequestBodySizeMiddleware`, `routes_csv.py`, `portal.js`, and portal modal/banner copy while preserving `500` rows / `512 KiB` on paid batch import (`/api/csv/preview`, `/api/csv/confirm`), `k >= 10` k-anonymity, and `5 / 24 h` rate limiting.

### Added — PLG Diagnostic Page, Deep-Link & Independent Access Workflow
- **Static PLG Page `/fr/diagnostic-icpe/`**: Added hand-authored landing page (`sample/sandbox/fr/diagnostic-icpe/index.html`, protected in `build_seo_pages.py`, indexed in `sitemap.xml` and `llms.txt`) introducing the free 500-SIRET aggregated CSV diagnostic with centered KPI specimen, 2 concise benchmarks, portal preview, and aligned FAQ/CTA.
- **Allowlisted Deep-Link (`?next=diagnostic`)**: Added closed-allowlist `next_action` propagation (`vigilsite.com/fr/diagnostic-icpe/` -> `app.vigilsite.com/connexion?next=diagnostic` -> `/?open=diagnostic`) with CWE-601 open-redirect prevention, already-signed-in direct bounce, continuity banner, and strict-CSP modal auto-open + URL cleanup.
- **Independent Access Popup & 1-Click Founder Approval**: Replaced the broken external independent link on `/connexion` with native modal `#indep-access-modal` (`POST /connexion/demande-independant` with CSRF, honeypot, disposable-domain & 14-digit SIRET guards, IP/email rate limits, and 10/24 h Resend founder-alert shield) plus `/admin/demandes` filter and atomic 1-click `Approuver et créer l'espace` provisioning a 5-SIRET Free workspace and nominative `User.freemail_approved=True` override.

### Added — v1 Pre-Launch Remediation (Option A Public Readiness)
- **Scheduled Email Digest & Resend Quota Shield (`P0-3`)**:
  - Added `src/vigilsite/pipeline/digest_dispatcher.py` (`vigilsite-digest-job`) dispatching weekly digests (`0 8 * * 1`, `Europe/Paris`) and paid-only trigger-filtered daily digests + 24 h founder `SIGNUP_PRO` / `QUOTA_80PCT` rollups (`30 7 * * 1-5`, `Europe/Paris`) with atomic Firestore `digest_deliveries` idempotency, bounded HTTP `429` retry, `0.6 s` pacing, and a hard `MAX_DAILY_DIGEST_EMAILS=60` ceiling preserving `>= 40` emails/day for interactive Magic Links.
- **Free Read-Only Aggregated CSV Diagnostic (`P1-9`)**:
  - Added `POST /api/csv/diagnostic` and modal UX for free workspaces (strictly in-memory, `<= 512 KiB`, `<= 500` rows, `5 diagnostics / 24 h`, zero OCR, zero persistence) protected against single-SIRET oracle attacks by a strict `k >= 10` matched ICPE site threshold (`risk_suppressed_below_min_batch=True` below 10).
- **Storefront v5.8 CSP-Strict Port, `/fr/tarifs/`, & LCEN Legal Pages (`P0-2`, `P0-4`, `P1-8`)**:
  - Ported `vigilsite.com` (`sample/sandbox/index.html`, `styles.css`, `app.js`) to strict CSP with zero external CDNs, live CARTO Positron observatory, 4-step portal tour, Web3Forms contact + deep-link attribution, and direct `Ouvrir un espace gratuit` portal onboarding CTAs across the storefront and 124 `/fr/` SEO pages.
  - Published standalone `/fr/tarifs/` (`assets/tarifs.js`), `/mentions-legales` (LCEN template with explicit founder publisher block), `/conditions` (CGU covering `vigilsite.com` and `app.vigilsite.com`), and updated `/confidentialite` (RGPD covering Firestore `eur3`, Cloud Run `europe-west1`, Resend, Web3Forms, and `SUPPRIMER` erasure).
- **Infrastructure, Health & Ops Hardening (`P0-8`, `P1-10`, `P2-2`)**:
  - Exposed `GET`/`HEAD /health` mirroring `/healthz` (avoiding GFE `/healthz` interception), enabled `HEAD` in `AllowedMethodsMiddleware`, added `favicon.svg` and `modele_siret_vigilsite.csv`, raised `vigilsite-app` memory to `2Gi`, enabled Firestore `(default)` `deleteProtection`, provisioned `vigilsite-digest-sa` / `vigilsite-digest-job` / 2 Cloud Scheduler triggers, and configured Cloud Monitoring uptime checks on `https://app.vigilsite.com/health`.

### Changed — v1 Pre-Launch Remediation
- **Scenario R Pricing & Commercial Alignment (`P1-1`, `P1-6`, `P1-7`)**:
  - Kept `Essentiel` at `75 EUR HT/mo` annual (`900 EUR HT/yr`, `90 EUR HT/mo` monthly, `180 EUR` annual savings) with `default_gate_j90_qualified=True`, defaulted upgrade recommendations to `Portefeuille`, added `pilot_60d` request support, replaced `Parquet / CSV` with `CSV / JSON`, aligned `/connecteurs` JSON preview with `GET /v1/sites/{siret}`, and synchronized Annual/Monthly pricing toggles across storefront and portal.
- **Canonical 2025–2026 National Statistics (`P0-5`, `P0-6`)**:
  - Unified all storefront, SEO hubs, `schemas/mcp-tools.json`, `verticals.json`, `sitemap.xml`, and `llms.txt` copy on verified national census metrics (`56,886` metro A+E sites, `92.86%` SIRET, `3,544` APMD, `9,416` non-conformities, `90.8%` scanned PDFs, `64.3%` deadlines `<= 3` months, `68.8%` overdue without published lifting, `5.3%` L.171-8 II suspension mention) and removed stale `24%` / DREAL inspection OCR claims.
- **Portal UX, Responsive Tables, & Admin Hygiene (`P1-3`..`P1-7`, `P1-11`..`P1-13`, `P2-1`..`P2-6`)**:
  - Collapsed secondary columns (`SIRET`, `L.171-8 II`, `Seveso`, `IED`) below `1280px` and on mobile, added French category/status search & CSV export labels, filtered already-watched SIREN candidates in CSV preview, pre-filled `/admin/espaces` member email textareas to prevent accidental removals, captured `?source=` signup attribution, excluded founder addresses from `SIGNUP_PRO`, and distinguished deterministic vs AI dossier summaries.

### Fixed & Security — v1 Pre-Launch Remediation
- **Unwatched Site Paywall & PDF Isolation (`P0-7`)**: Enforced `is_watched == True` on `GET /dossier/{site_id}` (redirects without leaking APMD data) and `GET /dossier/{site_id}/pdf/{doc_id}` (`403 ForbiddenError`), and masked enforcement fields (`status_masked=True`) for unwatched hits in `/api/catalog/search`.
- **SQLite `/tmp` Hot-Reload Leak & Non-Blocking Refresh (`P0-8`)**: Versioned initial GCS catalog downloads and removed the base-path unlink guard so replaced `~260 MiB` catalogs are immediately freed, moving periodic GCS refreshes to a lock-guarded background daemon thread.
- **Complete RGPD Free-Workspace Erasure (`P1-2`)**: Extended atomic `delete_free_workspace_atomic` to purge orphaned `users/{user_id}` records and anonymize workspace-linked `canary_requests` entries (`[supprimé RGPD]`).

---

### Added (Earlier Unreleased)
- **Private GCS PDF Mirror & Daily Géorisques Sync Pipeline (`vigilsite-sync-job`)**:
  - Added `src/vigilsite/pipeline/` (`georisques_client.py`, `pdf_mirror.py`, `ocr_extractor.py`, `daily_sync.py`) implementing incremental API Géorisques v1 `dateMaj` crawling (`J-3` overlap + weekly full `A+E` reconciliation), 11-category Scope S1/S2 PDF classification, idempotent SHA-256 archiving into private `gs://vigilsite-lakehouse/pdfs/{kind}/{year}/{sha256}.pdf`, Vertex AI IAM/ADC **`gemini-helium`** (`locations/global`, `thinkingLevel=LOW` for OCR, `thinkingLevel=MINIMAL` for Option-A event-fingerprinted site syntheses) with zero static API keys and strict `--max-cost-usd` / `--max-summary-calls` caps, and isolated `Dockerfile.job` (`poppler-utils`).
  - Added authenticated, workspace rate-limited (`30 PDF / 15 min`) mirror route `GET /dossier/{site_id}/pdf/{doc_id}` with strict SQLite lookup (zero user-controlled GCS paths), `%PDF-` + `15 MiB` checks, PDF-specific CSP (`default-src 'none'; object-src 'self'; frame-ancestors 'none'`), `nosniff`, `noindex`, and Option M1 primary links in `dossier.html` / `deadlines.html` alongside a discreet official Géorisques link.
  - Added event-driven `ai_summary_fingerprint` + `ai_summary_generated_at` tracking, `Mise à jour le DD/MM/YYYY` badge on the `Synthèse IA` block, GCS generation hot-reload (`15 min`) in `SqliteCatalogRepository`, and upstream outage resilience banner when Géorisques is unavailable.
- **Multi-Select SIRET Picker & Atomic Batch Add (`POST /api/watchlist/add-batch`)**: Replaced single-submit `+ Suivre` forms inside `#add-site-modal` and the `0 / 5` first-access onboarding search (`#portfolio-empty-onboarding`) with left-aligned checkboxes, a cross-query persistent selection tray with removable chips, live client-side + atomic server-side quota enforcement across all tiers, and idempotent `QUOTA_80PCT` signaling (while preserving SSR single-add fallback when JS is disabled).
- **Pre-Launch Domain Gate (`ALLOWED_LOGIN_DOMAINS`)**: Added optional comma-separated corporate login allowlist (`ALLOWED_LOGIN_DOMAINS=vigilsite.com` during pre-launch, cleared via zero-rebuild Cloud Run env update on public launch) enforced across Magic Link issuance, read-only inspection, atomic verification, and active session validation (`90c672b`).
- **Search Engine Non-Indexation (`X-Robots-Tag`)**: Added `X-Robots-Tag: noindex, nofollow` to all non-static portal HTTP responses in `SecurityHeadersMiddleware` so `app.vigilsite.com` never competes with `vigilsite.com` SEO (`90c672b`).
- **Documentation**: Updated `README.md` for full Option A portal coverage and added this `CHANGELOG.md`.

### Changed
- Default transactional sender updated to `VigilSite <noreply@auth.vigilsite.com>` aligned with the isolated Resend sending subdomain on Cloudflare (`90c672b`).
- Display clear corporate emails in the founder `/admin` console (sidebar, pending requests, workspace member lists, edit modal, and founder Canary alerts, with backward-compatible resolution for existing Firestore records) and in the authenticated user's bottom-left portal sidebar and quote confirmation banner, while keeping logs, audit trails, and unauthenticated `/connexion` views masked.

---

## [0.1.0] — 2026-12-27

### Added — Authenticated Portal v1 (`app.vigilsite.com` — Option A, `34a8ecb`)
- **Core Package & Domain (`src/vigilsite/`)**:
  - Fail-closed `pydantic-settings` configuration (`config.py`), typed domain exception hierarchy (`exceptions.py`), immutable domain models (`domain/models.py`), and **Scenario R** tier specifications (`free`, `essentiel`, `portfolio`, `enterprise`, `oem` in `domain/tiers.py`).
- **Passwordless Corporate Authentication & Security (`src/vigilsite/security/`, `services/auth_service.py`, `services/email_sender.py`)**:
  - 256-bit CSPRNG Magic Links stored strictly as SHA-256 digests (`15 min` TTL) with anti-Safe-Links read-only `GET /auth/verify` and atomic single-use `POST /auth/verify`.
  - Corporate-only email policy (`email_policy.py`) blocking 85 disposable and public freemail domains plus subdomains, with an independent-practitioner fallback link on `/connexion`.
  - Anti-abuse `2 free workspaces / corporate domain` cap, suspended-workspace lockouts, immediate session revocation on suspension/removal/RGPD deletion, and Resend delivery with auto-escaped Jinja2 HTML email templates.
  - Session-bound HMAC-SHA256 CSRF + pre-auth double-submit `__Host-csrf` + `Origin`/`Referer` verification, strict CSP (`script-src 'self'; style-src 'self'`), namespace-partitioned sliding-window rate limiter, and constant-time `X-VigilSite-Origin-Secret` validation for `CF-Connecting-IP`.
- **CQRS-Lite Data Layer (`src/vigilsite/repositories/`, `src/vigilsite/catalog/`)**:
  - Transactional **Firestore Native (`eur3`)** multi-tenant repository (`firestore_tenant.py`) and thread-safe in-memory test implementation (`memory_tenant.py`).
  - Read-only **SQLite FTS5** pre-indexed ICPE catalog (`sqlite_catalog.py`, `?mode=ro`, `PRAGMA query_only = ON`, 100% parameterized queries) with offline compiler CLI (`vigilsite.catalog.builder`) and atomic GCS loader (`gs://vigilsite-lakehouse`).
- **Business Services & FastAPI Web Surface (`src/vigilsite/services/`, `src/vigilsite/web/`, `src/vigilsite/static/`)**:
  - Portfolio dashboard (`/`), DREAL site dossier (`/dossier/{site_id}`) with pre-computed AI history summary and Georisques PDF links, deadlines view (`/echeances`), weekly/daily alert settings (`/alertes`), connectors request view (`/connecteurs`), Workspace members & Free RGPD self-deletion (`SUPPRIMER` on `/membres`), pricing & extension (`/offres`), and founder console (`/admin`, `/admin/demandes`, `/admin/espaces`) with strict zero-SIRET client isolation.
  - Rolling `30-day` swap cap (`2 swaps / 30d` + `<= 2 min` typo grace on Free tier), formula-injection-safe CSV exports (`/exports/sites.csv`, `/exports/echeances.csv`), and paid 2-step drag-and-drop batch CSV import (`/api/csv/preview`, `/api/csv/confirm`) with `READY` / `HQ_MATCH` (same SIREN) / `DUPLICATE` / `INVALID` / `UNKNOWN` classification.
  - Pure-ASGI streaming request body size cap middleware (`MaxRequestBodySizeMiddleware`), 14 auto-escaped Jinja2 templates, semantic `portal.css`, and strict DOM-only `portal.js` (zero inline scripts/styles, zero `innerHTML`).
- **Packaging, CI & Deployment**:
  - Multi-stage non-root `Dockerfile`, `.dockerignore`, zero-secret GitHub Actions CI (`.github/workflows/ci.yml`: `ruff format --check`, `ruff check` with Bandit `S`, `mypy --strict`, `pytest`, `pip-audit --strict`), and GCP `marble-fund` runbook (`deploy/README_GCP.md`).
  - 277 new automated tests under `tests/app/` covering cross-tenant IDOR, Magic Link replay/Safe-Links, CSRF, quotas/swaps, FTS5 injection, CSV DoS/formula injection, admin fail-closed guards, and CSP/DOM hygiene.

### Security — Pre-Deployment 4-Layer Audit (`34a8ecb`)
- Audited all 54 portal, template, static, container, CI, and deployment files; remediated 5 findings before deployment (`0` open):
  - `CS-AUTH-001` (`High`): Gated `CF-Connecting-IP` trust on constant-time `X-VigilSite-Origin-Secret` verification, added rightmost `X-Forwarded-For` fallback, and partitioned rate-limiter buckets by namespace prefix.
  - `CS-DOS-001` (`High`): Added pure-ASGI streaming byte-cap middleware (`544 KiB` / `64 KiB`) and pre-body anonymous CSRF cookie validation.
  - `CS-RATE-001` (`Medium`): Enforced shared rate limits on Canary endpoints and `/auth/verify`, plus server-side paid tier gates on `/membres/demande` and `/membres/cloture`.
  - `CS-XSS-001` (`Medium`): Migrated transactional HTML emails to `jinja2.Environment(autoescape=True)` and replaced raw HTML error fallbacks with `PlainTextResponse`.
  - `CS-VAL-001` (`Low`): Unified `AdminService` member email validation onto `vigilsite.security.email_policy`.

---

## [0.0.2] — 2026-12-22 to 2026-12-27

### Added — Standalone Repo Spin-Out & UX Specifications
- Bootstrapped standalone `kcaddt/vigilsite` repository from `kcaddt/daas-labs` and migrated Cloudflare Workers deployment (`bdeedd9`, `a93dae8`).
- Iterated approved interactive UX mockups through **Portal v7** (`design/portal_mockup.html`), **Storefront v5.8** (`design/storefront_mockup.html`), and **Founder Admin v1** (`design/admin_mockup.html`), locking Scenario R pricing, Workspace (`Espace`) member limits, corporate-only login policy, 2-step batch CSV upload, and RGPD self-deletion (`f8ddbaa`..`d01e960`).

---

## [0.0.1] — 2026-12-10 to 2026-12-18

### Added — Static Storefront, Data Pipeline & Wave 1/1.5 SEO (`vigilsite.com`)
- Launched `vigilsite.com` static Forest Green storefront and 250-APMD interactive observatory map on Cloudflare Workers Static Assets with strict CSP and cookieless Cloudflare Web Analytics.
- Shipped API Géorisques v1 probing, Gemini OCR structured extraction (`sample/extract_sample.py`), Level 1 + Level 2 longitudinal history enrichment (`sample/enrich_history.py`), and 2026 APMD national census CLI (`sample/census_2026.py`, `63c3ba4`, `92151a0`).
- Shipped Wave 1 & Wave 1.5 deterministic static SEO/GEO pages (`sample/build_seo_pages.py`, 53 `/fr/` pages, 46 canonical sitemap URLs), `data.gouv.fr` bidirectional `sameAs`/Dataset provenance, and 233 automated regression/security tests (`11350d6`..`438d40c`).
