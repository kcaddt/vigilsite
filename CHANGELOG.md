# Changelog

All notable changes to **VigilSite** (`vigilsite.com` and `app.vigilsite.com`) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Added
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
