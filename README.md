# VigilSite (`vigilsite.com` · `app.vigilsite.com`)

Continuous B2B regulatory monitoring and structured extraction of French ICPE prefectural orders (*arrêtés de mise en demeure* — APMD, inspection reports, lifting orders, sanctions) indexed by **SIRET**, sourced strictly from official public **MTE / DREAL / API Géorisques** open data (Licence Ouverte Etalab v2.0).

Originated from `kcaddt/daas-labs` (`D1 · 01-vigilsite-icpe`).

---

## Architecture Overview

VigilSite operates as two decoupled, low-cost surfaces (`< 10 EUR/mo` Canary operating budget):

| Surface | Domain | Stack & Hosting | Purpose |
|---|---|---|---|
| **Static SEO/GEO Storefront** | `vigilsite.com` | Static HTML/CSS/JS on **Cloudflare Workers Static Assets** (`sample/sandbox/`, `wrangler.jsonc`) | Public landing page, 250-order interactive observatory map, 53 SEO/GEO vertical & guide pages. |
| **Authenticated Monitoring Portal & Founder Console** | `app.vigilsite.com` | **Python 3.12 / FastAPI + Jinja2** (`src/vigilsite/`) on **Cloud Run** (`europe-west1`) + **Firestore Native (`eur3`)** + read-only **SQLite FTS5** & private PDF mirror (`gs://vigilsite-lakehouse`) + **Resend** (`auth.vigilsite.com`) | Passwordless corporate Magic Link login, isolated multi-tenant SIRET watchlists, DREAL dossiers with authenticated mirrored PDFs & dated Gemini Helium syntheses, deadline calendar, weekly alerts, 2-step batch CSV import, CSV exports, and founder `/admin` console. |
| **Daily Sync, PDF Mirror & OCR Job** | Internal batch (`vigilsite-sync-job`) | **Cloud Run Job** (`Dockerfile.job` with `poppler-utils`) + **Cloud Scheduler** (`05:30` daily incremental `dateMaj`, Sunday `03:00` weekly reconcile) + **Vertex AI IAM/ADC `gemini-helium`** (`locations/global`) | Incremental API Géorisques v1 sync, Scope S1 private GCS PDF archiving (`pdfs/{kind}/{year}/{sha256}.pdf`), `gemini-helium` (`LOW`) OCR, event-fingerprinted Option-A AI synthesis (`MINIMAL`), and atomic `catalog.sqlite.gz` publishing with 15-min portal hot-reload. |

### Key Security & Product Guardrails
- **Passwordless Corporate Auth:** 256-bit CSPRNG Magic Links stored strictly as SHA-256 hashes (`15 min` TTL), read-only `GET /auth/verify` + atomic transactional `POST /auth/verify` (immune to Microsoft Safe Links / Mimecast prefetch), `__Host-session` cookie, strict corporate-only email policy blocking disposable and freemail domains, `2 free workspaces / corporate domain` cap, and optional `ALLOWED_LOGIN_DOMAINS` pre-launch gate.
- **Strict Multi-Tenant Isolation:** Every authenticated query and mutation scopes strictly on server-side `session.workspace_id`. Immediate session revocation on workspace suspension, member removal, or RGPD self-service deletion (`SUPPRIMER`). Zero customer SIRETs exposed in `/admin`.
- **Read-Only Pre-Indexed Catalog:** Zero user-triggered OCR or live scraping. Searches run against `/tmp/catalog.sqlite` (`?mode=ro`, `PRAGMA query_only = ON`) with 100% parameterized queries and sanitized FTS5 tokens.
- **Defense-in-Depth Web Controls:** Strict CSP (`default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'`), `X-Robots-Tag: noindex, nofollow`, streaming ASGI request body size caps (`544 KiB` CSV / `64 KiB` standard), session-bound HMAC CSRF + same-origin checks, CSV formula-injection neutralization, and namespace-partitioned rate limiting.

---

## Local Quickstart

Requires **Python 3.12+** and [`uv`](https://docs.astral.sh/uv/).

```bash
# 1. Install runtime and dev dependencies
uv sync

# 2. Run the full CI quality & security gate locally
uv run ruff format --check .
uv run ruff check .            # includes Bandit security rules (S)
uv run mypy .                  # strict static typing
uv run pytest -v               # 594 tests (legacy + portal/IDOR/security + sync/PDF mirror)
uv run pip-audit --strict

# 3. Run the authenticated portal locally (127.0.0.1 only)
#    Auto-builds catalog.sqlite from sample/sandbox/data/sample_250.json in memory/dev mode.
DEV_INSECURE_COOKIE=true PYTHONPATH=src \
  uv run uvicorn vigilsite.web.app:create_app --factory --host 127.0.0.1 --port 8000

# 4. Preview the static storefront locally (127.0.0.1 only)
uv run python -m http.server 8080 --bind 127.0.0.1 --directory sample/sandbox
```

### Build the Pre-Indexed SQLite FTS5 Catalog

```bash
PYTHONPATH=src uv run python -m vigilsite.catalog.builder \
  --input sample/sandbox/data/sample_250.json \
  --output /tmp/vigilsite-catalog.sqlite \
  --gzip
```

---

## Repository Structure

```text
vigilsite/
├── CHANGELOG.md                     # Versioned release & milestone history
├── GEMINI.md                        # 90-120d Canary PLG rules, scope locks & guardrails
├── NICHE_BRIEF.md                   # Market thesis, unit economics & Go/No-Go gates
├── Dockerfile                       # Multi-stage non-root Cloud Run container (Python 3.12)
├── Dockerfile.job                   # Dedicated Cloud Run Job container (Python 3.12 + poppler-utils)
├── pyproject.toml                   # uv dependencies, Ruff (incl. Bandit S), mypy strict, pytest
├── wrangler.jsonc                   # Cloudflare Workers Static Assets config (./sample/sandbox)
├── .github/workflows/ci.yml         # Zero-secret GitHub Actions CI gate
├── deploy/
│   └── README_GCP.md                # GCP marble-fund (europe-west1) deployment runbook
├── docs/
│   └── CONTEXT_AND_ARCHITECTURE.md  # Verified API limits, OCR benchmarks & Option A architecture
├── design/
│   ├── portal_mockup.html           # Approved portal UX specification (v7)
│   ├── storefront_mockup.html       # Isolated active-portal storefront mockup (v5.8)
│   └── admin_mockup.html            # Simplified founder admin console mockup (v1)
├── src/vigilsite/
│   ├── config.py                    # Fail-closed pydantic-settings runtime configuration
│   ├── exceptions.py                # Typed domain & HTTP error hierarchy
│   ├── domain/                      # Immutable Pydantic models & Scenario R tier caps
│   ├── security/                    # CSPRNG tokens, CSRF, headers/CSP, email policy, rate limiter
│   ├── repositories/                # Protocol interfaces, Firestore Native, Memory, SQLite FTS5
│   ├── catalog/                     # Offline JSON -> SQLite FTS5 catalog builder CLI
│   ├── pipeline/                    # Daily Géorisques sync, GCS PDF mirror & Gemini Helium OCR
│   ├── services/                    # Auth, Resend email, portfolio, CSV import, digest, admin
│   ├── web/                         # FastAPI app factory, routes, dependencies & 14 Jinja2 templates
│   └── static/                      # Semantic portal.css & strict DOM-only portal.js
├── sample/
│   ├── sandbox/                     # Live vigilsite.com static storefront & 53 SEO pages
│   ├── seo_content/                 # Structured vertical & guide inputs for build_seo_pages.py
│   ├── build_seo_pages.py           # Deterministic Wave 1 / 1.5 static SEO generator
│   ├── probe_and_fetch.py           # API Géorisques v1 probing & PDF downloader
│   ├── extract_sample.py            # Gemini OCR structured extraction pipeline
│   ├── enrich_history.py            # Longitudinal Level 1 + Level 2 history enrichment
│   ├── census_2026.py               # 2026 APMD national census CLI
│   └── schema.json                  # Draft 2020-12 Industrial Regulatory Act JSON Schema
├── discovery/                       # Anonymized interview log, outreach playbook & SEO probe
├── growth/                          # SEO/GEO runbook, data.gouv.fr, PR & MCP blueprints
└── tests/
    ├── test_*.py                    # Legacy storefront, SEO, OCR, schema & census suites (233 tests)
    └── app/                         # Portal TDD, IDOR/cross-tenant, auth, CSRF & CSP suites (280 tests)
```

---

## Deployment

- **Storefront (`vigilsite.com`):** Deployed automatically via **Cloudflare Workers Git Integration** connected to `kcaddt/vigilsite` (`wrangler.jsonc`, `sample/sandbox/**`).
- **Portal (`app.vigilsite.com`):** Deployed to **Google Cloud Run** (`vigilsite-app`, project `marble-fund`, region `europe-west1`) following [`deploy/README_GCP.md`](deploy/README_GCP.md).
  - During pre-launch validation, login is gated to `@vigilsite.com` via `ALLOWED_LOGIN_DOMAINS=vigilsite.com`.
  - Opening the portal publicly requires only clearing the env var (`ALLOWED_LOGIN_DOMAINS=""`) without rebuilding the container.

---

## Data Licensing & Disclaimer

Regulatory act metadata and PDF documents originate from **Ministère de la Transition Écologique (MTE) / DREAL / Géorisques** under the French **Licence Ouverte Etalab v2.0**. Extracted structured fields and AI summaries are informational only — **only the official prefectural PDF published on `georisques.gouv.fr` is legally binding**.
