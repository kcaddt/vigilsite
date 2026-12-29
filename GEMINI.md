# VigilSite (`vigilsite.com`) — Engineering & Validation Rules

## 1. Mission & Validation Stage ("Canary PLG — 90–120 Days")

`vigilsite` is a standalone B2B regulatory monitoring Data-as-a-Service (DaaS) product indexing French ICPE (and future EU IED 2.0) prefectural orders (*APMD*, inspections, sanctions, lifting orders) by SIRET. Originated from `kcaddt/daas-labs` (`D1`).

- **Validation Window:** **90 days** default (extensible to **120 days max** only if organic search impressions or qualified corporate signups show clear upward momentum at Day 90).
- **Canary Lightweight Portal Scope (Permitted Pre-`GO_GRADUATE`):**
  - Static SEO/GEO storefront (`vigilsite.com` on Cloudflare Workers Static Assets) + lightweight authenticated monitoring portal (`app.vigilsite.com` — magic-link auth, serverless free-tier DB, read-only SIRET watchlist capped at `5 SIRET`, weekly email alerts, free CSV exports for sites & deadlines, gated `API / Webhooks` read-only JSON preview + extension request form with **zero free API keys**, founder Canary alerts on `SIGNUP_PRO` / `QUOTA_80PCT` / `UPGRADE_REQUEST` / `API_ACCESS_REQUEST`).
  - Operating infra budget strictly capped at **`< 10 EUR/mo`** (excluding founder time).
  - **Product Scope Lock:** Enrich per-SIRET views strictly from **API Géorisques ICPE** metadata and official PDF OCR (zero external third-party data sources added without approval).
- **Reference Context:** See [`docs/CONTEXT_AND_ARCHITECTURE.md`](docs/CONTEXT_AND_ARCHITECTURE.md) for verified API limits, OCR cost benchmarks, approved portal UX ([`design/portal_mockup.html`](design/portal_mockup.html)), and lightweight backend architecture options.
- **Strictly Prohibited Pre-`GO_GRADUATE`:**
  - Billing / Stripe checkout, free self-serve API keys / API rate-limiting middleware, multi-team RBAC, compliance remediation workflows, custom branded report builders, maps inside the authenticated portal, and **user-triggered live OCR or scraping** (serve strictly pre-indexed data).
- **Mandatory Checkpoints:**
  - **Day-45 Distribution Check:** Verify GSC indexation, impressions growth, and `>= 1–2` off-site distribution pushes (`data.gouv.fr`, outbound, press/legal channels) to prevent false-negative "ghost town" verdicts.
  - **Day-90 / Day-120 Go/Kill Gate:** `GO_GRADUATE` (enable billing & full MVP) iff **`>= 3` paid pilots or priced LOIs at `>= 900 EUR/yr`** (or `>= 90 EUR/mo`, aligned with Scenario R `Essentiel` 75/90 EUR entry tier); otherwise `NO_GO_KILL` (halt crons, archive repo, log post-mortem in `daas-labs/docs/memory/graveyard_and_traps.md`).

---

## 2. Tooling, Security, GCP & Memory Isolation

- **Language:** Strictly **English** for all code, docstrings, comments, docs, and commit messages. French user-facing UI/SEO/outreach copy is strictly confined to `sample/sandbox/`, `sample/seo_content/`, `discovery/`, and `growth/`.
- **Python Environment:** Strictly `uv` (`uv run`, `uv add`) and Python `3.12+` with `[[tool.uv.index]] url = "https://pypi.org/simple" default = true`. Never add external dependencies without explicit user confirmation.
- **Zero-PII & Security Hygiene:** Never commit raw downloads (`data/`, `*.pdf`, `*.sqlite*`), `.env`, API keys, or prospect contact lists. Strip any incidental personal names from extracted prefectural PDFs. Enforce strict tenant isolation (`user_id` ownership checks) on all confidential client SIRET watchlists.
- **GCP Resource Convention:** Provision all GCP resources strictly in project **`marble-fund`** (`europe-west1`) prefixed with **`vigilsite-*`**.
- **Strict Memory Isolation:** Restrict Jetski long-term memory reads/writes strictly to `<JETSKI_MEMORY_ROOT>/projects/daas-vigilsite*.md` and `<JETSKI_MEMORY_ROOT>/projects/daas-domains-and-niches.md`. Never read or modify global `preferences.md` or unrelated project memories (`wann-*`, `somas-*`, `opti-bag*`, etc.).
