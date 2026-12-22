# VigilSite (`vigilsite.com`)

Continuous B2B monitoring and structured extraction of French ICPE prefectural orders (*arrêtés de mise en demeure*, inspections, lifting orders, sanctions) indexed by SIRET, sourced from official public MTE / DREAL / Géorisques open data (Licence Ouverte Etalab v2.0).

Originated from `kcaddt/daas-labs` (`D1 · 01-vigilsite-icpe`).

## Quickstart

```bash
# 1. Sync dev environment (Python 3.12+ via uv)
uv sync

# 2. Run static analysis and full security/SEO/data test suite
uv run ruff check .
uv run mypy .
uv run pytest -v

# 3. Preview static storefront locally (127.0.0.1 only)
uv run python -m http.server 8000 --bind 127.0.0.1 --directory sample/sandbox
```

## Repository Structure

```text
vigilsite/
├── GEMINI.md                  # 90-120d Canary PLG rules, scope locks & memory isolation
├── NICHE_BRIEF.md             # Market thesis, unit economics & Go/No-Go gates
├── wrangler.jsonc             # Cloudflare Workers Static Assets config (./sample/sandbox)
├── pyproject.toml             # Isolated uv / ruff / mypy / pytest configuration
├── design/
│   └── portal_mockup.html     # Approved lightweight portal UX mockup (not deployed)
├── sample/
│   ├── sandbox/               # Deployed vigilsite.com static storefront & 53 SEO pages
│   ├── seo_content/           # Structured vertical & guide inputs for build_seo_pages.py
│   ├── build_seo_pages.py     # Deterministic Wave 1 / 1.5 static SEO generator
│   ├── probe_and_fetch.py     # API Géorisques v1 probing & PDF downloader
│   ├── extract_sample.py      # Gemini OCR structured extraction pipeline
│   ├── enrich_history.py      # Longitudinal Level 1 + Level 2 history enrichment
│   ├── census_2026.py         # 2026 APMD national census CLI
│   └── schema.json            # Draft 2020-12 Industrial Regulatory Act JSON Schema
├── discovery/                 # Anonymized interview log, outreach playbook & SEO probe
├── growth/                    # SEO/GEO runbook, data.gouv.fr, PR & MCP blueprints
├── tests/                     # 233 automated tests (security, CSP, SEO, OCR, schema)
└── data/                      # Gitignored local raw PDFs & working outputs
```

## Deployment (`vigilsite.com`)

Deployed automatically via **Cloudflare Workers Git Integration** connected to `kcaddt/vigilsite` (Root directory `/`, Deploy command `npx wrangler deploy`, reading root [`wrangler.jsonc`](wrangler.jsonc)).
