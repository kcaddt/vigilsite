# VigilSite V0 Static Sandbox (`01-vigilsite-icpe`)

Zero-backend static discovery portal displaying **50 verified 2025–2026 French ICPE enforcement acts (APMD / sanctions)** across four buyer-consumption views:

1. **Carte (default view)** — interactive Web Mercator slippy map over IGN Géoplateforme (`PLANIGNV2` WMTS, zero API key, Licence Ouverte Etalab v2.0) tiles with pan/zoom/reset controls, offline France polygon underlay, live filter syncing, and click-to-inspect risk summary.
2. **Recherche par SIRET** — structured risk dossier with French UI labels, non-conformities, compliance deadlines, article citations, PDF page numbers, official Géorisques links, and collapsible verbatim/metadata drawer.
3. **Suivi multi-SIRET (CSV)** — filterable multi-SIRET portfolio table with client-side UTF-8 BOM CSV export (formula-injection hardened).
4. **Monitoring & Alerting (API)** — live `icpe.apmd.detected` webhook alert payload (default), normalized REST JSON (`schema.json`), and MCP tool contract.

Lead capture (`Tester sur votre cas d'usage`) submits directly via **Web3Forms** (`https://api.web3forms.com/submit`, allow-listed in CSP `connect-src`) to `lucien@vigilsite.com`.

## Local Preview (Loopback Only)

```bash
uv run python -m http.server 8000 --bind 127.0.0.1 --directory niches/01-vigilsite-icpe/sample/sandbox
```

Open `http://127.0.0.1:8000/` in a browser. Never bind to `0.0.0.0`.

## Deployment (Cloudflare Workers Static Assets)

Root [`wrangler.jsonc`](../../../../wrangler.jsonc) serves this directory directly via Cloudflare Workers Static Assets (`.assetsignore` excludes `DESIGN_SYSTEM.md` and `README.md` from public edge upload):

- **Project name:** `vigilsite`
- **Build command:** *(empty)*
- **Deploy command:** `npx wrangler deploy`
- **Path:** `/`
- **Mandatory pre-publish check:** Spot-check all 50 records against their linked official PDFs using gitignored `data/01-vigilsite-icpe/review_checklist.md` before sharing the public URL.
