# VigilSite V0 Static Sandbox (`01-vigilsite-icpe`)

Zero-backend static discovery portal displaying **250 monitored French ICPE SIRETs (`"250 SIRET suivis"`, 2025–2026)** sampled across all 13 Metropolitan France regions and 66 departments, combining full API Géorisques longitudinal history (DREAL inspection reports, formal notices / APMD, lifting orders, sanctions, and quantified ICPE rubriques) with Level 2 OCR summaries.

### Visual Per-SIRET Triptych Carousel (`#siret-overview`, Band 2.5)

Placed directly between the profession use-case strip (`#use-cases`) and the interactive sandbox (`#sandbox`), Band 2.5 (`"Tout le passif DREAL d'un site à un seul endroit"`) gives visitors an airy 3-card architectural visual preview that rotates synchronously every `4.5s` (pausing on hover/focus, disabled under `prefers-reduced-motion`, with a slim centered borderless 3-site selector underlined in Forest Green when active) across 3 verified records in `data/sample_250.json` (`"Union Investment (68)"` `LIFTED`, `"Arkema Lacq (64)"` `OPEN` + Seveso Seuil Haut + `"Priorité nationale"`, and `"Duhamel Logistique (27)"` `OVERDUE`):

- **Card 1 — `"Compteurs et statut du site"`:** Verified status badges, total DREAL inspections, and published ICPE acts.
- **Card 2 — `"Historique des contrôles et arrêtés"`:** Clean 3-step chronological progression of inspections, formal notices, and liftings.
- **Card 3 — `"Rubriques et capacités autorisées"`:** Quantified ICPE capacities, regimes, and total rubriques count.

### Four Interactive Sandbox Views (`#sandbox`)

1. **Carte (default view)** — interactive Web Mercator slippy map over CARTO Positron Retina (`light_all`) tiles with vivid categorical pin colors by enforcement type (Incendie `#FF2E4C`, Eau/Air `#0070FF`, Déchets `#00C853`, Régularisation `#FF9500`), clickable 4-category legend, full-France default framing (`z=5.45`), pan/zoom/reset controls, offline polygon underlay, and click-to-inspect side summary showing verified compliance status, compact history stats, APMD motifs, latest 2025–2026 Level 2 OCR highlight, and compact side-by-side **`"Fiche complète →"`** + **`"PDF officiel →"`** actions.
2. **Recherche par SIRET** — full longitudinal SIRET dossier with 4-tile statistics strip (DREAL inspections, published acts, publication-grounded compliance status, OCR count), extracted APMD non-conformities, reverse-chronological regulatory timeline with Level 2 OCR cards (inspections, liftings, sanctions) and verified Géorisques PDF links, quantified ICPE rubriques table, and collapsible verbatim/metadata drawer.
3. **Suivi multi-SIRET (CSV)** — filterable 8-column multi-SIRET portfolio table (including `Statut` and `Inspections`) with client-side UTF-8 BOM CSV export (formula-injection hardened).
4. **Monitoring et alerting (API)** — live `icpe.apmd.detected` webhook alert payload (default), REST JSON (`schema.json`), and MCP tool contract enriched with `site_stats`, `enforcement_status`, and `latest_ocr_event`.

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
- **Mandatory pre-publish check:** Spot-check records against their linked official PDFs using gitignored `data/01-vigilsite-icpe/review_checklist.md` before sharing the public URL.
