# VigilSite SEO, AI Visibility (GEO) & Wave 2 Operations Runbook

> **Scope:** Post-deploy search engine registration, IndexNow automation, cookieless attribution verification, monthly AI visibility audit protocol, and post-`GO_GRADUATE` Wave 2 scale roadmap for `https://vigilsite.com/` (`01-vigilsite-icpe`).
> **Canary PLG Guardrail (`90–120d`):** Wave 2 storefront runs `100%` on static Cloudflare Workers Static Assets (`0 EUR` infra cost, `128` HTML files: **`94` indexed canonical URLs** in `sitemap.xml` — `3` root + `91` `/fr/` — plus `33` navigable `noindex, follow` `/fr/` hubs [`32` departments `6–24` sites under SEO-1 + `regularisation-suspension`] and `404.html`; `124` generated `/fr/` pages total after Wave 2 commit `95a4a5f`). A lightweight zero-billing Canary portal (`app.vigilsite.com`, `< 10 EUR/mo`, pre-indexed national `58k` catalog) is live per [`GEMINI.md`](../GEMINI.md); keep Stripe billing, heavy workflows, and paid ads disabled until Day-90/120 `GO_GRADUATE` (`>= 3` paid pilots or priced LOIs at `>= 300 EUR/mo`).
> **Explicit Exclusions:** No LinkedIn posting calendar and no recurring newsletter cadence are part of this runbook.

---

## 1. Post-Deploy Technical Sanity Gate (Run First)

Immediately after deploying Wave 1 to `https://vigilsite.com/` via Cloudflare Workers Static Assets (`npx wrangler deploy` or approved Git push), verify edge routing, HTTP security headers, caching, and crawler rules before registering in search consoles:

```bash
# 1. Verify root HTTP headers (_headers sets CSP frame-ancestors 'none', HSTS, X-Frame-Options, Cache-Control; CARTO/Web3Forms/Cloudflare CSP directives live in HTML <meta http-equiv="Content-Security-Policy">)
curl -sI https://vigilsite.com/ | grep -iE '^(http/|content-security-policy|x-frame-options|strict-transport-security|cache-control)'

# 2. Verify /fr/* HTTP headers (frame-ancestors 'none' in _headers; strict subpage CSP lives in HTML <meta>) and trailing-slash canonicalization (zero 307 redirect on canonical URL)
curl -sI https://vigilsite.com/fr/etudes/barometre-apmd-icpe-2026/ | grep -iE '^(http/|content-security-policy|cache-control)'
curl -sI https://vigilsite.com/fr/icpe/ | grep -iE '^(http/|content-security-policy|cache-control)'

# 3. Verify immutable font caching
curl -sI https://vigilsite.com/assets/fonts/InterVariable.woff2 | grep -iE '^(http/|cache-control)'

# 4. Verify custom 404 page returns HTTP 404 (not 200 soft-404)
curl -sI https://vigilsite.com/fr/page-inexistante-verification-404/ | head -n 5

# 5. Verify robots.txt explicitly allows major search & AI retrieval crawlers + sitemap pointer
curl -sS https://vigilsite.com/robots.txt

# 6. Verify sitemap.xml exposes exactly 94 indexed canonical URLs
curl -sS https://vigilsite.com/sitemap.xml | grep -c '<loc>'
```

**Expected pass state:**
- `HTTP/2 200` on `/`, `/fr/etudes/barometre-apmd-icpe-2026/`, `/fr/icpe/`, and `/assets/fonts/InterVariable.woff2`.
- `HTTP/2 404` on nonexistent paths (serving custom `404.html`).
- `Cache-Control: public, max-age=31536000, immutable` on `/assets/fonts/*`.
- `sitemap.xml` count equals `94` (`3` root + `1` Baromètre + `7` solutions/API/MCP + `7` pillar guides + `1` `/fr/icpe/` + `3` motifs + `16` rubriques + `56` departments `>= 25` sites under SEO-1; `33` navigable `noindex, follow` hubs and `404.html` are intentionally excluded).
- `robots.txt` includes explicit `Allow: /` rules for `Bingbot`, `OAI-SearchBot`, `GPTBot`, `PerplexityBot`, `ClaudeBot`, `Claude-SearchBot`, `Google-Extended`, and `Applebot-Extended`.

---

## 2. Google Search Console (`vigilsite.com` Domain Property)

> **Live Status (`2026-12-29`):** **Verified.** The `vigilsite.com` Domain Property is live in GSC (`TEST LIVE URL` green on `/fr/api/`). Keep the DNS `TXT` record permanently. Resubmit `sitemap.xml` after Wave 2 (`95a4a5f`) expanded canonical URLs from `46` to **`94`** (national `2025-2026` census Baromètre + SEO-1 `56` indexed departments `>= 25` sites).

### 2.1 Domain Property Verification via Cloudflare DNS `TXT` *(Reference — Completed)*

Use a **Domain Property** (`vigilsite.com`) rather than a URL-prefix property so apex, `www` redirects, and all `/fr/` subpaths aggregate under one canonical view.

1. Open [Google Search Console](https://search.google.com/search-console) -> **Add property** -> choose **Domain** -> enter `vigilsite.com`.
2. Copy the generated `google-site-verification=<TOKEN>` TXT record value.
3. In the **Cloudflare Dashboard** (`vigilsite.com` -> **DNS** -> **Records**):
   - **Type:** `TXT`
   - **Name:** `@` (root domain `vigilsite.com`)
   - **TTL:** `Auto`
   - **Content:** `google-site-verification=<TOKEN>`
   - Save the record.
4. Confirm DNS propagation locally before clicking Verify:
   ```bash
   dig +short TXT vigilsite.com
   ```
5. Return to Google Search Console and click **Verify**. Keep the `TXT` record permanently in Cloudflare DNS.

### 2.2 Sitemap Submission (`46` Canonical URLs — Resubmit Post-`53d2dcb`)

1. In Google Search Console -> **Indexing** -> **Sitemaps**.
2. Submit (or re-submit after Wave 1.5 `53d2dcb`) `https://vigilsite.com/sitemap.xml`.
3. Verify status turns **Success** and **Discovered pages** reads `46` (allow up to 24 hours for Google to reflect the `36 -> 46` expansion).

### 2.3 Top-10 Priority URL Inspection Warm-Up

On a fresh domain, do not spam all 46 canonical URLs at once; manually inspect and click **Request Indexing** on the highest-leverage hub, study, vertical, and developer URLs first so Googlebot discovers the full internal link graph cleanly:

| Priority | Canonical URL | Role in Crawl & Conversion Graph |
|---:|---|---|
| 1 | `https://vigilsite.com/` | Root interactive 250-establishment sandbox (`246` unique SIRETs) + Band 2 + footer directory |
| 2 | `https://vigilsite.com/fr/etudes/barometre-apmd-icpe-2026/` | Flagship empirical study (`Article` + `Dataset` + SVG charts + open CSV/JSON) |
| 3 | `https://vigilsite.com/fr/icpe/` | Master Observatory hub (`Base ICPE` retargeting in `53d2dcb`) linking to `4` motifs, `16` rubriques, `17` departments (`28/38` Observatory pages indexed: master + `3/4` motifs, `16/16` rubriques, `8/17` departments with `N >= 8`; `10` `noindex, follow`) |
| 4 | `https://vigilsite.com/fr/solutions/bureaux-etudes-ssp/` | BOFU vertical #1 (Phase 1 SSP due diligence) |
| 5 | `https://vigilsite.com/fr/solutions/assureurs-courtiers/` | BOFU vertical #2 (fire/APSAD/sprinkler mid-policy monitoring) |
| 6 | `https://vigilsite.com/fr/solutions/foncieres-logistique/` | BOFU vertical #3 (rubrique `1510` warehouse portfolios) |
| 7 | `https://vigilsite.com/fr/solutions/avocats-environnement/` | BOFU vertical #4 (environmental litigation & M&A due diligence) |
| 8 | `https://vigilsite.com/fr/solutions/saas-ehs-esg/` | BOFU vertical #5 (OEM ICPE data feed for EHS/ESG/KYB SaaS) |
| 9 | `https://vigilsite.com/fr/guides/mise-en-demeure-icpe-l171-8/` | Core legal pillar guide (`L.171-7` / `L.171-8` / `R.171-1`) |
| 10 | `https://vigilsite.com/fr/api/` | Developer PLG page linking to `/fr/mcp/` and static `/schemas/*.json` |

*(Post-Wave 1.5 `53d2dcb` inspection batch: inspect retargeted `/fr/icpe/` plus the `4` net-new pillar guides `/fr/guides/basias-basol-casias-icpe/`, `/fr/guides/porter-a-connaissance-icpe/`, `/fr/guides/inspection-icpe-dreal/`, and `/fr/guides/garanties-financieres-icpe/`. 48 hours later, if unindexed, inspect `/fr/icpe/rubrique/2910/` and `/fr/icpe/rubrique/1185/`.)*

### 2.4 Weekly GSC Triage Checklist

- **Pages (Indexing):** Track `Indexed / 46` and inspect any canonical URL stuck in `Discovered - currently not indexed` or `Crawled - currently not indexed`. The `10` navigable `noindex, follow` hubs (`9` departments with `6–7` sites + `/fr/icpe/motif/regularisation-suspension/`) and `404.html` are expected under `Excluded by 'noindex' tag` (not errors); retired `/fr/guides/api-georisques-pdf-scannes-ocr/` redirects `301` to `/fr/solutions/saas-ehs-esg/`.
- **Canonical integrity:** Confirm Google selects the exact URL declared in `<link rel="canonical">` (trailing slash on `/` and all `43` indexed `/fr/*/` pages; intentionally extensionless without trailing slash on `/sources` and `/confidentialite`), with zero duplicate variants.
- **Enhancements / Structured Data:** Check zero errors on `BreadcrumbList`, `FAQPage`, and `Dataset` schemas.
- **Core Web Vitals:** Confirm `100%` Good URLs on mobile and desktop (static HTML + self-hosted WOFF2 fonts + zero third-party JS on `/fr/*`).

---

## 3. Bing Webmaster Tools & IndexNow (Critical for ChatGPT Search & Copilot)

> **Live Status (`2026-12-29`):** **Verified & Active.** Bing Webmaster Tools is verified via Cloudflare `DNS only` `CNAME` (`9ead5e7b474bea4a5278ed89dd006205 -> verify.bing.com`). The static IndexNow key `39a3e3a631f5877505449bb18de08086` is committed (commit `85e09c4`) and live (`HTTP 200`); the Wave 2 (`95a4a5f`) full `95`-URL batch (`94` canonical sitemap URLs + `1` demoted `11-aude` `noindex, follow` URL) was accepted (`HTTP 200` on `api.indexnow.org` on `2026-12-29`).

Bing Webmaster Tools is mandatory for Wave 1 because **ChatGPT Search** and **Microsoft Copilot** rely heavily on Bing's crawl index and IndexNow freshness notifications.

### 3.1 Bing Webmaster Tools Onboarding *(Reference — Completed via `CNAME`)*

1. Open [Bing Webmaster Tools](https://www.bing.com/webmasters) and sign in.
2. Select **Import your sites from Google Search Console** (fastest verified path once Section 2.1 succeeds) and import `vigilsite.com`.
   - *Fallback if importing is unavailable:* Add `https://vigilsite.com/` manually and verify via Cloudflare DNS `CNAME` or `TXT` record (never edit HTML `<meta>` tags unnecessarily).
3. Go to **Sitemaps** -> submit `https://vigilsite.com/sitemap.xml`.
4. Confirm Bing's **URL Inspection** reports clean crawling on `/` and `/fr/etudes/barometre-apmd-icpe-2026/`.

### 3.2 IndexNow Static Key Verification File Protocol *(Committed & Live)*

IndexNow requires hosting a static UTF-8 text file containing a single hexadecimal key (`8–128` characters) at the domain root (IndexNow keys are intentionally public verification files — never reuse a secret or API token).

- **Committed key file (`85e09c4`):** `sample/sandbox/39a3e3a631f5877505449bb18de08086.txt`
- **Live check (`HTTP 200` confirmed `2026-12-16`):**
  ```bash
  export INDEXNOW_KEY="39a3e3a631f5877505449bb18de08086"
  curl -sS -w "\nHTTP %{http_code}\n" "https://vigilsite.com/${INDEXNOW_KEY}.txt"
  ```
- *Key rotation (only if ever required):* generate a new 32-char hex string via `uv run python -c 'import secrets; print(secrets.token_hex(16))'`, replace the `<KEY>.txt` file, deploy, and re-run the `HTTP 200` check.

### 3.3 Exact Post-Deploy IndexNow `curl` Ping Commands

**Option A — Explicit Batch `curl` Ping (Flagship URLs):**

```bash
export INDEXNOW_KEY="39a3e3a631f5877505449bb18de08086"

curl -sS -i -X POST "https://api.indexnow.org/indexnow" \
  -H "Content-Type: application/json; charset=utf-8" \
  -d "{
    \"host\": \"vigilsite.com\",
    \"key\": \"${INDEXNOW_KEY}\",
    \"keyLocation\": \"https://vigilsite.com/${INDEXNOW_KEY}.txt\",
    \"urlList\": [
      \"https://vigilsite.com/\",
      \"https://vigilsite.com/fr/etudes/barometre-apmd-icpe-2026/\",
      \"https://vigilsite.com/fr/icpe/\",
      \"https://vigilsite.com/fr/solutions/bureaux-etudes-ssp/\",
      \"https://vigilsite.com/fr/solutions/assureurs-courtiers/\",
      \"https://vigilsite.com/fr/solutions/foncieres-logistique/\",
      \"https://vigilsite.com/fr/solutions/avocats-environnement/\",
      \"https://vigilsite.com/fr/solutions/saas-ehs-esg/\",
      \"https://vigilsite.com/fr/api/\",
      \"https://vigilsite.com/fr/mcp/\"
    ]
  }"
```

**Option B — Full `46`-URL Sitemap Batch Ping (Run After Any Wave 1.5 Content Rebuild):**

```bash
export INDEXNOW_KEY="39a3e3a631f5877505449bb18de08086"

uv run python -c '
import json, os, xml.etree.ElementTree as ET
from pathlib import Path

key = os.environ["INDEXNOW_KEY"]
tree = ET.parse(Path("sample/sandbox/sitemap.xml"))
ns = {"sm": "http://www.sitemaps.org/schemas/sitemap/0.9"}
urls = [el.text.strip() for el in tree.findall("sm:url/sm:loc", ns) if el.text]
payload = {
    "host": "vigilsite.com",
    "key": key,
    "keyLocation": f"https://vigilsite.com/{key}.txt",
    "urlList": urls,
}
print(json.dumps(payload, ensure_ascii=False))
' | curl -sS -i -X POST "https://api.indexnow.org/indexnow" \
      -H "Content-Type: application/json; charset=utf-8" \
      --data-binary @-
```

**Expected response:** `HTTP/2 200` (URLs accepted and key verified) or `HTTP/2 202` (accepted, key validation pending). Any `403` means `${INDEXNOW_KEY}.txt` does not match the payload `key`; any `422` means a URL host mismatches `vigilsite.com`.

---

## 4. Cookieless Attribution Verification & Cloudflare Web Analytics KPI Dashboard

### 4.1 How Cookieless Attribution Works (`app.js`)

`app.js` reads URL parameters (`from`, `profil`, `besoin`, `filter`, `tab`, `q`, `utm_source`, `utm_medium`, `utm_campaign`) and the hostname of `document.referrer` strictly **in memory** during the active page view — **zero cookies, zero `localStorage`, zero browser fingerprinting**. No tracker is read from or written to the terminal and no personally identifiable analytics data is collected (note: Cloudflare Web Analytics is not on the CNIL's list of formally evaluated solutions; see `/confidentialite`). On lead form submission, `handleContactSubmit()` appends five attribution fields to the JSON payload posted to `Web3Forms`:

- `source_page` (value of `?from=` slug or `window.location.pathname`)
- `utm_source`
- `utm_medium`
- `utm_campaign`
- `referrer_host` (external domain hostname, `internal:<pathname>`, or `direct`)

### 4.2 End-to-End Verification Procedure (Run Once After Deploy)

1. **Internal subpage flow test:**
   - Open `https://vigilsite.com/fr/solutions/bureaux-etudes-ssp/` in a private browser window.
   - Click the primary CTA (`/?from=solutions-ssp#audit-request-box`).
   - Confirm `#contact-profile` pre-selects `Bureau d'études SSP / ICPE` and `#contact-need` pre-selects `Recherche ponctuelle par SIRET`.
2. **External campaign / UTM flow test:**
   - Open `https://vigilsite.com/?from=barometre&utm_source=datagouv&utm_medium=referral&utm_campaign=barometre-2026#audit-request-box`.
   - Submit one clearly marked `[TEST ATTRIBUTION]` B2B contact entry via the form.
   - Open the configured VigilSite B2B destination mailbox (Web3Forms delivery) and confirm all five fields arrive cleanly:
     - `source_page: barometre`
     - `utm_source: datagouv`
     - `utm_medium: referral`
     - `utm_campaign: barometre-2026`
     - `referrer_host: direct` *(or the originating external hostname when clicked from an external site)*
3. **Zero-cookie check:** Open browser DevTools -> **Application** -> **Cookies** and **Local Storage** on `https://vigilsite.com/`. Confirm both are completely empty.

### 4.3 Cloudflare Web Analytics Setup & Weekly KPI Dashboard Template

Enable **Cloudflare Web Analytics** (Automatic Setup on `vigilsite.com` zone or static beacon — `static.cloudflareinsights.com` and `cloudflareinsights.com` are already allow-listed in each HTML page's `<meta http-equiv="Content-Security-Policy">`, while `_headers` enforces `Content-Security-Policy: frame-ancestors 'none'`).

Log weekly metrics every Monday (keep detailed lead logs in gitignored `data/01-vigilsite-icpe/weekly_kpi_log.md` so no prospect PII enters Git):

| Week (ISO) | GSC Indexed (`/46`) | GSC Impressions | GSC Clicks | Bing Indexed (`/46`) | CF Visits (Total) | Top `/fr/` Landing Pages | Top Referrer Hosts (`data.gouv.fr`, press, AI) | B2B Form Leads (by `source_page`) | Qualified Discovery Calls Booked |
|---|---:|---:|---:|---:|---:|---|---|---:|---:|
| `2026-W51` | `0 / 46` | `0` | `0` | `0 / 46` | `0` | — | `data.gouv.fr` published (`2026-12-17`); Wave 1.5 (`53d2dcb`) deployed (`2026-12-18`) | `0` | `0` |
| `2026-W52` | — | — | — | — | — | — | — | — | — |
| `2027-W01` | — | — | — | — | — | — | — | — | — |

**Live Off-Site Institutional Anchor URLs (`data.gouv.fr`, published `2026-12-17`):**
- Organization (`vigilsite`, ID `6b23aa9868706a89a7086799`): `https://www.data.gouv.fr/organizations/vigilsite`
- Companion Exploratory Dataset (ID `6b23ade4459c5694375f4fbf`, `quality.score = 1.0`): `https://www.data.gouv.fr/datasets/mises-en-demeure-icpe-2025-2026-agregats-exploratoires-sur-250-etablissements`
- Official Réutilisation (linked to BRGM `API Géorisques`, DINUM `API Recherche d’Entreprises`, BRGM ICPE dataset, VigilSite dataset, INSEE Sirene): `https://www.data.gouv.fr/reuses/mises-en-demeure-icpe-2025-2026-pdf-georisques-et-motifs-sur-250-etablissements`

---

## 5. Monthly AI Assistant Visibility Audit Protocol (GEO)

### 5.1 Methodological Rules (Zero Invented Scores)

Run this audit on the **first Monday of every month** in clean, logged-out or memory-disabled sessions (France locale, French language) across four AI answer engines:

1. **ChatGPT** (web search enabled)
2. **Perplexity**
3. **Claude** (web search enabled)
4. **Google AI Overviews** (France `gl=fr`, `hl=fr`)

**Hard honesty rules:**
- Run the **8 exact French queries below verbatim** without coaching or mentioning `VigilSite` in the prompt.
- Record **only binary and factual observations** per query and engine: whether `vigilsite.com` is cited (`Yes`/`No`), exact URL cited, whether `VigilSite` is mentioned in prose (`Yes`/`No`), top competing domains cited, and whether any quoted Étude exploratoire statistic is factually accurate (`Accurate` / `Distorted` / `Not quoted`).
- **NEVER** fabricate or report a composite "AI visibility score" (e.g., no synthetic `0–100` GEO score). Report raw citation counts (`X / 8 queries cited on Engine Y`) honestly.

### 5.2 The 8 Exact Verbatim French Buyer Queries

| ID | Target Buyer Intent / Page Cluster | Exact Verbatim French Query to Test |
|---:|---|---|
| `Q1` | Core BOFU (`/` + `/fr/guides/audit-icpe-due-diligence-ssp-ma/`) | `Comment vérifier les arrêtés de mise en demeure ICPE d'un site industriel par SIRET en France ?` |
| `Q2` | Empirical Study (`/fr/etudes/barometre-apmd-icpe-2026/`) | `Quelle part des arrêtés de mise en demeure ICPE sur Géorisques sont des PDF scannés ?` |
| `Q3` | Technical / SaaS CTO (`/fr/solutions/saas-ehs-esg/` + `/fr/api/`) | `Quelles sont les limites de l'API Géorisques pour la veille automatisée des arrêtés ICPE ?` |
| `Q4` | Insurers & Logistics REITs (`/fr/solutions/assureurs-courtiers/` + `/fr/guides/rubrique-1510-entrepot-incendie/`) | `Comment surveiller les mises en demeure incendie et sprinklage sur un portefeuille d'entrepôts rubrique 1510 ?` |
| `Q5` | Legal & Compliance (`/fr/guides/mise-en-demeure-icpe-l171-8/` + `/fr/solutions/avocats-environnement/`) | `Que risque un exploitant ICPE en cas d'échéance dépassée d'une mise en demeure L.171-8 sans arrêté de levée publié ?` |
| `Q6` | SSP Consultancies (`/fr/solutions/bureaux-etudes-ssp/`) | `Existe-t-il un outil ou une API pour auditer le passif DREAL et ICPE en due diligence Phase 1 SSP ?` |
| `Q7` | Developer / AI PLG (`/fr/mcp/`) | `Existe-t-il un serveur MCP pour interroger les données ICPE Géorisques et les arrêtés de mise en demeure ?` |
| `Q8` | Empirical Benchmark (`/fr/etudes/barometre-apmd-icpe-2026/` + `/fr/icpe/`) | `Statistiques 2025 2026 des mises en demeure ICPE en France par motif de non-conformité` |

### 5.3 Monthly Audit Recording Table Template

Copy this table into a dated monthly note (e.g., local `data/01-vigilsite-icpe/ai_visibility_YYYY-MM.md`):

| Query ID | Engine | `vigilsite.com` Cited (`Yes`/`No`) | Exact URL Cited | Brand Mentioned (`Yes`/`No`) | Top Competing Sources Cited | Stat Accuracy (`Accurate`/`Distorted`/`N/A`) | Notes / Action |
|---|---|---|---|---|---|---|---|
| `Q1` | ChatGPT | `No` | — | `No` | — | `N/A` | — |
| `Q1` | Perplexity | `No` | — | `No` | — | `N/A` | — |
| `Q1` | Claude | `No` | — | `No` | — | `N/A` | — |
| `Q1` | Google AI Overviews | `No` | — | `No` | — | `N/A` | — |
| *(repeat for `Q2`–`Q8`)* | | | | | | | |

---

## 6. Wave 2 Post-`GO_GRADUATE` Scale Roadmap (Strictly Gated)

### 6.1 Mandatory Pre-Committed Gate (`NICHE_BRIEF.md`)

**Do NOT start any Wave 2 task below until all four Day-14 `GO_GRADUATE` criteria are met and recorded in `niches/01-vigilsite-icpe/VERDICT.md`:**

1. `>= 15` completed 20-minute discovery interviews (from `50+` targeted contacts).
2. `>= 60%` recurring pain proof (concrete `< 12m` incident or operational cost) in at least `1` buyer archetype.
3. **`>= 3` signed priced Letters of Intent (LOIs) or paid pilots** at `>= 300 EUR/mo` (or `>= 1,500 EUR/yr`).
4. Delivery fit verified as API / Webhook / CSV / MCP buildable by a solo founder in `< 6` weeks (no human legal advisory or unlimited liability demanded).

If the verdict is `NO_GO_KILL`, freeze Wave 1 assets as a clean static archive, log learnings in `VERDICT.md` + `docs/memory/`, and move sequentially to `02-gridcarta-grid`.

### 6.2 Ordered Wave 2 Execution Sequence (Only After `GO_GRADUATE`)

| Stage | Milestone | Architecture & Guardrails |
|---|---|---|
| **Stage 1** | **Dedicated Production Repo Spin-Out** | Graduate `01-vigilsite-icpe` out of `daas-labs` into a standalone `vigilsite` Git repository with CI/CD, strict secrets management, customer auth/API keys, and commercial T&Cs (explicit official-PDF non-opposability clause). Stop exploring `D2`/`D3`. |
| **Stage 2** | **Daily Géorisques Poller + PostgreSQL/PostGIS + Batch OCR** | Provision daily `API Géorisques v1/v2` delta poller (`page_size=10`, `Connection: close`, bounded retries for F5 BIG-IP `IncompleteRead`, storing first-seen `dateMaj` snapshots before upstream overwrites) + PostgreSQL/PostGIS (`~4–6 GB` MVP hot DB) + Cloudflare R2 cold PDF archive (`~24–35 GB/yr`) + Batch multimodal OCR (`~14–29 EUR/mo` verified cost at `4.02` mean pages/PDF across `262` probed PDFs; `4.00` mean pages across `250` primary APMDs) with automatic `ToUnicode` CMap readability fallback and zero-PII stripping. |
| **Stage 3** | **Cloudflare Worker Live Single-SIRET Free Checker (PLG Wedge)** | Deploy a lightweight edge Worker behind rate limiting (respecting upstream `5 req/s` Géorisques v1 limit + edge cache) allowing any prospect to enter a 14-digit SIRET and immediately see live official metadata plus the exact OCR gap (`"X actes détectés dont Y PDF scannés"`), converting directly into paid portfolio monitoring and structured extraction. |
| **Stage 4** | **Live-Synced Individual SIRET Pages (`/fr/icpe/siret/<siret>/`)** | Unlock programmatic per-SIRET pages **only** for sites with verified OCR extraction and daily Géorisques sync (eliminating Wave 1 staleness and reputational risk). Automatically reflect newly published lifting orders (`arrêtés de levée`) within 24 hours. Architect via dynamic SSR + Cloudflare edge caching (or stay within Cloudflare Paid `100,000` asset cap for `~41,000` Autorisation/Enregistrement sites). |
| **Stage 5** | **Public `vigilsite-mcp` Launch (PyPI & GitHub)** | Execute `niches/01-vigilsite-icpe/growth/mcp_blueprint/README.md`: publish open-source `vigilsite-mcp` (`uvx vigilsite-mcp`) backed by the live read-only API, include Claude Desktop / Cursor / VS Code snippets, freemium API-key upgrade hook, and submit to Smithery, Glama, `mcp.so`, and `awesome-mcp-servers`. |
| **Stage 6** | **Narrow Exact-Match Search Ads Test** | Run a tightly capped (`300–500 EUR/mo`) exact-match Google Ads test targeting **only** the winning buyer archetype validated during discovery interviews (e.g. `[audit passif ICPE SIRET]`, `[veille mise en demeure ICPE]`, `[API Géorisques ICPE]`). Measure cost per qualified pilot lead end-to-end via cookieless `utm_*` attribution before expanding budget. |
