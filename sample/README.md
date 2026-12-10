# 48-Hour Throwaway Sample — `01-vigilsite-icpe`

## Objective (Days 1–2 — ZERO Production Infrastructure)

Build a **clean, human-verified 30-establishment demo dataset** in `< 48h` (no database, no backend, no frontend) to attach to cold outreach and walk through during Day 3–11 discovery interviews.

## Scope & Steps

1. **Source Extraction (`4h`):**
   - Query `API Géorisques` (`https://www.georisques.gouv.fr/doc-api`) targeting **3 high-loss / high-turnover ICPE sectors**:
     - Logistics warehouses (rubrique `1510`)
     - Waste & recycling facilities (`271x` / `279x`)
     - Chemicals / agro-industrial sites
   - Pull **30 establishments** with a recent **APMD (*mise en demeure*)** or major non-conformity inspection report (`2025–2026`).
   - Enrich each site's `SIRET` via `https://recherche-entreprises.api.gouv.fr` (`<= 5 req/s`) to attach legal name, `SIREN`, NAF code, and parent corporate link where identifiable.
2. **Empirical Measurement (Mandatory):**
   - Record the **actual mean and median page count** and **MB file size** across the 30 downloaded PDFs, plus the **% of scanned vs native-text PDFs** (validates real OCR cost & cold storage assumptions).
   - Log all findings into `docs/memory/public_apis_and_legal.md`.
3. **Semi-Manual Extraction (`6h`):**
   - Extract structured fields matching [`schema.json`](schema.json) (e.g., via one-off OCR/LLM pass + `100%` manual verification of all 30 rows — zero hallucinations in prospect demos).
   - Save raw PDFs and generated outputs strictly under gitignored `data/01-vigilsite-icpe/` (`sample.json` + `sample.csv`).
4. **5 "Trojan Horse" Mini-Audits (`4h`):**
   - Prepare 5 one-page sector/portfolio briefings (e.g., recent `1510` logistics APMD summary) ready to share with targeted prospects during Days 3–11.

## Dependencies Policy
Before adding any Python library (e.g., `httpx`, `pypdf`, `mistralai`) via `uv add`, confirm with the user per repository rules. Standard library `urllib` + `json` + `csv` works with zero external dependencies for the initial Géorisques fetch.
