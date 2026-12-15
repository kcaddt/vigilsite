# `vigilsite-mcp` — Open-Source MCP Server Spin-Out Blueprint (Post-`GO_GRADUATE`)

> **Lab Mode Gate Status:** **STAGED BLUEPRINT ONLY — DO NOT BUILD OR PUBLISH BEFORE DAY-14 `GO_GRADUATE`.**  
> Per `daas-labs` operating discipline, this document is a self-contained technical specification for spinning out a standalone open-source Python package (`vigilsite-mcp`) into its own public GitHub repository **only after** Niche `01-vigilsite-icpe` clears its Day-14 gate (`>= 3` signed LOIs or paid pilots).  
> During Wave 1, `https://vigilsite.com/fr/mcp/` and [`schemas/mcp-tools.json`](../../sample/sandbox/schemas/mcp-tools.json) operate strictly in `pilot-preview` mode (pilot access on request, zero self-serve API key portal).

---

## 1. Strategic Rationale & Empirical Differentiation

Existing open-source French environmental MCP servers (`france-mcp`, `mcp-local-risk-france`, `mcp-risques-territoire`) wrap raw `API Géorisques` endpoints directly. While useful for quick address or coordinates lookups, they fail real B2B compliance, insurance, SSP due diligence, and legal workflows because `API Géorisques` only returns establishment metadata and opaque PDF links.

Empirical measurements from [`sample_250.json`](../../sample/sandbox/data/sample_250.json) (`2,700` ICPE sites scanned across all `13` Metropolitan France regions; `250` monitored SIRETs across `66` departments):

| Capability / Constraint | Raw `API Géorisques` MCP Wrappers | `vigilsite-mcp` (OCR-Structured) |
|---|---|---|
| **SIRET resolution** | Single-site metadata (`96.41%` SIRET fill rate on `2,700` sites) | Single-SIRET + batch `1–100` SIRET portfolio screening |
| **Scanned APMD PDFs (`90.4%`, `226/250`, mean `4.00` pages; `4.02` pages across `262` probed PDFs)** | Opaque HTTPS PDF link — unreadable by LLM tool callers | `10`-category structured non-conformities, severity, deadline, legal article, exact 1-based PDF page |
| **Broken `ToUnicode` CMap DREAL PDFs (`6.8%`, `21/311` in L2 OCR enrichment run)** | Garbled symbol soup under `pdftotext` | Automatic alphabetic-ratio guard + Level 2 multimodal OCR summaries (`426` docs extracted) |
| **Lifecycle enforcement status** | Not computed | Deterministic publication-grounded status: `OVERDUE` (`68.0%`, `170/250`), `OPEN` (`26.0%`, `65/250`), `LIFTED` (`6.0%`, `15/250`), `SANCTIONED` |
| **`L.171-8` operational suspension risk** | Undetected | Explicit `financial_exposure.suspension_risk` boolean (`24.0%`, `60/250` sites) |
| **Longitudinal DREAL context** | Unstructured document lists | Deduplicated timeline (`3,136` events: `1,202` inspections, `1,934` acts) + quantified ICPE rubriques (`47` rubrique `1510` sites) |
| **Anti-hallucination & legal compliance** | Uncited summaries | Exact `source_pdf_page`, official `georisques.gouv.fr` PDF URL, Etalab v2.0 attribution, non-opposability disclaimer, `0` PII |

---

## 2. Target Standalone Repository Layout (`vigilsite-mcp`)

Upon `GO_GRADUATE`, spin out a dedicated public repository (e.g., `github.com/vigilsite/vigilsite-mcp`, MIT License) managed strictly with **`uv`** and **Python `3.12+`**:

```text
vigilsite-mcp/
├── .github/
│   └── workflows/
│       ├── ci.yml                  # uv run ruff check / format --check / mypy --strict / pytest
│       └── release-pypi.yml        # OIDC Trusted Publishing (`uv build` + `uv publish`) on v* tags
├── src/
│   └── vigilsite_mcp/
│       ├── __init__.py             # Package version metadata
│       ├── __main__.py             # CLI entrypoint (`uvx vigilsite-mcp`)
│       ├── server.py               # FastMCP server registration (3 read-only tools + 1 schema resource)
│       ├── client.py               # Async httpx client for api.vigilsite.com + offline snapshot provider
│       ├── models.py               # Pydantic v2 models aligned 1:1 with industrial-regulatory-act.schema.json
│       ├── formatting.py           # Compact LLM-friendly JSON envelopes + Etalab v2.0 & disclaimer injection
│       └── snapshot_cache.py       # Optional local cache for `--mode snapshot` (`sample_250.json`)
├── tests/
│   ├── test_tools.py               # Unit tests for all 3 MCP tools (mocked HTTP + snapshot fixtures)
│   ├── test_models.py              # Strict 1:1 parity against sample/schema.json
│   └── test_security.py            # HTTPS host allow-list, zero PII, readOnlyHint annotations, error redaction
├── pyproject.toml                  # Hatchling/uv_build backend, console script `vigilsite-mcp`
├── server.json                     # MCP Registry / Smithery canonical server metadata
├── glama.json                      # Glama MCP directory metadata & maintainer declaration
├── LICENSE                         # MIT License (code only; upstream data stays Etalab v2.0)
└── README.md                       # Bilingual EN/FR quickstart linking to vigilsite.com/fr/mcp/
```

### Target `pyproject.toml` Blueprint

```toml
[project]
name = "vigilsite-mcp"
version = "0.1.0"
description = "Read-only MCP server for OCR-structured French ICPE regulatory dossiers and formal notices (APMD) by SIRET."
readme = "README.md"
license = { text = "MIT" }
requires-python = ">=3.12"
dependencies = [
    "mcp>=1.9.0",
    "httpx>=0.28.0",
    "pydantic>=2.10.0",
]

[project.scripts]
vigilsite-mcp = "vigilsite_mcp.__main__:main"

[dependency-groups]
dev = [
    "pytest>=8.3.0",
    "pytest-asyncio>=0.25.0",
    "respx>=0.22.0",
    "ruff>=0.11.0",
    "mypy>=1.15.0",
]
```

---

## 3. Tool Surface & Canonical Schema Parity

All tool names, arguments, JSON Schemas, and output envelopes MUST stay 1:1 synchronized with:
- [`sample/sandbox/schemas/mcp-tools.json`](../../sample/sandbox/schemas/mcp-tools.json)
- [`sample/sandbox/schemas/openapi.json`](../../sample/sandbox/schemas/openapi.json)
- [`sample/schema.json`](../../sample/schema.json) (`https://vigilsite.com/schemas/v1/industrial-regulatory-act.schema.json`)

### Read-Only MCP Tools (`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`)

| Tool Name | Upstream API Endpoint | Inputs | Purpose |
|---|---|---|---|
| `lookup_icpe_by_siret` | `GET /v1/sites/{siret}` | `siret` (14 digits, required), `include_timeline` (`true`), `include_rubriques_detailed` (`true`), `max_timeline_items` (`15`) | Full longitudinal ICPE dossier for a single establishment (status, OCR non-conformities, page citations, DREAL timeline, quantified rubriques). |
| `list_recent_apmd` | `GET /v1/acts` | `department`, `rubrique`, `category` (10-enum), `enforcement_status`, `suspension_risk_only`, `since_date`, `limit` (`1..50`) | Cross-cutting discovery of recent formal notices by territory, ICPE rubrique (e.g. `1510`), risk category, or `L.171-8` suspension exposure. |
| `check_portfolio_sirets` | `POST /v1/portfolios/batch` | `sirets` (`1..100` unique 14-digit strings, required), `categories`, `enforcement_statuses`, `suspension_risk_only` | Batch portfolio screening returning aggregated status/category counters plus cited matched sites for SSP, insurance, REIT, and legal reviews. |

### Optional MCP Resource & Prompt Templates (v0.2)

- **Resource:** `vigilsite://schemas/v1/industrial-regulatory-act` — returns the canonical JSON Schema so coding agents can generate strongly typed parsers automatically.
- **Prompts:**
  - `ssp_phase1_screening(siret)` — guides an analyst assistant to extract water/retention/waste/PFAS non-conformities, check IED baseline status (`R.515-59`), and cite exact PDF pages.
  - `warehouse_1510_fire_audit(sirets)` — screens logistics portfolios for `AM 11/04/2017` fire/sprinkler/retention issues and `L.171-8` suspension risk.

### Dual Execution Modes (`uvx vigilsite-mcp`)

1. **Snapshot Demo Mode (`uvx vigilsite-mcp --mode snapshot`) — Zero API Key Friction:**  
   Loads the public `250`-SIRET dataset (`https://vigilsite.com/data/sample_250.json`, cached locally in XDG cache dir with 24h TTL) and executes all 3 tools locally in-memory. Allows developers, insurers, SSP engineers, and AI evaluators to inspect real OCR-structured French ICPE outputs in 30 seconds without signing up.
2. **Live Pilot / Production Mode (`uvx vigilsite-mcp` with `VIGILSITE_API_KEY`):**  
   Calls `https://api.vigilsite.com/v1/...` via `Bearer` token over HTTPS (`stdio` default; optional `--transport streamable-http` for hosted enterprise connectors).

---

## 4. Client Configuration Snippets (`uvx vigilsite-mcp`)

### Claude Desktop (`claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "vigilsite": {
      "command": "uvx",
      "args": ["vigilsite-mcp"],
      "env": {
        "VIGILSITE_API_KEY": "vs_live_replace_with_your_key"
      }
    }
  }
}
```

*Zero-key public snapshot test (250-SIRET sample):*

```json
{
  "mcpServers": {
    "vigilsite-demo": {
      "command": "uvx",
      "args": ["vigilsite-mcp", "--mode", "snapshot"]
    }
  }
}
```

### Cursor (`.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "vigilsite": {
      "command": "uvx",
      "args": ["vigilsite-mcp"],
      "env": {
        "VIGILSITE_API_KEY": "${env:VIGILSITE_API_KEY}"
      }
    }
  }
}
```

### VS Code / GitHub Copilot (`.vscode/mcp.json`)

```json
{
  "inputs": [
    {
      "type": "promptString",
      "id": "vigilsite-api-key",
      "description": "VigilSite API Key",
      "password": true
    }
  ],
  "servers": {
    "vigilsite": {
      "type": "stdio",
      "command": "uvx",
      "args": ["vigilsite-mcp"],
      "env": {
        "VIGILSITE_API_KEY": "${input:vigilsite-api-key}"
      }
    }
  }
}
```

### Claude Code (CLI)

```bash
# Live mode (requires VIGILSITE_API_KEY in environment)
claude mcp add vigilsite -e VIGILSITE_API_KEY="$VIGILSITE_API_KEY" -- uvx vigilsite-mcp

# Zero-key public 250-SIRET snapshot mode
claude mcp add vigilsite-demo -- uvx vigilsite-mcp --mode snapshot
```

---

## 5. Freemium PLG Upgrade Path (Working Hypotheses — Validate in Day 1–14 Discovery)

> **Evidence Discipline:** Pricing figures below mirror the working hypotheses in [`NICHE_BRIEF.md`](../../NICHE_BRIEF.md) and **must be validated via Day 1–14 customer interviews** before publishing any pricing table.

| Tier | Auth / Mode | Scope & Limits (Hypothesis) | Natural PLG Upgrade Trigger |
|---|---|---|---|
| **Public Snapshot** | None (`--mode snapshot`) | Full schema on `250` public SIRETs (`sample_250.json`, static snapshot) | User queries a live client SIRET absent from the `250`-site snapshot -> tool returns `not_in_snapshot: true` with link to `https://vigilsite.com/#audit-request-box`. |
| **Free Sandbox Key** | `VIGILSITE_API_KEY` | `50` live single-SIRET lookups/month; `check_portfolio_sirets` capped at `5` SIRETs | User needs `100+` SIRET batch audits, continuous monitoring, or full France OCR coverage (`41,000` Autorisation/Enregistrement sites). |
| **Pro (Hypothesis `199 EUR/mo`)** | `VIGILSITE_API_KEY` | `100` monitored SIRETs, live API + MCP, CSV exports | Multi-site brokerage, REIT, or SSP firm scales above `100` active sites or needs automated Webhook alerting. |
| **Portfolio (Hypothesis `590 EUR/mo`)** | `VIGILSITE_API_KEY` | `1,500` monitored SIRETs, `icpe.apmd.detected` HMAC Webhooks, daily delta sync | EHS / ESG / KYB SaaS platform needs OEM commercial redistribution rights. |
| **Enterprise / OEM (Hypothesis `1,500–2,500 EUR/mo`)** | Dedicated key + SLA | Bulk France sync, custom webhook fan-out, Europe-ready `IED 2.0` roadmap | Annual contract. |

Every unauthenticated or quota-limited error payload MUST stay helpful and non-spammy: return a crisp structured `upgrade_hint` pointing to `https://vigilsite.com/#audit-request-box` and `https://vigilsite.com/fr/mcp/`.

---

## 6. Security, Privacy & Legal Invariants

1. **Strict Host Allow-List:** The HTTP client may ONLY connect to `https://api.vigilsite.com` (live mode) or `https://vigilsite.com/data/sample_250.json` (snapshot mode). Reject non-HTTPS schemes and arbitrary user-supplied URLs to eliminate SSRF.
2. **Read-Only Tool Contract:** Every MCP tool MUST set `readOnlyHint=True`, `destructiveHint=False`, `idempotentHint=True`, `openWorldHint=False`.
3. **Zero Personal Data (GDPR):** Strictly legal entities (`SIRET`, `SIREN`), installation identifiers (`site_id` / Code `AIOT`), and regulatory prescriptions. Never log user-supplied API keys or query payloads containing sensitive customer portfolio lists to external telemetry.
4. **Mandatory Legal Attribution in Every Response:** Every tool response envelope includes `meta.source_attribution` (`Données publiques MTE / DREAL et DINUM — Licence Ouverte Etalab v2.0`) and `meta.disclaimer` (`Synthèse automatisée à titre indicatif : seul l'arrêté PDF officiel fait foi.`).
5. **Input Validation:** Validate `siret` against `^[0-9]{14}$`, `department` against `^[0-9A-Z]{2,3}$`, `rubrique` against `^[0-9]{4}$`, and cap `sirets` batch size at `100` via Pydantic v2 before making any network call.

---

## 7. Post-`GO_GRADUATE` Release & MCP Directory Submission Checklist

Execute in strict sequence **only after** `01-vigilsite-icpe` passes Day-14 `GO_GRADUATE` and the live `api.vigilsite.com` endpoint is running:

### Phase A — Repository & PyPI Publication
- [ ] Create public GitHub repository `vigilsite/vigilsite-mcp` (MIT License) with English + French README and badges linking back to `https://vigilsite.com/fr/mcp/` and `https://vigilsite.com/fr/etudes/barometre-apmd-icpe-2026/`.
- [ ] Pass CI (`uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy --strict src tests`, `uv run pytest -v`).
- [ ] Verify end-to-end execution via `uvx --from . vigilsite-mcp --mode snapshot` in both Claude Desktop and Cursor.
- [ ] Configure PyPI Trusted Publishing (OIDC) on `vigilsite-mcp` and cut `v0.1.0` tag (`uv build` + `uv publish`).
- [ ] Smoke-test fresh install in an isolated environment: `uvx vigilsite-mcp --version`.

### Phase B — MCP Ecosystem Directories (Organic Developer & AI Discovery)
- [ ] **Official MCP Registry (`registry.modelcontextprotocol.io`):** Publish verified `server.json` linked to `vigilsite.com` DNS verification (`com.vigilsite/icpe-mcp`).
- [ ] **Smithery (`smithery.ai`):** Submit GitHub repo with valid `smithery.yaml` / `server.json`, clearly documenting `--mode snapshot` (zero-key tryout) and `VIGILSITE_API_KEY` (live mode), tagged with `france`, `icpe`, `environmental-compliance`, `georisques`, `ocr`, `esg`, `siret`.
- [ ] **Glama (`glama.ai/mcp/servers`):** Submit repo, add `glama.json` maintainer claim, and ensure Dockerfile / inspection build passes Glama security & tool-schema checks.
- [ ] **mcp.so (`mcp.so`):** Submit server listing with concise English + French search terms (`French ICPE`, `Géorisques OCR`, `mise en demeure SIRET`, `due diligence SSP`).
- [ ] **awesome-mcp-servers (`punkpeye/awesome-mcp-servers` & `modelcontextprotocol/servers`):** Open a clean, non-promotional PR under Legal / Government / Regulatory Data describing the exact factual capability (`Read-only MCP server for OCR-structured French ICPE environmental enforcement notices and DREAL inspection timelines by SIRET, backed by Etalab v2.0 open data`).

### Phase C — Cross-Site Parity Update
- [ ] Update `https://vigilsite.com/fr/mcp/` and `sample/sandbox/schemas/mcp-tools.json` to change `x-status` from `"pilot-preview"` to `"available"` and link directly to the live PyPI package and GitHub repository.
- [ ] Update `sample/sandbox/llms.txt` to include `uvx vigilsite-mcp` installation instructions alongside `/schemas/mcp-tools.json`.
