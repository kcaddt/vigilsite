# Discovery & Outreach Playbook — `01-vigilsite-icpe`

## 1. Target Volume & Calendar Window (10 Active Business Days)
- **Outreach target:** `50` qualified decision-makers rebalanced toward faster-closing pilot segments (`12` SSP, `12` EHS/ESG/KYB SaaS, `10` Industrial Brokers & Insurers, `8` Logistics REITs/Brownfield Funds, `8` Environmental/M&A Law Firms).
- **Channel strategy:** **LinkedIn-first** (connection request without note -> concise pain-first DM upon accept, or Sales Navigator) to avoid fresh-domain spam filtering by corporate Proofpoint/Mimecast/Defender gateways. Use direct email only as a low-volume fallback (`<= 5–10` plain-text emails/day, zero links/attachments on touch #1) for prospects publishing public professional addresses.
- **Holiday-adjusted window (`2026-12`):** Count **10 active business days** (`Dec 14–18`, resuming `Jan 4–8` if the 15-interview gate is not yet met before the French year-end shutdown) to avoid a false `NO_GO_KILL` caused by holiday seasonality.
- **Interview target:** `>= 15` completed 20-minute discovery calls.
- **PII Hygiene:** Keep raw prospect contact lists outside Git (e.g., local `data/01-vigilsite-icpe/contacts_raw.csv`, gitignored). Commit only anonymized interview notes in [`INTERVIEW_LOG.md`](INTERVIEW_LOG.md).

## 2. Five Buyer Archetypes (Rebalanced Mix = 50 Contacts)

| # | Archetype | Quota | Exact Job Titles | Core Operational Pain | Sourcing Channel |
|---|---|---:|---|---|---|
| 1 | **Contaminated Land / Due Diligence Consultancies (SSP)** | `12` | *Directeur Technique SSP*, *Responsable Pôle Due Diligence Environnementale* | Low-margin billable hours manually downloading and reading scanned Géorisques/RAA PDFs (`83%` scans) for every Phase 1 audit. | LNE-certified SSP directory (`20–150` person independents first, plus `Antea`, `Tauw`, `Ginger Burgeap`, `Artelia`, `Apave`). |
| 2 | **EHS / ESG / CSRD / Supplier-Risk SaaS Vendors** | `12` | *CTO*, *VP Product*, *Head of Data* | Customers ask for local ICPE alerts & IED 2.0/CSRD supplier risk, but maintaining OCR on `83%`-scanned PDFs + SIRET monitoring is non-core. | French/EU EHS & ESG SaaS directories (`Conformis`, `BlueKanGo`, `Ecomundo`, KYB/ESG scoring tools). |
| 3 | **Industrial Brokers (Mid-Market) & Insurers** | `10` | *Directeur Souscription Dommages Entreprises*, *Head of Risk Engineering*, *Directeur Prévention* | Blind to mid-policy APMD notices (fire/sprinkler, APSAD N12, retention failures) on hundreds of insured sites until a claim hits. | LinkedIn (prioritize mid-market brokers `Verlingue`, `Diot-Siaci`, regional specialists alongside `AXA XL`, `Allianz Commercial`, `Generali`, `Marsh`). |
| 4 | **Logistics / Industrial REITs & Brownfield Funds** | `8` | *Head of Asset Management*, *Directeur Technique / ESG*, *Directeur Investissement* | Monitoring tenant-operated ICPE (`1510`) assets for administrative closure risk (`43%` of sampled APMDs cite `L.171-8` suspension risk) or hidden soil/groundwater liabilities. | LinkedIn / annual reports (`Argan`, `Prologis FR`, `Virtuo`, `Barjane`, `Brownfields`, regional industrial REITs). |
| 5 | **Environmental & Industrial M&A Law Firms** | `8` | *Associé / Counsel Droit de l'Environnement & ICPE* | Need exhaustive monitoring of APMD, sanctions, and prefectural orders by rubrique/department for advisory & deal sourcing. | Décideurs / Legal 500 Environment France (`10–60` lawyer boutiques). |

## 3. Localized French Outreach Copy (Pain-First — Zero Product Pitch)

> **Note:** Target-market French copy intended verbatim for French prospects. Grounded in our `2026-12-10` empirical sample (`30` recent 2025–2026 APMDs across rubriques `1510`, `27xx`, chemicals/agro: `83%` scanned PDFs, `93%` with 1–6 month deadlines, `43%` citing suspension risk). Keep touch #1 plain text with **zero links and zero attachments**.

```text
Objet : Suivi des APMD ICPE (83 % en PDF scannés) sur votre portefeuille [logistique / industriel / clients]

Bonjour [Prénom],

Je travaille sur la structuration des arrêtés préfectoraux de mise en demeure (APMD) ICPE publiés sur Géorisques. Sur un échantillon de 30 APMD récents (2025–2026) en logistique (1510), déchets et chimie, 83 % sont des PDF scannés non indexés par texte — alors que 93 % fixent des délais de mise en conformité de 1 à 6 mois (défauts incendie/APSAD, rétention, piézomètres) et 43 % mentionnent un risque de suspension d'activité.

Question directe : comment vos équipes détectent-elles aujourd'hui une mise en demeure ou un arrêté complémentaire sur [vos sites assurés / les actifs audités en Phase 1 / vos parcs loués / les fournisseurs de vos clients] ? Veille manuelle sur Géorisques, outil type Explore / Red-on-line / Tennaxia, ou pas de suivi continu ?

Si le sujet vous parle, je peux vous envoyer l'extraction structurée (CSV/JSON avec numéros de page et liens PDF) sur 10 SIRET de votre choix pour avoir votre avis critique en 15 min la semaine prochaine.

Bien cordialement,
[Signature]
```

## 4. Mandatory 20-Minute Anti-Sycophancy Interview Questions

Ask every prospect these 4 questions and record verbatim answers (anonymized) in [`INTERVIEW_LOG.md`](INTERVIEW_LOG.md):
1. **Past Concrete Cost:** *"Tell me about the last time an ICPE formal notice (APMD), sanction, or prefectural prescription cost your team money or time — how did you find out about it?"* (No concrete event in `< 12m` = weak painkiller.)
2. **Current Budget Anchor:** *"How much do you currently spend on tools/consultants/engineer hours for this (`Red-on-line`, `Tennaxia`, `Explore`, manual work)?"*
3. **Frictionless Budget Threshold:** *"If we deliver a weekly webhook/JSON or CSV alert on your `[N]` SIRETs with structured APMD motifs, deadlines, and PDF links, what monthly budget clears without a procurement committee?"*
4. **Kill Objection:** *"Even if the structured data is 99% accurate, what would still stop you from buying this?"*

## 5. Days 12–14 Pre-Commitment Offer

Offer qualified prospects a **60-day Founding Pilot** (weekly semi-automated feed -> API access on `100–500` SIRETs of their choice) against either:
- a **priced Letter of Intent (LOI)** (`>= 300 EUR/mo` upon MVP delivery), OR
- a **500 EUR HT refundable pilot prepayment** (refunded in full if data quality SLAs are missed).
