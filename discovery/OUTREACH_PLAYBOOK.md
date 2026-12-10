# Discovery & Outreach Playbook — `01-vigilsite-icpe`

## 1. Target Volume (Days 3–11)
- **Outreach target:** `50` qualified decision-makers (`10` per archetype below) via LinkedIn + professional email.
- **Interview target:** `>= 15` completed 20-minute discovery calls.
- **PII Hygiene:** Keep raw prospect contact lists outside Git (e.g., local `data/01-vigilsite-icpe/contacts_raw.csv`, gitignored). Commit only anonymized interview notes in [`INTERVIEW_LOG.md`](INTERVIEW_LOG.md).

## 2. Five Buyer Archetypes

| # | Archetype | Exact Job Titles | Core Operational Pain | Sourcing Channel |
|---|---|---|---|---|
| 1 | **Industrial Insurers & Major Brokers** | *Directeur Souscription Dommages Entreprises*, *Head of Risk Engineering*, *Directeur Prévention* | Blind to mid-policy APMD notices (fire/sprinkler/retention failures) on hundreds of insured sites until a claim hits. | LinkedIn (`AXA XL`, `Allianz Commercial`, `Generali`, `Marsh`, `WTW/Gras Savoye`, `Verlingue`, `Diot-Siaci`). |
| 2 | **Contaminated Land / Due Diligence Consultancies (SSP)** | *Directeur Technique SSP*, *Responsable Pôle Due Diligence Environnementale* | Low-margin billable hours manually downloading and reading scanned Géorisques/RAA PDFs for every Phase 1 audit. | LNE-certified SSP directory (`Antea`, `Tauw`, `Ginger Burgeap`, `Artelia`, `Apave`, `20–150` person independents). |
| 3 | **Logistics / Industrial REITs & Brownfield Funds** | *Head of Asset Management*, *Directeur Technique / ESG*, *Directeur Investissement* | Monitoring tenant-operated ICPE (`1510`) assets for administrative closure risk or hidden soil/PFAS liabilities. | LinkedIn / annual reports (`Argan`, `Prologis FR`, `Virtuo`, `Barjane`, `Brownfields`, regional industrial REITs). |
| 4 | **EHS / ESG / CSRD / Supplier-Risk SaaS Vendors** | *CTO*, *VP Product*, *Head of Data* | Customers ask for local ICPE alerts & IED 2.0/CSRD supplier risk, but maintaining OCR + SIREN graphs is non-core. | French/EU EHS & ESG SaaS directories (`Conformis`, `BlueKanGo`, `Ecomundo`, KYB/ESG scoring tools). |
| 5 | **Environmental & Industrial M&A Law Firms** | *Associé / Counsel Droit de l'Environnement & ICPE* | Need exhaustive monitoring of APMD, sanctions, and prefectural orders by rubrique/department for advisory & deal sourcing. | Décideurs / Legal 500 Environment France (`10–60` lawyer boutiques). |

## 3. Localized French Outreach Copy (Pain-First — Zero Product Pitch)

> **Note:** Target-market French copy intended verbatim for French prospects.

```text
Objet : Suivi des APMD / rapports ICPE sur votre portefeuille [logistique / industriel / clients]

Bonjour [Prénom],

Je travaille sur la structuration des données publiques d'inspection ICPE (Géorisques + arrêtés préfectoraux de mise en demeure). En analysant les derniers arrêtés publiés sur la rubrique [ex. 1510 entrepôts / déchets / chimie], j'ai relevé [X] mises en demeure récentes comportant des non-conformités [incendie / rétention / rejets PFAS] avec délais de mise en conformité à 3–6 mois — informations uniquement présentes dans les PDF scannés, absentes des champs structurés de l'API Géorisques.

Question très directe : comment vos équipes détectent-elles aujourd'hui une mise en demeure ou un arrêté complémentaire sur [vos sites assurés / les actifs audités en Phase 1 / vos parcs loués / les fournisseurs de vos clients] ? Est-ce géré manuellement sur Géorisques, via un prestataire externe, ou pas du tout suivi en continu ?

Si le sujet vous concerne, je peux vous envoyer gratuitement l'extraction structurée (CSV/JSON) sur 10 SIRET de votre choix pour avoir votre avis critique en 15 minutes la semaine prochaine.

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
