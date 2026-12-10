# Mini-Audit Technique — API / Webhook ICPE Clé en Main (Éditeurs SaaS EHS, ESG & KYB)

> **Localized French target-market copy (`01-vigilsite-icpe`).**
> *Source : Sonde technique live `API Géorisques v1` + `recherche-entreprises.api.gouv.fr` + `GLEIF` (`2026-12-10`, Licence Ouverte Etalab v2.0 & CC0). Zéro donnée personnelle GDPR.*

## Pourquoi maintenir ce pipeline en interne coûte cher à un éditeur SaaS

1. **83,3 % des PDF APMD (`25/30`) sont des scans image** (`24/25` renvoient `0` caractère sous `pdftotext`) : impossible d'exploiter `API Géorisques` seule pour déclencher des alertes ESG/CSRD, risque fournisseur ou conformité incendie.
2. **Quirks d'ingestion amont réels :** `API Géorisques v1` (sans clé) coupe périodiquement les flux chunked volumineux derrière F5 BIG-IP (`IncompleteRead`) et **écrase `date_maj`** à chaque mise à jour (aucun historique natif de première apparition sans polling continu).
3. **Coût unitaire maîtrisé une fois mutualisé :** moyenne mesurée de **`4,23` pages/PDF** (`0,785 Mo`), couverture `SIRET` de **`98,95 %`** (`378/382` sites, `30/30` actifs dans DINUM), fraîcheur **`0–11` jours** sur les APMD nov.–déc. 2026.
4. **Résolution parente Open Data (0 PII) :** combinaison gratuite DINUM dirigeants « personne morale » (`~43–47 %` sur SAS/SCI) + `GLEIF` LEI (`33 %` sur grands industriels/SA) + texte PDF.

## Exemples de signaux fournisseurs / ESG prêts pour webhook JSON

| Fournisseur / Site (SIRET · Statut) | Date APMD | Signal JSON exploitable dans votre produit (page) | Impact client SaaS |
|---|---|---|---|
| **PROFER Marseille** (`33136533800010` · IED) | `2026-11-09` (Scan 4p) | `[CRITICAL] WASTE_MANAGEMENT` — `6 630 t` en 2026 (`~72 000 t` sur 2020–2026) confiées à un prestataire sans autorisation (`L.541-2`, amende mentionnée `15 000 EUR`). [PDF p.2](https://www.georisques.gouv.fr/webappReport/ws/installations/document/LDyx6wBhthFGao2dQrxrPXaJaWG7pxw7) | Risque chaîne déchets / responsabilité producteur & CSRD. |
| **ETEX FRANCE BUILDING PERFORMANCE** (`56262077300548`) | `2026-08-27` (Scan 6p) | `[MAJOR] AIR_EMISSIONS_VLE` — Rejets poussières à **`1 348 mg/Nm³`** contre `30 mg/Nm³` autorisés (**45× la VLE**) + absence d'autosurveillance > 1 an. [PDF p.3](https://www.georisques.gouv.fr/webappReport/ws/installations/document/vZwayiqJGjnEyc3nQVI4WEF3dIgtJnE9) | Alerte ESG / pollution air (`IED 2.0`). |
| **Syensqo France** (`35217016100074` · Seveso SH / IED) | `2026-10-12` (Scan 5p) | `[MAJOR] AIR_EMISSIONS_VLE` — Mise en demeure **sans délai** pour rejets de suies non filtrés (atelier VF2). *Risque suspension.* [PDF p.3](https://www.georisques.gouv.fr/webappReport/ws/installations/document/beSRg6XJNwKajNE8LflF57frrKIIPdb3) | Risque rupture fournisseur critique (chimie). |
| **GREIF Plastics St-Etienne** (`38215094400025` · IED) | `2026-09-25` (Scan 2p) | `[MAJOR] UNLABELED_OR_ILLEGAL_STORAGE` — Dépassement des volumes autorisés de **fluor** (rubrique `4713`). *Risque suspension.* [PDF p.1–2](https://www.georisques.gouv.fr/webappReport/ws/installations/document/x7Zep9Nm69AVt4AxxbApnBHIegAzkLO6) | Risque conformité substances dangereuses. |
| **IDDEO / Ex ESIANE** (`90910833400022` · IED) | `2026-09-16` (Scan 4p) | `[MAJOR] OTHER` — Rappel de marché sur soupapes de sécurité `ATM Instruments` (`AM 06/03/2025`) + suivi équipements sous pression incomplet. [PDF p.2](https://www.georisques.gouv.fr/webappReport/ws/installations/document/60CUPVGYn4HWtjyVKKfrc5tj6aKn8182) | Risque sûreté industrielle / continuité site. |

## Contrat de donnée livrable (API REST / Webhook / MCP)
Chaque événement retourne : `site_id` (`AIOT`), `siret`, `siren`, `regime`, `seveso_status`, `is_ied`, `rubriques[]`, `act_type`, `act_date`, `non_conformities[]` (`category`, `severity`, `summary`, `compliance_deadline`, `referenced_article`, `source_pdf_page`), `financial_exposure`, `verbatim_excerpt` (zéro PII), et `source_pdf_url`.

## Question ouverte (découverte)
Vos clients demandent-ils aujourd'hui une veille réglementaire locale sur leurs sites ou fournisseurs industriels français/européens (`ICPE` / `IED 2.0`) — et préféreriez-vous consommer un flux JSON/Webhook facturé au volume de SIRET plutôt que maintenir l'OCR et le parsing en interne ?
