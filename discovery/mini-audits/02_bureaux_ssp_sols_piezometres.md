# Mini-Audit ICPE — Passifs Sols, Eaux Souterraines & Déchets (Bureaux d'Études SSP)

> **Localized French target-market copy (`01-vigilsite-icpe`).**
> *Source : Données publiques MTE / DREAL via `API Géorisques` (Licence Ouverte Etalab v2.0), instantané du `2026-12-10`. Synthèse issue d'une extraction structurée automatisée (relecture PDF recommandée avant usage contractuel).*

## Pourquoi ce sujet coûte des heures non facturables en Phase 1 / Due Diligence

- Sur **30 actes récents (2025–2026)** analysés, **83 % (`25/30`) sont des PDF scannés image** (`0` texte extractible sans OCR), alors que les signaux critiques SSP (piézomètres manquants, rapport de base IED incomplet, défaut d'étanchéité de bassins lixiviats, stockage sur parcelles non autorisées) ne figurent **que** dans le corps des arrêtés.
- **98,95 %** des 382 sites sondés sur `API Géorisques v1` disposent d'un `SIRET` valide, permettant un pré-screening automatisé par liste de sites/SIRET avant audit terrain.

## 6 signaux SSP / Sols & Eaux souterraines extraits de PDF récents

| Établissement (Dept / SIRET) | Date APMD (Scan) | Signal SSP / Pollution structuré | Échéance | Source officielle (page) |
|---|---|---|---|---|
| **ROQUETTE FRÈRES** (`80` · `35720005400074`, Seveso SH / IED) | `2026-10-30` (Scan 4p) | Réseau piézométrique non conforme (`3` piézomètres au lieu de `5`) et défaut de surveillance de la qualité des eaux souterraines en aval des zones d'épandage. | `6` mois | [PDF p.2](https://www.georisques.gouv.fr/webappReport/ws/installations/document/xgvuHQIgwE65RAkojZtB0LqMqs2vMRmI) |
| **INOVYN FRANCE** (`39` · `62578013500038`, Seveso SH / IED) | `2026-10-12` (Natif 6p) | Accumulation au sol de suies de décokage (déchets dangereux) exposées aux intempéries + **rapport de base IED (`R.515-59`) incomplet** sans mesures sols/eaux souterraines. | `6` mois | [PDF p.4](https://www.georisques.gouv.fr/webappReport/ws/installations/document/6cmjASDamPTDkqZaCvSwEQRlaCkpzoTa) |
| **LEFRANT RUBCO** (`80` · `30548007100011`, Chimie IED) | `2026-10-12` (Scan 4p) | Absence de surveillance des eaux souterraines, étude hydrologique non actualisée et absence de nouveaux points de prélèvement. *Risque suspension.* | `3` mois | [PDF p.2](https://www.georisques.gouv.fr/webappReport/ws/installations/document/UNWVhfrWpV0XlQ0D0Rr9hy4AaGSpxRxG) |
| **COVED PAPREC** (`87` · `34340353101017`, Déchets) | `2026-09-30` (Scan 3p) | Débordement d'îlots et **dissémination de déchets de bois contenant des substances dangereuses sur une aire engazonnée**. | `1` mois | [PDF p.2](https://www.georisques.gouv.fr/webappReport/ws/installations/document/j1pw2ahJjTge97hTshhR6V8AycrP3jVv) |
| **ECOPOLE DE LAMBERT** (`31` · `80782657300014`, Déchets IED) | `2026-09-10` (Scan 5p) | Hauteur maximale de lixiviats dépassant la couche drainante + contrôle d'étanchéité du bassin de lixiviats et stabilité des ouvrages requis. *Risque suspension.* | `2–6` mois | [PDF p.4](https://www.georisques.gouv.fr/webappReport/ws/installations/document/V4HL6Un2UHYV3DesTcXeg21WyLk21PuN) |
| **RECYGYPSE** (`34` · `79127743700012`, Déchets) | `2026-09-08` (Scan 4p) | Défaut d'étanchéité du bassin d'effluents aqueux + **utilisation de parcelles cadastrales non autorisées (`OA 1197`, `OA 0060`)** pour stockage bois/refus. | `2–3` mois | [PDF p.2](https://www.georisques.gouv.fr/webappReport/ws/installations/document/xaYsZ0IQU2a6oUCdTVskYKWabryplR8j) |

## Question ouverte (découverte)
Combien de temps vos ingénieurs SSP passent-ils par dossier Phase 1 / due diligence multi-sites à ouvrir et lire manuellement les PDF scannés de `Géorisques` — et quel gain réel représenterait un export structuré cité à la page avec lien direct vers chaque arrêté ?

*Offre test gratuit : envoyez 10 SIRET de votre choix pour recevoir l'extraction structurée CSV/JSON correspondante.*
