# Mini-Audit ICPE — Risque Incendie, Sprinklage & Rétention (Assureurs & Courtiers)

> **Localized French target-market copy (`01-vigilsite-icpe`).**
> *Source : Données publiques MTE / DREAL via `API Géorisques` (Licence Ouverte Etalab v2.0), instantané du `2026-12-10`. Synthèse issue d'une extraction structurée automatisée (relecture PDF recommandée avant usage contractuel).*

## Constat chiffré (échantillon 30 actes ICPE récents 2025–2026)

- **83 % (`25/30`) des PDF sont des scans image** (`24/25` renvoient `0` caractère sous extracteur texte classique) : les motifs incendie sont absents des champs structurés de `API Géorisques`.
- **Risque n° 1 détecté :** **16 non-conformités Incendie / Sprinklage** et **7 non-conformités Rétention / Confinement**, dont **43 % des actes (`13/30`)** évoquent un risque de suspension d'activité (`L.171-8`).
- **Délai d'apparition observé sur Géorisques :** `0` à `11` jours sur les APMD de nov.–déc. 2026.

## 6 signaux incendie & rétention récents extraits de PDF scannés

| Établissement (Dept / SIRET) | Date APMD (Scan) | Non-conformité incendie / rétention structurée | Échéance | Source officielle (page) |
|---|---|---|---|---|
| **CL DUNKERQUE** (`59` · `89058387500020`, `1510` / IED) | `2026-11-23` (Scan 4p) | Non-opérationnalité de la majorité des moyens de lutte incendie (désenfumage, sprinklage, RIA, portes coupe-feu, poteaux incendie). *Risque suspension.* | `6` mois | [PDF p.3](https://www.georisques.gouv.fr/webappReport/ws/installations/document/rZ9HvkScz0atJ5N3GKzzNudYBW3rBZb9) |
| **ARKEMA Lacq** (`64` · `31963279000733`, Seveso SH) | `2026-11-17` (Scan 4p) | Absence d'attestation **APSAD N12** (extinction mousse haut foisonnement liquides inflammables) + justificatifs réseau détecteurs. | `2026-12-31` | [PDF p.3](https://www.georisques.gouv.fr/webappReport/ws/installations/document/qreLjNeIDaIWJ5hXH0TEBGcux0G78GAr) |
| **S.R.P** (`01` · `48984492800031`, Déchets `271x`) | `2026-10-23` (Scan 4p) | Voie engins encombrée, poteaux incendie à 180–210 m (seuil `< 100 m`), couverture incomplète des caméras thermiques et absence d'alarme sonore. *Risque suspension.* | `3` mois | [PDF p.2](https://www.georisques.gouv.fr/webappReport/ws/installations/document/z7rNOuSpPwvql6TKq15W7s8kwg5pkZVB) |
| **BOUCHE LOGISTIQUE SAS** (`57` · `48522235000020`, `1510`) | `2026-10-15` (Scan 3p) | Débits simultanés poteaux incendie `< 60 m³/h` sur 2 h et caractéristiques défense privée non transmises au SDIS. | `3` mois | [PDF p.2](https://www.georisques.gouv.fr/webappReport/ws/installations/document/8natj5MX28yR7Zs057eP2reJJkMMgapq) |
| **SCOTT BADER** (`80` · `63172049700017`, Chimie IED) | `2026-10-06` (Scan 3p) | Rétention liquides inflammables insuffisante (présence hors rétention) et stratégie incendie ne garantissant pas l'extinction sur la zone S11. *Risque suspension.* | `3` mois | [PDF p.2](https://www.georisques.gouv.fr/webappReport/ws/installations/document/qRIiFhQlyRjcjYP80p1YlAZQGxAYI4NZ) |
| **CLEMENT 2** (`51` · `89029976100019`, `1510`) | `2026-08-14` (Scan 6p) | Accès secours bloqué par palettes, capacité bassins rétention (`846`/`1 033 m³`) non justifiée, attestations non-ruine en chaîne & toiture `BROOF t3` manquantes. | `1–2` mois | [PDF p.2–4](https://www.georisques.gouv.fr/webappReport/ws/installations/document/MMYYogX2Nasojbi7suxkaATtjtXInyxA) |

## Question ouverte (découverte)
Aujourd'hui, entre deux visites de prévention ou deux renouvellements annuels, comment vos équipes souscription / ingénierie risques détectent-elles qu'un site assuré vient de recevoir une mise en demeure pour sprinklage défaillant ou attestation APSAD manquante ?

*Offre test gratuit : envoyez 10 SIRET de votre choix pour recevoir le fichier CSV/JSON équivalent avec numéros de page et liens PDF.*
