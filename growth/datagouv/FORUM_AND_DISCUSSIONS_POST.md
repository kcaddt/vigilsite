# `data.gouv.fr` & `forum.data.gouv.fr` Open-Data Community Drafts

> **Scope:** Strictly factual, zero-pitch open-data contributions for `01-vigilsite-icpe` intended for early January 2027 (`Jan 6`, once BRGM and `data.gouv.fr` teams return from holiday and after the exhaustive 2026 census refreshes the dataset).
> **Editorial guardrails:** Zero commercial pitch, zero DREAL criticism, zero `&`, zero em-dashes in French copy, zero personal PII, and transparent disclosure of the `sample_250.json` sampling protocol until swapped with `census_2026.py` totals.
> **Prerequisites before posting:**
> 1. Confirm `5/5` CSVs on dataset `6b23ade4459c5694375f4fbf` show `analysis:parsing:parquet_url` (`quality.score = 1.0`).
> 2. Replace the `250`-site exploratory placeholders with the exhaustive `2026` census totals (`Jan 4–5, 2027`).

---

## 1. Technical Feedback Comment — BRGM `API Géorisques` Dataservice (`672cf9b96136ac3468829100`) `[FR Market Copy]`

**Target page:** `https://www.data.gouv.fr/dataservices/api-georisques/` (section *Discussions*)  
**Suggested title:** `Retour d'expérience API v2 : couverture HTML Arrêtify sur les actes de police et tables ToUnicode`

```text
Bonjour à l'équipe BRGM / Géorisques,

Merci pour la mise à disposition de l'API Géorisques v2 et du format HTML Arrêtify. En réutilisant l'API pour constituer un jeu de données agrégé ouvert sur les mises en demeure ICPE (publié sur data.gouv.fr), nous avons relevé deux points techniques reproductibles qui peuvent intéresser les équipes en charge de la chaîne de publication :

1. Couverture HTML Arrêtify (Accept: text/html) strictement limitée aux actes d'exploitation : sur 250 établissements ICPE vérifiés le 16 décembre 2026 (1 967 documents au total), 97,7 % des arrêtés d'exploitation et de prescriptions (1 204 sur 1 232) sont disponibles en HTML structuré, mais 0,0 % des actes de police (0 sur 596, dont 0 sur 405 AP mise en demeure et 0 sur 51 arrêtés de levée). Pour les PDF, 90,4 % des 250 mises en demeure primaires analysées sont des scans image sans couche texte. [TODO_JAN2027: ajouter le décompte exhaustif 2026.]

2. Tables de polices ToUnicode CMap corrompues sur une minorité de PDF natifs : sur 311 rapports d'inspection et actes complémentaires natifs testés, 21 fichiers (6,8 %) sont lisibles visuellement mais renvoient des chaînes de symboles inexploitables sous pdftotext (ratio alphabétique inférieur à 0,21 contre plus de 0,86 sur les fichiers sains).

Savez-vous si l'extension d'Arrêtify aux arrêtés de mise en demeure et de levée figure dans la feuille de route 2027 ? Si utile, nous pouvons transmettre la liste des identifiants de documents concernés par les tables ToUnicode corrompues.

Le jeu de données agrégé et la note méthodologique (sans noms d'exploitants) sont accessibles ici :
https://www.data.gouv.fr/datasets/mises-en-demeure-icpe-2025-2026-agregats-exploratoires-sur-250-etablissements

Bien cordialement,
Équipe VigilSite
```

---

## 2. Showcase & Featured-Reuse Request — `forum.data.gouv.fr` `[FR Market Copy]`

**Target venue:** `https://forum.data.gouv.fr/` (catégorie *Réutilisations* / *Partage*)  
**Suggested title:** `Jeu de données et réutilisation : mises en demeure ICPE sur Géorisques (motifs, délais et part de PDF scannés)`

```text
Bonjour à toutes et à tous,

Nous partageons une réutilisation et un jeu de données agrégé publiés sous Licence Ouverte Etalab v2.0 à partir de l'API Géorisques (BRGM), du jeu de données ICPE officiel et de l'API Recherche d'entreprises (DINUM).

Point de départ : sur les métadonnées d'identification, l'API Géorisques est très complète (96,41 % de SIRET renseignés à 14 chiffres sur 2 700 sites sondés). En revanche, le contenu des arrêtés de mise en demeure reste difficilement exploitable à grande échelle : 90,4 % des 250 arrêtés primaires analysés sont des PDF scannés en image, et la conversion HTML Arrêtify disponible en API v2 couvre 97,7 % des arrêtés d'exploitation (1 204 sur 1 232) contre 0,0 % des actes de police (0 sur 596). [TODO_JAN2027: actualiser avec les chiffres du recensement exhaustif 2026.]

Ce qui est ouvert et réutilisable (5 CSV normalisés et un fichier JSON, strictement agrégés, sans nom d'entreprise ni coordonnée personnelle) :
- indicateurs globaux (taux de scan, échéances dépassées sans levée publiée, risque de suspension L.171-8) ;
- répartition des non-conformités par catégorie thématique (incendie, rétention, eau, déchets, régularisation, air, bruit, PFAS) ;
- répartition par tranche de délai prescrit ;
- découpages par département (seuil de 6 établissements minimum et ligne AUTRES) et par rubrique ICPE.

Note méthodologique importante : cette première édition repose sur un échantillon stratifié non probabiliste de 250 établissements (246 SIRET uniques) et ne constitue pas un classement national. [TODO_JAN2027: remplacer par la mention de l'édition 2026 exhaustive.]

- Réutilisation : https://www.data.gouv.fr/reuses/mises-en-demeure-icpe-2025-2026-pdf-georisques-et-motifs-sur-250-etablissements
- Jeu de données (5 CSV + JSON) : https://www.data.gouv.fr/datasets/mises-en-demeure-icpe-2025-2026-agregats-exploratoires-sur-250-etablissements

Tous les retours méthodologiques sont les bienvenus (et si la réutilisation paraît pertinente à l'équipe éditoriale pour une mise en avant, nous restons disponibles).
```
