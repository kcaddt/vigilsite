# `data.gouv.fr` National Census Dataset & Réutilisation Update Package (2025-2026 Edition)

> **Scope:** Off-site open-data update package for VigilSite (`vigilsite.com`) upgrading the live `data.gouv.fr` Companion Dataset (`6b23ade4459c5694375f4fbf`) and Réutilisation (`6b23ba098c474d1157ee30a7`) from the exploratory `N = 250` edition to the **exhaustive national `2025-2026` census** (`56 886` metropolitan Autorisation and Enregistrement ICPE sites; `3 544` establishments under APMD across all `96` departments; snapshot `2026-12-28`), paired with the updated anonymized cover [`sample/sandbox/assets/barometre-apmd-2026-cover.png`](../../sample/sandbox/assets/barometre-apmd-2026-cover.png).
> **Language discipline:** All operational instructions are written in English. Every ready-to-paste French portal block is explicitly tagged `[FR Market Copy]`.
> **Compliance invariants:** Zero personal data, zero individual company names or SIRETs in any companion file or cover image, strict Licence Ouverte Etalab v2.0 attribution, explicit non-affiliation with the French State, and neutral non-promotional copy compliant with `data.gouv.fr` CGU Art. 4.2.1 & 5.1.2.

---

## 1. Live `data.gouv.fr` Organization, Targets & Existing IDs

All upstream and VigilSite catalog entries below are verified live (`HTTP 200`) against `https://www.data.gouv.fr/api/1/`:

| Kind | Role | Live Title / Current Slug | Verified ID | Verified URL |
|---|---|---|---|---|
| **Organization** | Publisher (private org) | `VigilSite` (`vigilsite`) | `6b23aa9868706a89a7086799` | https://www.data.gouv.fr/organizations/vigilsite |
| **Dataset (VigilSite)** | Companion Dataset to update in place | `Mises en demeure ICPE (2025-2026)` | `6b23ade4459c5694375f4fbf` | https://www.data.gouv.fr/datasets/mises-en-demeure-icpe-2025-2026-agregats-exploratoires-sur-250-etablissements |
| **Réutilisation (VigilSite)** | Réutilisation to update in place | `Mises en demeure ICPE (2025-2026)` | `6b23ba098c474d1157ee30a7` | https://www.data.gouv.fr/reuses/mises-en-demeure-icpe-2025-2026-pdf-georisques-et-motifs-sur-250-etablissements |
| **Dataservice** | Upstream API #1 | `API Géorisques` (BRGM) | `672cf9b96136ac3468829100` | https://www.data.gouv.fr/dataservices/api-georisques |
| **Dataservice** | Upstream API #2 | `API Recherche d’Entreprises` (DINUM) | `672cf684c3488a0c533f7094` | https://www.data.gouv.fr/dataservices/api-recherche-dentreprises |
| **Dataset** | Upstream Official ICPE | `Installations classées pour la protection de l'environnement (ICPE) - France métropolitaine et DROM` (BRGM) | `66631f6d5ff38efa62d385ac` | https://www.data.gouv.fr/datasets/installations-classees-pour-la-protection-de-lenvironnement-icpe-france-metropolitaine-et-drom-3 |
| **Dataset** | Upstream Optional | `Base Sirene des entreprises et de leurs établissements (SIREN, SIRET)` (Insee) | `5b7ffc618b4c4169d30727e0` | https://www.data.gouv.fr/datasets/base-sirene-des-entreprises-et-de-leurs-etablissements-siren-siret |

> **DO NOT LINK — Stale 2021 Third-Party Dump:** Never attach dataset ID `5d8da992634f414b1c98117b` (`base-des-installations-classees-icpe`, `data.cquest.org`, `2021-02-28`).
> **Preserve IDs & Backlinks:** Edit the existing Dataset (`6b23ade4459c5694375f4fbf`) and Réutilisation (`6b23ba098c474d1157ee30a7`) **in place** rather than creating duplicates so existing links from `vigilsite.com` (`sources.html`, `Organization.sameAs`, `Dataset.sameAs`) keep resolving cleanly.

---

## 2. Step 1 — Update Companion Dataset (`6b23ade4459c5694375f4fbf`)

### Dataset Form Field Mapping

| `data.gouv.fr` Field | API Key / Enum | Value to Paste |
|---|---|---|
| **Titre** `[FR Market Copy]` | `title` *(max 350 chars)* | `Mises en demeure ICPE (2025-2026) — Agrégats nationaux sur 3 544 établissements` *(79 chars)* |
| **Acronyme** *(optional)* | `acronym` *(max 128 chars)* | `APMD-ICPE-2026` |
| **Description courte** `[FR Market Copy]` | `description_short` *(max 200 chars)* | Paste verbatim block below *(191 chars)* |
| **Description** `[FR Market Copy]` | `description` *(Markdown, min 100 chars)* | Paste verbatim Markdown block below |
| **Licence** | `license: lov2` | `Licence Ouverte / Open Licence version 2.0` |
| **Fréquence de mise à jour** | `frequency: punctual` | `Ponctuelle` *(keeps `update_fulfilled_in_time` green permanently)* |
| **Couverture temporelle** | `temporal_coverage` | `2025-01-02` au `2026-12-24` |
| **Couverture géographique** | `spatial.zones: ["country-subset:fr:metro"]` | `France métropolitaine` |
| **Granularité spatiale** | `spatial.granularity: fr:departement` | `Département français` |
| **Mots-clés** `[FR Market Copy]` | `tags` *(3–96 chars each)* | `icpe, georisques, dreal, mise-en-demeure, risques-industriels, seveso, ocr, environnement` |

### Dataset `Description courte` (`<= 200` chars) `[FR Market Copy]`

```text
Agrégats nationaux anonymisés sur 3 544 établissements ICPE sous APMD (2025-2026), issus de 56 886 sites Géorisques : 90,8 % de PDF scannés, 9 416 non-conformités, délais, levées et sanctions.
```

### Dataset `Description` (Markdown) `[FR Market Copy]`

```markdown
Ce jeu de données rassemble les agrégats statistiques anonymisés du Baromètre national VigilSite sur les arrêtés préfectoraux de mise en demeure (APMD) ICPE. Les arrêtés retenus ont été publiés sur [georisques.gouv.fr](https://www.georisques.gouv.fr/) entre le 2 janvier 2025 et le 24 décembre 2026, pour un instantané arrêté au 28 décembre 2026.

### Périmètre national et méthode de collecte

Le recensement couvre l'intégralité du parc ICPE soumis à Autorisation ou Enregistrement en France métropolitaine (hors DROM-COM) publié sur l'API Géorisques v1 : **56 886 établissements** (dont 52 826 comportant un numéro SIRET renseigné à 14 chiffres, soit 92,86 %).

Parmi ce parc complet, **3 544 établissements** répartis dans les **96 départements métropolitains** ont fait l'objet d'au moins un arrêté de mise en demeure publié sur Géorisques en 2025-2026 (2 008 sites en Autorisation et 1 536 en Enregistrement ; 3 460 fiches avec SIRET renseigné correspondant à 3 370 SIRET uniques, 84 établissements sans SIRET et 78 paires partageant un même SIRET). La cohorte comprend 297 sites Seveso (177 Seuil Haut, 120 Seuil Bas), 774 installations IED et 1 217 sites classés Priorité nationale.

L'historique documentaire consolidé sur ces 3 544 établissements totalise **39 531 événements** (14 189 rapports d'inspection DREAL, soit 4,0 visites en moyenne par site, et 25 342 actes administratifs).

### Lisibilité des PDF Géorisques et typologie des 9 416 non-conformités

Sur les 3 544 arrêtés APMD principaux recensés, **3 219 (90,8 %, 4,0 pages en moyenne)** sont publiés en PDF scanné image sans couche texte exploitable. En complément, un contrôle direct sur 308 rapports d'inspection DREAL natifs a montré que 21 documents (6,8 %) comportent une table de police ToUnicode corrompue empêchant l'extraction classique (`pdftotext`).

Les **9 416 non-conformités** extraites (2,66 par établissement) sont ventilées dans `barometre_icpe_2026_categories_nc.csv`. La table sépare la part des non-conformités (`nc_share_pct`, sur 9 416) de la part des établissements touchés (`sites_affected_pct`, sur 3 544) et isole la catégorie `OTHER` (1 429 constats techniques transverses : POI, équipements sous pression, électricité/foudre, carrières, ATEX, génie civil) dans le groupe `AUTRES_TECHNIQUES`.

Dans `barometre_icpe_2026_delais_nc.csv`, **6 051 prescriptions (64,3 %)** fixent un délai exprimé en mois inférieur ou égal à 3 mois (2 380 à 1 mois ou immédiat, 3 671 de 2 à 3 mois). La tranche `UNSPECIFIED` (460 prescriptions, 4,9 %) regroupe 181 dates calendaires fixes (dont 58 à 3 mois ou moins) et 279 échéances non précisées.

### Statuts publiés et mentions L.171-8

Au 28 décembre 2026, la répartition exclusive des 3 544 dossiers s'établit comme suit :
- **2 438 dossiers (68,8 %)** à échéance dépassée sans arrêté de levée publié sur Géorisques ;
- **460 dossiers (13,0 %)** en cours (échéance non échue ou non précisée) ;
- **378 dossiers (10,7 %)** disposant d'un arrêté formel de levée publié ;
- **268 dossiers (7,6 %)** assortis d'un arrêté de sanction distinct publié postérieurement à l'APMD.

L'absence d'arrêté de levée publié reflète un constat documentaire (délai de mise en ligne ou clôture par simple rapport d'inspection) et ne vaut pas preuve d'infraction persistante. En attributs transversaux, **187 arrêtés (5,3 %)** mentionnent explicitement un risque de suspension d'exploitation au titre de l'article L.171-8 (hors clause générale standard) et **59 APMD** prononcent directement une amende ou astreinte dans leur texte.

### Protection des données et secret statistique

Les fichiers ne contiennent aucune donnée personnelle, aucun numéro SIRET ou SIREN et aucune dénomination individuelle d'entreprise. Dans `barometre_icpe_2026_departements_echantillon.csv`, les **88 départements** comptant au moins 6 établissements sont détaillés individuellement (du Bas-Rhin avec 166 sites au seuil de 6 sites), tandis que les **8 départements** sous ce seuil (28 établissements) sont regroupés dans une ligne `AUTRES` afin d'écarter tout risque de ré-identification tout en réconciliant exactement les totaux (3 544 établissements, 9 416 non-conformités).

Dans `barometre_icpe_2026_rubriques_echantillon.csv`, les 10 rubriques les plus fréquentes au niveau national (en tête : `2925` avec 611 sites, `1510` avec 554 sites, `2921` avec 403 sites) ne sont pas additives car un même établissement cumule fréquemment plusieurs rubriques ICPE.

### Contenu des 6 fichiers publiés

Les 5 tables CSV sont encodées en UTF-8 sans BOM (séparateur virgule, séparateur décimal point, fins de ligne LF) pour une lecture directe dans l'explorateur tabulaire `explore.data.gouv.fr`.

| Fichier | Grain | Contenu principal |
|---|---|---|
| `barometre_icpe_2026_indicateurs_globaux.csv` | 1 ligne par indicateur | Compteurs numériques du parc national A et E (56 886 sites) et de la cohorte APMD 2025-2026 (3 544 sites) |
| `barometre_icpe_2026_categories_nc.csv` | 10 catégories | 9 416 non-conformités, `nc_share_pct` (sur 9 416), `sites_affected_pct` (sur 3 544) et `motif_group` |
| `barometre_icpe_2026_delais_nc.csv` | 6 tranches | 9 416 non-conformités par délai prescrit exprimé en mois et tranche `UNSPECIFIED` |
| `barometre_icpe_2026_rubriques_echantillon.csv` | 10 rubriques ICPE | Top 10 national multi-rubriques (`2925`, `1510`, `2921`...), statuts publiés, Seveso et IED |
| `barometre_icpe_2026_departements_echantillon.csv` | 88 départements + `AUTRES` | Ventilation départementale (seuil >= 6 sites) réconciliée à 3 544 établissements et 9 416 non-conformités |
| `barometre_icpe_2026_agregat.json` | Synthèse structurée | Métadonnées Etalab v2.0, protocole national, notes de prudence juridique et agrégats complets |

### Attribution et indépendance

Sources publiques : MTE / DREAL / BRGM (API Géorisques), DINUM (API Recherche d'entreprises) et INSEE (Base Sirene), réutilisées sous Licence Ouverte / Open Licence Etalab v2.0. VigilSite est un service privé indépendant, non affilié à l'État français. Les statistiques publiées ont une valeur strictement informative ; seul l'arrêté PDF officiel diffusé sur [georisques.gouv.fr](https://www.georisques.gouv.fr/) fait foi.
```

### 6 Main Resource Files to Replace In Place (`Remplacer le fichier` — ONE AT A TIME!)

> **CRITICAL `udata-hydra` UPLOAD RULE (verified 2026-12-17):**
> Upload/replace the **5 CSV files ONE AT A TIME (waiting ~10–15 seconds between each save)** using *Remplacer le fichier* on the existing resource IDs below. Replacing resource #1 (`1d85a218-e2a1-43c2-b6c7-606df1d142be`) cleanly clears the legacy `csv_detective:error` triggered by simultaneous batch upload on `2026-12-17` and ensures `explore.data.gouv.fr` tabular previews render cleanly on all 5 CSVs. Do **NOT** upload legacy multi-grain `barometre_icpe_2026_agregat.csv`.

| # | Existing Resource ID (Replace In Place) | Local Repository File to Upload | `Titre de la ressource` `[FR Market Copy]` | `Description de la ressource` `[FR Market Copy]` |
|---|---|---|---|---|
| **1** | `1d85a218-e2a1-43c2-b6c7-606df1d142be` | `sample/sandbox/data/datagouv/barometre_icpe_2026_indicateurs_globaux.csv` | Indicateurs globaux du recensement national (3 544 établissements ICPE, 2025-2026) | Table CSV (UTF-8 sans BOM, séparateur virgule, valeurs strictement numériques) réunissant les compteurs globaux du parc national Autorisation et Enregistrement (56 886 établissements) et de la cohorte APMD 2025-2026 (3 544 établissements, 3 370 SIRET uniques, 84 sans SIRET), instantané du 28 décembre 2026. Aucune donnée individuelle ni personnelle. |
| **2** | `47d98e2d-4c09-4f8b-bb48-6adab3979f9e` | `sample/sandbox/data/datagouv/barometre_icpe_2026_categories_nc.csv` | Répartition des 9 416 non-conformités par catégorie thématique | Table CSV (UTF-8 sans BOM) détaillant les 10 catégories de non-conformités extraites des 3 544 arrêtés APMD nationaux (9 416 prescriptions). Sépare la part des non-conformités (nc_share_pct, sur 9 416) de la part des établissements touchés (sites_affected_pct, sur 3 544) et isole les autres prescriptions techniques (POI, ESP, électricité/foudre, carrières, ATEX) dans AUTRES_TECHNIQUES. |
| **3** | `1f744991-d385-4930-aefc-e75045aa9b25` | `sample/sandbox/data/datagouv/barometre_icpe_2026_delais_nc.csv` | Répartition des 9 416 non-conformités par tranche de délai prescrit | Table CSV (UTF-8 sans BOM) ventilant les 9 416 non-conformités selon le délai de mise en conformité exprimé en mois dans l'arrêté (6 051 soit 64,3 % à 3 mois ou moins). Les 460 prescriptions de la tranche UNSPECIFIED regroupent 181 dates calendaires fixes (dont 58 à 3 mois ou moins) et 279 échéances non précisées. |
| **4** | `756e2d12-676c-4785-b3ff-a4ef8ea3c5c6` | `sample/sandbox/data/datagouv/barometre_icpe_2026_rubriques_echantillon.csv` | Top 10 national des rubriques ICPE sous mise en demeure (2025-2026) | Table CSV (UTF-8 sans BOM) détaillant les 10 rubriques ICPE les plus fréquentes dans le recensement national 2025-2026 des 3 544 établissements sous APMD (en tête : 2925 avec 611 sites, 1510 avec 554 sites, 2921 avec 403 sites). Effectifs multi-rubriques non additifs ; inclut statuts publiés, Seveso et IED. |
| **5** | `293b8062-071e-4d74-b804-0acbd792ce60` | `sample/sandbox/data/datagouv/barometre_icpe_2026_departements_echantillon.csv` | Répartition départementale des 3 544 établissements (88 départements >= 6 sites et AUTRES) | Table CSV (UTF-8 sans BOM) ventilant les 3 544 établissements sous APMD 2025-2026 sur les 88 départements métropolitains comptant au moins 6 dossiers (codes sur 2 caractères conservés, dont 01 à 09 et 2A/2B) et une ligne résiduelle AUTRES regroupant les 8 départements sous ce seuil (28 sites) pour prévenir toute ré-identification tout en réconciliant exactement 3 544 établissements et 9 416 non-conformités. |
| **6** | `8eb1b25c-1393-486b-9dee-0d6671fdce0a` | `sample/sandbox/data/barometre_icpe_2026_agregat.json` | Synthèse structurée JSON et métadonnées méthodologiques (instantané du 28 décembre 2026) | Export JSON (UTF-8) réunissant les métadonnées Licence Ouverte Etalab v2.0, le protocole de recensement national 2025-2026 (56 886 sites A et E, 3 544 sites sous APMD), les notes de prudence juridique et l'ensemble des agrégats anonymisés sans donnée individuelle ni croisement à effectif inférieur à 3. |

---

## 3. Step 2 — Update Réutilisation (`6b23ba098c474d1157ee30a7`)

> **Portal schema note (`POST /api/1/reuses/`):** `data.gouv.fr` does NOT have a `description_short` field on Réutilisations. Edit the existing Réutilisation in place so its URL and links stay unbroken.

### Réutilisation Form Field Mapping

| `data.gouv.fr` Field | API Key / Enum | Value to Paste |
|---|---|---|
| **Titre** `[FR Market Copy]` | `title` *(sweet spot 55–85 chars)* | `Baromètre national ICPE (2025-2026) : 3 544 mises en demeure et PDF Géorisques` *(78 chars)* |
| **Type** | `type: visualization` | `Visualisation` |
| **Thématique** | `topic: environment_and_energy` | `Environnement et énergie` |
| **URL** | `url` *(zero UTMs)* | `https://vigilsite.com/fr/etudes/barometre-apmd-icpe-2026/` |
| **Image de couverture** | `image` | `sample/sandbox/assets/barometre-apmd-2026-cover.png` (`1200 x 630 px`, `92 px` horizontal safe margins for `16:9` cards; updated dark Forest Green national 3 544-site map with `90,8 %` / `9 416` / `68,8 %`) |
| **API associées (Dataservices)** | `dataservices` | Keep `API Géorisques` (`672cf9b96136ac3468829100`, BRGM) + `API Recherche d’Entreprises` (`672cf684c3488a0c533f7094`, DINUM) |
| **Jeux de données associés** | `datasets` | Keep BRGM ICPE (`66631f6d5ff38efa62d385ac`) + VigilSite Companion Dataset (`6b23ade4459c5694375f4fbf`) + Insee `Base Sirene` (`5b7ffc618b4c4169d30727e0`) |
| **Mots-clés** `[FR Market Copy]` | `tags` | `icpe, georisques, dreal, mise-en-demeure, risques-industriels, seveso, ocr, environnement` |

### Réutilisation `Description` (Markdown) `[FR Market Copy]`

```markdown
Baromètre national des arrêtés préfectoraux de mise en demeure (APMD) ICPE publiés sur Géorisques du 2 janvier 2025 au 24 décembre 2026 (instantané du 28 décembre 2026). Ses agrégats anonymisés sont vérifiables dans le jeu de données ouvert associé.

### Périmètre national

Le recensement couvre l'ensemble du parc ICPE Autorisation et Enregistrement publié sur l'API Géorisques en France métropolitaine (hors DROM-COM) : **56 886 établissements** (92,86 % avec SIRET renseigné à 14 chiffres). Parmi eux, **3 544 établissements** répartis sur les **96 départements métropolitains** (2 008 Autorisations, 1 536 Enregistrements ; 297 sites Seveso, 774 IED) sont visés par un APMD 2025-2026, cumulant 39 531 événements historiques (14 189 inspections DREAL et 25 342 actes).

### Lisibilité des PDF Géorisques

Sur les 3 544 arrêtés APMD principaux, **3 219 (90,8 %, 4,0 pages en moyenne)** sont diffusés en PDF scanné image sans couche texte exploitable. En complément, un contrôle direct sur 308 rapports d'inspection DREAL natifs a mesuré 21 documents (6,8 %) affectés par une table de police ToUnicode corrompue bloquant `pdftotext`.

### Typologie des 9 416 non-conformités (2,66 par établissement)

| Catégorie | Nb | Part | Sites touchés |
|---|---:|---:|---:|
| Incendie et sprinklage | 2 442 | 25,9 % | 1 332 (37,6 %) |
| Régularisations administratives et déclaratives | 1 438 | 15,3 % | 1 124 (31,7 %) |
| Autres prescriptions techniques (POI, ESP, foudre, ATEX, carrières) | 1 429 | 15,2 % | 929 (26,2 %) |
| Rétention et confinement | 1 110 | 11,8 % | 846 (23,9 %) |
| Rejets eau et surveillance nappes | 990 | 10,5 % | 693 (19,6 %) |
| Gestion des déchets | 876 | 9,3 % | 626 (17,7 %) |
| Émissions atmosphériques | 595 | 6,3 % | 375 (10,6 %) |
| Stockages non conformes ou hors emprise | 241 | 2,6 % | 218 (6,2 %) |
| PFAS et substances dangereuses | 170 | 1,8 % | 121 (3,4 %) |
| Bruit et nuisances | 125 | 1,3 % | 112 (3,2 %) |

### Délais, levées publiées, sanctions et article L.171-8

Parmi les 9 416 prescriptions, **6 051 (64,3 %)** fixent un délai explicite de 3 mois ou moins (hors 181 dates calendaires fixes et 279 échéances non précisées). Au 28 décembre 2026, **2 438 dossiers (68,8 %)** présentent une échéance dépassée sans arrêté de levée publié sur Géorisques, **460 (13,0 %)** sont en cours, **378 (10,7 %)** disposent d'une levée publiée et **268 (7,6 %)** font l'objet d'un arrêté de sanction publié. Cet écart traduit une absence d'acte publié (délai de mise en ligne ou clôture par rapport d'inspection), non une preuve d'infraction persistante. En parallèle, **187 arrêtés (5,3 %)** citent explicitement un risque de suspension d'exploitation L.171-8 et **59** prononcent une amende ou astreinte dans leur texte.

### Attribution et indépendance

Données publiques : MTE / DREAL / BRGM (API Géorisques), DINUM (API Recherche d'entreprises) et INSEE (Base Sirene), Licence Ouverte Etalab v2.0. Agrégats sans nom d'entreprise, SIRET ni donnée personnelle. VigilSite est un service privé indépendant, non affilié à l'État français ; seul l'arrêté PDF officiel sur [georisques.gouv.fr](https://www.georisques.gouv.fr/) fait foi.
```

---

## 4. Pre-Upload Privacy, Encoding & Reconciliation Gate (Mandatory)

Run this exact command from the repository root before replacing the 6 files on `data.gouv.fr`:

```bash
uv run python -c '
import csv, io, json, re, struct
from pathlib import Path

sample = json.loads(Path("sample/sandbox/data/sample_250.json").read_text(encoding="utf-8"))
names = {r["establishment_name"].strip().lower() for r in sample["records"] if r.get("establishment_name")}
sirets = {str(r["siret"]).strip() for r in sample["records"] if r.get("siret")}

datagouv_csvs = [
    "sample/sandbox/data/datagouv/barometre_icpe_2026_indicateurs_globaux.csv",
    "sample/sandbox/data/datagouv/barometre_icpe_2026_categories_nc.csv",
    "sample/sandbox/data/datagouv/barometre_icpe_2026_delais_nc.csv",
    "sample/sandbox/data/datagouv/barometre_icpe_2026_rubriques_echantillon.csv",
    "sample/sandbox/data/datagouv/barometre_icpe_2026_departements_echantillon.csv",
]
all_files = datagouv_csvs + [
    "sample/sandbox/data/barometre_icpe_2026_agregat.json",
    "sample/sandbox/data/barometre_icpe_2026_agregat.csv",
]

header_re = re.compile(r"^[a-z][a-z0-9_]*$")
email_re = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
siret_re = re.compile(r"\b\d{14}\b")
parsed_csvs: dict[str, list[dict[str, str]]] = {}

for rel in all_files:
    raw_bytes = Path(rel).read_bytes()
    assert not raw_bytes.startswith(b"\xef\xbb\xbf"), f"UTF-8 BOM found in {rel}"
    assert b"\r" not in raw_bytes, f"CR (\\r) line ending found in {rel}"
    raw = raw_bytes.decode("utf-8")
    low = raw.lower()
    assert not [s for s in sirets if s in raw], f"SIRET leak in {rel}"
    assert not siret_re.findall(raw), f"14-digit sequence leak in {rel}"
    assert not [n for n in names if len(n) >= 6 and n in low], f"Company name leak in {rel}"
    assert not email_re.findall(raw), f"Email leak in {rel}"
    if rel.endswith(".csv"):
        rows = list(csv.reader(io.StringIO(raw)))
        assert len(rows) >= 2, f"Empty CSV: {rel}"
        header = rows[0]
        assert len(header) == len(set(header))
        for col in header:
            assert col and len(col.encode("utf-8")) <= 63 and header_re.match(col)
        for row in rows[1:]:
            assert len(row) == len(header)
        parsed_csvs[Path(rel).name] = [dict(zip(header, r)) for r in rows[1:]]
    else:
        payload = json.loads(raw)
        assert payload["sampling_design"]["is_exhaustive_national_census"] is True
        assert payload["sampling_design"]["national_ae_sites_total"] == 56886
        assert payload["global_metrics"]["total_sites"] == 3544
        assert payload["global_metrics"]["total_non_conformities"] == 9416

glob = {r["metric_code"]: float(r["value"]) for r in parsed_csvs["barometre_icpe_2026_indicateurs_globaux.csv"]}
assert glob["POOL_SITES_SCANNED"] == 56886.0
assert glob["SAMPLE_ESTABLISHMENTS"] == 3544.0
assert glob["NON_CONFORMITIES_TOTAL"] == 9416.0
assert sum(int(r["nc_count"]) for r in parsed_csvs["barometre_icpe_2026_categories_nc.csv"]) == 9416
assert sum(int(r["nc_count"]) for r in parsed_csvs["barometre_icpe_2026_delais_nc.csv"]) == 9416
dep_rows = parsed_csvs["barometre_icpe_2026_departements_echantillon.csv"]
assert len(dep_rows) == 89 and dep_rows[-1]["department_code"] == "AUTRES"
assert sum(int(r["sites_count"]) for r in dep_rows) == 3544
assert sum(int(r["nc_count"]) for r in dep_rows) == 9416
cover = Path("sample/sandbox/assets/barometre-apmd-2026-cover.png").read_bytes()
assert cover[:8] == b"\x89PNG\r\n\x1a\n" and struct.unpack(">II", cover[16:24]) == (1200, 630)
print("ALL 7 DATA FILES + 1200x630 COVER PASSED PRIVACY, ENCODING, AND 3 544 / 9 416 RECONCILIATION GATES.")
'
```

---

## 5. Step-by-Step Update Sequence on `data.gouv.fr`

1. Open Dataset [`6b23ade4459c5694375f4fbf`](https://www.data.gouv.fr/datasets/mises-en-demeure-icpe-2025-2026-agregats-exploratoires-sur-250-etablissements) -> **Modifier**.
2. Paste the updated `Titre`, `Description courte`, `Description`, and `Couverture temporelle` (`2025-01-02` au `2026-12-24`), and save metadata.
3. Under **Ressources**, replace the 6 hosted files **one by one (waiting ~10–15 s between CSV uploads)** using *Remplacer le fichier* and paste each updated title + description from the table in Section 2.
4. Open Réutilisation [`6b23ba098c474d1157ee30a7`](https://www.data.gouv.fr/reuses/mises-en-demeure-icpe-2025-2026-pdf-georisques-et-motifs-sur-250-etablissements) -> **Modifier**, paste the updated `Titre` and `Description`, upload the new [`sample/sandbox/assets/barometre-apmd-2026-cover.png`](../../sample/sandbox/assets/barometre-apmd-2026-cover.png), and save.
5. **Post-upload check (10 min later):** Confirm `quality.score == 1.0` and zero `csv_detective:error` on all 5 CSV resources via `curl -sS https://www.data.gouv.fr/api/1/datasets/6b23ade4459c5694375f4fbf/`.
