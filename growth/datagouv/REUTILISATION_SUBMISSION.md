# `data.gouv.fr` Companion Exploratory Dataset & Réutilisation Submission Package

> **Scope:** Off-site open-data publication package for VigilSite (`01-vigilsite-icpe`) under Decision 1 Option A (**Companion Exploratory Tidy Dataset** + **Réutilisation**) and Decision 2 Option 1 (dedicated anonymized cover `barometre-apmd-2026-cover.png`).
> **Language discipline:** All operational instructions are written in English. Every ready-to-paste French portal block is explicitly tagged `[FR Market Copy]`.
> **Compliance invariants:** Zero personal data, zero individual company names or SIRETs in any companion file or cover image, strict Licence Ouverte Etalab v2.0 attribution, explicit non-affiliation with the French State, and neutral non-promotional copy compliant with `data.gouv.fr` CGU Art. 4.2.1 & 5.1.2.

---

## 1. Verified Live `data.gouv.fr` Upstream Targets & Organization Setup

All upstream catalog entries below were verified live (`HTTP 200`) against `https://www.data.gouv.fr/api/1/`. A `data.gouv.fr` Réutilisation accepts both **Dataservices (APIs)** and **Datasets** simultaneously (`dataservices` + `datasets`).

| Kind | Role | Exact Live Title | Verified ID | Organization (Badges) | Verified URL |
|---|---|---|---|---|---|
| **Dataservice** | Primary API #1 | `API Géorisques` | `672cf9b96136ac3468829100` | Bureau de Recherches Géologiques et Minières (`certified`, `public-service`) | https://www.data.gouv.fr/dataservices/api-georisques |
| **Dataservice** | Primary API #2 | `API Recherche d’Entreprises` | `672cf684c3488a0c533f7094` | Direction interministérielle du numérique (`public-service`) | https://www.data.gouv.fr/dataservices/api-recherche-dentreprises |
| **Dataset** | Official ICPE #1 | `Installations classées pour la protection de l'environnement (ICPE) - France métropolitaine et DROM` | `66631f6d5ff38efa62d385ac` | Bureau de Recherches Géologiques et Minières (`certified`, `public-service`) | https://www.data.gouv.fr/datasets/installations-classees-pour-la-protection-de-lenvironnement-icpe-france-metropolitaine-et-drom-3 |
| **Dataset** | Official Secondary (optional) | `Base Sirene des entreprises et de leurs établissements (SIREN, SIRET)` | `5b7ffc618b4c4169d30727e0` | Institut national de la statistique et des études économiques (Insee) (`certified`, `public-service`) | https://www.data.gouv.fr/datasets/base-sirene-des-entreprises-et-de-leurs-etablissements-siren-siret |
| **Dataset** | Companion Self-Link | `Mises en demeure ICPE (2025-2026) — Agrégats exploratoires sur 250 établissements` | *(generated in Step 1)* | `VigilSite` | *(generated on publish in Step 1)* |

> **DO NOT LINK — Stale 2021 Third-Party Dump:** Never attach dataset ID `5d8da992634f414b1c98117b` (`base-des-installations-classees-icpe`, published by private user Christian Quest / `data.cquest.org`, last updated `2021-02-28`). VigilSite never queried that archive, and linking a 2021 community dump undermines a 2025–2026 study when the certified BRGM dataset (`66631f6d5ff38efa62d385ac`) and `API Géorisques` (`672cf9b96136ac3468829100`) are live and updated daily.

### Organization Setup (`vigilsite`)

- **Slug availability:** `/api/1/organizations/vigilsite/` returned `HTTP 404` (`0` search matches) — slug **`vigilsite`** is available.
- **Account posture (CGU Art. 4.2.4):** Create **VigilSite** as a standard **private organization** linked to `https://vigilsite.com/` with the clean brand mark (`/favicon.svg` exported as square PNG) and zero residential or private personal contact details.
- **Do NOT request `public-service` certification.**
- **Immediate publication rule:** Publish the Companion Dataset (Step 1) and the Réutilisation (Step 2) in the same session right after creating the organization so the profile is never flagged as an empty organization.

---

## 2. Step 1 — Companion Exploratory Dataset (`Publier -> Un jeu de données`)

Publish the Companion Dataset **first** so it receives a canonical `data.gouv.fr` ID and URL that can be self-linked immediately in Step 2. All field values below match live `POST /api/1/datasets/` enums and are configured to achieve `quality.score = 1.0 / 1.0`.

### Dataset Form Field Mapping

| `data.gouv.fr` Field | API Key / Enum | Value to Paste |
|---|---|---|
| **Titre** `[FR Market Copy]` | `title` *(max 350 chars)* | `Mises en demeure ICPE (2025-2026) — Agrégats exploratoires sur 250 établissements` *(81 chars)* |
| **Acronyme** *(optional)* | `acronym` *(max 128 chars)* | `APMD-ICPE-2026` |
| **Description courte** `[FR Market Copy]` | `description_short` *(max 200 chars — exists on Dataset)* | Paste verbatim block below *(182 chars)* |
| **Description** `[FR Market Copy]` | `description` *(Markdown, min 100 chars)* | Paste verbatim Markdown block below |
| **Licence** | `license: lov2` | `Licence Ouverte / Open Licence version 2.0` |
| **Fréquence de mise à jour** | `frequency: punctual` | `Ponctuelle` *(keeps `update_fulfilled_in_time` green permanently)* |
| **Couverture temporelle** | `temporal_coverage` | `2025-01-21` au `2026-12-11` |
| **Couverture géographique** | `spatial.zones: ["country-subset:fr:metro"]` | `France métropolitaine` *(select metropolitan France, NOT `country:fr` which includes DROM)* |
| **Granularité spatiale** | `spatial.granularity: fr:departement` | `Département français` *(select `Département français`, NOT bare `Département`)* |
| **Mots-clés** `[FR Market Copy]` | `tags` *(3–96 chars each)* | `icpe, georisques, dreal, mise-en-demeure, risques-industriels, seveso, ocr, environnement` |

### Dataset `Description courte` (`<= 200` chars) `[FR Market Copy]`

```text
Agrégats anonymisés sur 250 établissements ICPE (2025-2026), issus d'un échantillon stratifié non probabiliste Géorisques : lisibilité des PDF, 544 non-conformités, délais et levées.
```

### Dataset `Description` (Markdown) `[FR Market Copy]`

```markdown
Ce jeu de données rassemble les agrégats statistiques d'une étude exploratoire publiée par VigilSite sur les arrêtés préfectoraux de mise en demeure (APMD) ICPE. Les arrêtés retenus ont été diffusés sur [georisques.gouv.fr](https://www.georisques.gouv.fr/) entre le 21 janvier 2025 et le 7 décembre 2026, pour un instantané arrêté au 11 décembre 2026.

### Protocole et limites d'échantillonnage

Un sondage préalable couvre 2 700 établissements ICPE dans les 13 régions métropolitaines (96,41 % avec SIRET valide ; 15 099 actes et inspections). Sur cette base, un échantillon exploratoire stratifié non probabiliste de 250 établissements a été constitué sur 66 départements. Il correspond à 246 SIRET uniques, 2 établissements sans SIRET renseigné et 2 paires partageant un même SIRET.

L'échantillon réunit 50 sites pré-sélectionnés par filière (entrepôts 1510, déchets, chimie et agroalimentaire) et 200 sites à quotas régionaux égaux avec arrêt précoce selon l'API. Ce protocole explique la concentration en Seine-et-Marne ou en Eure-et-Loir face aux Bouches-du-Rhône ou au Rhône. Ces tables ne constituent ni un recensement ni un classement national.

### Périmètre et précisions méthodologiques

L'échantillon compte 149 sites en Autorisation et 101 en Enregistrement. Il comprend 30 sites Seveso (15 Seuil Haut, 15 Seuil Bas), 62 sites IED et 94 sites Priorité nationale. L'historique documentaire reconstitué totalise 3 136 événements (1 202 inspections et 1 934 actes), complétés par 426 documents traités par OCR sur 248 des 250 établissements.

Sur les 250 arrêtés APMD, 226 (90,4 %, 4,0 pages en moyenne) sont des PDF scannés sans couche texte. Un sondage préalable sur 262 PDF mesurait 4,02 pages et 0,97 Mo en moyenne. En complément, 21 des 308 rapports d'inspection DREAL natifs (6,8 %, mesuré directement sur les PDF Géorisques) présentent une table ToUnicode corrompue empêchant l'extraction par pdftotext.

Les 544 non-conformités (2,18 par établissement) figurent dans `barometre_icpe_2026_categories_nc.csv`. La table sépare la part des non-conformités (`nc_share_pct`, sur 544) de la part des établissements concernés (`sites_affected_pct`, sur 250). La catégorie `OTHER` (96 non-conformités techniques : POI, équipements sous pression, électricité/foudre, carrières, ATEX, génie civil) est isolée dans le groupe `AUTRES_TECHNIQUES`.

Dans `barometre_icpe_2026_delais_nc.csv`, les tranches mensuelles couvrent les délais exprimés en mois (333 prescriptions, soit 61,2 %, à 3 mois ou moins). La tranche `UNSPECIFIED` (59 prescriptions) regroupe 29 dates calendaires fixes (dont 10 à 3 mois ou moins de la date de l'arrêté) et 30 échéances non précisées.

Au 11 décembre 2026, 170 dossiers (68,0 %) ont une échéance échue sans arrêté de levée publié sur Géorisques (65 en cours, 15 levées publiées). Cet écart reflète une absence d'acte publié (délai de mise en ligne ou clôture par rapport d'inspection), et non une preuve d'infraction persistante. Soixante arrêtés (24,0 %) mentionnent un risque de suspension au titre de l'article L. 171-8. Trois prononcent une amende administrative (6 000 €, 10 000 € et 15 000 €) dans leur propre texte, pour 0 arrêté de sanction distinct publié postérieurement à l'APMD suivi.

### Protection des données et secret statistique

Les fichiers ne contiennent aucune donnée personnelle, aucun numéro SIRET ou SIREN et aucune dénomination individuelle d'entreprise. Dans `barometre_icpe_2026_departements_echantillon.csv`, seuls les 17 départements comptant au moins 6 établissements sont affichés individuellement. Les 49 autres départements (114 établissements) sont regroupés dans une ligne `AUTRES` afin d'écarter tout risque de ré-identification tout en réconciliant les totaux (250 établissements, 544 non-conformités).

Dans `barometre_icpe_2026_rubriques_echantillon.csv`, un même établissement relève souvent de plusieurs rubriques ICPE ; la somme des effectifs dépasse donc 250. Les rubriques 2662 et 2663 sont à égalité au dixième rang (24 établissements et 48 non-conformités chacune), la rubrique 2663 figurant dans la table.

### Contenu des 6 fichiers publiés

Les 5 tables CSV sont encodées en UTF-8 sans BOM (séparateur virgule, séparateur décimal point, fins de ligne LF) pour une lecture directe dans l'explorateur tabulaire.

| Fichier | Grain | Contenu principal |
|---|---|---|
| `barometre_icpe_2026_indicateurs_globaux.csv` | 1 ligne par indicateur | Compteurs numériques du sondage amont (2 700 sites) et de l'échantillon (250 établissements) |
| `barometre_icpe_2026_categories_nc.csv` | 10 catégories | 544 non-conformités, `nc_share_pct` (sur 544), `sites_affected_pct` (sur 250) et `motif_group` |
| `barometre_icpe_2026_delais_nc.csv` | 6 tranches | 544 non-conformités par délai prescrit exprimé en mois et tranche `UNSPECIFIED` |
| `barometre_icpe_2026_rubriques_echantillon.csv` | 10 rubriques ICPE | Composition multi-rubriques de l'échantillon, statuts publiés, Seveso et IED |
| `barometre_icpe_2026_departements_echantillon.csv` | 17 départements + `AUTRES` | Composition départementale (seuil >= 6 sites) réconciliée à 250 établissements et 544 non-conformités |
| `barometre_icpe_2026_agregat.json` | Synthèse structurée | Métadonnées Etalab v2.0, protocole détaillé, notes de prudence juridique et agrégats complets |

### Attribution et indépendance

Sources publiques : MTE / DREAL / BRGM (API Géorisques), DINUM (API Recherche d'entreprises) et INSEE (Base Sirene), réutilisées sous Licence Ouverte / Open Licence Etalab v2.0. VigilSite est un service privé indépendant, non affilié à l'État français. Les statistiques publiées ont une valeur strictement informative ; seul l'arrêté PDF officiel diffusé sur [georisques.gouv.fr](https://www.georisques.gouv.fr/) fait foi.
```

### 6 Main Resource Files to Upload Directly (`filetype: "file"`, `type: "main"`)

> **Critical upload rules for `quality.score = 1.0` & automatic `explore.data.gouv.fr` preview:**
> 1. **Upload all 6 files directly as hosted files** (NOT as remote HTTPS URLs). Hosting on `static.data.gouv.fr` guarantees `all_resources_available = true`, avoids external crawler backoff/CORS issues, and triggers immediate Tabular API / Parquet / `explore.data.gouv.fr` profiling (no `datapackage.json` required).
> 2. **Enter a non-empty `Description` for EVERY single resource** (required for `quality.resources_documentation = true`).
> 3. **Do NOT upload legacy multi-grain `barometre_icpe_2026_agregat.csv` to `data.gouv.fr`.** It remains published on `https://vigilsite.com/data/barometre_icpe_2026_agregat.csv` solely for backward compatibility.

| # | Local Repository File to Upload | `Titre de la ressource` `[FR Market Copy]` | `Description de la ressource` `[FR Market Copy]` |
|---|---|---|---|
| **1** | `niches/01-vigilsite-icpe/sample/sandbox/data/datagouv/barometre_icpe_2026_indicateurs_globaux.csv` | Indicateurs globaux de l'échantillon (250 établissements ICPE, 2025-2026) | Table CSV (UTF-8 sans BOM, séparateur virgule, valeurs strictement numériques) réunissant les compteurs globaux du sondage amont (2 700 établissements) et de l'échantillon exploratoire de 250 établissements ICPE (246 SIRET uniques, 2 sans SIRET renseigné), à la date de l'instantané du 11 décembre 2026. Aucune donnée individuelle ni personnelle. |
| **2** | `niches/01-vigilsite-icpe/sample/sandbox/data/datagouv/barometre_icpe_2026_categories_nc.csv` | Répartition des 544 non-conformités par catégorie thématique | Table CSV (UTF-8 sans BOM) détaillant les 10 catégories de non-conformités extraites des 250 arrêtés (544 prescriptions). Sépare la part des non-conformités (nc_share_pct, sur 544) de la part des établissements concernés (sites_affected_pct, sur 250) et isole les autres prescriptions techniques (POI, équipements sous pression, électricité/foudre, carrières, ATEX) dans le groupe AUTRES_TECHNIQUES. |
| **3** | `niches/01-vigilsite-icpe/sample/sandbox/data/datagouv/barometre_icpe_2026_delais_nc.csv` | Répartition des 544 non-conformités par tranche de délai prescrit | Table CSV (UTF-8 sans BOM) ventilant les 544 non-conformités selon le délai de mise en conformité exprimé en mois dans l'arrêté. Les 59 prescriptions de la tranche UNSPECIFIED regroupent 29 dates calendaires fixes (dont 10 à 3 mois ou moins de la date de l'arrêté) et 30 échéances non précisées. |
| **4** | `niches/01-vigilsite-icpe/sample/sandbox/data/datagouv/barometre_icpe_2026_rubriques_echantillon.csv` | Composition de l'échantillon par rubrique ICPE (10 principales rubriques) | Table CSV (UTF-8 sans BOM) décrivant les 10 rubriques ICPE les plus présentes dans l'échantillon stratifié non probabiliste de 250 établissements (composition d'échantillon influencée par la pré-sélection de 50 sites par filière, et non classement national). Un site relevant souvent de plusieurs rubriques, les effectifs ne sont pas additifs ; la rubrique 2663 figure au dixième rang à égalité avec la rubrique 2662 (24 établissements et 48 non-conformités chacune). |
| **5** | `niches/01-vigilsite-icpe/sample/sandbox/data/datagouv/barometre_icpe_2026_departements_echantillon.csv` | Composition de l'échantillon par département (seuil >= 6 sites et ligne AUTRES) | Table CSV (UTF-8 sans BOM) ventilant les 250 établissements sur les 17 départements comptant au moins 6 dossiers (codes départementaux conservés sur 2 caractères, dont 06) et une ligne résiduelle AUTRES regroupant les 49 autres départements (114 sites) afin d'écarter tout risque de ré-identification tout en réconciliant exactement les totaux (250 établissements, 544 non-conformités). Reflète le protocole par quotas régionaux égaux à arrêt précoce, et non un classement national. |
| **6** | `niches/01-vigilsite-icpe/sample/sandbox/data/barometre_icpe_2026_agregat.json` | Synthèse structurée JSON et métadonnées méthodologiques (instantané du 11 décembre 2026) | Export JSON (UTF-8) réunissant les métadonnées Licence Ouverte Etalab v2.0, le protocole d'échantillonnage non probabiliste, les notes de prudence juridique (échéances sans levée publiée, 3 amendes administratives prononcées dans le texte d'arrêté contre 0 arrêté de sanction distinct postérieur, mesure directe des tables ToUnicode) et l'ensemble des agrégats sans donnée individuelle ni croisement à effectif inférieur à 3. |

---

## 3. Step 2 — Réutilisation (`Publier -> Une réutilisation`)

> **Portal schema note (`POST /api/1/reuses/`):** `data.gouv.fr` **does NOT have** a `Résumé court` / `description_short` field on Réutilisations (unlike Datasets). Required fields are strictly `title`, `type`, `topic`, `url`, and `description`, plus optional `image`, `dataservices`, `datasets`, and `tags`.

### Réutilisation Form Field Mapping

| `data.gouv.fr` Field | API Key / Enum | Value to Paste |
|---|---|---|
| **Titre** `[FR Market Copy]` | `title` *(sweet spot 55–85 chars)* | `Mises en demeure ICPE (2025-2026) : PDF Géorisques et motifs sur 250 établissements` *(83 chars)* |
| **Type** | `type: visualization` | `Visualisation` *(note: `Article` and `Étude` do NOT exist in `data.gouv.fr`)* |
| **Thématique** | `topic: environment_and_energy` | `Environnement et énergie` *(note: `Environnement et ressources` does NOT exist)* |
| **URL** | `url` *(globally unique, zero UTMs)* | `https://vigilsite.com/fr/etudes/barometre-apmd-icpe-2026/` |
| **Image de couverture** | `image` | `niches/01-vigilsite-icpe/sample/sandbox/assets/barometre-apmd-2026-cover.png` (`1200 x 630 px`, `382 KB`, `86 px` horizontal safe margin for `16:9` cards; dark Forest Green cartographic cover with real 250-site map) |
| **API associées (Dataservices)** | `dataservices` | 1. `API Géorisques` (`672cf9b96136ac3468829100`, BRGM)<br>2. `API Recherche d’Entreprises` (`672cf684c3488a0c533f7094`, DINUM) |
| **Jeux de données associés** | `datasets` | 1. `Installations classées pour la protection de l'environnement (ICPE) - France métropolitaine et DROM` (`66631f6d5ff38efa62d385ac`, BRGM)<br>2. `Mises en demeure ICPE (2025-2026) — Agrégats exploratoires sur 250 établissements` *(VigilSite — created in Step 1)*<br>3. *(Optional)* `Base Sirene des entreprises et de leurs établissements (SIREN, SIRET)` (`5b7ffc618b4c4169d30727e0`, Insee) |
| **Mots-clés** `[FR Market Copy]` | `tags` *(3–96 chars each)* | `icpe, georisques, dreal, mise-en-demeure, risques-industriels, seveso, ocr, environnement` |

### Réutilisation `Description` (Markdown) `[FR Market Copy]`

```markdown
Étude exploratoire sur 250 arrêtés de mise en demeure (APMD) ICPE diffusés sur Géorisques du 21 janvier 2025 au 7 décembre 2026 (instantané du 11 décembre 2026). Ses agrégats anonymisés sont vérifiables dans le jeu de données ouvert associé.

### Protocole et limites

Un sondage amont couvre 2 700 établissements (13 régions métropolitaines, 96,41 % avec SIRET valide, 15 099 actes et inspections). L'échantillon stratifié non probabiliste retient 250 établissements (246 SIRET uniques, 2 sans SIRET renseigné ; 66 départements). Il combine 50 sites pré-sélectionnés par filière (entrepôts 1510, déchets, chimie et agroalimentaire) et 200 à quotas régionaux égaux avec arrêt précoce. Ce protocole explique le poids de la Seine-et-Marne ou de l'Eure-et-Loir face aux Bouches-du-Rhône ou au Rhône ; ce n'est pas un classement national.

### Lisibilité des PDF Géorisques

Sur 250 arrêtés APMD, 226 (90,4 %, 4,0 pages en moyenne) sont publiés en PDF scanné sans couche texte. Un sondage préalable sur 262 PDF mesurait 4,02 pages et 0,97 Mo en moyenne. En complément, 21 des 308 rapports d'inspection DREAL natifs (6,8 %, mesuré directement sur les PDF Géorisques) présentent une table ToUnicode corrompue bloquant pdftotext.

### Typologie des 544 non-conformités (2,18 par établissement)

| Catégorie | Nb | Part |
|---|---:|---:|
| Incendie et sprinklage | 151 | 27,8 % |
| Autres prescriptions techniques (POI, équipements sous pression, électricité/foudre, carrières, ATEX) | 96 | 17,6 % |
| Régularisations administratives | 75 | 13,8 % |
| Rétention et confinement | 60 | 11,0 % |
| Rejets eau | 46 | 8,5 % |
| Déchets | 40 | 7,4 % |
| Stockages non conformes | 33 | 6,1 % |
| Rejets air | 28 | 5,1 % |
| Bruit | 9 | 1,7 % |
| PFAS et substances dangereuses | 6 | 1,1 % |

### Délais, levées publiées et article L. 171-8

Parmi les 544 prescriptions, 333 (61,2 %) fixent un délai explicite de 3 mois ou moins (hors 29 dates calendaires fixes et 30 échéances non précisées). Au 11 décembre 2026, 170 dossiers (68,0 %) ont une échéance échue sans arrêté de levée publié sur Géorisques (65 en cours, 15 levées). Cet écart traduit une absence d'acte publié (délai de mise en ligne ou clôture par rapport d'inspection), non une preuve d'infraction persistante. Soixante arrêtés (24,0 %) mentionnent un risque de suspension L. 171-8. Trois prononcent une amende administrative (6 000 €, 10 000 € et 15 000 €) dans leur propre texte, pour 0 arrêté de sanction distinct postérieur à l'APMD suivi.

### Attribution et indépendance

Données publiques : MTE / DREAL / BRGM (API Géorisques), DINUM (API Recherche d'entreprises) et INSEE (Base Sirene), Licence Ouverte Etalab v2.0. Agrégats sans nom d'entreprise, SIRET ni donnée personnelle. VigilSite est un service privé indépendant, non affilié à l'État français ; seul l'arrêté PDF officiel sur [georisques.gouv.fr](https://www.georisques.gouv.fr/) fait foi.
```

### Standard Etalab v2.0 Attribution Block (Reusable Verbatim) `[FR Market Copy]`

```text
Sources publiques : MTE / DREAL / BRGM (API Géorisques), DINUM (API Recherche d'entreprises) et INSEE (Base Sirene), instantané du 11 décembre 2026. Réutilisation sous Licence Ouverte / Open Licence Etalab v2.0 (https://www.etalab.gouv.fr/licence-ouverte-open-licence/). Traitement statistique agrégé : VigilSite (service privé indépendant, non affilié à l'État français). Seul l'arrêté PDF officiel publié sur georisques.gouv.fr fait foi.
```

### Cover Image Checklist (`barometre-apmd-2026-cover.png`)

Upload `niches/01-vigilsite-icpe/sample/sandbox/assets/barometre-apmd-2026-cover.png` (do **NOT** upload the site-wide `og-image.png`, which displays an individual operator card):

- [ ] **Dimensions & weight:** `1200 x 630 px` PNG (`382 KB`, landscape `1.90:1`, resized cleanly by `udata` to `800 x 420 px`).
- [ ] **`16:9` card crop safety:** All text, France map, and KPI blocks sit inside `>= 86 px` horizontal margins (`>= 84 px` required) and `>= 46 px` vertical margins, preventing edge clipping on `data.gouv.fr`'s `aspect-video object-cover` reuse cards (~`42 px` side crop).
- [ ] **Zero privacy or moderation risk:** Zero company names, zero SIRETs, zero `"Portail de données Géorisques"` ambiguity, zero SaaS/pricing banner; displays strictly aggregate metrics (`90,4 %`, `544`, `68,0 %`, `24,0 %`) and Etalab v2.0 attribution.

---

## 4. Pre-Upload Privacy, Encoding & Integrity Gate (Mandatory)

### Pre-Submission Live Web Checklist

Run these checks **after** deploying to `https://vigilsite.com/` and **before** submitting on `data.gouv.fr`:

- [ ] **Landing page & cover live (`HTTP 200`, zero redirect):**
  - `https://vigilsite.com/fr/etudes/barometre-apmd-icpe-2026/`
  - `https://vigilsite.com/assets/barometre-apmd-2026-cover.png`
- [ ] **All 6 open-data files + legacy combined CSV live (`HTTP 200`):**
  - `https://vigilsite.com/data/datagouv/barometre_icpe_2026_indicateurs_globaux.csv`
  - `https://vigilsite.com/data/datagouv/barometre_icpe_2026_categories_nc.csv`
  - `https://vigilsite.com/data/datagouv/barometre_icpe_2026_delais_nc.csv`
  - `https://vigilsite.com/data/datagouv/barometre_icpe_2026_rubriques_echantillon.csv`
  - `https://vigilsite.com/data/datagouv/barometre_icpe_2026_departements_echantillon.csv`
  - `https://vigilsite.com/data/barometre_icpe_2026_agregat.json`
  - `https://vigilsite.com/data/barometre_icpe_2026_agregat.csv` *(website backward-compatibility only — do not upload to `data.gouv.fr`)*
- [ ] **Attribution & non-affiliation visible:** Confirm Licence Ouverte Etalab v2.0, MTE / DREAL / BRGM + DINUM + INSEE sources, snapshot `11 décembre 2026`, non-affiliation notice, and official-PDF non-opposability notice render cleanly on `/fr/etudes/barometre-apmd-icpe-2026/` and `/sources.html`.

### Mandatory Local Verification Command

Run this exact command from the repository root before uploading any file to `data.gouv.fr`. Do **not** upload if any assertion fails:

```bash
uv run python -c '
import csv, io, json, re
from pathlib import Path

sample = json.loads(
    Path("niches/01-vigilsite-icpe/sample/sandbox/data/sample_250.json").read_text(encoding="utf-8")
)
names = {r["establishment_name"].strip().lower() for r in sample["records"] if r.get("establishment_name")}
sirets = {str(r["siret"]).strip() for r in sample["records"] if r.get("siret")}

datagouv_csvs = [
    "niches/01-vigilsite-icpe/sample/sandbox/data/datagouv/barometre_icpe_2026_indicateurs_globaux.csv",
    "niches/01-vigilsite-icpe/sample/sandbox/data/datagouv/barometre_icpe_2026_categories_nc.csv",
    "niches/01-vigilsite-icpe/sample/sandbox/data/datagouv/barometre_icpe_2026_delais_nc.csv",
    "niches/01-vigilsite-icpe/sample/sandbox/data/datagouv/barometre_icpe_2026_rubriques_echantillon.csv",
    "niches/01-vigilsite-icpe/sample/sandbox/data/datagouv/barometre_icpe_2026_departements_echantillon.csv",
]
all_files = datagouv_csvs + [
    "niches/01-vigilsite-icpe/sample/sandbox/data/barometre_icpe_2026_agregat.json",
    "niches/01-vigilsite-icpe/sample/sandbox/data/barometre_icpe_2026_agregat.csv",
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

    leaked_siret = [s for s in sirets if s in raw]
    leaked_14d = siret_re.findall(raw)
    leaked_names = [n for n in names if len(n) >= 6 and n in low]
    leaked_emails = email_re.findall(raw)
    assert not leaked_siret, f"SIRET leak in {rel}: {leaked_siret[:3]}"
    assert not leaked_14d, f"14-digit sequence leak in {rel}: {leaked_14d[:3]}"
    assert not leaked_names, f"Company name leak in {rel}: {leaked_names[:3]}"
    assert not leaked_emails, f"Email leak in {rel}: {leaked_emails[:3]}"

    if rel.endswith(".csv"):
        rows = list(csv.reader(io.StringIO(raw)))
        assert len(rows) >= 2, f"Empty CSV: {rel}"
        header = rows[0]
        assert len(header) == len(set(header)), f"Duplicate header in {rel}"
        for col in header:
            assert col and len(col.encode("utf-8")) <= 63, f"Header > 63 bytes in {rel}: {col!r}"
            assert header_re.match(col), f"Non-snake_case header in {rel}: {col!r}"
        for idx, row in enumerate(rows[1:], start=2):
            assert len(row) == len(header), f"Row {idx} width mismatch in {rel}"
        if rel.endswith("barometre_icpe_2026_agregat.csv"):
            assert "sites_share_pct" not in header, "Legacy sites_share_pct column still present"
            assert "share_pct" in header, "Missing share_pct column in agregat.csv"
        parsed_csvs[Path(rel).name] = [dict(zip(header, r)) for r in rows[1:]]
    else:
        payload = json.loads(raw)
        gm = payload["global_metrics"]
        total_sites = gm["total_sites"]
        total_ncs = gm["total_non_conformities"]
        assert total_sites == 250, f"Unexpected JSON total_sites: {total_sites}"
        assert total_ncs == 544, f"Unexpected JSON total_non_conformities: {total_ncs}"

    print(f"OK: {rel} ({len(raw_bytes)} bytes, no BOM, LF, 0 SIRET, 0 names, 0 emails)")

glob_vals = [float(r["value"]) for r in parsed_csvs["barometre_icpe_2026_indicateurs_globaux.csv"]]
assert 250.0 in glob_vals and 544.0 in glob_vals, "indicateurs_globaux.csv missing 250 or 544 numeric metric"

cat_rows = parsed_csvs["barometre_icpe_2026_categories_nc.csv"]
assert len(cat_rows) == 10 and sum(int(r["nc_count"]) for r in cat_rows) == 544, "categories_nc.csv != 544 NCs"

del_rows = parsed_csvs["barometre_icpe_2026_delais_nc.csv"]
assert len(del_rows) == 6 and sum(int(r["nc_count"]) for r in del_rows) == 544, "delais_nc.csv != 544 NCs"

rub_rows = parsed_csvs["barometre_icpe_2026_rubriques_echantillon.csv"]
assert len(rub_rows) == 10 and all(int(r["sites_count"]) > 0 for r in rub_rows), "rubriques_echantillon.csv invalid"

dep_rows = parsed_csvs["barometre_icpe_2026_departements_echantillon.csv"]
dep_codes = {r["department_code"] for r in dep_rows}
assert "06" in dep_codes and "AUTRES" in dep_codes, "departements_echantillon.csv missing 06 or AUTRES"
assert sum(int(r["sites_count"]) for r in dep_rows) == 250, "departements_echantillon.csv != 250 sites"
assert sum(int(r["nc_count"]) for r in dep_rows) == 544, "departements_echantillon.csv != 544 NCs"
assert sum(int(r["overdue_sites_count"]) for r in dep_rows) == 170, "overdue != 170"
assert sum(int(r["open_sites_count"]) for r in dep_rows) == 65, "open != 65"
assert sum(int(r["lifted_sites_count"]) for r in dep_rows) == 15, "lifted != 15"
assert sum(int(r["suspension_risk_sites_count"]) for r in dep_rows) == 60, "suspension_risk != 60"
assert sum(int(r["seveso_sites_count"]) for r in dep_rows) == 30, "seveso != 30"
assert sum(int(r["ied_sites_count"]) for r in dep_rows) == 62, "ied != 62"

print("ALL 7 FILES PASSED PRIVACY, ENCODING, SCHEMA, AND 250 / 544 RECONCILIATION GATES.")
'
```

---

## 5. Publication Sequence, Moderation Guardrails & Post-Submission Hygiene

### Step-by-Step Upload Sequence

1. Run the Section 4 CLI verification command locally and confirm `ALL 7 FILES PASSED...` plus `HTTP 200` on all live `vigilsite.com` URLs.
2. Sign in to `data.gouv.fr` and create the private **VigilSite** organization (`vigilsite`, no `public-service` badge request).
3. Click **Publier -> Un jeu de données**, paste the Section 2 Dataset fields verbatim, upload all **6 main files** directly as hosted files with their exact French titles and descriptions, and publish. Copy the newly created Dataset title/ID.
4. Immediately click **Publier -> Une réutilisation**, paste the Section 3 fields verbatim, upload `barometre-apmd-2026-cover.png`, attach the 2 verified Dataservices (`API Géorisques`, `API Recherche d’Entreprises`) + the official BRGM ICPE Dataset (`66631f6d5ff38efa62d385ac`) + VigilSite's Step 1 Companion Dataset (+ optional Insee `Base Sirene`), and publish.
5. Record the live `data.gouv.fr` Dataset and Réutilisation URLs in `niches/01-vigilsite-icpe/growth/SEO_OPERATIONS_RUNBOOK.md` and track `data.gouv.fr` referral traffic in Cloudflare Web Analytics.

### Moderation Guardrails (`data.gouv.fr` CGU Art. 4.2.1 & 5.1.2)

- **Zero promotional copy or UTM tracking:** Keep all titles, descriptions, comments, and graphics strictly public-interest and analytical; never append `?utm_*` parameters to the submitted canonical URL.
- **100% ungated open files:** All 5 CSVs and the JSON remain freely downloadable without login or paywall.
- **Zero State-portal ambiguity:** Maintain explicit private, non-affiliated status and official-PDF non-opposability on both `data.gouv.fr` and `vigilsite.com`.

### Post-Submission Hygiene

- **48-hour check:** Verify `quality.score == 1.0` on the Companion Dataset, confirm `explore.data.gouv.fr` tabular previews load cleanly for all 5 CSVs without encoding or column-type errors, confirm `barometre-apmd-2026-cover.png` renders without edge clipping on `16:9` cards, and verify the outbound canonical link returns `HTTP 200`.
- **Monthly Discussions review:** Answer technical or methodological questions on `data.gouv.fr` factually by citing the 11 December 2026 snapshot, the published open aggregate files, and official Géorisques provenance — never use portal threads for commercial pitches or cite private internal filenames.
- **Future editions:** When post-`GO_GRADUATE` live syncing launches, publish a new dated edition rather than silently overwriting this 2025–2026 historical snapshot.
