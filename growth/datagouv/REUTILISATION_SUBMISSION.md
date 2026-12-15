# `data.gouv.fr` Réutilisation & Open-Data Benchmark Submission Package

> **Scope:** Off-site authority and institutional distribution kit for VigilSite (`01-vigilsite-icpe`).
> **Language discipline:** Operational instructions are written in English; ready-to-paste portal text is clearly marked `[FR Market Copy]`.
> **Compliance invariants:** Zero personal data (0 PII), zero individual company names or SIRETs in companion aggregate files, strict Licence Ouverte Etalab v2.0 attribution, and explicit non-affiliation with the French State.

---

## 1. Strategic Objective & Eligibility

Publishing an official **Réutilisation** on [data.gouv.fr](https://www.data.gouv.fr) directly attached to the Ministry of Ecological Transition (MTE / BRGM — Géorisques) ICPE dataset delivers three measurable Wave 1 advantages at zero infrastructure cost:

1. **Institutional `.gouv.fr` referral & crawl path:** Surfaces `https://vigilsite.com/fr/etudes/barometre-apmd-icpe-2026/` directly alongside the upstream public registry consulted by environmental engineers, legal counsel, insurers, and open-data developers.
2. **AI retrieval & entity grounding:** Reinforces verifiable public-source provenance (MTE / DREAL + DINUM under Etalab v2.0) across web search indexes and AI search engines.
3. **Reusable open-data asset:** Pairing the Réutilisation with strictly aggregated, anonymized open-data exports (`barometre_icpe_2026_agregat.csv` and `barometre_icpe_2026_agregat.json`) maximizes editorial usefulness for journalists, trade associations, and researchers without exposing stale per-company status.

---

## 2. Pre-Submission Verification Checklist

Run these checks **after** deploying Wave 1 to `https://vigilsite.com/` and **before** submitting on `data.gouv.fr`:

- [ ] **Target page live (`HTTP 200`):** Confirm `https://vigilsite.com/fr/etudes/barometre-apmd-icpe-2026/` loads cleanly without redirects (`curl -sI https://vigilsite.com/fr/etudes/barometre-apmd-icpe-2026/`).
- [ ] **Companion exports live (`HTTP 200`):**
  - `https://vigilsite.com/data/barometre_icpe_2026_agregat.csv`
  - `https://vigilsite.com/data/barometre_icpe_2026_agregat.json`
- [ ] **Zero-company & zero-PII audit passed:** Run the verification snippet in Section 4 below on both aggregate files to verify zero `siret`, zero `establishment_name`, and zero email addresses.
- [ ] **Official attribution visible on target page:** Confirm `Licence Ouverte Etalab v2.0`, upstream source (`MTE / DREAL — API Géorisques`, snapshot `2026-12-11`), non-affiliation statement, and official-PDF non-opposability notice appear on the Baromètre page and `/sources.html`.
- [ ] **Upstream dataset verified on `data.gouv.fr`:** Search `data.gouv.fr` for `Installations Classées pour la Protection de l'Environnement` published by **Ministère de la Transition écologique** / **BRGM (Géorisques)** and select the active canonical ICPE dataset as the primary linked dataset. Optionally attach DINUM's **Base Sirene des entreprises et de leurs établissements** / **API Recherche d'entreprises** as a secondary source dataset.
- [ ] **Account / Organization profile clean:** Publish under a dedicated **VigilSite** organization profile on `data.gouv.fr` (brand logo `/favicon.svg` exported as PNG, link to `https://vigilsite.com/`, zero personal residential or private contact data).

### Thumbnail Checklist (`og-image.png`)

Use the committed static social preview image at `niches/01-vigilsite-icpe/sample/sandbox/assets/og-image.png` (`https://vigilsite.com/assets/og-image.png`):

- [ ] **Verified dimensions:** `1200 x 630 px` PNG (`76.6 KB`, landscape ratio `1.90:1`, well below `data.gouv.fr` upload limits).
- [ ] **Card crop legibility:** Inspect the preview inside the `data.gouv.fr` upload modal (cards crop near `16:9` / `320 x 180 px`) to confirm the title and Forest Green (`#143D2B`) visual frame are not clipped at the edges.
- [ ] **Zero PII / zero promotional clutter:** Confirm no personal names, no email addresses, and no unverified claims appear in the graphic.

---

## 3. Ready-to-Paste `data.gouv.fr` Réutilisation Form Package

> **Important (`[FR Market Copy]`):** Copy and paste the fields below verbatim into the `data.gouv.fr` *"Publier une réutilisation"* form.

### Form Field Mapping

| `data.gouv.fr` Field | Value to Paste |
|---|---|
| **Titre** `[FR Market Copy]` | `Baromètre 2025–2026 des arrêtés de mise en demeure ICPE (APMD) en France` |
| **Type** | `Visualisation` *(or `Article` / `Étude` if preferred in current portal selector)* |
| **Thématique** | `Environnement et ressources` *(or `Territoires et transports` if portal uses legacy taxonomy)* |
| **URL** | `https://vigilsite.com/fr/etudes/barometre-apmd-icpe-2026/` |
| **Jeu de données principal à associer** | `Installations Classées pour la Protection de l'Environnement (ICPE)` — Ministère de la Transition écologique / Géorisques |
| **Jeu de données secondaire (optionnel)** | `Base Sirene des entreprises et de leurs établissements (SIREN, SIRET)` — INSEE / DINUM |
| **Image de couverture** | `niches/01-vigilsite-icpe/sample/sandbox/assets/og-image.png` (`1200 x 630 px`) |

### Résumé court (`<= 200` caractères) `[FR Market Copy]`

```text
Analyse empirique de 250 SIRET ICPE (2 700 sites sondés) : 90,4 % d'arrêtés APMD en PDF scannés, 544 non-conformités structurées, 24,0 % de risque L. 171-8 et 68,0 % d'échéances sans levée publiée.
```

### Description complète (Markdown) `[FR Market Copy]`

```markdown
Le **Baromètre APMD ICPE 2025–2026** publié par **VigilSite** propose une analyse statistique ouverte et reproductible des arrêtés préfectoraux de mise en demeure (APMD) pris au titre des articles L. 171-7 et L. 171-8 du Code de l'environnement et diffusés sur Géorisques.

### Périmètre et méthodologie (instantané du 11 décembre 2026)

- **Sondage amont :** `2 700` établissements ICPE sondés via l'API Géorisques sur les `13` régions de France métropolitaine, présentant un taux de remplissage SIRET valide de **`96,41 %`** (`2 603 / 2 700`).
- **Échantillon longitudinal structuré :** **`250` SIRET** suivis sur **`66` départements** (`149` sites sous régime Autorisation, `101` sous régime Enregistrement), incluant **`30` sites Seveso** (`15` Seuil Haut et `15` Seuil Bas), **`62` sites IED** et **`94` sites Priorité nationale**.
- **Profondeur documentaire :** `3 136` événements chronologiques consolidés (`1 202` inspections DREAL et `1 934` actes administratifs), complétés par `426` extractions OCR de niveau 2 couvrant `248` des `250` SIRET.

### Principaux constats empiriques

1. **Barrière de lisibilité automatique des actes :** **`90,4 %`** (`226 / 250`) des arrêtés de mise en demeure analysés sont publiés sous forme de **PDF scannés en image** (`4,0` pages en moyenne sur les `250` APMD ; `4,02` pages et `0,966 Mo` sur les `262` PDF sondés en amont dans `probe_summary`), sans couche texte indexable. En complément, **`6,8 %`** (`21 / 311`) des rapports d'inspection DREAL natifs testés lors de la passe d'enrichissement documentaire de niveau 2 (`enrich_history.py`) comportent une table de polices `ToUnicode` corrompue rendant l'extraction standard (`pdftotext`) inexploitable.
2. **Hiérarchie des `544` non-conformités extraites :** la sécurité incendie et le sprinklage constituent le premier motif (**`151`** non-conformités), suivis des autres écarts techniques (`96`), des régularisations et déclarations administratives (`75`), de la rétention et du confinement des eaux d'extinction (**`60`**), des rejets aqueux (`46`), de la gestion des déchets (`40`), des stockages irréguliers (`33`), des émissions atmosphériques (`28`), du bruit (`9`) et des substances dangereuses ou PFAS (`6`).
3. **Exposition juridique et suivi des levées :** **`24,0 %`** (`60 / 250`) des arrêtés mentionnent explicitement un risque de suspension d'activité au titre de l'article L. 171-8. À la date de l'instantané, **`68,0 %`** (`170 / 250`) des dossiers présentent une échéance dépassée sans arrêté de levée publié sur Géorisques, contre **`26,0 %`** (`65 / 250`) en cours et **`6,0 %`** (`15 / 250`) avec arrêté de levée publié.
4. **Focus entrepôts couverts (rubrique `1510`) :** **`47` sites** de l'échantillon relèvent de la rubrique `1510`, première rubrique représentée devant les rubriques `4510` (`42` sites) et `2921` (`41` sites).

### Fichiers agrégés ouverts et protection des données

Les tableaux agrégés du baromètre (répartitions nationales, par motif, par rubrique et par département) sont directement téléchargeables en formats ouverts **CSV** et **JSON** depuis la page de l'étude. Ces jeux agrégés ne contiennent **aucune donnée personnelle** et **aucune dénomination individuelle d'entreprise ni numéro SIRET**.

### Attribution, indépendance et valeur indicative

- **Sources publiques amont :** Ministère de la Transition écologique (MTE / DREAL) via l'API Géorisques et DINUM via l'API Recherche d'entreprises — données réutilisées sous **Licence Ouverte / Open Licence Etalab v2.0** (instantané du `11 décembre 2026`).
- **Indépendance :** VigilSite est un service privé indépendant, non affilié au Ministère de la Transition écologique ni à l'État français.
- **Non-opposabilité :** Les statistiques et synthèses extraites ont une valeur strictement informative et indicative ; seul l'arrêté préfectoral PDF officiel publié sur `georisques.gouv.fr` fait foi.
```

### Tags (`Mots-clés`) `[FR Market Copy]`

Enter the following tags (comma-separated in the `data.gouv.fr` tag input):

```text
icpe, georisques, dreal, mise-en-demeure, apmd, risques-industriels, environnement, seveso, ied, rubrique-1510, open-data, ocr
```

### Standard Etalab v2.0 Attribution Block (Reusable Verbatim) `[FR Market Copy]`

```text
Source des données publiques : Ministère de la Transition écologique (MTE / DREAL — API Géorisques) et DINUM (API Recherche d'entreprises), instantané du 11 décembre 2026. Réutilisation sous Licence Ouverte / Open Licence Etalab v2.0 (https://www.etalab.gouv.fr/licence-ouverte-open-licence/). Traitement statistique agrégé : VigilSite (service indépendant, non affilié à l'État français). Seul l'arrêté PDF officiel publié sur georisques.gouv.fr fait foi.
```

---

## 4. Companion Open-Data Upload Instructions (`barometre_icpe_2026_agregat.csv` & `.json`)

To maximize open-data citations by researchers, trade journalists, and AI crawlers, publish the two strictly aggregated benchmark files generated by `niches/01-vigilsite-icpe/sample/build_seo_pages.py` as a **companion community dataset** on `data.gouv.fr` (and cross-link it to the Réutilisation above).

### Source Files (Committed After Wave 2 Build)

- `niches/01-vigilsite-icpe/sample/sandbox/data/barometre_icpe_2026_agregat.csv`
- `niches/01-vigilsite-icpe/sample/sandbox/data/barometre_icpe_2026_agregat.json`

### Pre-Upload Privacy & Integrity Gate (Mandatory)

Run this exact command locally before uploading either file to `data.gouv.fr`. Do **not** upload if any assertion fails:

```bash
uv run python -c '
import json, re
from pathlib import Path

sample = json.loads(Path("niches/01-vigilsite-icpe/sample/sandbox/data/sample_250.json").read_text(encoding="utf-8"))
names = {r["establishment_name"].strip().lower() for r in sample["records"] if r.get("establishment_name")}
sirets = {str(r["siret"]).strip() for r in sample["records"] if r.get("siret")}

for rel in (
    "niches/01-vigilsite-icpe/sample/sandbox/data/barometre_icpe_2026_agregat.csv",
    "niches/01-vigilsite-icpe/sample/sandbox/data/barometre_icpe_2026_agregat.json",
):
    raw = Path(rel).read_text(encoding="utf-8")
    low = raw.lower()
    leaked_siret = [s for s in sirets if s in raw]
    leaked_names = [n for n in names if len(n) >= 6 and n in low]
    leaked_emails = re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", raw)
    assert not leaked_siret, f"SIRET leak in {rel}: {leaked_siret[:3]}"
    assert not leaked_names, f"Company name leak in {rel}: {leaked_names[:3]}"
    assert not leaked_emails, f"Email leak in {rel}: {leaked_emails[:3]}"
    if rel.endswith(".json"):
        json.loads(raw)
    print(f"OK: {rel} ({len(raw)} bytes, 0 SIRET, 0 company names, 0 emails)")
'
```

### Companion Dataset Metadata (`[FR Market Copy]`)

| `data.gouv.fr` Field | Value to Paste |
|---|---|
| **Titre du jeu de données** `[FR Market Copy]` | `Baromètre APMD ICPE 2025–2026 — Indicateurs agrégés par motif, rubrique et département` |
| **Licence** | `Licence Ouverte / Open Licence version 2.0 (Etalab)` |
| **Fréquence de mise à jour** | `Ponctuelle` *(édition 2025–2026, instantané du 11 décembre 2026)* |
| **Couverture géographique** | `France métropolitaine (66 départements représentés dans l'échantillon)` |
| **Granularité spatiale** | `Département` |
| **Ressource 1 (CSV)** | `barometre_icpe_2026_agregat.csv` — *Tableaux agrégés UTF-8 (avec BOM Excel) des indicateurs nationaux, des 544 non-conformités par catégorie, des statuts de levée, des 10 principales rubriques et des 17 départements comptant au moins 6 dossiers. Zéro SIRET, zéro dénomination d'entreprise, zéro donnée personnelle.* |
| **Ressource 2 (JSON)** | `barometre_icpe_2026_agregat.json` — *Export structuré JSON reprenant les métadonnées Etalab v2.0, les compteurs agrégés du sondage amont (2 700 sites) et de l'échantillon de 250 SIRET suivis, sans aucune donnée individuelle d'établissement ni donnée personnelle.* |

### Step-by-Step Upload Sequence

1. Sign in to `data.gouv.fr` under the **VigilSite** organization account.
2. Click **Publier -> Un jeu de données**, enter the companion dataset metadata above, upload `barometre_icpe_2026_agregat.csv` and `barometre_icpe_2026_agregat.json` (or link their canonical HTTPS URLs on `vigilsite.com/data/` as remote resources — uploading the files directly is preferred so `data.gouv.fr`'s tabular Explorer previews the CSV automatically).
3. Click **Publier -> Une réutilisation**, paste the Section 3 fields, upload `og-image.png`, attach the official MTE / Géorisques ICPE dataset (primary) and the companion benchmark dataset (secondary), and publish.
4. Record the live `data.gouv.fr` Réutilisation URL in `growth/SEO_OPERATIONS_RUNBOOK.md`'s weekly log and verify `data.gouv.fr` referral traffic in Cloudflare Web Analytics.

---

## 5. Post-Submission Hygiene

- Check the Réutilisation page within 48 hours to confirm the thumbnail renders cleanly, the outbound link resolves with `HTTP 200`, and `data.gouv.fr` tabular preview parses `barometre_icpe_2026_agregat.csv` without encoding issues.
- Monitor `data.gouv.fr` Discussions on the Réutilisation monthly. Answer technical methodology questions factually (citing `sample_250.json` snapshot date `2026-12-11` and official Géorisques provenance); never use portal discussion threads for sales pitches.
- When Wave 2 (`GO_GRADUATE`) launches live daily syncing, publish a new dated edition rather than silently overwriting the `2025–2026` historical benchmark snapshot.
