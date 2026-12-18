# VigilSite Data-PR & Trade Association Playbook

> **Scope:** Off-site editorial PR and professional working-group outreach kit for `01-vigilsite-icpe`.
> **Send Gate (`2026-12-18`):** **STAGED — DO NOT SEND BEFORE `2027-01-07`.** Replace the `N = 250` exploratory sample figures below with the exhaustive full-year 2026 national census produced by `census_2026.py` (`Jan 4–5, 2027`) before pitching trade press or associations. Keep combined outbound + PR volume `<= 6–8` emails/day on `vigilsite.com` (aliases share the same domain reputation).
> **Language discipline:** Operational playbook in English; press fact sheet and pitches clearly labeled `[FR Market Copy]` (founder-voiced for external send, zero `&` and zero em-dashes in French pitch copy).
> **Strict PII & Hygiene Rule:** **ZERO** journalist names, personal emails, direct phone numbers, or prospect lists may ever be committed to Git. Maintain any working press contact sheet strictly outside Git in gitignored `data/01-vigilsite-icpe/press_contacts_local.csv`.
> **Explicit Exclusions:** No recurring LinkedIn editorial calendar and no recurring newsletter template.

---

## 1. Distribution Framework & Editorial Guardrails

### Core Principle: Data Asset First, Zero Product Pitch

French specialized B2B trade journalists and technical working-group chairs immediately discard startup press releases. Every pitch in this kit leads exclusively with **verifiable empirical numbers** computed from public MTE / DREAL data (`sample_250.json`, snapshot `2026-12-11`) and offers open, strictly aggregated CSV/JSON tables (`https://vigilsite.com/fr/etudes/barometre-apmd-icpe-2026/`).

### Operational Rules

1. **Zero invented metrics or ROI claims:** Quote **only** the verified empirical figures in Section 2 below. Never claim "time saved percentages", "99% accuracy", or commercial traction metrics.
2. **Zero attachments on first touch:** Send plain-text emails from the clean outbound domain with zero PDF attachments and at most one canonical URL (`https://vigilsite.com/fr/etudes/barometre-apmd-icpe-2026/` or the live `data.gouv.fr` dataset URL). Share the `5` tidy CSV tables on `data.gouv.fr` (`https://www.data.gouv.fr/datasets/mises-en-demeure-icpe-2025-2026-agregats-exploratoires-sur-250-etablissements`) or custom department/rubrique slices only upon reply.
3. **Neutrality on individual companies:** In press briefings and trade association readouts, stay strictly at the **aggregated sectoral, regional, and thematic level**. Never name-and-shame individual industrial operators in pitches; remind interlocutors that only the official PDF decree on `georisques.gouv.fr` has legal force.
4. **Target Editorial Desks (Generic Categories Only — Zero Personal PII):**
   - **Environmental trade press:** *Actu-Environnement* (rubrique Risques industriels / ICPE / Droit de l'environnement), *Environnement Magazine* (rédaction Industrie et Réglementation).
   - **Insurance & risk-management press:** *L'Argus de l'Assurance* (rubrique Risques d'entreprises / Dommages aux biens / Prévention).
   - **Logistics real estate & supply chain press:** *Business Immo* (rubrique Logistique / Immobilier industriel), *Supply Chain Magazine* (rubrique Entrepôts / Immobilier logistique).
   - **Trade association technical commissions:** `UPDS` (Union des Professionnels de la Dépollution des Sites — commissions réglementation / SSP), `AFILOG` (Association de la filière logistique — groupes de travail réglementation ICPE `1510` / incendie), `AMRAE` (Association pour le Management des Risques et des Assurances de l'Entreprise — commissions risques industriels / prévention), `CNPP` (pôles prévention incendie / APSAD / risques environnementaux).

### Sequencing Cadence (2 Weeks)

| Window | Action | Success Criterion |
|---|---|---|
| **Day 1 (Post-Deploy)** | Confirm `https://vigilsite.com/fr/etudes/barometre-apmd-icpe-2026/` and CSV/JSON exports return `HTTP 200`; publish `data.gouv.fr` Réutilisation first so journalists see official open-data grounding. | Live URL + `data.gouv.fr` link verified. |
| **Days 2–4** | Send Pitch (a) to environmental press, Pitch (b) to insurance press, and Pitch (c) to logistics real estate press (`1` clean touch per desk). | At least `1–2` editorial replies requesting the CSV table or methodology exchange. |
| **Days 4–7** | Send Pitch (d) tailored per association (`UPDS`, `AFILOG`, `AMRAE`, `CNPP`) offering an anonymized 15-minute empirical data presentation to their technical working group. | At least `1` technical working-group introduction or citation. |
| **Days 8–10** | Single factual follow-up (`<= 60` words) only for unanswered high-fit desks, adding one fresh sectoral cut (e.g., top departments or rubrique `1510` fire/retention split). Stop after 1 follow-up. | Zero spam footprint; preserve domain reputation. |

---

## 2. Fiche Presse : « 5 Chiffres Clés du Baromètre ICPE 2025–2026 » `[FR Market Copy]`

> **Usage:** Ready-to-quote press fact sheet (attach or paste upon journalist reply). Every figure is deterministically verified against `sample_250.json` (instantané Géorisques du `11 décembre 2026`, actes primaires datés du `21 janvier 2025` au `7 décembre 2026`).

### Étude exploratoire APMD ICPE 2025–2026 : 5 chiffres clés (Observatoire VigilSite)

**Source publique amont et cadre méthodologique :** Données ouvertes du Ministère de la Transition écologique (MTE / DREAL, API Géorisques) et de la DINUM (API Recherche d'entreprises), réutilisées sous Licence Ouverte Etalab v2.0. Instantané du `11 décembre 2026` (mesure `Arrêtify` API v2 du `16 décembre 2026`). Échantillon stratifié **non probabiliste** : lot d'amorçage sectoriel de `50` sites (rubrique `1510`, déchets, chimie/agroalimentaire) complété par `200` sites issus de quotas régionaux égaux à arrêt précoce ; **ces répartitions ne constituent pas un classement national** (un recensement exhaustif de l'année 2026 complète est prévu début janvier 2027). Synthèse statistique à valeur strictement informative : seul l'arrêté préfectoral PDF officiel publié sur `georisques.gouv.fr` fait foi.

1. **`2 700` sites sondés et `96,41 %` de SIRET renseignés, `250` établissements suivis (`246` SIRET uniques) sur `66` départements :** Le sondage régional amont couvre `2 700` installations classées sur les `13` régions de France métropolitaine (`2 603` établissements comportant un SIRET renseigné à 14 chiffres, soit `96,41 %`). L'échantillon longitudinal enrichi suit `250` établissements distincts (`246` SIRET uniques, `2` paires partageant un même SIRET et `2` sans SIRET) répartis sur `66` départements (`149` Autorisation, `101` Enregistrement), dont **`30` sites Seveso** (`15` Seuil Haut, `15` Seuil Bas), **`62` sites IED** et **`94` sites Priorité nationale**, totalisant `3 136` événements chronologiques (`1 202` inspections DREAL et `1 934` actes).
2. **`90,4 %` d'arrêtés APMD en PDF scannés, `0,0 %` d'HTML `Arrêtify` sur la police et `6,8 %` de PDF DREAL natifs corrompus :** Sur les `250` arrêtés préfectoraux de mise en demeure analysés, **`226` (`90,4 %`)** sont des PDF scannés en image (`4,0` pages en moyenne sur les `250` APMD ; `4,02` pages et `0,966 Mo` sur les `262` PDF sondés en amont) dépourvus de couche texte exploitable. Sur l'API Géorisques v2 (`1 967` documents vérifiés sur les `250` sites le `16 décembre 2026`), la conversion HTML `Arrêtify` couvre **`97,7 %`** (`1 204 / 1 232`) des arrêtés d'exploitation et de prescriptions (AP, APC, APA, APE, SUP), mais **`0,0 %`** (`0 / 596`) des actes de police (dont `0 / 250` APMD primaires). En parallèle, **`6,8 %`** (`21 / 311`) des rapports d'inspection et actes complémentaires natifs testés présentent une table de polices `ToUnicode` corrompue qui casse les extracteurs texte standards (`pdftotext`).
3. **`544` non-conformités structurées dominées dans l'échantillon par l'incendie (`151`) et la rétention (`60`) :** La sécurité incendie et le sprinklage représentent le premier motif observé (`151` occurrences), devant les autres prescriptions techniques (`96`), les régularisations administratives (`75`), la rétention et le confinement des eaux d'extinction (`60`), les rejets aqueux (`46`), les déchets (`40`), les stockages irréguliers (`33`), les émissions atmosphériques (`28`), le bruit (`9`) et les substances dangereuses ou PFAS (`6`). Incendie et rétention cumulent `211` non-conformités sur `544` (`38,8 %`).
4. **`24,0 %` d'exposition explicite au risque de suspension (`L.171-8`) et `68,0 %` d'échéances dépassées sans levée publiée :** **`60` dossiers sur `250` (`24,0 %`)** rappellent expressément le risque de suspension d'activité prévu par l'article `L.171-8` du Code de l'environnement (`3` arrêtés prononcent directement une amende administrative dans leur propre texte ; `0` arrêté de sanction distinct post-APMD sur la période). À la date de l'instantané, **`170` dossiers (`68,0 %`)** affichent une échéance dépassée sans arrêté de levée publié sur Géorisques (`26,0 %` en cours, `6,0 %` avec levée publiée), soulignant l'asymétrie de publication des clôtures.
5. **`47` sites classés rubrique `1510` (entrepôts couverts) dans l'échantillon :** En tenant compte de l'amorçage sectoriel incluant la rubrique `1510`, `47` établissements de l'échantillon relèvent de cette rubrique (`38` non-conformités incendie ou sprinklage et `12` non-conformités rétention, `41 / 47` arrêtés scannés, `29 / 47` en échéance dépassée sans levée publiée), aux côtés des rubriques `4510` (`42` sites) et `2921` (`41` sites, effectifs non additifs).

**Jeux agrégés en accès libre (aucun nom d'entreprise ni coordonnée personnelle, `5` CSV normalisés + JSON) :**
- Étude : `https://vigilsite.com/fr/etudes/barometre-apmd-icpe-2026/`
- Jeu de données `data.gouv.fr` : `https://www.data.gouv.fr/datasets/mises-en-demeure-icpe-2025-2026-agregats-exploratoires-sur-250-etablissements`
- Réutilisation `data.gouv.fr` : `https://www.data.gouv.fr/reuses/mises-en-demeure-icpe-2025-2026-pdf-georisques-et-motifs-sur-250-etablissements`

---

## 3. Four Tailored Editorial & Working-Group Pitches `[FR Market Copy]`

> **Instructions before sending:** Replace `[Prénom Nom]`, `[email professionnel]`, and `[Téléphone professionnel]` locally right before sending. **Never** commit real contact details to this repository. Every pitch below is strictly verified at `<= 180` words.

### Pitch (a) — Environnement : *Actu-Environnement* / *Environnement Magazine*

**Cible éditoriale :** Rédaction Risques industriels, ICPE et Droit de l'environnement.
**Angle :** Angle mort de l'open data ICPE (`90,4 %` de PDF scannés, `6,8 %` de tables `ToUnicode` corrompues, `68,0 %` d'échéances sans arrêté de levée publié).

```text
Objet : Open data ICPE : 90,4 % des mises en demeure sur Géorisques restent des PDF scannés

Bonjour,

Nous publions sur data.gouv.fr une étude exploratoire (Etalab v2.0) portant sur 2 700 sites ICPE sondés (96,41 % de SIRET renseignés à 14 chiffres) et 250 établissements (246 SIRET uniques, échantillon non probabiliste, 66 départements).

Trois constats sur les mises en demeure (2025-2026) :
- 90,4 % des arrêtés (226/250, 4,0 pages en moyenne) sont des PDF scannés. En API v2, l'HTML Arrêtify couvre 97,7 % des arrêtés d'exploitation (1 204/1 232), mais 0,0 % des actes de police (0/596).
- 6,8 % des rapports natifs testés (21/311) ont une table ToUnicode corrompue qui casse pdftotext.
- 24,0 % citent un risque de suspension L.171-8 et 68,0 % affichent une échéance dépassée sans levée publiée.

Étude et CSV agrégés ouverts (sans noms d'entreprises) :
https://vigilsite.com/fr/etudes/barometre-apmd-icpe-2026/

Disponible pour partager la méthodologie ou un découpage sectoriel.

Cordialement,
[Prénom Nom]
Fondateur, VigilSite
[email professionnel]
```

---

### Pitch (b) — Assurance : *L'Argus de l'Assurance*

**Cible éditoriale :** Rédaction Dommages aux biens, Risques industriels et Prévention.
**Angle :** Sinistralité incendie et rétention enfouie dans les PDF scannés entre deux renouvellements de police (`151` incendie, `60` rétention, `24,0 %` risque `L.171-8`).

```text
Objet : Risques industriels : incendie et rétention cumulent 211 non-conformités dans notre étude ICPE

Bonjour,

Entre deux visites de prévention ou deux renouvellements, les mises en demeure ICPE constituent un signal avancé de vulnérabilité industrielle rarement suivi en continu.

Dans notre étude exploratoire publiée sur data.gouv.fr (échantillon stratifié non probabiliste de 250 établissements et 246 SIRET uniques sur 66 départements, dont 30 Seveso et 62 IED), l'analyse de 544 non-conformités montre que :
- la défense incendie et le sprinklage (151 occurrences) ainsi que la rétention (60) dominent les griefs relevés ;
- 47 établissements de l'échantillon relèvent de la rubrique 1510 (entrepôts couverts) ;
- 24,0 % des arrêtés rappellent un risque de suspension L.171-8 ;
- 90,4 % sont publiés en PDF scannés (0 sur 596 actes de police en HTML Arrêtify) et 68,0 % restent sans levée publiée après échéance.

Méthodologie et données agrégées ouvertes :
https://vigilsite.com/fr/etudes/barometre-apmd-icpe-2026/

Je peux vous envoyer le tableau CSV agrégé si le sujet intéresse la rédaction.

Cordialement,
[Prénom Nom]
Fondateur, VigilSite
[email professionnel]
```

---

### Pitch (c) — Immobilier logistique et Supply Chain : *Business Immo* / *Supply Chain Magazine*

**Cible éditoriale :** Rédaction Immobilier logistique, Entrepôts et Gestion d'actifs industriels.
**Angle :** Exposition spécifique de la rubrique `1510` (`47` entrepôts dans le baromètre, défauts incendie/rétention et opacité des levées sur actifs loués).

```text
Objet : Entrepôts rubrique 1510 : les enseignements d'une étude ouverte sur 250 mises en demeure ICPE

Bonjour,

Nous venons de publier sur data.gouv.fr une étude exploratoire (échantillon stratifié non probabiliste de 250 établissements sur 66 départements, dont 50 sites d'amorçage sectoriel) portant sur les mises en demeure ICPE 2025-2026 issues de Géorisques.

Sur les 47 entrepôts couverts (rubrique 1510) suivis dans cet échantillon :
- 38 non-conformités portent sur l'incendie ou le sprinklage et 12 sur la rétention ;
- 41 arrêtés sur 47 sont des PDF scannés non indexables par recherche texte ;
- 29 dossiers sur 47 présentent une échéance dépassée sans arrêté de levée publié.

Sur l'ensemble des 250 dossiers (544 non-conformités), 90,4 % des APMD sont scannés, 24,0 % mentionnent un risque de suspension L.171-8 et 68,0 % n'affichent aucune levée publiée après échéance.

Étude et données agrégées ouvertes (sans noms d'exploitants) :
https://vigilsite.com/fr/etudes/barometre-apmd-icpe-2026/

Disponible pour un échange bref ou un extrait chiffré dédié à la logistique.

Cordialement,
[Prénom Nom]
Fondateur, VigilSite
[email professionnel]
```

---

### Pitch (d) — Groupes de travail professionnels : `UPDS`, `AFILOG`, `AMRAE` et `CNPP`

**Cible institutionnelle :** Secrétariats techniques et présidents de commissions réglementaires (`UPDS` pour les bureaux SSP, `AFILOG` pour les foncières et exploitants `1510`, `AMRAE` et `CNPP` pour les risk managers, préventionnistes et assureurs).
**Angle :** Partage non commercial d'un benchmark empirique open data + proposition de restitution technique anonymisée de 15 minutes en commission.

*(Adapter uniquement le segment entre crochets selon l'association destinataire : `[bureaux SSP / UPDS]`, `[logistique 1510 / AFILOG]`, ou `[prévention et gestion des risques / AMRAE ou CNPP]`.)*

```text
Objet : Données ouvertes : étude exploratoire sur 250 mises en demeure ICPE (2025-2026)

Bonjour,

Nous publions sur data.gouv.fr une étude exploratoire (Etalab v2.0) issue de Géorisques : 2 700 sites sondés (96,41 % de SIRET renseignés à 14 chiffres) et 250 établissements sur 66 départements (échantillon non probabiliste, 47 sites 1510, 30 Seveso, 62 IED).

Trois constats pour vos commissions [bureaux SSP / logistique 1510 / prévention] :
- 90,4 % des mises en demeure sont des PDF scannés (4,0 pages) ; en API v2, Arrêtify reste à 0/596 actes de police contre 97,7 % sur les arrêtés d'exploitation.
- 544 non-conformités, dominées dans l'échantillon par incendie (151), régularisations (75), rétention (60) et eau (46).
- 24,0 % de risque L.171-8 et 68,0 % d'échéances dépassées sans levée publiée.

Données agrégées ouvertes (aucun nom d'entreprise ni coordonnée personnelle) :
https://vigilsite.com/fr/etudes/barometre-apmd-icpe-2026/

Si cela éclaire vos travaux, je peux présenter cette méthodologie en 15 minutes à votre groupe de travail, sans démarche commerciale.

Cordialement,
[Prénom Nom]
Fondateur, VigilSite
[email professionnel]
```

---

## 4. Attribution & Reply Handling Checklist

- **If a journalist requests the raw data:** Share the `data.gouv.fr` dataset URL (`https://www.data.gouv.fr/datasets/mises-en-demeure-icpe-2025-2026-agregats-exploratoires-sur-250-etablissements`, containing the `5` single-grain tidy CSVs and JSON metadata) and the reuse URL (`https://www.data.gouv.fr/reuses/mises-en-demeure-icpe-2025-2026-pdf-georisques-et-motifs-sur-250-etablissements`). Explain transparently that individual establishment names are excluded from the public aggregate release because `sample_250.json` is a dated snapshot (`2026-12-11`) and only the official PDF decree on `georisques.gouv.fr` has legal force.
- **If a journalist requests a quote:** Keep quotes analytical and strictly tied to observable public-data friction (PDF scans, `ToUnicode` font corruption, lifting-order publication lag), never attacking DREAL inspectors or naming specific companies negatively.
- **Tracking:** Log pitch date, outlet category, response status, and published backlink URL inside a local gitignored tracker (`data/01-vigilsite-icpe/pr_tracker_local.csv`) and record resulting referral traffic in `growth/SEO_OPERATIONS_RUNBOOK.md`.
