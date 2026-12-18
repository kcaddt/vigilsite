# LinkedIn Company Page — 3 Evergreen Seed Posts (`linkedin.com/company/vigilsite`)

> **Scope:** One-time `3`-post baseline so prospects visiting `https://www.linkedin.com/company/vigilsite` do not land on an empty page (Gate `4A`). **This is NOT a recurring editorial calendar.**
> **Publication rules:**
> - Publish strictly from the **VigilSite Company Page** (brand-signed; zero mention or repost required on the founder's personal profile).
> - Target window: **`Jan 6–12, 2027`** (space `2–3` days apart), **after** replacing the `sample_250` exploratory figures with the exhaustive `2026` census totals (`census_2026.py`).
> - Also update the Company Page size field from `2-10 employés` to `0-1 employé` if still unchanged.
> - Formatting: zero `&`, zero em-dashes, at most `1` link per post, no invented metrics, no naming individual operators, and max `2–3` sober hashtags.

---

## Post 1 — Open-Data Release on `data.gouv.fr` (`Jan 6, 2027`) `[FR Market Copy]`

**Visual to attach:** `niches/01-vigilsite-icpe/sample/sandbox/assets/barometre-apmd-2026-cover.png` *(or updated 2026 census cover)*.  
**Single link:** `https://www.data.gouv.fr/datasets/mises-en-demeure-icpe-2025-2026-agregats-exploratoires-sur-250-etablissements`

```text
Nous publions en accès libre sur data.gouv.fr nos agrégats sur les arrêtés préfectoraux de mise en demeure ICPE issus de Géorisques (Licence Ouverte Etalab v2.0).

Le jeu de données rassemble 5 fichiers CSV normalisés et un export JSON, strictement agrégés (aucun nom d'exploitant ni coordonnée personnelle) :
- part de PDF scannés et de documents sans couche texte ;
- répartition des non-conformités par thème (incendie, rétention, eau, déchets, régularisation, air, bruit, PFAS) ;
- répartition des délais prescrits ;
- découpages par département et par rubrique ICPE.

[TODO_JAN2027: préciser ici le volume exact du recensement exhaustif 2026 (actes datés du 1er janvier au 31 décembre 2026) et la date d'instantané. Tant que l'édition exploratoire reste en ligne : 250 établissements, 246 SIRET uniques, échantillon stratifié non probabiliste.]

Rappel essentiel : ces synthèses restent strictement indicatives. Seul l'arrêté préfectoral PDF officiel publié sur georisques.gouv.fr fait foi.

Accès au jeu de données :
https://www.data.gouv.fr/datasets/mises-en-demeure-icpe-2025-2026-agregats-exploratoires-sur-250-etablissements

#ICPE #OpenData #Georisques
```

---

## Post 2 — The Two-Speed Open-Data Gap: `90,4 %` Scanned & `Arrêtify` `0,0 %` on Enforcement (`Jan 8, 2027`) `[FR Market Copy]`

**Visual to attach:** Optional simple 2-bar SVG/PNG comparing `97,7 %` (`AP/APC/APA/APE/SUP` HTML) vs `0,0 %` (actes de police HTML) once updated with 2026 census numbers.  
**Single link:** `https://vigilsite.com/fr/etudes/barometre-apmd-icpe-2026/`

```text
Sur l'API Géorisques, l'open data ICPE avance à deux vitesses.

Sur 1 967 documents vérifiés via l'API v2 pour 250 établissements ICPE (16 décembre 2026) :
- 97,7 % des arrêtés d'exploitation et de prescriptions (1 204 sur 1 232) disposent déjà d'une version HTML structurée grâce à l'outil Arrêtify ;
- 0,0 % des actes de police administrative (0 sur 596, dont 0 sur 405 mises en demeure et 0 sur 51 arrêtés de levée) sont convertis en HTML.

En parallèle, 90,4 % des 250 mises en demeure primaires analysées (226 sur 250, 4,0 pages en moyenne) restent des PDF scannés en image, issus de l'impression puis de la numérisation d'actes signés à la main. [TODO_JAN2027: actualiser avec le taux exact du recensement exhaustif 2026.]

Pour les bureaux d'études SSP, assureurs dommages, foncières logistiques et avocats en droit de l'environnement, la donnée existe bien en ligne, mais elle échappe encore à toute recherche automatique par motif, rubrique ou échéance.

Méthodologie et chiffres complets :
https://vigilsite.com/fr/etudes/barometre-apmd-icpe-2026/

#ICPE #DREAL #Environnement
```

---

## Post 3 — Lifting-Order Asymmetry: Why an Overdue Notice Does Not Equal an Active Breach (`Jan 12, 2027`) `[FR Market Copy]`

**Single link:** `https://vigilsite.com/fr/guides/mise-en-demeure-icpe-l171-8/`

```text
Dans notre étude sur les mises en demeure ICPE publiées sur Géorisques, 68,0 % des dossiers analysés (170 sur 250 au 11 décembre 2026) présentent une échéance dépassée sans arrêté de levée publié, contre 6,0 % avec levée publiée et 26,0 % encore dans le délai imparti. [TODO_JAN2027: actualiser avec les taux du recensement exhaustif 2026.]

Ce chiffre appelle une lecture prudente. Une échéance dépassée sans arrêté de levée en ligne ne signifie pas automatiquement qu'un site reste en infraction. Trois situations coexistent :
1. une non-conformité toujours ouverte, en attente de travaux, de contre-visite ou d'une suite au titre de l'article L.171-8 ;
2. une mise en conformité bien constatée par l'inspection, sans publication d'un arrêté formel de levée ;
3. un simple décalage de publication entre la préfecture et Géorisques.

En due diligence SSP, fusions-acquisitions ou souscription, l'arrêté public sert donc de point de repère pour poser la bonne question et demander les justificatifs de conformité à l'exploitant, jamais de verdict automatique.

Guide procédure L.171-8, délais et levée :
https://vigilsite.com/fr/guides/mise-en-demeure-icpe-l171-8/

#ICPE #DueDiligence #SSP
```
