# Tribune analytique prête à soumettre (*Village de la Justice* / *Actu-Environnement*)

> **Operational Metadata (English — remove before submission):**
> - **Target venues:** *Village de la Justice* (rubrique Droit de l'environnement / Droit public économique) or *Actu-Environnement* (rubrique Tribune / Point de vue).
> - **Editorial positioning:** Strictly informational legal and empirical data-journalism piece (~1,100 words). Zero commercial sales pitch, zero ampersand characters in French prose, verified against `sample_250.json` (snapshot `2026-12-11`, plus the L2 PDF enrichment corpus `enrich_history.py` for the `21/311` `ToUnicode` ratio), `CRPA L. 300-4` / `L. 321-1`, and `Code de l'environnement L. 171-7`, `L. 171-8`, `R. 171-1`.
> - **PII hygiene:** Replace `[Prénom Nom]` in the 2-line neutral bio locally at submission time; never commit personal contact details to Git.

---

`[FR Market Copy]`

# Open data ICPE et mises en demeure L. 171-8 : quand le PDF scanné crée un angle mort juridique

*En droit français, la publicité en ligne des arrêtés de mise en demeure ICPE répond à une double exigence de transparence environnementale et d'ouverture des données publiques. Pourtant, l'analyse empirique de 250 dossiers publiés sur Géorisques en 2025 et 2026 révèle un écart marqué entre la disponibilité formelle des actes et leur exploitabilité effective : 90,4 % des arrêtés analysés sont des PDF scannés en image et 68,0 % présentent une échéance dépassée sans arrêté de levée publié.*

---

## 1. Publicité des mesures de police et exigence de standard ouvert

La police administrative des installations classées pour la protection de l'environnement (ICPE) s'articule autour des articles L. 171-7 et L. 171-8 du Code de l'environnement. En cas d'exploitation sans titre requis (article L. 171-7) ou d'inobservation des prescriptions applicables (article L. 171-8, I), le préfet met l'exploitant en demeure de régulariser ou de se conformer dans un délai déterminé. À l'expiration de ce délai, l'inexécution expose l'exploitant aux sanctions du II de l'article L. 171-8 : consignation de somme, exécution d'office, suspension du fonctionnement jusqu'à exécution complète, amende administrative et astreinte journalière.

Pour l'information des tiers, l'article R. 171-1 du Code de l'environnement (issu du décret n° 2018-1054 du 29 novembre 2018) prévoit la publication de ces mesures de police sur le site internet des services de l'État dans le département pendant au moins deux mois. Ces arrêtés préfectoraux de mise en demeure (APMD) et les rapports d'inspection DREAL sont également centralisés sur Géorisques, sous Licence Ouverte Etalab v2.0.

Cette diffusion s'inscrit dans le Code des relations entre le public et l'administration (CRPA), dont l'article L. 321-1 consacre la libre réutilisation des informations publiques et l'article L. 300-4 exige une mise à disposition électronique « dans un standard ouvert, aisément réutilisable et exploitable par un système de traitement automatisé ».

Sur les métadonnées d'identification, le socle public est solide : sur un sondage de 2 700 sites ICPE interrogés via l'API Géorisques dans les 13 régions métropolitaines (instantané du 11 décembre 2026), 2 603 établissements disposent d'un SIRET valide à 14 chiffres, soit 96,41 %. En revanche, dès que l'on accède au contenu même des arrêtés, l'exploitabilité automatisée se heurte à un obstacle matériel majeur.

## 2. Le mur documentaire : 90,4 % d'APMD scannés et 6,8 % de polices corrompues

Afin de mesurer cet écart, une analyse longitudinale a porté sur 250 SIRET ICPE répartis sur 66 départements (149 sites en Autorisation et 101 en Enregistrement, dont 30 Seveso répartis entre 15 Seuil Haut et 15 Seuil Bas, 62 sites IED et 94 sites Priorité nationale), consolidant 3 136 événements chronologiques (1 202 inspections DREAL et 1 934 actes).

Premier constat : 226 des 250 arrêtés primaires analysés, soit 90,4 %, sont publiés sous forme de PDF scannés en image (4,0 pages en moyenne sur ces 250 actes ; 4,02 pages et 0,966 Mo sur les 262 PDF sondés en amont), issus de l'impression puis de la numérisation d'actes signés manuscritement. Dépourvus de couche texte, ces documents échappent à toute recherche par article, rubrique, délai ou motif de non-conformité.

S'y ajoute une défaillance technique plus discrète sur les rapports DREAL produits en format natif : 6,8 % des documents natifs testés lors de la passe d'enrichissement documentaire de niveau 2 (21 sur 311) comportent une table de correspondance de polices (table ToUnicode CMap) corrompue. Lisible à l'écran, le fichier renvoie pourtant une chaîne de symboles inexploitables sous un extracteur texte classique de type pdftotext, ce qui fausse silencieusement les pipelines d'analyse dépourvus de contrôle de lisibilité.

Il en résulte une transparence en trompe-l'œil : la publicité formelle de l'article R. 171-1 est assurée, mais la réutilisation automatisée prévue par l'article L. 300-4 du CRPA demeure largement théorique pour les praticiens qui auditent un portefeuille multi-sites en fusions-acquisitions, en sites et sols pollués (SSP), en assurance dommages ou en gestion d'actifs industriels.

## 3. Ce que montrent 544 non-conformités extraites : incendie, délais courts et risque de suspension

L'extraction structurée des 250 arrêtés, adossée à la citation exacte de la page officielle, met en évidence 544 non-conformités distinctes. Les risques accidentels dominent nettement :

- sécurité incendie, sprinklage et défense extérieure contre l'incendie : 151 occurrences ;
- autres écarts techniques (installations électriques, foudre, équipements en toiture) : 96 ;
- régularisations et déclarations administratives : 75 ;
- rétention des produits dangereux et confinement des eaux d'extinction : 60 ;
- rejets aqueux (46), gestion des déchets (40), stockages irréguliers (33), émissions atmosphériques (28), nuisances sonores (9) et substances dangereuses ou PFAS (6).

La rubrique 1510 (entrepôts couverts) arrive en tête des rubriques exposées avec 47 établissements dans l'échantillon. Les délais imposés par les préfets sont brefs : sur 485 délais exprimés en mois, la médiane atteint 3 mois et 92,4 % sont inférieurs ou égaux à 6 mois. Enfin, 24,0 % des arrêtés (60 sur 250) rappellent expressément le risque de suspension d'activité prévu par l'article L. 171-8.

## 4. L'asymétrie des levées : 68,0 % d'échéances dépassées sans clôture publiée

Le second angle mort tient au cycle de vie de la procédure. Au 11 décembre 2026, seuls 15 dossiers sur 250 (6,0 %) affichent un arrêté de levée publié sur Géorisques et 65 (26,0 %) restent dans le délai imparti. À l'inverse, 170 dossiers sur 250, soit 68,0 %, présentent une échéance dépassée sans qu'aucun arrêté de levée n'apparaisse dans la base publique.

Sur le plan juridique, ce chiffre exige une interprétation prudente. L'absence de levée publiée ne signifie pas automatiquement que l'exploitant demeure en infraction. Trois réalités très différentes coexistent : une non-conformité persistante dans l'attente d'une contre-visite ou d'une sanction L. 171-8, une mise en conformité effective constatée en inspection sans publication d'un arrêté formel de levée, ou un simple délai de remontée administrative entre la préfecture et Géorisques.

Cette asymétrie pénalise autant les tiers professionnels, incapables de distinguer à distance un passif soldé d'un risque actif de sanction, que les industriels vertueux dont les mises en demeure résolues restent publiquement ouvertes sans mention de clôture.

## 5. Rendre effective la transparence environnementale

Combler l'écart entre les articles R. 171-1 du Code de l'environnement, L. 300-4 du CRPA et la pratique ne suppose pas de réforme législative. Deux chantiers pragmatiques suffiraient : généraliser la signature électronique sur des PDF textuels natifs pour abandonner le cycle impression-numérisation, et associer systématiquement à chaque mise en demeure un statut public de clôture ou de levée.

Dans l'attente, les juristes et auditeurs doivent maintenir une discipline stricte : toute synthèse automatisée de données publiques n'est qu'un outil de repérage ; seul l'arrêté préfectoral PDF officiel fait foi, et seule la vérification contradictoire des justificatifs de conformité auprès de l'exploitant sécurise un audit ou une garantie de passif.

---

*Note biographique :*
`[Prénom Nom]` mène des travaux empiriques sur la structuration des données publiques environnementales et la traçabilité réglementaire des sites ICPE en France.
Les résultats complets et les données agrégées ouvertes de cette étude sont publiés dans le Baromètre APMD ICPE 2025–2026 : https://vigilsite.com/fr/etudes/barometre-apmd-icpe-2026/.
