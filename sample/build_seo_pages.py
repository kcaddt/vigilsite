"""Deterministic static SEO page generator and open-data exporter for VigilSite.

Reads committed repository inputs only (sample_250.json, schema.json,
seo_content/verticals.json, seo_content/guides.json) and deterministically
generates:
  1. Vertical solution and developer pages (/fr/solutions/*/, /fr/api/, /fr/mcp/).
  2. Editorial pillar guides (/fr/guides/*/).
  3. Flagship empirical study (/fr/etudes/barometre-apmd-icpe-2026/) with two
     CSP-safe inline SVG horizontal bar charts.
  4. 32 strictly aggregated ICPE Observatory hubs (/fr/icpe/, 4 risk motifs,
     10 top rubriques, 17 top departments with >= 6 monitored sites) containing
     zero company names and zero SIRETs.
  5. Open-data Etalab v2.0 benchmark exports (barometre_icpe_2026_agregat.csv
     and barometre_icpe_2026_agregat.json).
  6. Byte-identical public schema copy (schemas/v1/industrial-regulatory-act.schema.json).
  7. Deterministic sitemap.xml (indexable URLs only; thin/small-N hubs remain
     navigable with noindex, follow) and updated llms.txt.
"""

from __future__ import annotations

import argparse
import csv
import html
import json
import re
import statistics
import sys
from collections import Counter, defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

SITE_BASE_URL = "https://vigilsite.com"
APP_CONNEXION_URL = "https://app.vigilsite.com/connexion"
DEFAULT_PUBLISHED_DATE = "2026-12-15"
MIN_DEPARTMENT_SITES = 6
MIN_INDEXABLE_DEPARTMENT_SITES = 8
NATIONAL_INDEXABLE_DEPARTMENT_SITES = 25
MIN_CROSSTAB_SITES = 3
INDEX_ROBOTS = "index, follow, max-image-preview:large"
NOINDEX_ROBOTS = "noindex, follow"
MAX_TITLE_LENGTH = 65
MAX_DESCRIPTION_LENGTH = 160
BAROMETRE_COVER_URL = f"{SITE_BASE_URL}/assets/barometre-apmd-2026-cover.png"
DATAGOUV_ORG_URL = "https://www.data.gouv.fr/organizations/vigilsite"
DATAGOUV_DATASET_URL = (
    "https://www.data.gouv.fr/datasets/"
    "mises-en-demeure-icpe-2025-2026-agregats-exploratoires-sur-250-etablissements"
)
DATAGOUV_REUSE_URL = (
    "https://www.data.gouv.fr/reuses/"
    "mises-en-demeure-icpe-2025-2026-pdf-georisques-et-motifs-sur-250-etablissements"
)
DATAGOUV_BRGM_ICPE_DATASET_URL = (
    "https://www.data.gouv.fr/datasets/"
    "installations-classees-pour-la-protection-de-lenvironnement-icpe-"
    "france-metropolitaine-et-drom-3"
)

DATAGOUV_TIDY_CSV_SPECS: tuple[tuple[str, str], ...] = (
    (
        "barometre_icpe_2026_indicateurs_globaux.csv",
        "Indicateurs globaux de l'échantillon (UTF-8 sans BOM)",
    ),
    (
        "barometre_icpe_2026_categories_nc.csv",
        "Catégories de non-conformités : constats et établissements touchés (UTF-8 sans BOM)",
    ),
    (
        "barometre_icpe_2026_delais_nc.csv",
        "Distribution des délais de mise en conformité (UTF-8 sans BOM)",
    ),
    (
        "barometre_icpe_2026_rubriques_echantillon.csv",
        "Composition par rubrique ICPE : 10 rubriques les plus fréquentes (UTF-8 sans BOM)",
    ),
    (
        "barometre_icpe_2026_departements_echantillon.csv",
        "Composition par département : 17 départements à 6 sites ou plus et ligne AUTRES "
        "(UTF-8 sans BOM)",
    ),
)


def _datagouv_tidy_csv_specs(metrics: ObservatoryMetrics) -> tuple[tuple[str, str], ...]:
    """Return CSV file specs with descriptions aligned to exhaustive vs exploratory scope."""
    if not metrics.is_exhaustive_census:
        return DATAGOUV_TIDY_CSV_SPECS
    dept_count = len(metrics.top_departments)
    return (
        (
            "barometre_icpe_2026_indicateurs_globaux.csv",
            "Indicateurs globaux du recensement national 2025-2026 (UTF-8 sans BOM)",
        ),
        (
            "barometre_icpe_2026_categories_nc.csv",
            "Catégories de non-conformités : constats et établissements touchés (UTF-8 sans BOM)",
        ),
        (
            "barometre_icpe_2026_delais_nc.csv",
            "Distribution des délais de mise en conformité (UTF-8 sans BOM)",
        ),
        (
            "barometre_icpe_2026_rubriques_echantillon.csv",
            "Répartition par rubrique ICPE : 10 rubriques les plus fréquentes (UTF-8 sans BOM)",
        ),
        (
            "barometre_icpe_2026_departements_echantillon.csv",
            f"Répartition par département : {dept_count} départements à "
            f"{MIN_DEPARTMENT_SITES} sites ou plus et ligne AUTRES (UTF-8 sans BOM)",
        ),
    )


# frame-ancestors is enforced strictly via Cloudflare HTTP _headers + X-Frame-Options: DENY;
# omitting it from <meta http-equiv="Content-Security-Policy"> avoids browser console errors.
# TODO(security): SRI is omitted on rolling managed cloud.umami.is/script.js; confined strictly
# to the static public storefront (zero authenticated sessions or confidential client SIRETs).
UMAMI_SCRIPT_SRC = "https://cloud.umami.is/script.js"
UMAMI_WEBSITE_ID = "04e5e74c-c86b-47b5-b70d-4ce83862ff82"
UMAMI_SCRIPT_TAG = (
    f'    <script defer src="{UMAMI_SCRIPT_SRC}" '
    f'data-website-id="{UMAMI_WEBSITE_ID}" '
    'data-domains="vigilsite.com" '
    'data-do-not-track="true"></script>'
)

SUBPAGE_CSP = (
    "default-src 'self'; "
    "script-src 'self' https://static.cloudflareinsights.com https://cloud.umami.is; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self' https://cloudflareinsights.com https://cloud.umami.is "
    "https://gateway.umami.is https://api-gateway.umami.dev; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "form-action 'none';"
)

ETALAB_LICENSE_LABEL = "Licence Ouverte / Open Licence Etalab v2.0"
ETALAB_LICENSE_URL = "https://www.etalab.gouv.fr/licence-ouverte-open-licence/"

ALLOWED_CONTENT_SCHEMA_TYPES = frozenset({"WebPage", "Article", "TechArticle"})

# Canonical ordered top 10 rubriques (explicitly breaks the 24-site tie between 2663 and 2662).
# Kept frozen at 10 entries so published data.gouv.fr Baromètre CSV/JSON exports stay invariant.
TOP_RUBRIQUE_CODES: tuple[str, ...] = (
    "1510",
    "4510",
    "2921",
    "2925",
    "2515",
    "4718",
    "2713",
    "2714",
    "4331",
    "2663",
)

# Extended Observatory rubrique hubs (10 canonical Baromètre rubriques + 6 high-demand Wave 1.5
# rubriques backed by real sample_250.json establishments).
OBSERVATORY_RUBRIQUE_CODES: tuple[str, ...] = (
    *TOP_RUBRIQUE_CODES,
    "2910",
    "1185",
    "4734",
    "2710",
    "1530",
    "2781",
)

_FRENCH_MONTHS: tuple[str, ...] = (
    "",
    "janvier",
    "février",
    "mars",
    "avril",
    "mai",
    "juin",
    "juillet",
    "août",
    "septembre",
    "octobre",
    "novembre",
    "décembre",
)

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_INLINE_STYLE_RE = re.compile(r"\sstyle\s*=", flags=re.IGNORECASE)
_INLINE_HANDLER_RE = re.compile(r"\son[a-z]+\s*=", flags=re.IGNORECASE)
_UNSAFE_AMP_RE = re.compile(r"&(?!(?:lt|gt|quot);)")
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_ISO_DATE_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})$")
_SIRET_RE = re.compile(r"^\d{14}$")
_INLINE_CODE_RE = re.compile(r"`([^`\n]+)`")
_SOURCE_SLUG_INVALID_RE = re.compile(r"[^a-z0-9_-]+")


class SeoBuildError(ValueError):
    """Raised when content validation or security/SEO invariants fail during generation."""


@dataclass(frozen=True)
class CategorySpec:
    """Metadata for a canonical non-conformity category."""

    code: str
    label_fr: str
    chart_label_fr: str
    motif_key: str
    csv_motif_group: str
    bar_class: str


@dataclass(frozen=True)
class FaqItem:
    """Single visible FAQ item paired 1:1 with FAQPage JSON-LD."""

    question: str
    answer: str


@dataclass(frozen=True)
class MotifSpec:
    """Metadata for one of the four aggregated ICPE risk motif hubs."""

    key: str
    slug: str
    label_fr: str
    short_label_fr: str
    meta_topic_fr: str
    title_fr: str
    h1_fr: str
    eyebrow_fr: str
    lead_fr: str
    legal_context_fr: str
    operational_focus_fr: str
    filter_param: str
    categories: tuple[str, ...]
    related_guide_href: str
    related_guide_label: str
    related_solution_href: str
    related_solution_label: str
    indexable: bool = True
    faqs: tuple[FaqItem, ...] = ()


@dataclass(frozen=True)
class RubriqueSpec:
    """Authoritative nomenclature and editorial metadata for a top ICPE rubrique hub."""

    code: str
    label_fr: str
    short_label_fr: str
    title_fr: str
    ministerial_order: str
    regulatory_overview_fr: str
    inspection_points_fr: str
    buyer_exposure_fr: str
    faq_regulatory_q: str
    faq_regulatory_a: str
    faq_operational_q: str
    faq_operational_a: str
    filter_param: str
    related_motif_slug: str
    related_guide_href: str
    related_guide_label: str
    related_solution_href: str
    related_solution_label: str


@dataclass(frozen=True)
class DeptEditorialProfile:
    """Bespoke territorial context and FAQs grounded in each department's industrial profile."""

    industrial_profile_fr: str
    enforcement_reading_fr: str
    faq_q1: str
    faq_a1: str
    faq_q2: str
    faq_a2: str


@dataclass(frozen=True)
class DepartmentSpec:
    """Official French department identity, locative grammar, and DREAL/DRIEAT authority."""

    code: str
    name_fr: str
    slug: str
    region_fr: str
    dreal_authority: str
    in_fr: str
    of_fr: str


CATEGORY_SPECS: tuple[CategorySpec, ...] = (
    CategorySpec(
        "FIRE_SAFETY_SPRINKLER",
        "Sécurité incendie et sprinklage",
        "Incendie et sprinklage",
        "FIRE",
        "FIRE",
        "bar-svg-fill-fire",
    ),
    CategorySpec(
        "RETENTION_CONTAINMENT",
        "Rétention et confinement des eaux",
        "Rétention et confinement",
        "FIRE",
        "FIRE",
        "bar-svg-fill-fire",
    ),
    CategorySpec(
        "ADMINISTRATIVE_DECLARATION",
        "Régularisation et déclarations",
        "Régularisation admin.",
        "ADMIN",
        "ADMIN",
        "bar-svg-fill-warn",
    ),
    CategorySpec(
        "WATER_DISCHARGE_VLE",
        "Rejets aqueux et VLE eau",
        "Rejets eau (VLE)",
        "WATER_AIR",
        "WATER_AIR",
        "bar-svg-fill",
    ),
    CategorySpec(
        "WASTE_MANAGEMENT",
        "Gestion et traçabilité des déchets",
        "Gestion des déchets",
        "WASTE",
        "WASTE",
        "bar-svg-fill-warn",
    ),
    CategorySpec(
        "UNLABELED_OR_ILLEGAL_STORAGE",
        "Stockage non conforme ou illégal",
        "Stockage non conforme",
        "WASTE",
        "WASTE",
        "bar-svg-fill-warn",
    ),
    CategorySpec(
        "AIR_EMISSIONS_VLE",
        "Émissions atmosphériques et VLE air",
        "Émissions air (VLE)",
        "WATER_AIR",
        "WATER_AIR",
        "bar-svg-fill",
    ),
    CategorySpec(
        "NOISE_NUISANCE",
        "Nuisances sonores et émergences",
        "Nuisances sonores",
        "ADMIN",
        "ADMIN",
        "bar-svg-fill-warn",
    ),
    CategorySpec(
        "PFAS_HAZARDOUS_SUBSTANCES",
        "PFAS et substances dangereuses",
        "PFAS et subst. dangereuses",
        "WATER_AIR",
        "WATER_AIR",
        "bar-svg-fill",
    ),
    CategorySpec(
        "OTHER",
        "Autres prescriptions techniques (POI, ESP, électricité/foudre, carrières, ATEX)",
        "Autres prescr. techniques",
        "ADMIN",
        "AUTRES_TECHNIQUES",
        "bar-svg-fill",
    ),
)

MOTIF_SPECS: tuple[MotifSpec, ...] = (
    MotifSpec(
        key="FIRE",
        slug="incendie-apsad-retention",
        label_fr="Incendie, extinction automatique et rétention",
        short_label_fr="Incendie et rétention",
        meta_topic_fr="incendie, extinction automatique et rétention",
        title_fr="Mises en demeure incendie et rétention ICPE · VIGILSITE",
        h1_fr="Mises en demeure ICPE : incendie, extinction automatique et rétention",
        eyebrow_fr="OBSERVATOIRE ICPE · RISQUE INCENDIE ET RÉTENTION",
        lead_fr=(
            "Synthèse agrégée des non-conformités liées à la défense incendie, à l'extinction "
            "automatique, au confinement des eaux d'extinction et aux cuvettes de rétention sur "
            "l'échantillon de 250 établissements ICPE suivis."
        ),
        legal_context_fr=(
            "Arrêté ministériel du 11 avril 2017 modifié (entrepôts couverts 1510), arrêté "
            "ministériel du 4 octobre 2010 (risques accidentels), arrêté du 3 octobre 2010 "
            "(stockage de liquides inflammables sous autorisation), prescriptions SDIS et "
            "référentiels privés APSAD (CNPP)."
        ),
        operational_focus_fr=(
            "Dans l'échantillon, 151 non-conformités (71,6 %) relèvent de la défense incendie "
            "et de l'extinction (poteaux incendie, réserves d'eau, RIA, désenfumage et, plus "
            "ponctuellement, sprinklage ou extinction automatique sur 9 constats) et 60 (28,4 %) "
            "de la rétention ou du confinement des eaux d'extinction (étanchéité des cuvettes, "
            "vannes d'isolement, accès secours)."
        ),
        filter_param="FIRE",
        categories=("FIRE_SAFETY_SPRINKLER", "RETENTION_CONTAINMENT"),
        related_guide_href="/fr/guides/rubrique-1510-entrepot-incendie/",
        related_guide_label="Guide rubrique 1510 et risque incendie",
        related_solution_href="/fr/solutions/assureurs-courtiers/",
        related_solution_label="Solution assureurs et courtiers IARD",
        faqs=(
            FaqItem(
                question=(
                    "Un référentiel APSAD est-il juridiquement opposable lors d'une "
                    "inspection DREAL ?"
                ),
                answer=(
                    "Non par défaut. Les règles APSAD (éditées par le CNPP) sont des "
                    "référentiels privés d'assurance. La DREAL contrôle d'abord les "
                    "prescriptions des arrêtés ministériels applicables (11 avril 2017 pour la "
                    "rubrique 1510, 4 octobre 2010 pour les risques accidentels, 3 octobre 2010 "
                    "pour les liquides inflammables) et de l'arrêté préfectoral du site. Une "
                    "règle APSAD ne devient opposable que si l'arrêté préfectoral la reprend ou "
                    "la vise expressément."
                ),
            ),
            FaqItem(
                question=(
                    "Les mises en demeure incendie portent-elles surtout sur le sprinklage ou "
                    "les entrepôts 1510 ?"
                ),
                answer=(
                    "Non. Sur les 151 constats de défense incendie et d'extinction, seuls 9 "
                    "portent sur le sprinklage ou l'extinction automatique ; la majorité vise "
                    "les moyens de lutte ou de confinement (poteaux incendie, réserves d'eau, "
                    "RIA, désenfumage), auxquels s'ajoutent 60 constats de rétention et "
                    "confinement des eaux. Côté activités, 31 des 129 établissements concernés "
                    "portent la rubrique 1510 (sur 47 sites 1510 dans le panel), contre 98 sans "
                    "rubrique 1510 ; 23 sites cumulent un grief incendie et un grief rétention."
                ),
            ),
            FaqItem(
                question="Quels délais s'appliquent aux prescriptions incendie et rétention ?",
                answer=(
                    "Ce motif regroupe 67 sites en Autorisation et 62 en Enregistrement. Parmi "
                    "les 211 non-conformités, 195 comportent un délai exprimé en mois (médiane "
                    "de 3 mois), 9 une date calendaire fixe et 7 aucun délai chiffré. Sur les "
                    "délais exprimés en mois, 129 (61,1 % des 211 constats) sont fixés à 3 mois "
                    "ou moins, dont 26 à 1 mois ou moins, et 9 dépassent 6 mois. Dans le panel, "
                    "117 des 129 arrêtés principaux (90,7 %) sont des PDF scannés image."
                ),
            ),
        ),
    ),
    MotifSpec(
        key="WATER_AIR",
        slug="eau-air-pfas",
        label_fr="Rejets eau, émissions air et PFAS",
        short_label_fr="Eau, air et PFAS",
        meta_topic_fr="rejets eau, émissions air et PFAS",
        title_fr="Mises en demeure eau, air et PFAS ICPE · VIGILSITE",
        h1_fr="Mises en demeure ICPE : rejets eau, émissions air et PFAS",
        eyebrow_fr="OBSERVATOIRE ICPE · REJETS EAU, AIR ET PFAS",
        lead_fr=(
            "Analyse agrégée des dépassements de valeurs limites d'émission (VLE) aqueuses et "
            "atmosphériques, des défauts d'autosurveillance piézométrique et des campagnes PFAS."
        ),
        legal_context_fr=(
            "Arrêté ministériel du 2 février 1998 (prélèvements et rejets ICPE), arrêté "
            "ministériel du 20 juin 2023 (analyse des PFAS dans les rejets aqueux des sites "
            "soumis à autorisation), règlement (UE) 2019/1021 relatif aux polluants organiques "
            "persistants (POP) et arrêtés préfectoraux d'autorisation."
        ),
        operational_focus_fr=(
            "Parmi les 80 constats, 46 concernent les rejets aqueux (57,5 %) et 28 les émissions "
            "atmosphériques (35,0 %) : absence d'analyses périodiques, dépassements de VLE "
            "(DCO, MES, COV) ou défauts de suivi piézométrique. La sous-catégorie PFAS et "
            "substances dangereuses (6 constats, 7,5 %) réunit 3 manquements sur des émulseurs "
            "incendie contenant des PFAS (règlements POP et REACH), 2 défauts de transmission "
            "GIDAF sur rejets aqueux (AM du 20 juin 2023) et 1 écart lié à des solvants."
        ),
        filter_param="WATER_AIR",
        categories=("WATER_DISCHARGE_VLE", "AIR_EMISSIONS_VLE", "PFAS_HAZARDOUS_SUBSTANCES"),
        related_guide_href="/fr/guides/audit-icpe-due-diligence-ssp-ma/",
        related_guide_label="Guide audit ICPE due diligence SSP",
        related_solution_href="/fr/solutions/bureaux-etudes-ssp/",
        related_solution_label="Solution bureaux d'études SSP",
        faqs=(
            FaqItem(
                question=(
                    "Comment se répartissent les 6 constats PFAS et substances dangereuses de "
                    "l'échantillon ?"
                ),
                answer=(
                    "Ils concernent 6 établissements distincts (5 en Autorisation et 1 en "
                    "Enregistrement) et représentent 7,5 % des 80 non-conformités du motif. "
                    "Trois portent sur des émulseurs incendie contenant des PFAS (règlements "
                    "européens POP (UE) 2019/1021 et REACH), deux sur un défaut de transmission "
                    "de campagnes d'analyse dans les rejets aqueux via GIDAF (arrêté ministériel "
                    "du 20 juin 2023), et un sur des solvants. L'arrêté du 20 juin 2023 vise "
                    "uniquement les sites soumis à autorisation relevant de son champ "
                    "d'application."
                ),
            ),
            FaqItem(
                question=(
                    "Pourquoi la part de sites en Autorisation et IED est-elle élevée sur les "
                    "motifs eau et air ?"
                ),
                answer=(
                    "Sur les 63 établissements touchés par ce motif, 41 relèvent de "
                    "l'Autorisation (65,1 %) et 22 de l'Enregistrement (34,9 %), avec 24 "
                    "installations IED et 9 sites Seveso (7 seuil haut, 2 seuil bas). Ces "
                    "régimes imposent des programmes d'autosurveillance réguliers des rejets "
                    "aqueux et atmosphériques, transmis à l'inspection via GIDAF, et des valeurs "
                    "limites d'émission fixées par arrêté. Les rejets aqueux touchent 37 sites "
                    "(46 constats) et les émissions atmosphériques 21 sites (28 constats)."
                ),
            ),
            FaqItem(
                question=(
                    "Quels délais la DREAL accorde-t-elle pour corriger un écart eau, air ou PFAS ?"
                ),
                answer=(
                    "Sur les 80 non-conformités extraites, 71 comportent un délai exprimé en "
                    "mois (médiane de 3 mois), 6 une date calendaire fixe et 3 aucun délai "
                    "chiffré. Parmi les délais exprimés en mois, 48 (60,0 % des 80 constats) "
                    "sont fixés à 3 mois ou moins, dont 8 à 1 mois ou moins, tandis que 13 "
                    "dépassent 6 mois (pour des campagnes de mesures ou des travaux de "
                    "traitement). Côté source, 57 des 63 arrêtés principaux (90,5 %) sont des "
                    "PDF scannés image."
                ),
            ),
        ),
    ),
    MotifSpec(
        key="WASTE",
        slug="dechets-stockage",
        label_fr="Gestion des déchets et stockages non conformes",
        short_label_fr="Déchets et stockage",
        meta_topic_fr="déchets et stockages non conformes",
        title_fr="Mises en demeure déchets et stockage ICPE · VIGILSITE",
        h1_fr="Mises en demeure ICPE : gestion des déchets et stockages",
        eyebrow_fr="OBSERVATOIRE ICPE · DÉCHETS ET STOCKAGES",
        lead_fr=(
            "Suivi agrégé des manquements relatifs à l'entreposage hors zone autorisée, aux "
            "hauteurs d'îlots, à la tenue de l'état des matières stockées et à l'évacuation des "
            "déchets industriels."
        ),
        legal_context_fr=(
            "Articles L.541-2 et R.541-43 du Code de l'environnement (traçabilité et registres "
            "déchets), arrêtés ministériels du 6 juin 2018 (rubriques 2713 et 2714), arrêté du "
            "26 novembre 2012 (rubrique 2712, VHU) et point 1.4 de l'annexe II de l'arrêté du "
            "11 avril 2017."
        ),
        operational_focus_fr=(
            "Les non-conformités récurrentes concernent les dépassements de volumes ou hauteurs "
            "autorisés, les stockages de déchets sur sols non imperméabilisés et l'absence "
            "d'état des stocks exploitable en cas d'intervention d'urgence."
        ),
        filter_param="WASTE",
        categories=("WASTE_MANAGEMENT", "UNLABELED_OR_ILLEGAL_STORAGE"),
        related_guide_href="/fr/guides/audit-icpe-due-diligence-ssp-ma/",
        related_guide_label="Guide audit ICPE et passif sites et sols",
        related_solution_href="/fr/solutions/bureaux-etudes-ssp/",
        related_solution_label="Solution bureaux d'études SSP et passifs",
        faqs=(
            FaqItem(
                question=(
                    "Quelle différence entre gestion des déchets et stockage non conforme dans "
                    "ce motif ?"
                ),
                answer=(
                    "Les 73 non-conformités se répartissent entre 40 constats de gestion et "
                    "traçabilité des déchets (54,8 %, sur 37 sites) et 33 constats de stockage "
                    "non conforme ou illégal (45,2 %, sur 32 sites), avec 6 sites cumulant les "
                    "deux. Le premier volet couvre les registres, bordereaux, filières "
                    "d'élimination et justificatifs prévus aux articles L.541-2 et R.541-43. Le "
                    "second vise l'entreposage hors zone autorisée, les hauteurs ou volumes "
                    "dépassés et l'absence de marquage ou d'état des stocks."
                ),
            ),
            FaqItem(
                question=(
                    "Les mises en demeure déchets visent-elles uniquement les centres de tri "
                    "(2712, 2713, 2714) ?"
                ),
                answer=(
                    "Non. Sur les 63 établissements du motif (33 en Autorisation et 30 en "
                    "Enregistrement), 22 portent au moins une des rubriques 2712 (VHU), 2713 "
                    "(métaux) ou 2714 (déchets non dangereux non inertes) ; les 41 autres "
                    "relèvent d'autres activités classées, comme le broyage de matériaux "
                    "(rubrique 2515, 10 sites). Parmi ces 63 sites, 47 (74,6 %) cumulent un "
                    "autre motif dans le même arrêté, dont 32 avec un grief incendie ou "
                    "rétention et 18 avec un grief eau, air ou PFAS."
                ),
            ),
            FaqItem(
                question=(
                    "Comment interpréter les 48 échéances dépassées et les délais courts de ce "
                    "motif ?"
                ),
                answer=(
                    "Parmi les 73 non-conformités, 63 portent un délai exprimé en mois (médiane "
                    "de 3 mois), 2 une date fixe et 8 aucun délai chiffré. Sur les délais "
                    "exprimés en mois, 50 (68,5 % des 73 constats) sont de 3 mois ou moins, dont "
                    "15 à 1 mois ou moins, et 2 dépassent 6 mois. Les 48 dossiers en échéance "
                    "dépassée sans levée publiée (contre 11 en cours et 4 levées publiées) "
                    "reflètent l'état de publication sur Géorisques au 11 décembre 2026, et non "
                    "la preuve d'une infraction encore active ; 58 des 63 arrêtés principaux "
                    "(92,1 %) sont des PDF scannés image."
                ),
            ),
        ),
    ),
    MotifSpec(
        key="ADMIN",
        slug="regularisation-suspension",
        label_fr="Régularisation administrative, bruit et autres prescriptions techniques",
        short_label_fr="Régularisation et prescriptions",
        meta_topic_fr="régularisation, bruit et prescriptions techniques",
        title_fr="Régularisation ICPE et prescriptions · VIGILSITE",
        h1_fr="Mises en demeure ICPE : régularisation, bruit et autres prescriptions techniques",
        eyebrow_fr="OBSERVATOIRE ICPE · RÉGULARISATION ET AUTRES PRESCRIPTIONS",
        lead_fr=(
            "Vue agrégée des écarts administratifs et déclaratifs (dont la régularisation sans "
            "titre au titre de l'article L.171-7), des nuisances sonores et d'autres "
            "prescriptions techniques (POI, équipements sous pression, électricité, foudre, "
            "carrières, ATEX). Les mentions de risque de suspension L.171-8 sont suivies "
            "transversalement sur tous les motifs."
        ),
        legal_context_fr=(
            "Articles L.171-7 (exploitation sans titre requis), L.171-8 I (mise en demeure) et "
            "II (sanctions : consignation, amende, astreinte, suspension), R.181-46 et "
            "R.512-46-23 (modifications notables en autorisation et enregistrement), AM du "
            "23 janvier 1997 (bruit), AM du 20 novembre 2017 (ESP) et AM du 4 octobre 2010 "
            "(foudre et risques accidentels)."
        ),
        operational_focus_fr=(
            "Ce regroupement rassemble d'une part les écarts administratifs et sonores (76 "
            "établissements, 84 non-conformités, dont 1 seule cite directement l'article "
            "L.171-7 parmi les 75 griefs administratifs) et d'autre part les prescriptions "
            "techniques de la catégorie Autres prescriptions techniques (code CSV "
            "AUTRES_TECHNIQUES : 62 établissements, 96 non-conformités ; POI, ESP, installations "
            "électriques, foudre, carrières et ATEX ; 16 sites en commun)."
        ),
        filter_param="ADMIN",
        categories=("ADMINISTRATIVE_DECLARATION", "NOISE_NUISANCE", "OTHER"),
        related_guide_href="/fr/guides/mise-en-demeure-icpe-l171-8/",
        related_guide_label="Guide juridique mise en demeure L.171-8",
        related_solution_href="/fr/solutions/avocats-environnement/",
        related_solution_label="Solution avocats en droit de l'environnement",
        indexable=False,
    ),
)
MOTIF_SPEC_MAP: dict[str, MotifSpec] = {spec.key: spec for spec in MOTIF_SPECS}
MOTIF_SLUG_MAP: dict[str, MotifSpec] = {spec.slug: spec for spec in MOTIF_SPECS}

RUBRIQUE_SPECS: dict[str, RubriqueSpec] = {
    "1510": RubriqueSpec(
        code="1510",
        label_fr="Entrepôts couverts (stockage de matières combustibles)",
        short_label_fr="Entrepôts couverts",
        title_fr="ICPE 1510 : sites en mise en demeure DREAL · VIGILSITE",
        ministerial_order="AM du 11 avril 2017 (prescriptions générales entrepôts couverts)",
        regulatory_overview_fr=(
            "La rubrique 1510 encadre les entrepôts couverts stockant plus de 500 tonnes de "
            "matières combustibles. Elle distingue la sous-rubrique 1510-1 (entrepôts soumis à "
            "évaluation environnementale systématique, rubrique 39.a de l'annexe à l'article "
            "R.122-2, en Autorisation) et la sous-rubrique 1510-2 : Déclaration avec contrôle "
            "périodique (DC, de 5 000 à moins de 50 000 m³), Enregistrement (de 50 000 à moins "
            "de 900 000 m³) et Autorisation (à partir de 900 000 m³ depuis le décret "
            "n° 2020-1169). L'arrêté ministériel du 11 avril 2017 fixe un socle commun "
            "d'exigences constructives et organisationnelles applicable aux cellules de stockage."
        ),
        inspection_points_fr=(
            "Lors des visites DREAL, les non-conformités visent en priorité le maintien des "
            "débits simultanés de poteaux incendie, la conformité des réseaux de sprinklage, "
            "l'asservissement des vannes de confinement des eaux d'extinction, la mise à jour "
            "de l'état des matières stockées (point 1.4 de l'annexe II) et la réalisation des "
            "exercices de défense incendie avec le SDIS."
        ),
        buyer_exposure_fr=(
            "Pour les foncières logistiques et les assureurs IARD, un arrêté sur une plateforme "
            "1510 signale souvent une dérive technique du locataire exploitant ou une "
            "modification notable non portée à connaissance (art. R.512-46-23 en Enregistrement, "
            "R.181-46 en Autorisation)."
        ),
        faq_regulatory_q=(
            "Quels seuils volumétriques distinguent Déclaration, Enregistrement et Autorisation "
            "en rubrique 1510 ?"
        ),
        faq_regulatory_a=(
            "Au-delà de 500 tonnes de matières combustibles stockées, la sous-rubrique 1510-2 "
            "distingue la Déclaration avec contrôle périodique (DC, de 5 000 à moins de "
            "50 000 m³), l'Enregistrement (de 50 000 à moins de 900 000 m³) et l'Autorisation "
            "(à partir de 900 000 m³ depuis le décret n° 2020-1169). Relèvent aussi de "
            "l'Autorisation (1510-1) les entrepôts soumis à évaluation environnementale "
            "systématique au titre de la rubrique 39.a de l'annexe à l'article R.122-2."
        ),
        faq_operational_q=(
            "Pourquoi l'état des matières stockées déclenche-t-il autant d'arrêtés en 1510 ?"
        ),
        faq_operational_a=(
            "Depuis la réforme post-Lubrizol (point 1.4 de l'annexe II de l'AM du 11 avril "
            "2017), l'exploitant doit actualiser chaque jour l'inventaire des matières "
            "dangereuses et chaque semaine celui des autres combustibles, avec un accès "
            "immédiat pour le SDIS. Dans le panel, 6 établissements sur 47 portant la rubrique "
            "1510 présentent un grief explicite sur ce registre (sur 83 non-conformités, toutes "
            "rubriques confondues)."
        ),
        filter_param="FIRE",
        related_motif_slug="incendie-apsad-retention",
        related_guide_href="/fr/guides/rubrique-1510-entrepot-incendie/",
        related_guide_label="Guide complet rubrique 1510 et incendie",
        related_solution_href="/fr/solutions/foncieres-logistique/",
        related_solution_label="Solution foncières et actifs logistiques",
    ),
    "4510": RubriqueSpec(
        code="4510",
        label_fr="Substances dangereuses pour l'environnement aquatique (catégorie 1)",
        short_label_fr="Danger aquatique cat. 1",
        title_fr="Rubrique ICPE 4510 : danger aquatique · VIGILSITE",
        ministerial_order=(
            "AM du 4 octobre 2010 (risques accidentels) et AM du 23 décembre 1998 (DC)"
        ),
        regulatory_overview_fr=(
            "La rubrique 4510 couvre l'emploi et le stockage de substances et mélanges classés "
            "dangereux pour le milieu aquatique de catégorie aiguë 1 ou chronique 1 : Déclaration "
            "avec contrôle périodique (DC) de 20 à moins de 100 tonnes, puis Autorisation et "
            "Seveso seuil bas de 100 à moins de 200 tonnes (Seveso seuil haut dès 200 tonnes, "
            "hors règle de cumul de l'article R.511-11). Elle figure fréquemment sur des sites "
            "exposés au risque de pollution accidentelle des eaux de surface et des nappes."
        ),
        inspection_points_fr=(
            "Les inspections DREAL contrôlent strictement le dimensionnement et l'étanchéité "
            "des cuvettes de rétention, la séparation physique des produits chimiquement "
            "incompatibles, l'isolement des réseaux d'eaux pluviales et la conformité des "
            "campagnes piézométriques ou d'analyses de rejets aqueux."
        ),
        buyer_exposure_fr=(
            "En due diligence environnementale Phase 1 SSP, la présence conjointe d'une "
            "rubrique 4510 et d'une mise en demeure sur les rétentions ou les piézomètres "
            "justifie une vérification approfondie du passif sols et eaux souterraines."
        ),
        faq_regulatory_q=(
            "À partir de quel tonnage une installation 4510 bascule-t-elle en Autorisation ou "
            "Seveso ?"
        ),
        faq_regulatory_a=(
            "Les substances dangereuses pour l'environnement aquatique de catégorie 1 relèvent "
            "de la Déclaration avec contrôle périodique (DC) de 20 à moins de 100 tonnes "
            "(AM du 23 décembre 1998), de l'Autorisation et du statut Seveso seuil bas de 100 à "
            "moins de 200 tonnes, puis Seveso seuil haut dès 200 tonnes (hors règle de cumul de "
            "l'article R.511-11)."
        ),
        faq_operational_q=(
            "Comment une mise en demeure 4510 impacte-t-elle un diagnostic Phase 1 SSP ?"
        ),
        faq_operational_a=(
            "Dans un audit NF X31-620 (Phase 1 / INFOS), un écart sur les rétentions, "
            "l'isolement pluvial ou le suivi piézométrique d'un site classé 4510 oriente "
            "directement le programme d'investigations sols et eaux souterraines. Dans le panel "
            "(42 sites, 14,1 rubriques en moyenne, 25 Seveso), 7 non-conformités portent sur les "
            "rejets aqueux et 6 sur la rétention (sur 66, toutes rubriques confondues)."
        ),
        filter_param="WATER_AIR",
        related_motif_slug="eau-air-pfas",
        related_guide_href="/fr/guides/audit-icpe-due-diligence-ssp-ma/",
        related_guide_label="Guide audit ICPE et risques sols et eaux",
        related_solution_href="/fr/solutions/bureaux-etudes-ssp/",
        related_solution_label="Solution bureaux d'études SSP",
    ),
    "2921": RubriqueSpec(
        code="2921",
        label_fr="Installations de refroidissement évaporatif par dispersion d'eau",
        short_label_fr="Tours aéroréfrigérantes",
        title_fr="Rubrique ICPE 2921 : tours aéroréfrigérantes · VIGILSITE",
        ministerial_order=(
            "Arrêtés ministériels du 14 décembre 2013 (Enregistrement et DC, risque légionellose)"
        ),
        regulatory_overview_fr=(
            "La rubrique 2921 régit les tours aéroréfrigérantes (TAR) par dispersion d'eau "
            "dans un flux d'air, soumises à Déclaration avec contrôle périodique (DC, puissance "
            "thermique évacuée inférieure à 3 000 kW) ou à Enregistrement (à partir de "
            "3 000 kW). Les deux arrêtés ministériels du 14 décembre 2013 imposent une gestion "
            "sanitaire continue visant à prévenir toute prolifération de Legionella pneumophila "
            "dans les circuits de refroidissement."
        ),
        inspection_points_fr=(
            "Les arrêtés de mise en demeure sanctionnent le plus souvent l'absence d'analyse "
            "méthodique des risques (AMR) actualisée, les retards dans les prélèvements "
            "mensuels (Enregistrement) ou bimestriels (DC ; bimensuels pendant 3 mois après un "
            "résultat supérieur ou égal à 100 000 UFC/L), le défaut de vérification par un "
            "organisme tiers (indépendant et compétent en Enregistrement, agréé en DC) ou "
            "l'absence de transmission du bilan annuel sur GIDAF."
        ),
        buyer_exposure_fr=(
            "En cas de dépassement du seuil sanitaire de 100 000 UFC/L, l'arrêt immédiat de "
            "la dispersion d'eau s'impose et peut bloquer une ligne industrielle entière ; le "
            "suivi des APMD 2921 protège assureurs perte d'exploitation et directions HSE."
        ),
        faq_regulatory_q=(
            "Que prévoient les arrêtés du 14 décembre 2013 pour les tours aéroréfrigérantes 2921 ?"
        ),
        faq_regulatory_a=(
            "Les deux arrêtés ministériels du 14 décembre 2013 (Enregistrement dès 3 000 kW et "
            "DC en dessous) imposent une analyse méthodique des risques (AMR), un suivi "
            "analytique de Legionella pneumophila (mensuel en Enregistrement, bimestriel en DC), "
            "des vérifications par un organisme tiers (indépendant et compétent en "
            "Enregistrement, agréé en DC) et la déclaration du bilan annuel sur GIDAF, avec arrêt "
            "de la dispersion dès 100 000 UFC/L."
        ),
        faq_operational_q=(
            "Quels risques d'arrêt d'exploitation révèle une mise en demeure sur la rubrique 2921 ?"
        ),
        faq_operational_a=(
            "Deux mécanismes existent : l'arrêt immédiat de la dispersion dès 100 000 UFC/L de "
            "Legionella pneumophila, et la suspension administrative L.171-8 en cas d'inexécution "
            "(évoquée dans 12 des 41 arrêtés de sites classés 2921). Sur ces sites "
            "multi-rubriques (12,6 rubriques en moyenne, 31 IED), seules 7 des 70 "
            "non-conformités (sur 2 sites) visent directement les TAR ou les arrêtés du "
            "14 décembre 2013."
        ),
        filter_param="WATER_AIR",
        related_motif_slug="eau-air-pfas",
        related_guide_href="/fr/guides/mise-en-demeure-icpe-l171-8/",
        related_guide_label="Guide procédure mise en demeure L.171-8",
        related_solution_href="/fr/solutions/avocats-environnement/",
        related_solution_label="Solution avocats en droit de l'environnement",
    ),
    "2925": RubriqueSpec(
        code="2925",
        label_fr="Ateliers de charge d'accumulateurs électriques",
        short_label_fr="Charge d'accumulateurs et lithium",
        title_fr="ICPE 2925 : batteries lithium, charge et APMD · VIGILSITE",
        ministerial_order="AM du 29 mai 2000 (ateliers de charge d'accumulateurs)",
        regulatory_overview_fr=(
            "La rubrique 2925 s'applique aux ateliers de charge d'accumulateurs électriques dont "
            "la puissance maximale de courant continu utilisable est supérieure à 50 kW "
            "(dégageant de l'hydrogène en 2925-1) ou supérieure à 600 kW sans dégagement "
            "d'hydrogène (en 2925-2, créée par le décret n° 2019-1096 du 28 octobre 2019 pour les "
            "batteries lithium-ion, hors IRVE ouvertes au public). Très présente en annexe des "
            "plateformes logistiques 1510 et des usines agroalimentaires, elle relève "
            "exclusivement du régime de la Déclaration (D)."
        ),
        inspection_points_fr=(
            "L'inspection vérifie l'asservissement de l'extraction mécanique d'hydrogène à la "
            "mise sous tension des chargeurs, la résistance au feu des parois séparatives, "
            "l'absence de stockage combustible dans le local de charge, les vérifications "
            "électriques périodiques réglementaires (complétées en pratique par le compte rendu "
            "APSAD Q18 demandé par les assureurs) et l'accessibilité des coupures d'urgence."
        ),
        buyer_exposure_fr=(
            "L'électrification des flottes de manutention (batteries lithium-ion et plomb) "
            "accroît l'exposition incendie des locaux de charge ; les assureurs et gestionnaires "
            "d'actifs suivent cette rubrique en complément direct de la rubrique 1510."
        ),
        faq_regulatory_q=(
            "Quelle différence réglementaire existe entre les alinéas 2925-1 et 2925-2 ?"
        ),
        faq_regulatory_a=(
            "Les deux alinéas relèvent de la Déclaration (D). Le 2925-1 vise les ateliers de "
            "charge dégageant de l'hydrogène pour une puissance maximale de courant continu "
            "utilisable supérieure à 50 kW (AM du 29 mai 2000). Le 2925-2 couvre les batteries "
            "sans dégagement d'hydrogène au-delà de 600 kW, hors IRVE ouvertes au public."
        ),
        faq_operational_q=(
            "Pourquoi la rubrique 2925 apparaît-elle souvent sur les sites sous APMD du panel ?"
        ),
        faq_operational_a=(
            "La rubrique 2925 (Déclaration uniquement) apparaît surtout par co-classement : "
            "26 des 39 sites du panel sont aussi classés 1510, et tous relèvent de "
            "l'Autorisation (29) ou de l'Enregistrement (10) via une autre rubrique. Seule "
            "1 non-conformité sur 70 vise directement un atelier de charge ou l'AM du 29 mai "
            "2000."
        ),
        filter_param="FIRE",
        related_motif_slug="incendie-apsad-retention",
        related_guide_href="/fr/guides/rubrique-1510-entrepot-incendie/",
        related_guide_label="Guide entrepôts 1510 et sécurité incendie",
        related_solution_href="/fr/solutions/assureurs-courtiers/",
        related_solution_label="Solution assureurs et courtiers IARD",
    ),
    "2515": RubriqueSpec(
        code="2515",
        label_fr="Broyage, concassage et criblage de produits minéraux ou inertes",
        short_label_fr="Broyage et concassage",
        title_fr="Rubrique ICPE 2515 : broyage et concassage · VIGILSITE",
        ministerial_order=(
            "AM du 26 novembre 2012 (enregistrement) et AM du 30 juin 1997 (déclaration)"
        ),
        regulatory_overview_fr=(
            "La rubrique 2515 encadre les installations de broyage, concassage, criblage et "
            "mélange de pierres, cailloux, minerais et déchets non dangereux inertes, classées "
            "en 2515-1 en Déclaration de plus de 40 à 200 kW et en Enregistrement au-delà de "
            "200 kW (pour les installations temporaires de chantier de moins de 6 mois en "
            "2515-2, le seuil d'Enregistrement passe à 350 kW). Le régime d'Autorisation a été "
            "supprimé par le décret n° 2018-900."
        ),
        inspection_points_fr=(
            "Les mises en demeure relèvent fréquemment l'exploitation d'installations mobiles "
            "sans enregistrement préalable (article L.171-7), les dépassements d'émergences "
            "sonores en limite de propriété, l'absence de réseau de suivi des retombées de "
            "poussières et le défaut de traitement des eaux de ruissellement chargées en MES."
        ),
        buyer_exposure_fr=(
            "Ces dossiers exposent fortement aux plaintes de riverains et aux contentieux de "
            "voisinage, avec un risque concret de suspension administrative en cas de défaut "
            "de titre d'exploitation sur des plateformes temporaires ou mal bornées."
        ),
        faq_regulatory_q=(
            "Quand une installation de concassage 2515 relève-t-elle de l'Enregistrement ?"
        ),
        faq_regulatory_a=(
            "Une installation permanente de broyage, concassage ou criblage (2515-1) relève de "
            "la Déclaration de plus de 40 à 200 kW et bascule en Enregistrement (AM du "
            "26 novembre 2012) au-delà de 200 kW. Pour une installation temporaire de chantier "
            "de moins de 6 mois (2515-2), le seuil d'Enregistrement est fixé à 350 kW."
        ),
        faq_operational_q=(
            "Quels manquements déclenchent le plus souvent une régularisation L.171-7 en 2515 ?"
        ),
        faq_operational_a=(
            "Une mise en demeure L.171-7 vise surtout un concasseur mobile mis en service sans "
            "enregistrement préalable ou une hausse de puissance cumulée au-delà de 200 kW "
            "(350 kW en 2515-2). Dans le panel, 2 non-conformités sur 76 (toutes rubriques "
            "confondues sur 36 sites) portent sur un défaut d'enregistrement (dont 1 sur un "
            "broyeur-concasseur 2515-1 de 300 kW, art. L.512-7), 1 vise une absence "
            "d'autorisation (2510-1) et 1 cite directement l'article L.171-7 (cessation "
            "d'activité)."
        ),
        filter_param="ADMIN",
        related_motif_slug="regularisation-suspension",
        related_guide_href="/fr/guides/mise-en-demeure-icpe-l171-8/",
        related_guide_label="Guide mise en demeure et régularisation",
        related_solution_href="/fr/solutions/avocats-environnement/",
        related_solution_label="Solution avocats en droit de l'environnement",
    ),
    "4718": RubriqueSpec(
        code="4718",
        label_fr="Gaz inflammables liquéfiés de catégorie 1 et 2 (GPL, propane, butane)",
        short_label_fr="Gaz inflammables liquéfiés",
        title_fr="Rubrique ICPE 4718 : gaz inflammables · VIGILSITE",
        ministerial_order=(
            "AM du 23 août 2005 (DC) et AM du 2 janvier 2008 (réservoirs fixes en autorisation)"
        ),
        regulatory_overview_fr=(
            "La rubrique 4718 vise les stockages en réservoirs manufacturés de gaz inflammables "
            "liquéfiés (GPL, propane, butane) et de gaz naturel (dont biogaz affiné). Pour les "
            "réservoirs fixes (4718-2), la Déclaration avec contrôle périodique (DC) s'applique "
            "de 6 à moins de 50 tonnes (AM du 23 août 2005) et l'Autorisation dès 50 tonnes "
            "(AM du 2 janvier 2008 pour une capacité unitaire supérieure ou égale à 50 t). En "
            "récipients à pression transportables (4718-1), l'Autorisation débute dès 35 tonnes."
        ),
        inspection_points_fr=(
            "Les inspecteurs examinent le respect des distances d'éloignement par rapport aux "
            "tiers, la fiabilité des détecteurs de gaz et vannes de coupure automatiques, la "
            "disponibilité des dispositifs d'arrosage de refroidissement des citernes et le "
            "suivi réglementaire des équipements sous pression (ESP)."
        ),
        buyer_exposure_fr=(
            "L'enjeu principal réside dans les effets thermiques et de surpression (BLEVE) "
            "modélisés dans l'étude de dangers : toute dérive sur les barrières de sécurité "
            "déclenche rapidement des délais courts de mise en conformité."
        ),
        faq_regulatory_q=(
            "Quel seuil fait passer un stockage de gaz inflammables 4718 en régime Seveso ?"
        ),
        faq_regulatory_a=(
            "Pour les réservoirs fixes (4718-2), le stockage relève de la DC de 6 à moins de "
            "50 tonnes (AM du 23 août 2005) et de l'Autorisation dès 50 tonnes (AM du 2 janvier "
            "2008 pour les réservoirs de capacité unitaire supérieure ou égale à 50 t). En "
            "récipients transportables (4718-1), l'Autorisation débute dès 35 tonnes. Les "
            "seuils Seveso sont fixés à 50 t (bas) et 200 t (haut)."
        ),
        faq_operational_q=(
            "Quels contrôles prioritaires vise la DREAL sur les citernes classées 4718 ?"
        ),
        faq_operational_a=(
            "Les inspections portent sur les distances d'éloignement, la détection gaz, "
            "l'asservissement des vannes d'isolement, les couronnes d'arrosage et le suivi des "
            "équipements sous pression (ESP). Dans le panel (34 sites, 13,3 rubriques en "
            "moyenne), 4 des 65 non-conformités (sur 2 sites) portent sur des équipements sous "
            "pression ou leurs accessoires (AM du 20 novembre 2017, art. L.557-28 ou rappel de "
            "soupapes) et aucune ne vise expressément l'AM du 23 août 2005."
        ),
        filter_param="FIRE",
        related_motif_slug="incendie-apsad-retention",
        related_guide_href="/fr/guides/mise-en-demeure-icpe-l171-8/",
        related_guide_label="Guide délais et sanctions L.171-8",
        related_solution_href="/fr/solutions/assureurs-courtiers/",
        related_solution_label="Solution assureurs et courtiers IARD",
    ),
    "2713": RubriqueSpec(
        code="2713",
        label_fr="Transit, regroupement ou tri de métaux et déchets de métaux non dangereux",
        short_label_fr="Transit de métaux",
        title_fr="Rubrique ICPE 2713 : transit de métaux · VIGILSITE",
        ministerial_order=(
            "Arrêtés ministériels du 6 juin 2018 (régimes Enregistrement et Déclaration, "
            "rubrique 2713)"
        ),
        regulatory_overview_fr=(
            "La rubrique 2713 encadre les chantiers de transit, regroupement, tri ou "
            "préparation en vue de réutilisation de métaux et déchets de métaux non dangereux "
            "(Déclaration de 100 à moins de 1 000 m², Enregistrement à partir de 1 000 m²). "
            "Elle est régie par les arrêtés ministériels du 6 juin 2018 qui ont harmonisé les "
            "prescriptions des filières de tri-transit de déchets."
        ),
        inspection_points_fr=(
            "Les constats DREAL portent sur l'imperméabilisation effective des aires "
            "d'entreposage, l'entretien des séparateurs d'hydrocarbures, l'absence de mélange "
            "avec des déchets dangereux ou véhicules non dépollués, la défense incendie des "
            "tas métalliques et la tenue du registre chronologique des déchets."
        ),
        buyer_exposure_fr=(
            "Pour les bureaux d'études SSP et les repreneurs industriels, les sites 2713 "
            "présentent un risque élevé de contamination superficielle aux hydrocarbures et "
            "métaux lourds lorsque les arrêtés signalent un défaut d'étanchéité de dalle."
        ),
        faq_regulatory_q=(
            "Comment les arrêtés du 6 juin 2018 encadrent-ils les chantiers de métaux 2713 ?"
        ),
        faq_regulatory_a=(
            "Les arrêtés ministériels du 6 juin 2018 imposent l'imperméabilisation des zones "
            "susceptibles de recevoir des métaux souillés, le traitement des eaux pluviales par "
            "débourbeur-séparateur d'hydrocarbures et la tenue du registre chronologique déchets."
        ),
        faq_operational_q=(
            "Pourquoi la rubrique 2713 présente-t-elle un taux notable de mentions de risque de "
            "suspension L.171-8 ?"
        ),
        faq_operational_a=(
            "Sur 30 sites classés 2713, 3 arrêtés (10,0 %, contre 5,2 % sur le panel) "
            "mentionnent explicitement une suspension L.171-8. Ces chantiers de métaux cumulent "
            "souvent défauts d'incendie (31 non-conformités), de gestion des déchets (22) et de "
            "rétention (15), avec 77 délais exprimés en mois sur 96 fixés à 3 mois ou moins."
        ),
        filter_param="WASTE",
        related_motif_slug="dechets-stockage",
        related_guide_href="/fr/guides/audit-icpe-due-diligence-ssp-ma/",
        related_guide_label="Guide audit ICPE sites déchets et SSP",
        related_solution_href="/fr/solutions/bureaux-etudes-ssp/",
        related_solution_label="Solution bureaux d'études SSP",
    ),
    "2714": RubriqueSpec(
        code="2714",
        label_fr="Transit, regroupement ou tri de déchets non dangereux combustibles",
        short_label_fr="Transit déchets combustibles",
        title_fr="Rubrique ICPE 2714 : transit de déchets · VIGILSITE",
        ministerial_order=(
            "Arrêtés ministériels du 6 juin 2018 (régimes Enregistrement et Déclaration, "
            "rubrique 2714)"
        ),
        regulatory_overview_fr=(
            "La rubrique 2714 couvre les installations de transit, regroupement ou tri de "
            "déchets non dangereux de papiers, cartons, plastiques, caoutchouc, textiles ou "
            "bois (Déclaration de 100 à moins de 1 000 m³, Enregistrement à partir de "
            "1 000 m³). Les arrêtés ministériels du 6 juin 2018 encadrent la maîtrise du risque "
            "incendie et le confinement des eaux d'extinction sur ces plateformes à fort "
            "potentiel calorifique."
        ),
        inspection_points_fr=(
            "Les visites d'inspection mettent régulièrement en évidence des dépassements de "
            "volumes ou hauteurs d'îlots stockés, des murs coupe-feu insuffisants, l'absence "
            "de détection thermique précoce contre l'auto-échauffement, ainsi que des défauts "
            "de confinement des eaux pluviales ou d'incendie."
        ),
        buyer_exposure_fr=(
            "La sinistralité incendie élevée de la filière tri-recyclage place la rubrique "
            "2714 sous surveillance étroite des assureurs dommages aux biens et des équipes "
            "de due diligence environnementale en cas de cession d'actif."
        ),
        faq_regulatory_q=(
            "Quel arrêté ministériel régit aujourd'hui les plateformes de déchets 2714 ?"
        ),
        faq_regulatory_a=(
            "Les installations de transit ou tri de déchets non dangereux de papiers, cartons, "
            "plastiques, bois ou textiles relèvent des arrêtés ministériels du 6 juin 2018 "
            "(Déclaration de 100 à moins de 1 000 m³, Enregistrement à partir de 1 000 m³)."
        ),
        faq_operational_q=(
            "Quelles mesures incendie pèsent le plus dans les mises en demeure 2714 ?"
        ),
        faq_operational_a=(
            "Les arrêtés visent surtout le dimensionnement et la séparation des îlots (5 "
            "constats explicites), l'accessibilité des moyens de lutte contre l'incendie, la "
            "détection précoce d'auto-échauffement et le confinement des eaux d'extinction "
            "(25 non-conformités incendie et 11 rétention sur 84, toutes rubriques confondues "
            "sur 30 sites)."
        ),
        filter_param="WASTE",
        related_motif_slug="dechets-stockage",
        related_guide_href="/fr/guides/audit-icpe-due-diligence-ssp-ma/",
        related_guide_label="Guide audit ICPE et passif déchets SSP",
        related_solution_href="/fr/solutions/assureurs-courtiers/",
        related_solution_label="Solution assureurs et courtiers IARD",
    ),
    "4331": RubriqueSpec(
        code="4331",
        label_fr="Liquides inflammables de catégorie 2 ou catégorie 3",
        short_label_fr="Liquides inflammables",
        title_fr="Rubrique ICPE 4331 : liquides inflammables · VIGILSITE",
        ministerial_order=(
            "AM du 3 octobre 2010 (A), AM du 1er juin 2015 (E) et AM du 22 décembre 2008 (DC)"
        ),
        regulatory_overview_fr=(
            "La rubrique 4331 encadre les liquides inflammables de catégorie 2 ou 3 hors "
            "rubrique 4330 : Déclaration avec contrôle périodique (DC) de 50 à moins de "
            "100 tonnes, Enregistrement de 100 à moins de 1 000 tonnes et Autorisation dès "
            "1 000 tonnes (seuils Seveso bas à 5 000 t et haut à 50 000 t). Elle concerne les "
            "dépôts chimiques, sites de formulation, peintures, solvants et entrepôts "
            "multi-produits."
        ),
        inspection_points_fr=(
            "Les prescriptions vérifiées par la DREAL couvrent la capacité et l'étanchéité "
            "des cuvettes de rétention, la disponibilité des réserves d'émulseurs et moyens "
            "d'extinction à mousse, la protection contre la foudre, le zonage ATEX et les "
            "contrôles périodiques d'intégrité des réservoirs aériens ou enterrés."
        ),
        buyer_exposure_fr=(
            "La forte proportion de sites Seveso dans cette rubrique renforce l'impact "
            "financier et opérationnel d'une mise en demeure : les travaux de reprise de "
            "rétention ou de mise à niveau ATEX génèrent des CAPEX importants."
        ),
        faq_regulatory_q=(
            "Quels textes encadrent les dépôts de liquides inflammables classés 4331 ?"
        ),
        faq_regulatory_a=(
            "Les liquides inflammables de catégorie 2 ou 3 relèvent de la DC de 50 à moins de "
            "100 tonnes (AM du 22 décembre 2008), de l'Enregistrement de 100 à moins de "
            "1 000 tonnes (AM du 1er juin 2015) et de l'Autorisation dès 1 000 tonnes (AM du "
            "3 octobre 2010 pour les réservoirs aériens ; AM du 18 avril 2008 pour les "
            "réservoirs enterrés ; seuils Seveso bas à 5 000 t et haut à 50 000 t)."
        ),
        faq_operational_q=(
            "Pourquoi les travaux de mise en conformité 4331 demandent-ils souvent des délais "
            "longs ?"
        ),
        faq_operational_a=(
            "La reprise d'étanchéité de cuvettes de rétention, le renouvellement d'émulseurs "
            "ou la mise à niveau ATEX exigent souvent études d'ingénierie et arrêts programmés. "
            "Sur les 27 sites du panel (dont 16 Seveso), 9 des 42 non-conformités comportent "
            "une date calendaire fixe, dont 3 situées à 92 jours ou moins de la signature."
        ),
        filter_param="FIRE",
        related_motif_slug="incendie-apsad-retention",
        related_guide_href="/fr/guides/audit-icpe-due-diligence-ssp-ma/",
        related_guide_label="Guide due diligence ICPE et rétentions",
        related_solution_href="/fr/solutions/assureurs-courtiers/",
        related_solution_label="Solution assureurs et courtiers IARD",
    ),
    "2663": RubriqueSpec(
        code="2663",
        label_fr="Stockage de pneumatiques et produits composés de polymères",
        short_label_fr="Polymères et pneumatiques",
        title_fr="Rubrique ICPE 2663 : polymères et pneus · VIGILSITE",
        ministerial_order=(
            "AM du 14 janvier 2000 (Déclaration) et AM du 15 avril 2010 (Enregistrement)"
        ),
        regulatory_overview_fr=(
            "La rubrique 2663 régit les stockages de pneumatiques et produits dont au moins "
            "50 % de la masse totale unitaire est composée de polymères (plastiques, "
            "caoutchoucs, résines, mousses alvéolaires). Bien que le décret n° 2020-1169 "
            "écarte le double classement avec la rubrique 1510, les deux codes coexistent "
            "encore sur 14 des 24 sites du panel (titres antérieurs ou stockages extérieurs "
            "distincts)."
        ),
        inspection_points_fr=(
            "L'inspection contrôle le fractionnement des îlots de stockage, le respect des "
            "distances de recul aux parois et sous toiture, la conformité des systèmes "
            "d'extinction automatique ou des ressources en eau SDIS, et la capacité des "
            "bassins de confinement face aux eaux d'extinction fortement chargées."
        ),
        buyer_exposure_fr=(
            "Un changement de nature de marchandise chez un locataire (passage à des "
            "emballages plastiques ou pneumatiques) peut déclencher une non-conformité 2663 "
            "majeure ; le suivi des APMD alerte propriétaires et courtiers avant sinistre."
        ),
        faq_regulatory_q=(
            "Quand un stockage de plastiques ou pneumatiques entre-t-il en rubrique 2663 ?"
        ),
        faq_regulatory_a=(
            "La rubrique 2663 concerne les pneumatiques et produits composés d'au moins 50 % "
            "de polymères (alvéolaires en 2663-1 : Déclaration de 200 à moins de 2 000 m³, "
            "Enregistrement dès 2 000 m³ ; autres états en 2663-2 : Déclaration de 1 000 à "
            "moins de 10 000 m³, Enregistrement dès 10 000 m³, hors stockages déjà classés "
            "1510). La Déclaration relève de l'arrêté du 14 janvier 2000 et l'Enregistrement "
            "de l'arrêté du 15 avril 2010."
        ),
        faq_operational_q=(
            "Quelles précautions de stockage vérifie l'inspection DREAL en rubrique 2663 ?"
        ),
        faq_operational_a=(
            "L'inspection vérifie le fractionnement en îlots, la largeur des allées de "
            "circulation, les distances de recul aux parois et sous toiture, les moyens "
            "d'extinction et le confinement des eaux d'incendie. Dans le panel, 14 des 24 sites "
            "portant la rubrique 2663 sont aussi classés 1510 ; la sécurité incendie pèse "
            "24 des 48 non-conformités toutes rubriques confondues."
        ),
        filter_param="FIRE",
        related_motif_slug="incendie-apsad-retention",
        related_guide_href="/fr/guides/rubrique-1510-entrepot-incendie/",
        related_guide_label="Guide entrepôts 1510 et stockages combustibles",
        related_solution_href="/fr/solutions/foncieres-logistique/",
        related_solution_label="Solution foncières et actifs logistiques",
    ),
    "2910": RubriqueSpec(
        code="2910",
        label_fr="Installations de combustion (chaudières, turbines et groupes électrogènes)",
        short_label_fr="Combustion et chaufferies",
        title_fr="ICPE 2910 : combustion, chaufferies et APMD · VIGILSITE",
        ministerial_order=(
            "AM du 3 août 2018 (prescriptions générales combustion, transposition directive MCP)"
        ),
        regulatory_overview_fr=(
            "La rubrique 2910 encadre les installations de combustion (chaudières, turbines, "
            "moteurs et groupes électrogènes) selon leur puissance thermique nominale totale. "
            "Pour les combustibles standards (2910-A : gaz naturel, GPL, biométhane, fioul "
            "domestique, biomasse), la sous-rubrique 2910-A-2 relève de la Déclaration avec "
            "contrôle périodique (DC) de 1 MW à moins de 20 MW et la 2910-A-1 relève de "
            "l'Enregistrement de 20 MW à moins de 50 MW. À partir de 50 MW, l'installation "
            "bascule en rubrique 3110 sous régime d'Autorisation IED. En 2910-B (autres "
            "combustibles ou biomasse issue de déchets), l'Enregistrement débute dès 0,1 MW."
        ),
        inspection_points_fr=(
            "Les arrêtés ministériels du 3 août 2018 transposant la directive européenne MCP "
            "(UE) 2015/2193 structurent les visites DREAL : respect des valeurs limites "
            "d'émission atmosphérique (NOx, SO2, poussières et CO), périodicité des mesures par "
            "organisme agréé, conformité de la hauteur des cheminées, coupure gaz d'urgence, "
            "détection incendie en chaufferie et tenue du livret de chaufferie."
        ),
        buyer_exposure_fr=(
            "Sur les sites industriels, hôpitaux, réseaux de chaleur et plateformes logistiques "
            "chauffées, un dépassement de VLE air ou une non-conformité chaufferie génère des "
            "mises en demeure assorties de délais courts de remise en état et de travaux de "
            "brûleurs ou de filtration."
        ),
        faq_regulatory_q=(
            "Quels sont les seuils de puissance en MW entre 2910-A-2, 2910-A-1 et rubrique 3110 ?"
        ),
        faq_regulatory_a=(
            "Pour les combustibles standards (gaz naturel, fioul, GPL, biométhane, biomasse), "
            "la sous-rubrique 2910-A-2 impose la Déclaration avec contrôle périodique (DC) de "
            "1 MW à moins de 20 MW. La sous-rubrique 2910-A-1 impose l'Enregistrement de 20 MW "
            "à moins de 50 MW. Dès 50 MW thermiques, l'installation relève de la rubrique 3110 "
            "en Autorisation IED."
        ),
        faq_operational_q=(
            "Quels manquements reviennent sur les sites portant la rubrique 2910 dans le panel ?"
        ),
        faq_operational_a=(
            "Les 7 établissements portant la rubrique 2910 dans l'échantillon (5 en Autorisation "
            "et 2 en Enregistrement sur des sites multi-rubriques) cumulent 11 non-conformités, "
            "dominées par la sécurité incendie (5 constats), les émissions atmosphériques (2), "
            "les obligations administratives (2) et d'autres prescriptions techniques (2), dont "
            "1 arrêté mentionnant un risque de suspension L.171-8."
        ),
        filter_param="WATER_AIR",
        related_motif_slug="eau-air-pfas",
        related_guide_href="/fr/guides/inspection-icpe-dreal/",
        related_guide_label="Guide déroulement et suites d'une inspection ICPE DREAL",
        related_solution_href="/fr/solutions/assureurs-courtiers/",
        related_solution_label="Solution assureurs et courtiers IARD",
    ),
    "1185": RubriqueSpec(
        code="1185",
        label_fr="Gaz à effet de serre fluorés et substances appauvrissant la couche d'ozone",
        short_label_fr="Gaz fluorés (ex-4802)",
        title_fr="ICPE 1185 : gaz fluorés, froid et APMD · VIGILSITE",
        ministerial_order="AM du 4 août 2014 (prescriptions générales rubrique 1185, ex-4802)",
        regulatory_overview_fr=(
            "Issue du renumérotage de l'ancienne rubrique 4802 par le décret n° 2018-900 du "
            "22 octobre 2018, la rubrique 1185 encadre la fabrication, le conditionnement, "
            "l'emploi et le stockage de gaz à effet de serre fluorés (HFC, PFC, SF6) ou de "
            "substances appauvrissant la couche d'ozone. L'alinéa le plus courant en industrie "
            "et froid commercial est le 1185-2-a : emploi dans des équipements frigorifiques ou "
            "climatiques clos de capacité unitaire supérieure à 2 kg dès lors que la quantité "
            "cumulée de fluide atteint ou dépasse 300 kg (régime Déclaration avec contrôle "
            "périodique, DC, régi par l'arrêté ministériel du 4 août 2014)."
        ),
        inspection_points_fr=(
            "Les contrôles DREAL et organismes agréés portent sur les fiches d'intervention "
            "CERFA de contrôle d'étanchéité (règlement F-Gas), la détection de fuites sur les "
            "groupes froids, l'étiquetage des circuits, l'absence de dégazage à l'atmosphère, "
            "les distances d'isolement des locaux machines et la cohérence des quantités de "
            "fluides déclarées."
        ),
        buyer_exposure_fr=(
            "Très répandue sur les sites agroalimentaires, entrepôts frigorifiques et usines "
            "chimiques, la rubrique 1185 signale fréquemment des équipements anciens en cours "
            "de reconversion vers des fluides à faible PRG ou à l'ammoniac, avec un risque de "
            "modification notable non déclarée (R.181-46 ou R.512-46-23)."
        ),
        faq_regulatory_q=(
            "Quel lien existe entre l'ancienne rubrique 4802 et la rubrique ICPE 1185 ?"
        ),
        faq_regulatory_a=(
            "Le décret n° 2018-900 du 22 octobre 2018 a remplacé la rubrique 4802 par la "
            "rubrique 1185 sans bouleverser le seuil clé des installations frigorifiques et "
            "climatiques : sous 1185-2-a, les équipements clos de charge unitaire supérieure "
            "à 2 kg entrent en Déclaration avec contrôle périodique (DC) dès 300 kg cumulés "
            "de fluides fluorés (AM du 4 août 2014)."
        ),
        faq_operational_q=(
            "Pourquoi 23 sites du panel portent-ils la rubrique 1185 alors qu'elle relève "
            "surtout de la DC ?"
        ),
        faq_operational_a=(
            "Les 23 établissements du panel portant la rubrique 1185 sont des sites industriels "
            "multi-rubriques classés par ailleurs en Autorisation (21) ou en Enregistrement (2). "
            "Ils totalisent 36 non-conformités (dont 9 en sécurité incendie, 9 en prescriptions "
            "techniques diverses et 6 en régularisations administratives), avec 4 arrêtés "
            "mentionnant un risque de suspension L.171-8."
        ),
        filter_param="ADMIN",
        related_motif_slug="regularisation-suspension",
        related_guide_href="/fr/guides/porter-a-connaissance-icpe/",
        related_guide_label="Guide porter à connaissance et modifications ICPE",
        related_solution_href="/fr/solutions/saas-ehs-esg/",
        related_solution_label="Solution éditeurs SaaS EHS et veille réglementaire",
    ),
    "4734": RubriqueSpec(
        code="4734",
        label_fr="Produits pétroliers spécifiques et carburants de substitution",
        short_label_fr="Produits pétroliers et carburants",
        title_fr="ICPE 4734 : produits pétroliers et APMD · VIGILSITE",
        ministerial_order=(
            "AM du 3 octobre 2010 (A), AM du 1er juin 2015 (E) et AM du 22 décembre 2008 (DC)"
        ),
        regulatory_overview_fr=(
            "La rubrique 4734 encadre le stockage et l'emploi de produits pétroliers "
            "spécifiques et carburants de substitution (essences, naphtas, kérosènes, gazoles, "
            "fioul lourd). Elle distingue les cavités souterraines et stockages enterrés "
            "(4734-1 : DC dès 50 t d'essence ou 250 t au total, Enregistrement de 1 000 t à "
            "moins de 2 500 t, Autorisation dès 2 500 t) et les autres stockages aériens "
            "(4734-2 : DC dès 50 t au total, Enregistrement dès 100 t d'essence ou 500 t au "
            "total, Autorisation dès 1 000 t). Les seuils Seveso s'établissent à 2 500 tonnes "
            "(seuil bas) et 25 000 tonnes (seuil haut)."
        ),
        inspection_points_fr=(
            "Les inspections DREAL examinent la tenue mécanique et l'étanchéité des cuvettes "
            "de rétention, la gestion du vieillissement des réservoirs (AM du 4 octobre 2010), "
            "les moyens d'extinction à mousse (taux d'application, réserves d'émulseurs), le "
            "zonage ATEX, la récupération des vapeurs et la surveillance des eaux souterraines "
            "autour des dépôts."
        ),
        buyer_exposure_fr=(
            "Pour les assureurs risques industriels et les équipes due diligence SSP, la "
            "présence de la rubrique 4734 cumule exposition incendie-explosion majeure, risque "
            "d'hydrocarbures dans les sols et nappes, et maintien obligatoire de garanties "
            "financières lorsque le site atteint le statut Seveso seuil haut."
        ),
        faq_regulatory_q=(
            "À partir de quel tonnage un dépôt 4734 devient-il Seveso seuil bas ou seuil haut ?"
        ),
        faq_regulatory_a=(
            "Au titre de la rubrique 4734 (hors règle de cumul R.511-11), le seuil Seveso bas "
            "est fixé à 2 500 tonnes de produits pétroliers spécifiques et carburants de "
            "substitution, et le seuil Seveso haut à 25 000 tonnes. En stockage aérien "
            "(4734-2), l'Autorisation s'applique dès 1 000 tonnes et l'Enregistrement dès "
            "100 tonnes d'essence ou 500 tonnes au total."
        ),
        faq_operational_q=(
            "Quel profil d'écarts apparaît sur les 18 sites portant la rubrique 4734 "
            "dans le panel ?"
        ),
        faq_operational_a=(
            "Sur les 18 établissements classés 4734 de l'échantillon (15 en Autorisation et 3 "
            "en Enregistrement), les 32 non-conformités relevées couvrent les prescriptions "
            "techniques de sécurité (8 constats : vieillissement, ATEX, POI), la défense "
            "incendie (5), la rétention et le confinement (4), les émissions air (4) et les "
            "rejets eau (3), avec 3 arrêtés signalant un risque de suspension L.171-8."
        ),
        filter_param="FIRE",
        related_motif_slug="incendie-apsad-retention",
        related_guide_href="/fr/guides/garanties-financieres-icpe/",
        related_guide_label="Guide garanties financières ICPE et réforme Industrie Verte",
        related_solution_href="/fr/solutions/assureurs-courtiers/",
        related_solution_label="Solution assureurs et courtiers IARD",
    ),
    "2710": RubriqueSpec(
        code="2710",
        label_fr="Installations de collecte de déchets apportés par le producteur initial",
        short_label_fr="Collecte de déchets (déchèteries)",
        title_fr="ICPE 2710 : collecte de déchets et APMD · VIGILSITE",
        ministerial_order=(
            "AM du 26 mars 2012 (Enregistrement 2710-2) et AM du 27 mars 2012 (DC 2710-1 et 2710-2)"
        ),
        regulatory_overview_fr=(
            "La rubrique 2710 régit les installations de collecte de déchets apportés par le "
            "producteur initial (déchèteries publiques ou professionnelles). Elle sépare la "
            "collecte de déchets dangereux (2710-1 : Déclaration avec contrôle périodique de "
            "1 t à moins de 7 t, Autorisation dès 7 t, sans régime d'Enregistrement) et la "
            "collecte de déchets non dangereux (2710-2 : DC de 100 m³ à moins de 300 m³, "
            "Enregistrement dès 300 m³, sans régime d'Autorisation)."
        ),
        inspection_points_fr=(
            "Les arrêtés ministériels des 26 et 27 mars 2012 concentrent les constats DREAL "
            "sur la prévention des incendies de bennes et casiers (débits d'eau, désenfumage, "
            "murs coupe-feu), le confinement des eaux d'extinction polluées, la séparation et "
            "l'étiquetage des déchets dangereux (batteries, solvants, huiles) ainsi que la "
            "traçabilité Trackdéchets."
        ),
        buyer_exposure_fr=(
            "Les plateformes de collecte et déchèteries professionnelles figurent parmi les "
            "actifs à sinistralité incendie élevée (départs de feu sur batteries lithium et "
            "déchets en mélange). Les courtiers IARD et bureaux d'études SSP vérifient "
            "l'absence d'APMD sur la défense incendie et les eaux pluviales."
        ),
        faq_regulatory_q=(
            "Quels sont les seuils de la rubrique 2710 entre déchets dangereux et non dangereux ?"
        ),
        faq_regulatory_a=(
            "En 2710-1 (déchets dangereux), la Déclaration avec contrôle périodique (DC) couvre "
            "les quantités de 1 tonne à moins de 7 tonnes, et l'Autorisation s'applique dès "
            "7 tonnes (AM du 27 mars 2012 en DC). En 2710-2 (déchets non dangereux), la DC "
            "couvre les volumes de 100 m³ à moins de 300 m³, et l'Enregistrement s'applique "
            "dès 300 m³ (AM du 26 mars 2012)."
        ),
        faq_operational_q=(
            "Pourquoi l'incendie domine-t-il sur les sites 2710 mis en demeure dans le panel ?"
        ),
        faq_operational_a=(
            "Sur les 19 sites portant la rubrique 2710 dans l'échantillon (11 en Autorisation "
            "et 8 en Enregistrement), 20 des 42 non-conformités (47,6 %) portent sur la "
            "sécurité incendie et 8 sur la rétention ou le confinement des eaux d'extinction. "
            "Quatre arrêtés sur 19 mentionnent explicitement un risque de suspension L.171-8."
        ),
        filter_param="WASTE",
        related_motif_slug="dechets-stockage",
        related_guide_href="/fr/guides/mise-en-demeure-icpe-l171-8/",
        related_guide_label="Guide mise en demeure ICPE (L.171-7 et L.171-8)",
        related_solution_href="/fr/solutions/assureurs-courtiers/",
        related_solution_label="Solution assureurs et courtiers IARD",
    ),
    "1530": RubriqueSpec(
        code="1530",
        label_fr="Dépôts de papiers, cartons ou matériaux combustibles analogues",
        short_label_fr="Papiers et cartons",
        title_fr="ICPE 1530 : papier, carton, bois et APMD · VIGILSITE",
        ministerial_order=(
            "AM du 15 avril 2010 (Enregistrement) et AM du 30 septembre 2008 (Déclaration)"
        ),
        regulatory_overview_fr=(
            "La rubrique 1530 encadre les dépôts de papiers, cartons ou matériaux combustibles "
            "analogues (y compris produits finis conditionnés), à l'exception des entrepôts "
            "déjà couverts par la rubrique 1510 et des établissements recevant du public. "
            "Depuis le décret n° 2020-1169 du 24 septembre 2020, le régime d'Autorisation a "
            "été supprimé au profit de la 1510 : la rubrique 1530 ne comporte plus que la "
            "Déclaration (D, de plus de 1 000 m³ à 20 000 m³) et l'Enregistrement (E, au-delà "
            "de 20 000 m³)."
        ),
        inspection_points_fr=(
            "L'inspection vérifie le respect des distances d'éloignement des îlots par rapport "
            "aux limites de propriété, la disponibilité des ressources en eau incendie, le "
            "compartimentage et le désenfumage des bâtiments couverts, ainsi que le confinement "
            "des eaux d'extinction susceptibles de ruisseler en cas de sinistre sur des stocks "
            "à fort potentiel calorifique."
        ),
        buyer_exposure_fr=(
            "Les imprimeries, cartonneries, plateformes de conditionnement et entrepôts "
            "d'archives cumulent souvent les rubriques 1530, 1510 et 1532. Une mise en demeure "
            "révèle fréquemment une extension de stockage sans porter à connaissance "
            "(R.512-46-23) ou un sous-dimensionnement du bassin de confinement."
        ),
        faq_regulatory_q=(
            "Comment s'articulent la rubrique 1530 et la rubrique 1510 depuis le décret 2020-1169 ?"
        ),
        faq_regulatory_a=(
            "Depuis le décret n° 2020-1169 du 24 septembre 2020, les stockages de papiers et "
            "cartons situés dans un entrepôt couvert relevant de la rubrique 1510 ne sont plus "
            "doublement classés en 1530. Pour les stockages extérieurs ou hors 1510, la "
            "rubrique 1530 impose la Déclaration au-delà de 1 000 m³ jusqu'à 20 000 m³ et "
            "l'Enregistrement au-delà de 20 000 m³."
        ),
        faq_operational_q=(
            "Quels griefs reviennent sur les 22 sites portant la rubrique 1530 dans l'échantillon ?"
        ),
        faq_operational_a=(
            "Sur les 22 établissements classés 1530 du panel (12 en Autorisation et 10 en "
            "Enregistrement sur des sites multi-rubriques), les 37 non-conformités se "
            "concentrent sur la défense incendie (16 constats), les obligations "
            "administratives et modifications (8), les émissions air (4) et la rétention (3), "
            "avec 2 dossiers mentionnant un risque de suspension L.171-8."
        ),
        filter_param="FIRE",
        related_motif_slug="incendie-apsad-retention",
        related_guide_href="/fr/guides/rubrique-1510-entrepot-incendie/",
        related_guide_label="Guide ICPE 1510 : entrepôt, incendie et arrêté 2017",
        related_solution_href="/fr/solutions/foncieres-logistique/",
        related_solution_label="Solution foncières et actifs logistiques",
    ),
    "2781": RubriqueSpec(
        code="2781",
        label_fr=(
            "Installations de méthanisation de déchets non dangereux ou matière végétale brute"
        ),
        short_label_fr="Méthanisation de déchets",
        title_fr="ICPE 2781 : méthanisation de déchets et APMD · VIGILSITE",
        ministerial_order=(
            "AM du 12 août 2010 (Enregistrement) et AM du 10 novembre 2009 (Déclaration et "
            "Autorisation)"
        ),
        regulatory_overview_fr=(
            "La rubrique 2781 encadre les unités de méthanisation selon la nature et le tonnage "
            "journalier d'intrants traités. La sous-rubrique 2781-1 (matière végétale brute, "
            "effluents d'élevage, lactosérum et déchets végétaux agroalimentaires) relève de "
            "la Déclaration avec contrôle périodique (DC) en dessous de 30 t/j, de "
            "l'Enregistrement de 30 t/j à moins de 100 t/j et de l'Autorisation dès 100 t/j. "
            "La sous-rubrique 2781-2 (autres déchets non dangereux, dont biodéchets) relève de "
            "l'Enregistrement sous 100 t/j et de l'Autorisation à partir de 100 t/j."
        ),
        inspection_points_fr=(
            "L'inspection DREAL contrôle en priorité l'étanchéité et la rétention des "
            "cuves de digestat et bassins de stockage (risque de pollution des cours d'eau), "
            "la prévention des atmosphères explosives biogaz (zonage ATEX, torchère de "
            "sécurité, soupapes), la maîtrise des nuisances olfactives, les distances aux "
            "habitations et le respect strict du plan d'épandage et des intrants autorisés."
        ),
        buyer_exposure_fr=(
            "Les financeurs d'actifs biogaz, assureurs dommages et avocats en environnement "
            "surveillent étroitement la rubrique 2781 : un déversement de digestat ou une "
            "dérive sur les intrants déclenche des arrêtés d'urgence, des contentieux de "
            "voisinage et un risque rapide de suspension d'exploitation."
        ),
        faq_regulatory_q=(
            "Quels sont les seuils journaliers entre 2781-1 et 2781-2 en méthanisation ICPE ?"
        ),
        faq_regulatory_a=(
            "Pour la méthanisation agricole et agroalimentaire (2781-1), le régime passe de "
            "la DC (moins de 30 t/j, AM du 10 novembre 2009) à l'Enregistrement (30 à moins de "
            "100 t/j, AM du 12 août 2010), puis à l'Autorisation dès 100 t/j. Pour les autres "
            "déchets non dangereux (2781-2), l'Enregistrement s'applique dès le premier "
            "kilogramme jusqu'à moins de 100 t/j, et l'Autorisation dès 100 t/j."
        ),
        faq_operational_q=(
            "Quels types de non-conformités ressortent sur les 10 unités 2781 de l'échantillon ?"
        ),
        faq_operational_a=(
            "Les 10 établissements portant la rubrique 2781 dans le panel (8 en Enregistrement "
            "et 2 en Autorisation) totalisent 23 non-conformités réparties entre prescriptions "
            "techniques de sécurité et ATEX (5), rétention et confinement (4), conformité "
            "administrative et intrants (4), gestion des déchets (3) et incendie (3), dont "
            "3 arrêtés évoquant un risque de suspension L.171-8."
        ),
        filter_param="WASTE",
        related_motif_slug="dechets-stockage",
        related_guide_href="/fr/guides/inspection-icpe-dreal/",
        related_guide_label="Guide déroulement et suites d'une inspection ICPE DREAL",
        related_solution_href="/fr/solutions/avocats-environnement/",
        related_solution_label="Solution avocats en droit de l'environnement",
    ),
}

# Authoritative French ICPE nomenclature labels covering every rubrique appearing in any hub table.
EXTRA_RUBRIQUE_LABELS: dict[str, str] = {
    "1185": "Gaz à effet de serre fluorés",
    "1414": "Remplissage ou distribution de gaz inflammables",
    "1434": "Chargement ou déchargement de liquides inflammables",
    "1435": "Stations-service",
    "1436": "Stockage de liquides combustibles (60 à 93 °C)",
    "1450": "Solides inflammables",
    "1511": "Entrepôts frigorifiques",
    "1530": "Dépôt de papiers, cartons ou matériaux analogues",
    "1532": "Stockage de bois ou matériaux combustibles analogues",
    "1630": "Emploi ou stockage de lessives de soude ou potasse",
    "1978": "Solvants organiques",
    "2101": "Élevage, transit et vente de bovins",
    "2102": "Élevage, vente et transit de porcs",
    "2110": "Élevage de lapins",
    "2111": "Élevage et vente de volailles et gibier à plumes",
    "2120": "Élevage, vente et transit de chiens",
    "2160": "Silos et installations de stockage en vrac de céréales",
    "2170": "Fabrication d'engrais et supports de culture à partir de matières organiques",
    "2171": "Dépôt de fumiers, engrais et supports de culture",
    "2175": "Dépôt d'engrais liquides",
    "2210": "Abattage d'animaux",
    "2220": "Préparation de produits alimentaires d'origine végétale",
    "2221": "Préparation ou conservation de produits alimentaires d'origine animale",
    "2230": "Traitement et transformation du lait ou de produits issus du lait",
    "2240": "Extraction ou traitement des huiles végétales et corps gras",
    "2250": "Production par distillation d'alcools d'origine agricole et eaux-de-vie",
    "2251": "Préparation et conditionnement de vins",
    "2253": "Préparation et conditionnement de boissons (bières, jus, sodas)",
    "2260": "Broyage, concassage, criblage de substances végétales",
    "2261": "Broyage, concassage et criblage de substances végétales et produits organiques",
    "2340": "Blanchisseries et laveries de linge",
    "2345": "Nettoyage à sec",
    "2410": "Ateliers où l'on travaille le bois ou matériaux combustibles analogues",
    "2415": "Mise en œuvre de produits de préservation du bois",
    "2445": "Transformation du papier et du carton",
    "2510": "Exploitation de carrières",
    "2511": "Extraction de matériaux minéraux",
    "2516": "Station de transit de produits minéraux pulvérulents non ensachés",
    "2517": "Station de transit de produits minéraux ou inertes",
    "2518": "Installation de production de béton prêt à l'emploi",
    "2520": "Fabrication de ciments, chaux et plâtres",
    "2521": "Centrale d'enrobage au bitume de matériaux routiers",
    "2530": "Fabrication et travail du verre",
    "2551": "Fonderie de métaux et alliages ferreux",
    "2552": "Fonderie de métaux et alliages non ferreux",
    "2560": "Travail mécanique des métaux et alliages",
    "2561": "Production industrielle par trempe, recuit ou revenu",
    "2562": "Chauffage et traitements industriels par bains de sels fondus",
    "2563": "Nettoyage-dégraissage de surface par procédés aqueux",
    "2564": "Nettoyage-dégraissage de surfaces par solvants organiques",
    "2565": "Revêtement métallique ou traitement de surfaces électrolytique ou chimique",
    "2566": "Nettoyage ou décapage des métaux par traitement thermique",
    "2567": "Galvanisation, étamage ou revêtement métallique par immersion",
    "2575": "Emploi de matières abrasives",
    "2610": "Fabrication de papier, carton ou pâte à papier",
    "2630": "Fabrication industrielle de détergents et savons",
    "2640": "Fabrication ou emploi de colorants et pigments",
    "2660": "Fabrication industrielle ou régénération de polymères",
    "2661": "Transformation de polymères (plastiques, caoutchouc, élastomères)",
    "2662": "Stockage de polymères",
    "2680": "Installations utilisant des organismes génétiquement modifiés",
    "2710": "Installations de collecte de déchets apportés par le producteur initial",
    "2711": "Transit, regroupement ou tri de déchets d'équipements électriques (DEEE)",
    "2712": "Entreposage et dépollution de véhicules hors d'usage (VHU)",
    "2715": "Transit, regroupement ou tri de déchets non dangereux de verre",
    "2716": "Transit de déchets non dangereux non inertes",
    "2718": "Transit, regroupement ou tri de déchets dangereux",
    "2730": "Traitement de sous-produits d'origine animale",
    "2731": "Dépôt ou transit de sous-produits d'origine animale",
    "2740": "Incinération de cadavres d'animaux",
    "2760": "Installation de stockage de déchets (ISDND / ISDD / ISDI)",
    "2770": "Traitement thermique de déchets dangereux",
    "2771": "Traitement thermique de déchets non dangereux",
    "2780": "Installations de compostage de déchets non dangereux",
    "2781": "Installations de méthanisation de déchets non dangereux",
    "2782": "Autres traitements biologiques de déchets non dangereux",
    "2783": "Déconditionnement de biodéchets",
    "2790": "Installation de traitement de déchets dangereux",
    "2791": "Installation de traitement de déchets non dangereux",
    "2792": "Traitement de déchets contenant des PCB ou PCT",
    "2794": "Broyage de déchets végétaux non dangereux",
    "2795": "Lavage de fûts, conteneurs et citernes de transport",
    "2910": "Installations de combustion (chaudières, moteurs, turbines)",
    "2915": "Procédés de chauffage par fluides caloporteurs",
    "2920": "Installation de compression fonctionnant à des pressions effectives",
    "2930": "Ateliers de réparation et d'entretien de véhicules à moteur",
    "2940": "Application, cuisson et séchage de vernis, peinture ou colle",
    "2950": "Traitement et développement de surfaces photosensibles",
    "2980": (
        "Installation terrestre de production d'électricité à partir de l'énergie mécanique du vent"
    ),
    "3110": "Combustion de combustibles (directive IED)",
    "3250": "Transformation des métaux non ferreux (directive IED)",
    "3260": "Traitement de surface de métaux ou matières plastiques (directive IED)",
    "3410": "Fabrication industrielle de produits chimiques organiques (IED)",
    "3420": "Fabrication industrielle de produits chimiques inorganiques (IED)",
    "3510": "Élimination ou valorisation de déchets dangereux (directive IED)",
    "3520": "Élimination ou valorisation de déchets (incinération IED)",
    "3531": "Élimination de déchets non dangereux (directive IED)",
    "3532": "Valorisation de déchets non dangereux (directive IED)",
    "3540": "Installation de stockage de déchets (directive IED)",
    "3550": "Stockage temporaire de déchets dangereux (directive IED)",
    "3610": "Fabrication industrielle de pâte à papier, papier ou carton (IED)",
    "3642": "Traitement et transformation alimentaire (directive IED)",
    "3650": "Élimination ou recyclage de carcasses ou déchets animaux (IED)",
    "3660": "Élevage intensif de volailles ou de porcs (directive IED)",
    "3710": "Traitement des eaux résiduaires (directive IED)",
    "4001": "Installations présentant un grand nombre de substances",
    "4110": "Substances de toxicité aiguë catégorie 1",
    "4120": "Substances et mélanges de toxicité aiguë catégorie 2",
    "4130": "Substances de toxicité aiguë catégorie 3 (inhalation)",
    "4140": "Substances de toxicité aiguë catégorie 3 (voie orale)",
    "4150": "Substances de toxicité spécifique pour certains organes cibles (STOT)",
    "4310": "Gaz inflammables catégorie 1 et 2",
    "4320": "Aérosols extrêmement inflammables ou inflammables",
    "4330": "Liquides inflammables de catégorie 1",
    "4410": "Substances et mélanges autoréactifs type A ou B",
    "4420": "Peroxydes organiques type A ou B",
    "4421": "Peroxydes organiques type C ou D",
    "4422": "Peroxydes organiques type E ou F",
    "4440": "Solides comburants catégorie 1, 2 ou 3",
    "4441": "Liquides comburants catégorie 1, 2 ou 3",
    "4511": "Substances dangereuses pour l'environnement aquatique (chronique 2)",
    "4702": "Engrais solides simples et composés à base de nitrate",
    "4710": "Chlore",
    "4715": "Hydrogène",
    "4719": "Formaldéhyde",
    "4725": "Oxygène",
    "4734": "Produits pétroliers spécifiques et carburants de substitution",
    "4735": "Ammoniac",
    "4741": "Mélanges d'hypochlorite de sodium",
    "4755": "Alcools de bouche d'origine agricole",
    "4801": "Houille, coke, lignite, charbon de bois et matières bitumineuses",
}

# Verified French locative/genitive grammar for all 96 metropolitan departments.
_DEPT_GRAMMAR_OVERRIDES: dict[str, tuple[str, str]] = {
    "01": ("dans l'Ain", "de l'Ain"),
    "02": ("dans l'Aisne", "de l'Aisne"),
    "03": ("dans l'Allier", "de l'Allier"),
    "04": ("dans les Alpes-de-Haute-Provence", "des Alpes-de-Haute-Provence"),
    "05": ("dans les Hautes-Alpes", "des Hautes-Alpes"),
    "06": ("dans les Alpes-Maritimes", "des Alpes-Maritimes"),
    "07": ("en Ardèche", "de l'Ardèche"),
    "08": ("dans les Ardennes", "des Ardennes"),
    "09": ("en Ariège", "de l'Ariège"),
    "10": ("dans l'Aube", "de l'Aube"),
    "11": ("dans l'Aude", "de l'Aude"),
    "12": ("dans l'Aveyron", "de l'Aveyron"),
    "13": ("dans les Bouches-du-Rhône", "des Bouches-du-Rhône"),
    "14": ("dans le Calvados", "du Calvados"),
    "15": ("dans le Cantal", "du Cantal"),
    "16": ("en Charente", "de la Charente"),
    "17": ("en Charente-Maritime", "de la Charente-Maritime"),
    "18": ("dans le Cher", "du Cher"),
    "19": ("en Corrèze", "de la Corrèze"),
    "2A": ("en Corse-du-Sud", "de la Corse-du-Sud"),
    "2B": ("en Haute-Corse", "de la Haute-Corse"),
    "21": ("en Côte-d'Or", "de la Côte-d'Or"),
    "22": ("dans les Côtes-d'Armor", "des Côtes-d'Armor"),
    "23": ("dans la Creuse", "de la Creuse"),
    "24": ("en Dordogne", "de la Dordogne"),
    "25": ("dans le Doubs", "du Doubs"),
    "26": ("dans la Drôme", "de la Drôme"),
    "27": ("dans l'Eure", "de l'Eure"),
    "28": ("en Eure-et-Loir", "d'Eure-et-Loir"),
    "29": ("dans le Finistère", "du Finistère"),
    "30": ("dans le Gard", "du Gard"),
    "31": ("en Haute-Garonne", "de la Haute-Garonne"),
    "32": ("dans le Gers", "du Gers"),
    "33": ("en Gironde", "de la Gironde"),
    "34": ("dans l'Hérault", "de l'Hérault"),
    "35": ("en Ille-et-Vilaine", "d'Ille-et-Vilaine"),
    "36": ("dans l'Indre", "de l'Indre"),
    "37": ("en Indre-et-Loire", "d'Indre-et-Loire"),
    "38": ("en Isère", "de l'Isère"),
    "39": ("dans le Jura", "du Jura"),
    "40": ("dans les Landes", "des Landes"),
    "41": ("en Loir-et-Cher", "du Loir-et-Cher"),
    "42": ("dans la Loire", "de la Loire"),
    "43": ("en Haute-Loire", "de la Haute-Loire"),
    "44": ("en Loire-Atlantique", "de la Loire-Atlantique"),
    "45": ("dans le Loiret", "du Loiret"),
    "46": ("dans le Lot", "du Lot"),
    "47": ("en Lot-et-Garonne", "du Lot-et-Garonne"),
    "48": ("en Lozère", "de la Lozère"),
    "49": ("en Maine-et-Loire", "du Maine-et-Loire"),
    "50": ("dans la Manche", "de la Manche"),
    "51": ("dans la Marne", "de la Marne"),
    "52": ("en Haute-Marne", "de la Haute-Marne"),
    "53": ("en Mayenne", "de la Mayenne"),
    "54": ("en Meurthe-et-Moselle", "de Meurthe-et-Moselle"),
    "55": ("dans la Meuse", "de la Meuse"),
    "56": ("dans le Morbihan", "du Morbihan"),
    "57": ("en Moselle", "de la Moselle"),
    "58": ("dans la Nièvre", "de la Nièvre"),
    "59": ("dans le Nord", "du Nord"),
    "60": ("dans l'Oise", "de l'Oise"),
    "61": ("dans l'Orne", "de l'Orne"),
    "62": ("dans le Pas-de-Calais", "du Pas-de-Calais"),
    "63": ("dans le Puy-de-Dôme", "du Puy-de-Dôme"),
    "64": ("dans les Pyrénées-Atlantiques", "des Pyrénées-Atlantiques"),
    "65": ("dans les Hautes-Pyrénées", "des Hautes-Pyrénées"),
    "66": ("dans les Pyrénées-Orientales", "des Pyrénées-Orientales"),
    "67": ("dans le Bas-Rhin", "du Bas-Rhin"),
    "68": ("dans le Haut-Rhin", "du Haut-Rhin"),
    "69": ("dans le Rhône", "du Rhône"),
    "70": ("en Haute-Saône", "de la Haute-Saône"),
    "71": ("en Saône-et-Loire", "de Saône-et-Loire"),
    "72": ("dans la Sarthe", "de la Sarthe"),
    "73": ("en Savoie", "de la Savoie"),
    "74": ("en Haute-Savoie", "de la Haute-Savoie"),
    "75": ("à Paris", "de Paris"),
    "76": ("en Seine-Maritime", "de la Seine-Maritime"),
    "77": ("en Seine-et-Marne", "de la Seine-et-Marne"),
    "78": ("dans les Yvelines", "des Yvelines"),
    "79": ("dans les Deux-Sèvres", "des Deux-Sèvres"),
    "80": ("dans la Somme", "de la Somme"),
    "81": ("dans le Tarn", "du Tarn"),
    "82": ("en Tarn-et-Garonne", "du Tarn-et-Garonne"),
    "83": ("dans le Var", "du Var"),
    "84": ("dans le Vaucluse", "du Vaucluse"),
    "85": ("en Vendée", "de la Vendée"),
    "86": ("dans la Vienne", "de la Vienne"),
    "87": ("en Haute-Vienne", "de la Haute-Vienne"),
    "88": ("dans les Vosges", "des Vosges"),
    "89": ("dans l'Yonne", "de l'Yonne"),
    "90": ("dans le Territoire de Belfort", "du Territoire de Belfort"),
    "91": ("en Essonne", "de l'Essonne"),
    "92": ("dans les Hauts-de-Seine", "des Hauts-de-Seine"),
    "93": ("en Seine-Saint-Denis", "de la Seine-Saint-Denis"),
    "94": ("dans le Val-de-Marne", "du Val-de-Marne"),
    "95": ("dans le Val-d'Oise", "du Val-d'Oise"),
}

# Definite-article noun phrases for all 96 metropolitan departments.
_DEPT_ARTICLE_OVERRIDES: dict[str, str] = {
    "01": "l'Ain",
    "02": "l'Aisne",
    "03": "l'Allier",
    "04": "les Alpes-de-Haute-Provence",
    "05": "les Hautes-Alpes",
    "06": "les Alpes-Maritimes",
    "07": "l'Ardèche",
    "08": "les Ardennes",
    "09": "l'Ariège",
    "10": "l'Aube",
    "11": "l'Aude",
    "12": "l'Aveyron",
    "13": "les Bouches-du-Rhône",
    "14": "le Calvados",
    "15": "le Cantal",
    "16": "la Charente",
    "17": "la Charente-Maritime",
    "18": "le Cher",
    "19": "la Corrèze",
    "2A": "la Corse-du-Sud",
    "2B": "la Haute-Corse",
    "21": "la Côte-d'Or",
    "22": "les Côtes-d'Armor",
    "23": "la Creuse",
    "24": "la Dordogne",
    "25": "le Doubs",
    "26": "la Drôme",
    "27": "l'Eure",
    "28": "l'Eure-et-Loir",
    "29": "le Finistère",
    "30": "le Gard",
    "31": "la Haute-Garonne",
    "32": "le Gers",
    "33": "la Gironde",
    "34": "l'Hérault",
    "35": "l'Ille-et-Vilaine",
    "36": "l'Indre",
    "37": "l'Indre-et-Loire",
    "38": "l'Isère",
    "39": "le Jura",
    "40": "les Landes",
    "41": "le Loir-et-Cher",
    "42": "la Loire",
    "43": "la Haute-Loire",
    "44": "la Loire-Atlantique",
    "45": "le Loiret",
    "46": "le Lot",
    "47": "le Lot-et-Garonne",
    "48": "la Lozère",
    "49": "le Maine-et-Loire",
    "50": "la Manche",
    "51": "la Marne",
    "52": "la Haute-Marne",
    "53": "la Mayenne",
    "54": "la Meurthe-et-Moselle",
    "55": "la Meuse",
    "56": "le Morbihan",
    "57": "la Moselle",
    "58": "la Nièvre",
    "59": "le Nord",
    "60": "l'Oise",
    "61": "l'Orne",
    "62": "le Pas-de-Calais",
    "63": "le Puy-de-Dôme",
    "64": "les Pyrénées-Atlantiques",
    "65": "les Hautes-Pyrénées",
    "66": "les Pyrénées-Orientales",
    "67": "le Bas-Rhin",
    "68": "le Haut-Rhin",
    "69": "le Rhône",
    "70": "la Haute-Saône",
    "71": "la Saône-et-Loire",
    "72": "la Sarthe",
    "73": "la Savoie",
    "74": "la Haute-Savoie",
    "75": "Paris",
    "76": "la Seine-Maritime",
    "77": "la Seine-et-Marne",
    "78": "les Yvelines",
    "79": "les Deux-Sèvres",
    "80": "la Somme",
    "81": "le Tarn",
    "82": "le Tarn-et-Garonne",
    "83": "le Var",
    "84": "le Vaucluse",
    "85": "la Vendée",
    "86": "la Vienne",
    "87": "la Haute-Vienne",
    "88": "les Vosges",
    "89": "l'Yonne",
    "90": "le Territoire de Belfort",
    "91": "l'Essonne",
    "92": "les Hauts-de-Seine",
    "93": "la Seine-Saint-Denis",
    "94": "le Val-de-Marne",
    "95": "le Val-d'Oise",
}

# Bespoke territorial editorial profiles and FAQs (strictly sectoral, zero named companies).
_DEPT_EDITORIAL_PROFILES: dict[str, DeptEditorialProfile] = {
    "77": DeptEditorialProfile(
        industrial_profile_fr=(
            "Sur les 15 établissements suivis en Seine-et-Marne, les silos céréaliers (2160, "
            "6 sites) arrivent en tête, suivis ex aequo des chantiers VHU (2712), des substances "
            "dangereuses pour le milieu aquatique (4510) et des gaz inflammables liquéfiés "
            "(4718), avec 4 sites chacun (2 sites portent la rubrique 1510). La DRIEAT "
            "Île-de-France instruit ces dossiers sur la rétention, la défense incendie et les "
            "stockages de substances dangereuses."
        ),
        enforcement_reading_fr=(
            "La moyenne locale atteint 5,9 inspections archivées par établissement, mais reste "
            "tirée par un site comptant 25 inspections (médiane à 4). Les arrêtés combinent "
            "souvent plusieurs griefs techniques et des échéances majoritairement fixées à "
            "trois mois ou moins."
        ),
        faq_q1="Quelles rubriques dominent l'échantillon en Seine-et-Marne (77) ?",
        faq_a1=(
            "Sur 15 sites suivis, les silos 2160 arrivent en tête (6 sites), suivis ex aequo "
            "des chantiers VHU (2712), du danger aquatique (4510) et des gaz inflammables "
            "(4718), avec 4 sites chacun. La présence de ces 15 sites reflète aussi l'arrêt "
            "précoce de la pagination API en Île-de-France."
        ),
        faq_q2=(
            "Quel niveau de vigilance impose la part d'échéances dépassées sans levée publiée "
            "dans le 77 ?"
        ),
        faq_a2=(
            "Dans cet échantillon, 12 établissements suivis sur 15 présentent une échéance "
            "dépassée sans arrêté de levée publié sur Géorisques, et 5 dossiers sur 15 évoquent "
            "un risque de suspension L.171-8. Une vérification directe des pièces préfectorales "
            "s'impose avant toute transaction immobilière ou souscription."
        ),
    ),
    "28": DeptEditorialProfile(
        industrial_profile_fr=(
            "Dans l'échantillon (14 sites), l'Eure-et-Loir rassemble surtout des installations "
            "agro-industrielles (silos 2160, broyage végétal 2260, engrais 4702) et des sites "
            "de plasturgie ou métallurgie (2661, 2662), sans entrepôt 1510. Les contrôles de "
            "la DREAL Centre-Val de Loire portent fréquemment sur la maîtrise des risques "
            "accidentels et la conformité documentaire."
        ),
        enforcement_reading_fr=(
            "L'échantillon eurélien ne comporte aucune mention explicite de risque de "
            "suspension L.171-8 (0 sur 14) et présente des délais plus étalés que la moyenne "
            "du panel de 250 sites (13 sur 29 à 3 mois ou moins, 13 entre 6 et 12 mois, 3 non "
            "datés) ; les 14 arrêtés principaux recensés sont tous des PDF scannés."
        ),
        faq_q1="Quelles filières expliquent le volume d'arrêtés suivis en Eure-et-Loir ?",
        faq_a1=(
            "Le sous-échantillon du 28 rassemble surtout des silos céréaliers (2160), des "
            "installations de broyage végétal (2260), des dépôts de substances aquatiques "
            "(4510), d'engrais (4702) ou de gaz liquéfiés (4718), ainsi que des sites de "
            "plasturgie (2661, 2662). L'effectif reflète aussi la pagination de l'API."
        ),
        faq_q2="Pourquoi les arrêtés d'Eure-et-Loir échappent-ils à une recherche plein texte ?",
        faq_a2=(
            "Les 14 arrêtés préfectoraux principaux recensés en Eure-et-Loir dans le panel "
            "sont tous des documents scannés sans couche texte native : leur dépouillement "
            "par mot-clé exige une lecture OCR structurée."
        ),
    ),
    "76": DeptEditorialProfile(
        industrial_profile_fr=(
            "L'axe industriel et portuaire de la vallée de la Seine fait de la Seine-Maritime "
            "un bassin dense en stockages de liquides inflammables (4331), entrepôts couverts "
            "(1510) et sites classés Seveso. La DREAL Normandie y contrôle l'étanchéité des "
            "rétentions déportées, les réserves d'émulseurs et la conformité des réseaux "
            "incendie."
        ),
        enforcement_reading_fr=(
            "La moyenne de 5,7 inspections par site masque un fort écart (médiane à 3, un site "
            "en cumulant 26). Trois dossiers sur 9 évoquent un risque de suspension L.171-8 ; "
            "8 prescriptions sur 16 accordent plus de 3 mois (dont 6 entre 4 et 9 mois et 2 "
            "échéances calendaires à 16 et 19 mois)."
        ),
        faq_q1="Quel rôle joue le tissu Seveso dans les mises en demeure en Seine-Maritime ?",
        faq_a1=(
            "Dans l'axe Le Havre - Rouen et le pays de Caux, la présence de sites classés "
            "4331, 4320 et 1510 soumet les exploitants à des inspections DREAL Normandie sur "
            "les cuvettes de rétention, l'ATEX et les moyens mousse."
        ),
        faq_q2="Pourquoi les échéances dépassent-elles souvent trois mois dans le 76 ?",
        faq_a2=(
            "Parmi les 8 prescriptions sur 16 dépassant 3 mois, 6 fixent une durée de 4 à 9 "
            "mois (dont des points administratifs ou déchets à 4 mois, aux côtés de travaux "
            "de rétention ou de réseaux incendie) et 2 comportent une date calendaire à 16 "
            "et 19 mois fixée par la préfecture."
        ),
    ),
    "62": DeptEditorialProfile(
        industrial_profile_fr=(
            "Dans l'échantillon (9 sites, dont 8 en Enregistrement, sans site Seveso ni IED), "
            "le Pas-de-Calais réunit des entrepôts 1510 (3 sites), des stockages de polymères "
            "2663 (2 sites) et des activités variées ; les constats se partagent entre "
            "incendie (5 NC), régularisation administrative (5 NC) et déchets (4 NC)."
        ),
        enforcement_reading_fr=(
            "Les 9 dossiers du Pas-de-Calais présents dans le panel affichent tous une "
            "échéance dépassée sans levée publiée sur Géorisques, avec 16 prescriptions sur "
            "20 fixées à trois mois ou moins et 9 arrêtés principaux sur 9 scannés."
        ),
        faq_q1=(
            "Comment interpréter les 9 échéances dépassées sans levée publiée sur 9 dans le 62 ?"
        ),
        faq_a1=(
            "Ce chiffre constate qu'aucun arrêté de levée n'a été publié sur Géorisques pour "
            "les 9 établissements suivis à la date de l'instantané. Il reflète autant le "
            "délai de récolement DREAL que l'écart de mise en ligne des levées préfectorales, "
            "et ne prouve pas une infraction persistante."
        ),
        faq_q2="Quels actifs sont les plus exposés aux délais courts dans le Pas-de-Calais ?",
        faq_a2=(
            "Les plateformes 1510 (3 sites), les stockages combustibles 2663 (2 sites) et les "
            "dossiers de régularisation administrative ou déchets reçoivent fréquemment des "
            "délais de 1 à 3 mois pour remettre un plan de défense incendie, un état des "
            "stocks ou des justificatifs de conformité."
        ),
    ),
    "80": DeptEditorialProfile(
        industrial_profile_fr=(
            "Dans la Somme (9 sites suivis), l'échantillon combine plateformes logistiques "
            "(1510), tours aéroréfrigérantes (2921), unités agroalimentaires et installations "
            "de méthanisation (2781). Les inspections DREAL portent sur la prévention "
            "incendie, la maîtrise sanitaire légionelle et la gestion des effluents."
        ),
        enforcement_reading_fr=(
            "La moyenne d'inspections archivées atteint 7,6 par site (médiane à 6). La part "
            "plus faible d'échéances dépassées sans levée publiée (3 sites sur 9) s'explique "
            "surtout par 5 dossiers ouverts récemment (dont 4 datés d'octobre à décembre "
            "2026) et 1 seule levée publiée."
        ),
        faq_q1="Pourquoi le nombre moyen d'inspections DREAL est-il aussi élevé dans la Somme ?",
        faq_a1=(
            "La présence conjointe d'entrepôts 1510, d'installations de refroidissement 2921 "
            "et de sites agro-industriels ou de méthanisation entraîne des visites de contrôle "
            "récurrentes de la DREAL Hauts-de-France sur la durée (médiane de 6 inspections "
            "sur les 9 sites suivis)."
        ),
        faq_q2="Quel suivi prioriser sur un portefeuille d'actifs industriels dans le 80 ?",
        faq_a2=(
            "Malgré 3 dossiers sur 9 en échéance dépassée, 3 arrêtés sur 9 évoquent un risque "
            "de suspension L.171-8 et 14 prescriptions sur 19 courent sur trois mois au plus, "
            "ce qui impose une veille réactive dès publication préfectorale."
        ),
    ),
    "29": DeptEditorialProfile(
        industrial_profile_fr=(
            "Dans le panel (9 sites), le Finistère associe filières de tri-transit de déchets "
            "(2712, 2713, 2714, 2716), entrepôts (1510, 3 sites), tours aéroréfrigérantes "
            "(2921, 3 sites) et industries agroalimentaires. Les arrêtés préfectoraux instruits "
            "par la DREAL Bretagne visent les stockages extérieurs, la défense incendie et les "
            "rejets atmosphériques."
        ),
        enforcement_reading_fr=(
            "Sur 9 dossiers suivis dans le Finistère, 1 mentionne explicitement un risque de "
            "suspension L.171-8 (11,1 %, contre 5,2 % sur le panel de 250 sites), avec 4 "
            "échéances dépassées sans levée publiée et 5 procédures encore en cours."
        ),
        faq_q1=("Quels types de dossiers ICPE dominent l'échantillon dans le Finistère ?"),
        faq_a1=(
            "Sur cet effectif réduit de 9 sites, 4 établissements comportent des rubriques "
            "déchets (2712 à 2716), 3 portent la rubrique 1510 (entrepôts) et 3 la rubrique "
            "2921 (refroidissement), avec 22 non-conformités extraites et 4 échéances dépassées."
        ),
        faq_q2="Quels points de contrôle dominent les inspections DREAL Bretagne dans le 29 ?",
        faq_a2=(
            "Les 18 non-conformités relevées se partagent d'abord entre défense incendie "
            "(4 NC), rétention et confinement (4 NC) et émissions atmosphériques (4 NC), aux "
            "côtés de la gestion des stockages et des déchets."
        ),
    ),
    "11": DeptEditorialProfile(
        industrial_profile_fr=(
            "Dans l'Aude (8 sites suivis), l'échantillon comprend une forte part "
            "d'installations minérales : broyage-concassage (2515), transit de matériaux "
            "inertes (2517) et carrières (2510). Les arrêtés préfectoraux instruits par la "
            "DREAL Occitanie visent d'abord la gestion des déchets (6 NC sur 19), la "
            "régularisation administrative (4 NC) et d'autres prescriptions techniques (4 NC, "
            "dont stabilité de front et clôture de carrière), avec 1 constat portant sur un "
            "broyeur exploité sans enregistrement (art. L.512-7)."
        ),
        enforcement_reading_fr=(
            "Sur les 8 sites suivis dans l'Aude, 7 présentent une échéance dépassée sans levée "
            "publiée et 16 des 19 non-conformités fixent un délai de 3 mois ou moins (les 3 "
            "autres n'étant pas datées) ; aucune ne porte sur le bruit et aucun dossier ne "
            "cite directement l'article L.171-7."
        ),
        faq_q1=("Pourquoi les rubriques minérales 2515 et 2517 ressortent-elles dans l'Aude ?"),
        faq_a1=(
            "Les carrières, centrales mobiles de concassage et plateformes de matériaux BTP "
            "du sous-échantillon font l'objet de contrôles de la DREAL Occitanie portant sur "
            "la régularité des titres d'enregistrement, la gestion des déchets, la stabilité "
            "des fronts et les limites d'emprise."
        ),
        faq_q2="Quel risque opérationnel représente la brièveté des délais fixés dans le 11 ?",
        faq_a2=(
            "Sur les 8 sites suivis dans l'Aude, 16 des 19 non-conformités fixent un délai de "
            "3 mois ou moins (les 3 autres n'étant pas datées) ; un dépôt tardif des "
            "justificatifs expose l'exploitant à une astreinte ou une suspension "
            "administrative (L.171-8)."
        ),
    ),
    "06": DeptEditorialProfile(
        industrial_profile_fr=(
            "Les Alpes-Maritimes (8 sites suivis) concentrent un pôle spécialisé en chimie "
            "fine, arômes et parfumerie, associant substances dangereuses pour le milieu "
            "aquatique (4510), liquides inflammables (4331), postes de chargement (1434) et "
            "tours aéroréfrigérantes (2921). La DREAL Provence-Alpes-Côte d'Azur y mène un "
            "suivi fréquent sur la sécurité des procédés et les rejets."
        ),
        enforcement_reading_fr=(
            "Ce sous-échantillon compte 3 sites Seveso sur 8 et une moyenne de 7,6 inspections "
            "archivées par établissement (médiane à 8,5), avec 7 échéances dépassées sur 8 "
            "et aucune mention explicite de suspension L.171-8 (contre 5,2 % sur le panel)."
        ),
        faq_q1="Quelles rubriques caractérisent les dossiers ICPE dans les Alpes-Maritimes ?",
        faq_a1=(
            "Les 8 sites suivis dans les Alpes-Maritimes associent fréquemment les rubriques "
            "1434 (chargement de liquides inflammables), 4510 (danger aquatique), 4331 "
            "(liquides inflammables) et 2921 (refroidissement évaporatif) sur des sites "
            "multi-rubriques à fort historique d'inspection (dont 3 Seveso sur 8)."
        ),
        faq_q2="Pourquoi un audit SSP dans le 06 exige-t-il l'historique complet des inspections ?",
        faq_a2=(
            "Avec une moyenne de 7,6 inspections DREAL archivées par site (médiane 8,5, sur "
            "8 sites) et 8 arrêtés principaux sur 8 scannés, la lecture longitudinale des "
            "rapports aide à repérer les anomalies récurrentes sur les rejets aqueux, la "
            "défense incendie et les équipements techniques."
        ),
    ),
    "31": DeptEditorialProfile(
        industrial_profile_fr=(
            "Les 7 sites suivis en Haute-Garonne couvrent surtout le tri et la valorisation "
            "de déchets (2712, 2713, 2714, 3532), les entrepôts (1510) et les polymères "
            "(2663), avec 2 sites pour chacune de ces 6 rubriques. La DREAL Occitanie y "
            "instruit des dossiers portant sur les stockages, les déchets et la sécurité "
            "incendie."
        ),
        enforcement_reading_fr=(
            "Les 7 dossiers suivis en Haute-Garonne totalisent 22 non-conformités (médiane "
            "de 3 par site, au-dessus de la moyenne du panel de 250 sites), avec 16 "
            "prescriptions sur 22 assorties d'échéances exprimées en mois inférieures ou "
            "égales à trois mois."
        ),
        faq_q1="Pourquoi les arrêtés de Haute-Garonne cumulent-ils 22 griefs sur 7 sites ?",
        faq_a1=(
            "Les arrêtés préfectoraux du sous-échantillon cumulent plusieurs volets techniques "
            "(défense incendie, gestion des déchets, conformité administrative) ; les "
            "prescriptions portant sur l'état des matières stockées, le plan de défense "
            "incendie et l'exercice SDIS proviennent notamment d'un site classé 1510."
        ),
        faq_q2="Quels acteurs surveillent en priorité les ICPE de Haute-Garonne ?",
        faq_a2=(
            "Les gestionnaires d'actifs logistiques, les assureurs dommages et les bureaux "
            "d'études SSP suivent ce territoire pour anticiper les travaux imposés sur les "
            "cellules combustibles, les chantiers de tri et les plateformes IED."
        ),
    ),
    "59": DeptEditorialProfile(
        industrial_profile_fr=(
            "Dans ce sous-échantillon restreint du Nord (6 sites, dont aucun Seveso), les "
            "dossiers réunissent des sites agroalimentaires IED (3642), des dépôts de papier "
            "et bois (1530, 1532, 3 sites chacun), des entrepôts 1510 (2 sites) et des "
            "installations à l'ammoniac (4735). La DREAL Hauts-de-France y contrôle les "
            "dispositifs incendie et le confinement des eaux."
        ),
        enforcement_reading_fr=(
            "Dans ce sous-échantillon très partiel pour le Nord (6 sites, dont aucun Seveso), "
            "5 établissements présentent une échéance dépassée sans levée publiée et 9 "
            "prescriptions sur 11 fixent un délai de 3 mois ou moins. La moyenne de 4,5 "
            "inspections est tirée par un site à 15 (médiane à 2)."
        ),
        faq_q1="Quels risques techniques dominent les contrôles DREAL dans le Nord (59) ?",
        faq_a1=(
            "Sur les 6 sites suivis (1530, 1532, 1510, 3642, 4735), les arrêtés portent "
            "d'abord sur la sécurité incendie (5 des 11 non-conformités) : moyens "
            "d'extinction, portes coupe-feu et confinement."
        ),
        faq_q2="Que faut-il vérifier sur un site classé IED dans le département du Nord ?",
        faq_a2=(
            "Outre la levée effective des mises en demeure, l'audit d'un site IED (rubrique "
            "3642 ou 3110) impose de vérifier l'existence du rapport de base (art. R.515-59, "
            "lorsque des substances dangereuses pertinentes exposent les sols ou les nappes) "
            "et le suivi des meilleures techniques disponibles."
        ),
    ),
    "60": DeptEditorialProfile(
        industrial_profile_fr=(
            "Située au nord du bassin parisien, l'Oise (6 sites suivis) regroupe des "
            "plateformes de matériaux et déchets (2515, 2714, 3 sites chacune) et des sites "
            "stockant des substances toxiques ou inflammables (4110, 4511, 4734, 2 sites "
            "chacune). La fréquence des contrôles de la DREAL Hauts-de-France reflète la part "
            "de sites Seveso et prioritaires dans ce petit lot."
        ),
        enforcement_reading_fr=(
            "Sur 6 sites suivis, l'Oise affiche une moyenne de 7,7 inspections archivées par "
            "site (médiane à 7), le niveau le plus élevé parmi les 17 départements comptant "
            "au moins 6 sites, avec 16 non-conformités au total et 13 délais sur 16 fixés à "
            "3 mois ou moins."
        ),
        faq_q1="Pourquoi l'Oise cumule-t-elle un volume aussi important d'inspections DREAL ?",
        faq_a1=(
            "Sur les 6 établissements retenus, la présence de sites chimiques (4110, 4511, "
            "4734) aux côtés d'installations de matériaux et déchets (2515, 2714) explique "
            "une médiane de 7 inspections archivées par site (moyenne 7,7)."
        ),
        faq_q2="Quel intérêt présente le suivi longitudinal par SIRET dans le 60 ?",
        faq_a2=(
            "Sur ce sous-échantillon où 6 arrêtés principaux sur 6 sont scannés et où chaque "
            "dossier compte en médiane 7 rapports d'inspection, la chronologie des constats "
            "aide à distinguer un écart ponctuel d'une non-conformité récurrente."
        ),
    ),
    "38": DeptEditorialProfile(
        industrial_profile_fr=(
            "En Isère, les 6 établissements suivis mêlent chimie, stockage de liquides "
            "inflammables (4331), substances aquatiques (4510, 4 sites), ateliers de charge "
            "(2925) et dépôts de bois (1532). La DREAL Auvergne-Rhône-Alpes instruit des "
            "arrêtés préfectoraux aux délais contrastés, souvent compris entre 4 et 13 mois."
        ),
        enforcement_reading_fr=(
            "Les 6 dossiers isérois totalisent 8 non-conformités, dont 2 à 3 mois ou moins, "
            "5 comprises entre 4 et 12 mois (dont 2 liées aux PFAS ou solvants) et 1 échéance "
            "calendaire administrative à 13 mois (réexamen d'étude de dangers). Aucun arrêté "
            "sur 6 n'évoque de risque de suspension L.171-8."
        ),
        faq_q1="Quelles installations caractérisent l'échantillon suivi en Isère (38) ?",
        faq_a1=(
            "Les 6 sites retenus dans le 38 associent fréquemment les rubriques 4510 (danger "
            "aquatique, 4 sites), 4331 (liquides inflammables), 2925 (charge d'accumulateurs) "
            "et 1532 (stockage de bois), avec une part élevée d'établissements en Autorisation."
        ),
        faq_q2=("Pourquoi les délais courts sont-ils moins fréquents en Isère que sur le panel ?"),
        faq_a2=(
            "Seules 2 prescriptions iséroises sur 8 courent sur trois mois ou moins (contre "
            "61,2 % sur le panel de 250 sites). Cinq autres s'échelonnent de 4 à 12 mois "
            "(exercice incendie, plan réseaux, asservissement, solvants, émulseurs PFAS) et "
            "1 fixe une date calendaire administrative à 13 mois (réexamen d'étude de dangers)."
        ),
    ),
    "18": DeptEditorialProfile(
        industrial_profile_fr=(
            "Les 6 établissements suivis dans le Cher relèvent notamment du travail des métaux "
            "et du traitement thermique (2560, 2561, 2575) ou du stockage de produits "
            "inflammables (1450, 4718), chaque rubrique n'apparaissant que sur 2 sites. Les "
            "6 sites retenus sont classés à priorité nationale dans Géorisques (effet de la "
            "sélection sur les contrôles récents 2025-2026)."
        ),
        enforcement_reading_fr=(
            "Sur 6 établissements suivis, le Cher totalise 20 non-conformités (médiane de "
            "2,5 par site ; deux dossiers concentrent à eux seuls 13 griefs, soit le ratio "
            "moyen le plus élevé parmi les 17 départements comptant au moins 6 sites, à "
            "interpréter avec prudence). Seize prescriptions sur 20 fixent un délai de 3 mois "
            "ou moins, et aucun arrêté n'évoque de suspension L.171-8."
        ),
        faq_q1=(
            "Pourquoi les arrêtés du Cher (18) recensent-ils autant de non-conformités par site ?"
        ),
        faq_a1=(
            "Sur les 6 sites retenus, la moyenne (3,3 par site) est tirée vers le haut par "
            "2 dossiers qui totalisent 13 des 20 griefs (médiane à 2,5). Les contrôles portent "
            "notamment sur la régularisation administrative (4 NC) et les rejets aqueux (4 NC)."
        ),
        faq_q2="Les arrêtés publiés dans le Cher sont-ils tous des PDF scannés ?",
        faq_a2=(
            "Non : 2 des 6 arrêtés principaux suivis dans le 18 comportent une couche texte "
            "exploitable, et 4 sur 6 sont scannés et nécessitent une chaîne OCR pour extraire "
            "l'ensemble des articles et délais."
        ),
    ),
    "21": DeptEditorialProfile(
        industrial_profile_fr=(
            "En Côte-d'Or (6 sites suivis), les dossiers observés relèvent de l'activité "
            "extractive et minérale (carrières 2510, broyage 2515, transit 2517) et "
            "d'ateliers industriels utilisant solvants ou fluides caloporteurs (1978, 2915). "
            "Les arrêtés préfectoraux instruits par la DREAL Bourgogne-Franche-Comté fixent "
            "surtout des durées relatives comprises entre 4 et 6 mois, avec deux échéances à "
            "36 mois et une date calendaire fixe."
        ),
        enforcement_reading_fr=(
            "Sur les 13 non-conformités relevées (6 sites), 12 fixent une durée relative "
            "supérieure à 3 mois (dix entre 4 et 6 mois, deux à 36 mois) et 1 fixe une date "
            "calendaire précise à 43 jours de la signature (soit 3 mois ou moins, non "
            "comptée dans les délais exprimés en mois). Deux arrêtés sur 6 évoquent un risque "
            "de suspension L.171-8."
        ),
        faq_q1="Quelles activités concentrent les arrêtés suivis en Côte-d'Or (21) ?",
        faq_a1=(
            "Les 6 sites retenus associent des carrières et installations minérales "
            "(rubriques 2510 et 2515 sur 3 sites chacune, 2517) et des ateliers industriels "
            "à solvants organiques (1978) ou fluides caloporteurs (2915)."
        ),
        faq_q2="Comment lire les échéances dans les arrêtés préfectoraux de Côte-d'Or ?",
        faq_a2=(
            "Sur les 13 prescriptions extraites, 12 sont exprimées en mois (10 entre 4 et 6 "
            "mois, 2 à 36 mois) et 1 seule en date calendaire fixe, située 43 jours après la "
            "signature de l'arrêté (ce qui explique le 0 sur 13 sur la ligne strictement "
            "limitée aux délais exprimés en mois à 3 mois ou moins)."
        ),
    ),
    "56": DeptEditorialProfile(
        industrial_profile_fr=(
            "Dans le panel (6 sites), le Morbihan associe agroalimentaire réfrigéré à "
            "l'ammoniac (4735, 3 sites), tours aéroréfrigérantes (2921), dépôts de papier-bois "
            "(1530, 3 sites ; 1532) et chantiers VHU (2712). Les 6 arrêtés préfectoraux "
            "principaux retenus disposent tous d'une couche texte native."
        ),
        enforcement_reading_fr=(
            "Les 6 arrêtés principaux du Morbihan dans le panel sont tous nativement textuels "
            "(0 sur 6 scannés, contre 90,4 % sur les 250 sites). Côté délais, 4 "
            "non-conformités sur 11 fixent une durée relative inférieure ou égale à 3 mois, "
            "auxquelles s'ajoutent 2 échéances calendaires à 83 jours (soit 6 sur 11 au "
            "total). Un seul arrêté sur 6 évoque un risque de suspension L.171-8."
        ),
        faq_q1="Pourquoi le Morbihan fait-il exception sur le taux de PDF scannés ?",
        faq_a1=(
            "Les 6 arrêtés principaux du 56 présents dans le panel sont publiés par la "
            "préfecture avec une couche texte numérique native (0 sur 6 scannés), ce qui "
            "contraste avec la part observée sur le panel de 250 sites (90,4 %)."
        ),
        faq_q2="Quels risques industriels prédominent dans les contrôles DREAL du Morbihan ?",
        faq_a2=(
            "Sur les 6 sites retenus, la présence de l'agroalimentaire explique la part des "
            "installations à l'ammoniac (4735), des tours aéroréfrigérantes (2921) et des "
            "dépôts d'emballages combustibles (1530, 1532) ; la régularisation administrative "
            "représente 5 des 11 non-conformités."
        ),
    ),
    "33": DeptEditorialProfile(
        industrial_profile_fr=(
            "L'échantillon girondin (6 sites, tous en Enregistrement, sans site Seveso ni "
            "IED) regroupe principalement des installations minérales (2515 sur 3 sites, 2517 "
            "sur 2 sites), complétées par des cas isolés (1 site chacun). Les arrêtés "
            "préfectoraux fixent 7 délais sur 10 à 3 mois ou moins."
        ),
        enforcement_reading_fr=(
            "Sur ces 6 dossiers (médiane de 2 inspections archivées par site), 2 arrêtés sur "
            "6 évoquent un risque de suspension L.171-8 et 7 prescriptions sur 10 fixent un "
            "délai de trois mois ou moins."
        ),
        faq_q1="Quelles rubriques ressortent dans les mises en demeure en Gironde (33) ?",
        faq_a1=(
            "Sur 6 sites suivis (tous en Enregistrement), l'échantillon met en avant les "
            "installations minérales (2515 sur 3 sites, 2517 sur 2 sites), tandis que les "
            "autres rubriques n'apparaissent chacune que sur 1 seul site."
        ),
        faq_q2="Pourquoi le suivi des délais est-il important pour un exploitant en Gironde ?",
        faq_a2=(
            "Avec 7 prescriptions sur 10 fixées à trois mois ou moins et 2 arrêtés sur 6 "
            "évoquant un risque de suspension L.171-8, tout retard dans la production des "
            "justificatifs expose l'établissement à une phase de sanction administrative."
        ),
    ),
    "83": DeptEditorialProfile(
        industrial_profile_fr=(
            "Dans le Var (6 sites suivis), l'échantillon est dominé par les caves et "
            "installations vinicoles (rubrique 2251, 4 sites) aux côtés d'un site de "
            "traitement de déchets (2716, 2770, 2771, 3520). Les contrôles instruits par la "
            "DREAL Provence-Alpes-Côte d'Azur s'accompagnent ici de 4 arrêtés sur 6 évoquant "
            "un risque de suspension L.171-8."
        ),
        enforcement_reading_fr=(
            "Les 9 non-conformités relevées sur les 6 sites varois portent sur la sécurité "
            "électrique et les zones ATEX (5 NC), les rejets atmosphériques (2 NC, mercure "
            "et QAL3 sur 1 site de traitement thermique) et le bruit (2 NC) : aucune ne porte "
            "sur les effluents vinicoles dans cet échantillon. Cinq délais relatifs dépassent "
            "3 mois (trois à 4 mois, deux à 12 mois) et 2 sont fixés à date calendaire."
        ),
        faq_q1="Pourquoi la rubrique 2251 (préparation de vins) pèse-t-elle autant dans le Var ?",
        faq_a1=(
            "Quatre des 6 sites varois retenus relèvent de la rubrique 2251 (caves et "
            "installations vinicoles). Si les contrôles de la filière portent souvent sur "
            "les effluents vinicoles, aucune des 9 non-conformités de ce sous-échantillon "
            "ne vise les effluents : elles concernent l'électricité, l'ATEX, l'air et le bruit."
        ),
        faq_q2=("Comment lire les délais et risques de suspension L.171-8 dans le Var (83) ?"),
        faq_a2=(
            "Sur les 6 arrêtés varois, 4 évoquent explicitement un risque de suspension "
            "L.171-8. Deux prescriptions fixent un délai de 2 ou 3 mois, cinq s'échelonnent "
            "de 4 à 12 mois (trois à 4 mois, deux à 12 mois) et deux portent une date "
            "calendaire fixe."
        ),
    ),
}

# Authoritative French metropolitan department registry (code -> name, slug, region, DREAL/DRIEAT).
_RAW_DEPARTMENTS: tuple[tuple[str, str, str, str, str], ...] = (
    ("01", "Ain", "01-ain", "Auvergne-Rhône-Alpes", "DREAL Auvergne-Rhône-Alpes"),
    ("02", "Aisne", "02-aisne", "Hauts-de-France", "DREAL Hauts-de-France"),
    ("03", "Allier", "03-allier", "Auvergne-Rhône-Alpes", "DREAL Auvergne-Rhône-Alpes"),
    (
        "04",
        "Alpes-de-Haute-Provence",
        "04-alpes-de-haute-provence",
        "Provence-Alpes-Côte d'Azur",
        "DREAL Provence-Alpes-Côte d'Azur",
    ),
    (
        "05",
        "Hautes-Alpes",
        "05-hautes-alpes",
        "Provence-Alpes-Côte d'Azur",
        "DREAL Provence-Alpes-Côte d'Azur",
    ),
    (
        "06",
        "Alpes-Maritimes",
        "06-alpes-maritimes",
        "Provence-Alpes-Côte d'Azur",
        "DREAL Provence-Alpes-Côte d'Azur",
    ),
    ("07", "Ardèche", "07-ardeche", "Auvergne-Rhône-Alpes", "DREAL Auvergne-Rhône-Alpes"),
    ("08", "Ardennes", "08-ardennes", "Grand Est", "DREAL Grand Est"),
    ("09", "Ariège", "09-ariege", "Occitanie", "DREAL Occitanie"),
    ("10", "Aube", "10-aube", "Grand Est", "DREAL Grand Est"),
    ("11", "Aude", "11-aude", "Occitanie", "DREAL Occitanie"),
    ("12", "Aveyron", "12-aveyron", "Occitanie", "DREAL Occitanie"),
    (
        "13",
        "Bouches-du-Rhône",
        "13-bouches-du-rhone",
        "Provence-Alpes-Côte d'Azur",
        "DREAL Provence-Alpes-Côte d'Azur",
    ),
    ("14", "Calvados", "14-calvados", "Normandie", "DREAL Normandie"),
    ("15", "Cantal", "15-cantal", "Auvergne-Rhône-Alpes", "DREAL Auvergne-Rhône-Alpes"),
    ("16", "Charente", "16-charente", "Nouvelle-Aquitaine", "DREAL Nouvelle-Aquitaine"),
    (
        "17",
        "Charente-Maritime",
        "17-charente-maritime",
        "Nouvelle-Aquitaine",
        "DREAL Nouvelle-Aquitaine",
    ),
    ("18", "Cher", "18-cher", "Centre-Val de Loire", "DREAL Centre-Val de Loire"),
    ("19", "Corrèze", "19-correze", "Nouvelle-Aquitaine", "DREAL Nouvelle-Aquitaine"),
    ("2A", "Corse-du-Sud", "2a-corse-du-sud", "Corse", "DREAL Corse"),
    ("2B", "Haute-Corse", "2b-haute-corse", "Corse", "DREAL Corse"),
    ("21", "Côte-d'Or", "21-cote-d-or", "Bourgogne-Franche-Comté", "DREAL Bourgogne-Franche-Comté"),
    ("22", "Côtes-d'Armor", "22-cotes-d-armor", "Bretagne", "DREAL Bretagne"),
    ("23", "Creuse", "23-creuse", "Nouvelle-Aquitaine", "DREAL Nouvelle-Aquitaine"),
    ("24", "Dordogne", "24-dordogne", "Nouvelle-Aquitaine", "DREAL Nouvelle-Aquitaine"),
    ("25", "Doubs", "25-doubs", "Bourgogne-Franche-Comté", "DREAL Bourgogne-Franche-Comté"),
    ("26", "Drôme", "26-drome", "Auvergne-Rhône-Alpes", "DREAL Auvergne-Rhône-Alpes"),
    ("27", "Eure", "27-eure", "Normandie", "DREAL Normandie"),
    ("28", "Eure-et-Loir", "28-eure-et-loir", "Centre-Val de Loire", "DREAL Centre-Val de Loire"),
    ("29", "Finistère", "29-finistere", "Bretagne", "DREAL Bretagne"),
    ("30", "Gard", "30-gard", "Occitanie", "DREAL Occitanie"),
    ("31", "Haute-Garonne", "31-haute-garonne", "Occitanie", "DREAL Occitanie"),
    ("32", "Gers", "32-gers", "Occitanie", "DREAL Occitanie"),
    ("33", "Gironde", "33-gironde", "Nouvelle-Aquitaine", "DREAL Nouvelle-Aquitaine"),
    ("34", "Hérault", "34-herault", "Occitanie", "DREAL Occitanie"),
    ("35", "Ille-et-Vilaine", "35-ille-et-vilaine", "Bretagne", "DREAL Bretagne"),
    ("36", "Indre", "36-indre", "Centre-Val de Loire", "DREAL Centre-Val de Loire"),
    (
        "37",
        "Indre-et-Loire",
        "37-indre-et-loire",
        "Centre-Val de Loire",
        "DREAL Centre-Val de Loire",
    ),
    ("38", "Isère", "38-isere", "Auvergne-Rhône-Alpes", "DREAL Auvergne-Rhône-Alpes"),
    ("39", "Jura", "39-jura", "Bourgogne-Franche-Comté", "DREAL Bourgogne-Franche-Comté"),
    ("40", "Landes", "40-landes", "Nouvelle-Aquitaine", "DREAL Nouvelle-Aquitaine"),
    ("41", "Loir-et-Cher", "41-loir-et-cher", "Centre-Val de Loire", "DREAL Centre-Val de Loire"),
    ("42", "Loire", "42-loire", "Auvergne-Rhône-Alpes", "DREAL Auvergne-Rhône-Alpes"),
    ("43", "Haute-Loire", "43-haute-loire", "Auvergne-Rhône-Alpes", "DREAL Auvergne-Rhône-Alpes"),
    ("44", "Loire-Atlantique", "44-loire-atlantique", "Pays de la Loire", "DREAL Pays de la Loire"),
    ("45", "Loiret", "45-loiret", "Centre-Val de Loire", "DREAL Centre-Val de Loire"),
    ("46", "Lot", "46-lot", "Occitanie", "DREAL Occitanie"),
    (
        "47",
        "Lot-et-Garonne",
        "47-lot-et-garonne",
        "Nouvelle-Aquitaine",
        "DREAL Nouvelle-Aquitaine",
    ),
    ("48", "Lozère", "48-lozere", "Occitanie", "DREAL Occitanie"),
    ("49", "Maine-et-Loire", "49-maine-et-loire", "Pays de la Loire", "DREAL Pays de la Loire"),
    ("50", "Manche", "50-manche", "Normandie", "DREAL Normandie"),
    ("51", "Marne", "51-marne", "Grand Est", "DREAL Grand Est"),
    ("52", "Haute-Marne", "52-haute-marne", "Grand Est", "DREAL Grand Est"),
    ("53", "Mayenne", "53-mayenne", "Pays de la Loire", "DREAL Pays de la Loire"),
    ("54", "Meurthe-et-Moselle", "54-meurthe-et-moselle", "Grand Est", "DREAL Grand Est"),
    ("55", "Meuse", "55-meuse", "Grand Est", "DREAL Grand Est"),
    ("56", "Morbihan", "56-morbihan", "Bretagne", "DREAL Bretagne"),
    ("57", "Moselle", "57-moselle", "Grand Est", "DREAL Grand Est"),
    ("58", "Nièvre", "58-nievre", "Bourgogne-Franche-Comté", "DREAL Bourgogne-Franche-Comté"),
    ("59", "Nord", "59-nord", "Hauts-de-France", "DREAL Hauts-de-France"),
    ("60", "Oise", "60-oise", "Hauts-de-France", "DREAL Hauts-de-France"),
    ("61", "Orne", "61-orne", "Normandie", "DREAL Normandie"),
    ("62", "Pas-de-Calais", "62-pas-de-calais", "Hauts-de-France", "DREAL Hauts-de-France"),
    ("63", "Puy-de-Dôme", "63-puy-de-dome", "Auvergne-Rhône-Alpes", "DREAL Auvergne-Rhône-Alpes"),
    (
        "64",
        "Pyrénées-Atlantiques",
        "64-pyrenees-atlantiques",
        "Nouvelle-Aquitaine",
        "DREAL Nouvelle-Aquitaine",
    ),
    ("65", "Hautes-Pyrénées", "65-hautes-pyrenees", "Occitanie", "DREAL Occitanie"),
    ("66", "Pyrénées-Orientales", "66-pyrenees-orientales", "Occitanie", "DREAL Occitanie"),
    ("67", "Bas-Rhin", "67-bas-rhin", "Grand Est", "DREAL Grand Est"),
    ("68", "Haut-Rhin", "68-haut-rhin", "Grand Est", "DREAL Grand Est"),
    ("69", "Rhône", "69-rhone", "Auvergne-Rhône-Alpes", "DREAL Auvergne-Rhône-Alpes"),
    (
        "70",
        "Haute-Saône",
        "70-haute-saone",
        "Bourgogne-Franche-Comté",
        "DREAL Bourgogne-Franche-Comté",
    ),
    (
        "71",
        "Saône-et-Loire",
        "71-saone-et-loire",
        "Bourgogne-Franche-Comté",
        "DREAL Bourgogne-Franche-Comté",
    ),
    ("72", "Sarthe", "72-sarthe", "Pays de la Loire", "DREAL Pays de la Loire"),
    ("73", "Savoie", "73-savoie", "Auvergne-Rhône-Alpes", "DREAL Auvergne-Rhône-Alpes"),
    ("74", "Haute-Savoie", "74-haute-savoie", "Auvergne-Rhône-Alpes", "DREAL Auvergne-Rhône-Alpes"),
    ("75", "Paris", "75-paris", "Île-de-France", "DRIEAT Île-de-France"),
    ("76", "Seine-Maritime", "76-seine-maritime", "Normandie", "DREAL Normandie"),
    ("77", "Seine-et-Marne", "77-seine-et-marne", "Île-de-France", "DRIEAT Île-de-France"),
    ("78", "Yvelines", "78-yvelines", "Île-de-France", "DRIEAT Île-de-France"),
    ("79", "Deux-Sèvres", "79-deux-sevres", "Nouvelle-Aquitaine", "DREAL Nouvelle-Aquitaine"),
    ("80", "Somme", "80-somme", "Hauts-de-France", "DREAL Hauts-de-France"),
    ("81", "Tarn", "81-tarn", "Occitanie", "DREAL Occitanie"),
    ("82", "Tarn-et-Garonne", "82-tarn-et-garonne", "Occitanie", "DREAL Occitanie"),
    ("83", "Var", "83-var", "Provence-Alpes-Côte d'Azur", "DREAL Provence-Alpes-Côte d'Azur"),
    (
        "84",
        "Vaucluse",
        "84-vaucluse",
        "Provence-Alpes-Côte d'Azur",
        "DREAL Provence-Alpes-Côte d'Azur",
    ),
    ("85", "Vendée", "85-vendee", "Pays de la Loire", "DREAL Pays de la Loire"),
    ("86", "Vienne", "86-vienne", "Nouvelle-Aquitaine", "DREAL Nouvelle-Aquitaine"),
    ("87", "Haute-Vienne", "87-haute-vienne", "Nouvelle-Aquitaine", "DREAL Nouvelle-Aquitaine"),
    ("88", "Vosges", "88-vosges", "Grand Est", "DREAL Grand Est"),
    ("89", "Yonne", "89-yonne", "Bourgogne-Franche-Comté", "DREAL Bourgogne-Franche-Comté"),
    (
        "90",
        "Territoire de Belfort",
        "90-territoire-de-belfort",
        "Bourgogne-Franche-Comté",
        "DREAL Bourgogne-Franche-Comté",
    ),
    ("91", "Essonne", "91-essonne", "Île-de-France", "DRIEAT Île-de-France"),
    ("92", "Hauts-de-Seine", "92-hauts-de-seine", "Île-de-France", "DRIEAT Île-de-France"),
    ("93", "Seine-Saint-Denis", "93-seine-saint-denis", "Île-de-France", "DRIEAT Île-de-France"),
    ("94", "Val-de-Marne", "94-val-de-marne", "Île-de-France", "DRIEAT Île-de-France"),
    ("95", "Val-d'Oise", "95-val-d-oise", "Île-de-France", "DRIEAT Île-de-France"),
)


def _default_dept_grammar(code: str, name_fr: str) -> tuple[str, str]:
    """Return (in_fr, of_fr) locative and genitive phrases for a French department."""
    if code in _DEPT_GRAMMAR_OVERRIDES:
        return _DEPT_GRAMMAR_OVERRIDES[code]
    if code == "75":
        return ("à Paris", "de Paris")
    return (f"dans le département ({name_fr})", f"de {name_fr}")


DEPARTMENT_SPECS: dict[str, DepartmentSpec] = {
    code: DepartmentSpec(
        code=code,
        name_fr=name_fr,
        slug=slug,
        region_fr=region_fr,
        dreal_authority=dreal,
        in_fr=_default_dept_grammar(code, name_fr)[0],
        of_fr=_default_dept_grammar(code, name_fr)[1],
    )
    for code, name_fr, slug, region_fr, dreal in _RAW_DEPARTMENTS
}

# Preferred tie-breaking rank for top departments so ordering matches empirical presentation.
_DEPT_TIE_ORDER: dict[str, int] = {
    code: idx
    for idx, code in enumerate(
        (
            "77",
            "28",
            "76",
            "62",
            "80",
            "29",
            "11",
            "06",
            "31",
            "59",
            "60",
            "38",
            "18",
            "21",
            "56",
            "33",
            "83",
        )
    )
}


@dataclass(frozen=True)
class BreadcrumbItem:
    """Single item in a visible breadcrumb trail and BreadcrumbList JSON-LD."""

    label: str
    href: str | None


@dataclass(frozen=True)
class KpiItem:
    """Single KPI metric cell in a page hero strip."""

    value: str
    label: str


@dataclass(frozen=True)
class RelatedLink:
    """Internal cross-link card rendered at the bottom of a page."""

    label: str
    href: str
    description: str = ""


@dataclass(frozen=True)
class CtaBlock:
    """Bottom conversion band linking back to the interactive sandbox or contact form."""

    eyebrow: str
    heading: str
    copy: str
    primary_label: str
    primary_href: str
    secondary_label: str | None = None
    secondary_href: str | None = None


@dataclass(frozen=True)
class PageMeta:
    """Metadata required to render a complete strict-CSP HTML5 document."""

    slug: str
    title: str
    meta_description: str
    schema_type: str
    published_date: str
    breadcrumbs: tuple[BreadcrumbItem, ...]
    json_ld_graph: tuple[dict[str, Any], ...]
    canonical_url: str
    og_image: str | None = None
    indexable: bool = True


@dataclass(frozen=True)
class SitemapEntry:
    """Single canonical URL entry emitted into sitemap.xml."""

    loc: str
    lastmod: str
    changefreq: str
    priority: str


@dataclass(frozen=True)
class CategoryStat:
    """Aggregated non-conformity count, NC share, and affected-site share for one category."""

    code: str
    label_fr: str
    chart_label_fr: str
    motif_key: str
    csv_motif_group: str
    bar_class: str
    count: int
    share_pct: float
    sites_affected_count: int = 0
    sites_affected_pct: float = 0.0


@dataclass(frozen=True)
class DeadlineBucket:
    """Aggregated compliance deadline distribution bucket across extracted non-conformities."""

    code: str
    label_fr: str
    count: int
    share_pct: float


@dataclass(frozen=True)
class MotifMetrics:
    """Strictly aggregated metrics for one of the four ICPE risk motifs."""

    key: str
    slug: str
    label_fr: str
    short_label_fr: str
    filter_param: str
    categories: tuple[str, ...]
    sites_count: int
    sites_share_pct: float
    non_conformities_count: int
    overdue_sites_count: int
    open_sites_count: int
    lifted_sites_count: int
    suspension_risk_sites_count: int
    seveso_sites_count: int
    ied_sites_count: int
    category_breakdown: tuple[CategoryStat, ...]
    top_rubriques: tuple[tuple[str, int], ...]
    top_departments: tuple[tuple[str, int], ...]
    exclusive_sites_count: int = 0
    multi_motif_sites_count: int = 0


@dataclass(frozen=True)
class RubriqueMetrics:
    """Strictly aggregated metrics for one of the ten top ICPE rubriques."""

    code: str
    label_fr: str
    short_label_fr: str
    ministerial_order: str
    filter_param: str
    sites_count: int
    sites_share_pct: float
    non_conformities_count: int
    ncs_per_site: float
    scanned_sites_count: int
    scanned_sites_pct: float
    short_deadline_ncs_count: int
    short_deadline_ncs_pct: float
    avg_inspections_per_site: float
    overdue_sites_count: int
    overdue_pct: float
    open_sites_count: int
    lifted_sites_count: int
    suspension_risk_sites_count: int
    suspension_risk_pct: float
    seveso_sites_count: int
    ied_sites_count: int
    autorisation_count: int
    enregistrement_count: int
    dominant_motif_key: str
    category_breakdown: tuple[CategoryStat, ...]
    top_departments: tuple[tuple[str, int], ...]


@dataclass(frozen=True)
class DepartmentMetrics:
    """Strictly aggregated metrics for one of the top ICPE departments."""

    code: str
    name_fr: str
    slug: str
    region_fr: str
    dreal_authority: str
    in_fr: str
    of_fr: str
    sites_count: int
    sites_share_pct: float
    non_conformities_count: int
    ncs_per_site: float
    scanned_sites_count: int
    scanned_sites_pct: float
    short_deadline_ncs_count: int
    short_deadline_ncs_pct: float
    avg_inspections_per_site: float
    overdue_sites_count: int
    overdue_pct: float
    open_sites_count: int
    lifted_sites_count: int
    suspension_risk_sites_count: int
    suspension_risk_pct: float
    seveso_sites_count: int
    ied_sites_count: int
    national_priority_count: int
    autorisation_count: int
    enregistrement_count: int
    dominant_motif_key: str
    category_breakdown: tuple[CategoryStat, ...]
    top_rubriques: tuple[tuple[str, int], ...]
    median_ncs_per_site: float = 0.0
    median_inspections_per_site: float = 0.0


@dataclass(frozen=True)
class OtherDepartmentsSummary:
    """Privacy-safe residual bucket for departments below MIN_DEPARTMENT_SITES."""

    departments_count: int
    sites_count: int
    sites_share_pct: float
    non_conformities_count: int
    overdue_sites_count: int
    open_sites_count: int
    lifted_sites_count: int
    suspension_risk_sites_count: int
    seveso_sites_count: int
    ied_sites_count: int
    national_priority_count: int


@dataclass(frozen=True)
class ObservatoryMetrics:
    """Immutable, strictly anonymized dataset aggregates (zero company names, zero SIRETs)."""

    snapshot_date: str
    source_attribution: str
    act_date_min: str
    act_date_max: str
    pool_sites_scanned: int
    pool_sites_with_valid_siret: int
    pool_siret_fill_rate_pct: float
    pool_acts_total: int
    total_sites: int
    valid_siret_sites: int
    unique_sirets: int
    missing_siret_sites: int
    shared_siret_pairs: int
    departments_covered: int
    autorisation_count: int
    enregistrement_count: int
    seveso_seuil_haut_count: int
    seveso_seuil_bas_count: int
    seveso_total_count: int
    ied_count: int
    national_priority_count: int
    primary_pdf_scanned_count: int
    primary_pdf_scanned_pct: float
    primary_pdf_mean_pages: float
    probe_pdf_count: int
    probe_pdf_scanned_count: int
    probe_pdf_scanned_pct: float
    pdf_mean_pages: float
    pdf_mean_mb: float
    timeline_events_total: int
    timeline_inspections_total: int
    timeline_acts_total: int
    avg_inspections_per_site: float
    l2_ocr_documents_extracted: int
    l2_ocr_sites_covered: int
    total_non_conformities: int
    ncs_per_site: float
    short_deadline_ncs_count: int
    short_deadline_ncs_pct: float
    explicit_calendar_deadline_ncs_count: int
    truly_unspecified_deadline_ncs_count: int
    suspension_risk_count: int
    suspension_risk_pct: float
    fine_or_astreinte_count: int
    overdue_count: int
    overdue_pct: float
    open_count: int
    open_pct: float
    lifted_count: int
    lifted_pct: float
    sanctioned_count: int
    categories: tuple[CategoryStat, ...]
    deadline_buckets: tuple[DeadlineBucket, ...]
    motifs: tuple[MotifMetrics, ...]
    top_rubriques: tuple[RubriqueMetrics, ...]
    observatory_rubriques: tuple[RubriqueMetrics, ...]
    top_departments: tuple[DepartmentMetrics, ...]
    other_departments_summary: OtherDepartmentsSummary
    primary_pdf_scanned_mean_pages: float = 0.0
    short_calendar_deadline_ncs_count: int = 0
    is_exhaustive_census: bool = False
    national_ae_sites_total: int = 0
    indexable_dept_min_sites: int = MIN_INDEXABLE_DEPARTMENT_SITES


@dataclass(frozen=True)
class BuildReport:
    """Summary of all files emitted by build_all()."""

    generated_html_paths: tuple[Path, ...]
    sitemap_entries: tuple[SitemapEntry, ...]
    csv_path: Path
    json_path: Path
    schema_copy_path: Path
    llms_path: Path
    datagouv_csv_paths: tuple[Path, ...] = ()


def _pct(numerator: int, denominator: int, decimals: int = 1) -> float:
    """Compute a rounded percentage safely without division-by-zero errors."""
    if denominator <= 0:
        return 0.0
    return round((numerator * 100.0) / denominator, decimals)


def _fmt_int(value: int) -> str:
    """Format an integer with French space thousands separators (zero HTML entities)."""
    return f"{value:,}".replace(",", " ")


def _fmt_dec(value: float, decimals: int = 1) -> str:
    """Format a decimal number using a French comma separator."""
    return f"{value:.{decimals}f}".replace(".", ",")


def _fmt_pct(value: float, decimals: int = 1) -> str:
    """Format a percentage using French typography (e.g. '90,4 %')."""
    return f"{_fmt_dec(value, decimals)} %"


def _fmt_median(value: float) -> str:
    """Format a median concisely (integer when whole, 1 French decimal otherwise)."""
    if value == int(value):
        return _fmt_int(int(value))
    return _fmt_dec(value, 1)


def _lowercase_sentence_start(text: str) -> str:
    """Lowercase only the leading character unless the string starts with an acronym."""
    if not text:
        return text
    first_word = re.split(r"[\s(\-,:/]+", text, maxsplit=1)[0]
    if len(first_word) >= 2 and first_word.isupper():
        return text
    return text[0].lower() + text[1:]


def _dept_with_article(spec: DepartmentSpec) -> str:
    """Return a French department name preceded by its definite article."""
    if spec.code in _DEPT_ARTICLE_OVERRIDES:
        return _DEPT_ARTICLE_OVERRIDES[spec.code]
    if spec.code == "75":
        return "Paris"
    return f"le département {spec.name_fr}"


def _format_french_list(items: Sequence[str]) -> str:
    """Join French noun phrases using commas and a final 'et'."""
    if not items:
        return ""
    if len(items) == 1:
        return items[0]
    return f"{', '.join(items[:-1])} et {items[-1]}"


def _take_top_with_ties(
    items: Sequence[tuple[str, int]],
    limit: int = 6,
) -> list[tuple[str, int]]:
    """Return up to limit sorted (key, count) pairs plus any exact ties at the cutoff rank."""
    if len(items) <= limit or limit <= 0:
        return list(items)
    cutoff = items[limit - 1][1]
    result = list(items[:limit])
    for pair in items[limit:]:
        if pair[1] == cutoff:
            result.append(pair)
        else:
            break
    return result


def format_french_date(iso_date: str) -> str:
    """Format an ISO YYYY-MM-DD date into idiomatic French prose (e.g. '15 décembre 2026').

    Args:
        iso_date: Date string in YYYY-MM-DD format.

    Returns:
        Localized French date string, or the original value if not ISO-formatted.
    """
    match = _ISO_DATE_RE.match(iso_date.strip())
    if not match:
        return iso_date
    year = int(match.group(1))
    month = int(match.group(2))
    day = int(match.group(3))
    if not (1 <= month <= 12):
        return iso_date
    day_str = "1er" if day == 1 else str(day)
    return f"{day_str} {_FRENCH_MONTHS[month]} {year}"


def fr_count(count: int, singular: str, plural: str) -> str:
    """Format an integer with strict French singular (n <= 1) / plural (n >= 2) agreement."""
    noun = singular if count <= 1 else plural
    return f"{_fmt_int(count)} {noun}"


def _fr_label(count: int, singular: str, plural: str) -> str:
    """Return singular label for 0 or 1 and plural label for >= 2 (for KPI cells)."""
    return singular if count <= 1 else plural


def _esc_text(value: str) -> str:
    """Escape HTML text content without turning French apostrophes into &#x27;."""
    return html.escape(value, quote=False)


def _esc_inline_code(value: str) -> str:
    """Escape HTML first, then wrap single-line `backtick` tokens in <code> tags."""
    # Escape before regex substitution so angle brackets inside backticks remain safe text.
    return _INLINE_CODE_RE.sub(r"<code>\1</code>", _esc_text(value))


def _esc_attr(value: str) -> str:
    """Escape a double-quoted HTML attribute value without creating &#x27;."""
    return html.escape(value, quote=False).replace('"', "&quot;")


def _require_no_ampersand(value: str, *, field_name: str) -> str:
    """Raise SeoBuildError if a raw input string contains an ampersand."""
    if "&" in value:
        raise SeoBuildError(
            f"Forbidden '&' character detected in {field_name!r}: use plain French 'et' "
            "or single-parameter URLs."
        )
    return value


def _rubrique_label(code: str, *, allow_fallback: bool = False) -> str:
    """Return an authoritative French label for an ICPE rubrique code."""
    if code in RUBRIQUE_SPECS:
        return RUBRIQUE_SPECS[code].short_label_fr
    if code in EXTRA_RUBRIQUE_LABELS:
        return EXTRA_RUBRIQUE_LABELS[code]
    if allow_fallback:
        return f"Activité ICPE (code {code})"
    raise SeoBuildError(
        f"Missing authoritative French ICPE nomenclature label for rubrique {code!r}."
    )


def _department_spec(code: str) -> DepartmentSpec:
    """Resolve an official French department specification from its department code."""
    norm = code.strip().upper()
    if norm in DEPARTMENT_SPECS:
        return DEPARTMENT_SPECS[norm]
    slug_safe = re.sub(r"[^a-z0-9]+", "-", norm.lower()).strip("-") or "fr"
    return DepartmentSpec(
        code=norm,
        name_fr=f"Département {norm}",
        slug=f"{slug_safe}-departement",
        region_fr="France métropolitaine",
        dreal_authority="DREAL régionale",
        in_fr=f"dans le département {norm}",
        of_fr=f"du département {norm}",
    )


def sanitize_csv_cell(value: object) -> str:
    """Neutralize spreadsheet formula injection prefixes in exported CSV cells.

    Args:
        value: Arbitrary scalar value to serialize into a CSV column.

    Returns:
        String value prefixed with a single quote if its first non-whitespace
        character could trigger spreadsheet formula execution.
    """
    if value is None:
        return ""
    text = str(value)
    stripped = text.lstrip(" ")
    if text.startswith(_CSV_FORMULA_PREFIXES) or stripped.startswith(_CSV_FORMULA_PREFIXES):
        return f"'{text}"
    return text


def _record_rubrique_codes(record: dict[str, Any]) -> set[str]:
    """Extract the unique set of ICPE rubrique codes attached to a site record."""
    classification = record.get("classification") or {}
    codes: set[str] = {
        str(code).strip() for code in (classification.get("rubriques") or []) if code
    }
    for detail in record.get("rubriques_detailed") or []:
        code = str(detail.get("code") or "").strip()
        if code:
            codes.add(code)
    return codes


def _build_category_stats(
    cat_counts: Counter[str],
    total_ncs: int,
    cat_site_counts: Counter[str] | None = None,
    total_sites: int = 0,
) -> tuple[CategoryStat, ...]:
    """Convert a category counter into deterministically sorted CategoryStat items."""
    site_counts = cat_site_counts or Counter()
    stats = [
        CategoryStat(
            code=spec.code,
            label_fr=spec.label_fr,
            chart_label_fr=spec.chart_label_fr,
            motif_key=spec.motif_key,
            csv_motif_group=spec.csv_motif_group,
            bar_class=spec.bar_class,
            count=cat_counts.get(spec.code, 0),
            share_pct=_pct(cat_counts.get(spec.code, 0), total_ncs),
            sites_affected_count=site_counts.get(spec.code, 0),
            sites_affected_pct=_pct(site_counts.get(spec.code, 0), total_sites),
        )
        for spec in CATEGORY_SPECS
        if cat_counts.get(spec.code, 0) > 0
    ]
    stats.sort(key=lambda item: (-item.count, item.code))
    return tuple(stats)


def _dominant_motif_from_categories(categories: Sequence[CategoryStat]) -> str:
    """Determine which of the four risk motifs accounts for the most NCs in a slice."""
    motif_totals: Counter[str] = Counter()
    for stat in categories:
        motif_totals[stat.motif_key] += stat.count
    if not motif_totals:
        return "FIRE"
    return sorted(motif_totals.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]


def _slice_short_deadlines_and_inspections(
    records: Sequence[dict[str, Any]],
) -> tuple[int, int, float]:
    """Compute (short_deadline_ncs_<=3m, scanned_sites, avg_inspections_per_site) for a slice."""
    short_deadlines = 0
    scanned_sites = 0
    total_inspections = 0
    for rec in records:
        if rec.get("source_pdf_is_scanned") is True:
            scanned_sites += 1
        stats = rec.get("site_stats") or {}
        total_inspections += int(stats.get("inspections_total") or 0)
        for nc in rec.get("non_conformities") or []:
            months = nc.get("compliance_deadline_months")
            if months is not None and float(months) <= 3.0:
                short_deadlines += 1
    avg_insp = round(total_inspections / len(records), 1) if records else 0.0
    return short_deadlines, scanned_sites, avg_insp


def _compute_deadline_buckets(records: list[dict[str, Any]]) -> tuple[DeadlineBucket, ...]:
    """Group non-conformity compliance deadlines into clean French duration intervals."""
    counts: Counter[str] = Counter()
    total_ncs = 0
    for rec in records:
        for nc in rec.get("non_conformities") or []:
            total_ncs += 1
            months = nc.get("compliance_deadline_months")
            if months is None:
                counts["UNSPECIFIED"] += 1
            elif float(months) <= 1.0:
                counts["LE_1M"] += 1
            elif float(months) <= 3.0:
                counts["2_3M"] += 1
            elif float(months) <= 6.0:
                counts["4_6M"] += 1
            elif float(months) <= 12.0:
                counts["7_12M"] += 1
            else:
                counts["GT_12M"] += 1

    ordered_specs = (
        ("LE_1M", "Immédiat à 1 mois"),
        ("2_3M", "2 à 3 mois"),
        ("4_6M", "4 à 6 mois"),
        ("7_12M", "7 à 12 mois"),
        ("GT_12M", "Plus de 12 mois"),
        ("UNSPECIFIED", "Date calendaire fixe ou non précisé"),
    )
    return tuple(
        DeadlineBucket(
            code=code,
            label_fr=label,
            count=counts.get(code, 0),
            share_pct=_pct(counts.get(code, 0), total_ncs),
        )
        for code, label in ordered_specs
    )


def compute_observatory_metrics(
    bundle: dict[str, Any],
    *,
    min_dept_sites: int = MIN_DEPARTMENT_SITES,
) -> ObservatoryMetrics:
    """Compute strictly anonymized global, motif, rubrique, and department metrics.

    Never copies establishment names, SIRETs, SIRENs, street addresses, or
    verbatim excerpts into the returned DTO.

    Args:
        bundle: Parsed JSON dictionary loaded from sample_250.json.
        min_dept_sites: Minimum distinct monitored sites required to emit a
            dedicated department hub page.

    Returns:
        Frozen ObservatoryMetrics snapshot ready for page and benchmark rendering.

    Raises:
        SeoBuildError: If the bundle contains no records.
    """
    records: list[dict[str, Any]] = list(bundle.get("records") or [])
    if not records:
        raise SeoBuildError("Dataset bundle contains zero records.")

    probe = dict(bundle.get("probe_summary") or {})
    census_meta = dict(bundle.get("census_metadata") or {})
    is_exhaustive = bool(
        bundle.get("is_exhaustive_census") or census_meta.get("is_exhaustive_census")
    )
    indexable_dept_min = (
        NATIONAL_INDEXABLE_DEPARTMENT_SITES if is_exhaustive else MIN_INDEXABLE_DEPARTMENT_SITES
    )
    generated_at = str(bundle.get("generated_at") or DEFAULT_PUBLISHED_DATE)
    snapshot_date = (
        generated_at[:10] if _ISO_DATE_RE.match(generated_at[:10]) else DEFAULT_PUBLISHED_DATE
    )
    source_attribution = str(
        bundle.get("source_attribution")
        or "Données publiques MTE / DREAL — API Géorisques (Licence Ouverte Etalab v2.0)"
    )

    total_sites = len(records)
    act_dates = sorted(
        str(r["act_date"])[:10]
        for r in records
        if r.get("act_date")
        and _ISO_DATE_RE.match(str(r["act_date"])[:10])
        and str(r["act_date"])[:10] <= snapshot_date
    )
    act_date_min = act_dates[0] if act_dates else snapshot_date
    act_date_max = act_dates[-1] if act_dates else snapshot_date

    departments_all: Counter[str] = Counter()
    global_cats: Counter[str] = Counter()
    global_cat_sites: Counter[str] = Counter()
    siret_counts: Counter[str] = Counter()
    statuses: Counter[str] = Counter()
    regimes: Counter[str] = Counter()
    seveso_haut = 0
    seveso_bas = 0
    ied_count = 0
    national_priority_count = 0
    scanned_primary_count = 0
    primary_pages_values: list[int] = []
    scanned_primary_pages_values: list[int] = []
    suspension_risk_count = 0
    fine_count = 0
    explicit_calendar_deadline_ncs = 0
    short_calendar_deadline_ncs = 0
    truly_unspecified_deadline_ncs = 0
    dept_records: dict[str, list[dict[str, Any]]] = defaultdict(list)
    rub_records: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for rec in records:
        raw_siret = str(rec.get("siret") or "").strip()
        if _SIRET_RE.match(raw_siret):
            siret_counts[raw_siret] += 1

        loc = rec.get("location") or {}
        dept = str(loc.get("department") or "").strip().upper()
        if dept:
            departments_all[dept] += 1
            dept_records[dept].append(rec)

        cls = rec.get("classification") or {}
        regimes[str(cls.get("regime") or "UNKNOWN")] += 1
        seveso = str(cls.get("seveso_status") or "NON_SEVESO")
        if seveso == "SEUIL_HAUT":
            seveso_haut += 1
        elif seveso == "SEUIL_BAS":
            seveso_bas += 1
        if cls.get("is_ied"):
            ied_count += 1

        profile = rec.get("site_profile") or {}
        if profile.get("is_national_priority"):
            national_priority_count += 1

        if rec.get("source_pdf_is_scanned") is True:
            scanned_primary_count += 1
        if isinstance(rec.get("source_pdf_pages"), int):
            pages_val = int(rec["source_pdf_pages"])
            primary_pages_values.append(pages_val)
            if rec.get("source_pdf_is_scanned") is True:
                scanned_primary_pages_values.append(pages_val)

        fin = rec.get("financial_exposure") or {}
        if fin.get("suspension_risk"):
            suspension_risk_count += 1
        if fin.get("has_fine_or_astreinte"):
            fine_count += 1

        enf_code = str((rec.get("enforcement_status") or {}).get("code") or "OPEN")
        statuses[enf_code] += 1

        rec_cats: set[str] = set()
        for nc in rec.get("non_conformities") or []:
            cat = str(nc.get("category") or "OTHER")
            global_cats[cat] += 1
            rec_cats.add(cat)
            if nc.get("compliance_deadline_months") is None:
                raw_deadline = nc.get("compliance_deadline_date")
                if raw_deadline:
                    explicit_calendar_deadline_ncs += 1
                    raw_act_date = rec.get("act_date")
                    if raw_act_date and _ISO_DATE_RE.match(str(raw_deadline)[:10]):
                        try:
                            delta_days = (
                                date.fromisoformat(str(raw_deadline)[:10])
                                - date.fromisoformat(str(raw_act_date)[:10])
                            ).days
                            if delta_days <= 92:
                                short_calendar_deadline_ncs += 1
                        except ValueError:
                            pass
                else:
                    truly_unspecified_deadline_ncs += 1
        for cat in rec_cats:
            global_cat_sites[cat] += 1

        for code in _record_rubrique_codes(rec):
            rub_records[code].append(rec)

    if siret_counts:
        valid_siret_sites = sum(siret_counts.values())
        unique_sirets = len(siret_counts)
        missing_siret_sites = total_sites - valid_siret_sites
        shared_siret_pairs = sum(1 for count in siret_counts.values() if count > 1)
    elif is_exhaustive and probe:
        valid_siret_sites = int(probe.get("valid_siret_sites") or 0)
        unique_sirets = int(probe.get("unique_sirets") or 0)
        raw_missing = probe.get("missing_siret_sites")
        missing_siret_sites = (
            int(raw_missing)
            if isinstance(raw_missing, int | float | str)
            else max(0, total_sites - valid_siret_sites)
        )
        shared_siret_pairs = int(probe.get("shared_siret_pairs") or 0)
    else:
        valid_siret_sites = 0
        unique_sirets = 0
        missing_siret_sites = total_sites
        shared_siret_pairs = 0

    total_ncs = sum(global_cats.values())
    categories_all = _build_category_stats(global_cats, total_ncs, global_cat_sites, total_sites)
    deadline_buckets = _compute_deadline_buckets(records)
    short_all, _scanned_check, avg_insp_all = _slice_short_deadlines_and_inspections(records)
    primary_mean_pages = (
        round(sum(primary_pages_values) / len(primary_pages_values), 2)
        if primary_pages_values
        else 0.0
    )
    scanned_primary_mean_pages = (
        round(sum(scanned_primary_pages_values) / len(scanned_primary_pages_values), 2)
        if scanned_primary_pages_values
        else 0.0
    )

    # Build metrics for the 4 canonical risk motifs.
    motifs: list[MotifMetrics] = []
    for mspec in MOTIF_SPECS:
        cat_set = set(mspec.categories)
        matching_sites = [
            r
            for r in records
            if any(
                str(nc.get("category") or "") in cat_set for nc in (r.get("non_conformities") or [])
            )
        ]
        m_cats: Counter[str] = Counter()
        m_rubs: Counter[str] = Counter()
        m_depts: Counter[str] = Counter()
        for r in matching_sites:
            for nc in r.get("non_conformities") or []:
                cat = str(nc.get("category") or "")
                if cat in cat_set:
                    m_cats[cat] += 1
            for code in _record_rubrique_codes(r):
                m_rubs[code] += 1
            dept = str((r.get("location") or {}).get("department") or "").strip().upper()
            if dept:
                m_depts[dept] += 1

        m_nc_total = sum(m_cats.values())
        exclusive_count = sum(
            1
            for r in matching_sites
            if all(
                str(nc.get("category") or "") in cat_set for nc in (r.get("non_conformities") or [])
            )
        )
        motifs.append(
            MotifMetrics(
                key=mspec.key,
                slug=mspec.slug,
                label_fr=mspec.label_fr,
                short_label_fr=mspec.short_label_fr,
                filter_param=mspec.filter_param,
                categories=mspec.categories,
                sites_count=len(matching_sites),
                sites_share_pct=_pct(len(matching_sites), total_sites),
                non_conformities_count=m_nc_total,
                overdue_sites_count=sum(
                    1
                    for r in matching_sites
                    if (r.get("enforcement_status") or {}).get("code") == "OVERDUE"
                ),
                open_sites_count=sum(
                    1
                    for r in matching_sites
                    if (r.get("enforcement_status") or {}).get("code") == "OPEN"
                ),
                lifted_sites_count=sum(
                    1
                    for r in matching_sites
                    if (r.get("enforcement_status") or {}).get("code") == "LIFTED"
                ),
                suspension_risk_sites_count=sum(
                    1
                    for r in matching_sites
                    if (r.get("financial_exposure") or {}).get("suspension_risk")
                ),
                seveso_sites_count=sum(
                    1
                    for r in matching_sites
                    if (r.get("classification") or {}).get("seveso_status")
                    in {"SEUIL_HAUT", "SEUIL_BAS"}
                ),
                ied_sites_count=sum(
                    1 for r in matching_sites if (r.get("classification") or {}).get("is_ied")
                ),
                category_breakdown=_build_category_stats(m_cats, m_nc_total),
                top_rubriques=tuple(sorted(m_rubs.items(), key=lambda kv: (-kv[1], kv[0]))),
                top_departments=tuple(sorted(m_depts.items(), key=lambda kv: (-kv[1], kv[0]))),
                exclusive_sites_count=exclusive_count,
                multi_motif_sites_count=len(matching_sites) - exclusive_count,
            )
        )

    # Build metrics for all Observatory rubriques (10 canonical Baromètre + 6 Wave 1.5 additions).
    observatory_rubriques: list[RubriqueMetrics] = []
    for code in OBSERVATORY_RUBRIQUE_CODES:
        rspec = RUBRIQUE_SPECS[code]
        sub = rub_records.get(code, [])
        r_cats: Counter[str] = Counter()
        r_depts: Counter[str] = Counter()
        for r in sub:
            for nc in r.get("non_conformities") or []:
                r_cats[str(nc.get("category") or "OTHER")] += 1
            dept = str((r.get("location") or {}).get("department") or "").strip().upper()
            if dept:
                r_depts[dept] += 1
        r_nc_total = sum(r_cats.values())
        r_short, r_scanned, r_avg_insp = _slice_short_deadlines_and_inspections(sub)
        r_overdue = sum(
            1 for r in sub if (r.get("enforcement_status") or {}).get("code") == "OVERDUE"
        )
        r_susp = sum(1 for r in sub if (r.get("financial_exposure") or {}).get("suspension_risk"))
        r_cat_breakdown = _build_category_stats(r_cats, r_nc_total)
        observatory_rubriques.append(
            RubriqueMetrics(
                code=code,
                label_fr=rspec.label_fr,
                short_label_fr=rspec.short_label_fr,
                ministerial_order=rspec.ministerial_order,
                filter_param=rspec.filter_param,
                sites_count=len(sub),
                sites_share_pct=_pct(len(sub), total_sites),
                non_conformities_count=r_nc_total,
                ncs_per_site=round(r_nc_total / len(sub), 2) if sub else 0.0,
                scanned_sites_count=r_scanned,
                scanned_sites_pct=_pct(r_scanned, len(sub)),
                short_deadline_ncs_count=r_short,
                short_deadline_ncs_pct=_pct(r_short, r_nc_total),
                avg_inspections_per_site=r_avg_insp,
                overdue_sites_count=r_overdue,
                overdue_pct=_pct(r_overdue, len(sub)),
                open_sites_count=sum(
                    1 for r in sub if (r.get("enforcement_status") or {}).get("code") == "OPEN"
                ),
                lifted_sites_count=sum(
                    1 for r in sub if (r.get("enforcement_status") or {}).get("code") == "LIFTED"
                ),
                suspension_risk_sites_count=r_susp,
                suspension_risk_pct=_pct(r_susp, len(sub)),
                seveso_sites_count=sum(
                    1
                    for r in sub
                    if (r.get("classification") or {}).get("seveso_status")
                    in {"SEUIL_HAUT", "SEUIL_BAS"}
                ),
                ied_sites_count=sum(
                    1 for r in sub if (r.get("classification") or {}).get("is_ied")
                ),
                autorisation_count=sum(
                    1
                    for r in sub
                    if (r.get("classification") or {}).get("regime") == "AUTORISATION"
                ),
                enregistrement_count=sum(
                    1
                    for r in sub
                    if (r.get("classification") or {}).get("regime") == "ENREGISTREMENT"
                ),
                dominant_motif_key=_dominant_motif_from_categories(r_cat_breakdown),
                category_breakdown=r_cat_breakdown,
                top_departments=tuple(sorted(r_depts.items(), key=lambda kv: (-kv[1], kv[0]))[:8]),
            )
        )
    # Keep top_rubriques strictly frozen to TOP_RUBRIQUE_CODES (10) on sample_250 for
    # data.gouv.fr CSV parity; on an exhaustive national census, rank dynamically by volume.
    if is_exhaustive:
        observatory_rubriques.sort(key=lambda item: (-item.sites_count, item.code))
        top_rubriques = observatory_rubriques[:10]
    else:
        top_rubriques = [r for r in observatory_rubriques if r.code in TOP_RUBRIQUE_CODES]

    # Build metrics for departments meeting the minimum distinct-site threshold (>= 6).
    qualifying_depts = [
        (dept, count) for dept, count in departments_all.items() if count >= min_dept_sites
    ]
    qualifying_depts.sort(key=lambda item: (-item[1], _DEPT_TIE_ORDER.get(item[0], 999), item[0]))
    top_departments: list[DepartmentMetrics] = []
    for dept, _count in qualifying_depts:
        dspec = _department_spec(dept)
        sub = dept_records[dept]
        d_cats: Counter[str] = Counter()
        d_rubs: Counter[str] = Counter()
        for r in sub:
            for nc in r.get("non_conformities") or []:
                d_cats[str(nc.get("category") or "OTHER")] += 1
            for code in _record_rubrique_codes(r):
                d_rubs[code] += 1
        d_nc_total = sum(d_cats.values())
        d_short, d_scanned, d_avg_insp = _slice_short_deadlines_and_inspections(sub)
        d_overdue = sum(
            1 for r in sub if (r.get("enforcement_status") or {}).get("code") == "OVERDUE"
        )
        d_susp = sum(1 for r in sub if (r.get("financial_exposure") or {}).get("suspension_risk"))
        d_cat_breakdown = _build_category_stats(d_cats, d_nc_total)
        d_ncs_counts = [len(r.get("non_conformities") or []) for r in sub]
        d_insp_counts = [
            int((r.get("site_stats") or {}).get("inspections_total") or 0) for r in sub
        ]
        d_med_ncs = float(statistics.median(d_ncs_counts)) if d_ncs_counts else 0.0
        d_med_insp = float(statistics.median(d_insp_counts)) if d_insp_counts else 0.0
        top_departments.append(
            DepartmentMetrics(
                code=dspec.code,
                name_fr=dspec.name_fr,
                slug=dspec.slug,
                region_fr=dspec.region_fr,
                dreal_authority=dspec.dreal_authority,
                in_fr=dspec.in_fr,
                of_fr=dspec.of_fr,
                sites_count=len(sub),
                sites_share_pct=_pct(len(sub), total_sites),
                non_conformities_count=d_nc_total,
                ncs_per_site=round(d_nc_total / len(sub), 2) if sub else 0.0,
                scanned_sites_count=d_scanned,
                scanned_sites_pct=_pct(d_scanned, len(sub)),
                short_deadline_ncs_count=d_short,
                short_deadline_ncs_pct=_pct(d_short, d_nc_total),
                avg_inspections_per_site=d_avg_insp,
                overdue_sites_count=d_overdue,
                overdue_pct=_pct(d_overdue, len(sub)),
                open_sites_count=sum(
                    1 for r in sub if (r.get("enforcement_status") or {}).get("code") == "OPEN"
                ),
                lifted_sites_count=sum(
                    1 for r in sub if (r.get("enforcement_status") or {}).get("code") == "LIFTED"
                ),
                suspension_risk_sites_count=d_susp,
                suspension_risk_pct=_pct(d_susp, len(sub)),
                seveso_sites_count=sum(
                    1
                    for r in sub
                    if (r.get("classification") or {}).get("seveso_status")
                    in {"SEUIL_HAUT", "SEUIL_BAS"}
                ),
                ied_sites_count=sum(
                    1 for r in sub if (r.get("classification") or {}).get("is_ied")
                ),
                national_priority_count=sum(
                    1 for r in sub if (r.get("site_profile") or {}).get("is_national_priority")
                ),
                autorisation_count=sum(
                    1
                    for r in sub
                    if (r.get("classification") or {}).get("regime") == "AUTORISATION"
                ),
                enregistrement_count=sum(
                    1
                    for r in sub
                    if (r.get("classification") or {}).get("regime") == "ENREGISTREMENT"
                ),
                dominant_motif_key=_dominant_motif_from_categories(d_cat_breakdown),
                category_breakdown=d_cat_breakdown,
                top_rubriques=tuple(sorted(d_rubs.items(), key=lambda kv: (-kv[1], kv[0]))[:8]),
                median_ncs_per_site=d_med_ncs,
                median_inspections_per_site=d_med_insp,
            )
        )

    # Build residual privacy-safe summary for departments below min_dept_sites.
    qualifying_dept_codes = {dept for dept, _count in qualifying_depts}
    other_dept_codes = [dept for dept in departments_all if dept not in qualifying_dept_codes]
    other_dept_recs = [
        rec
        for rec in records
        if str((rec.get("location") or {}).get("department") or "").strip().upper()
        not in qualifying_dept_codes
    ]
    other_departments_summary = OtherDepartmentsSummary(
        departments_count=len(other_dept_codes),
        sites_count=len(other_dept_recs),
        sites_share_pct=_pct(len(other_dept_recs), total_sites),
        non_conformities_count=sum(len(r.get("non_conformities") or []) for r in other_dept_recs),
        overdue_sites_count=sum(
            1
            for r in other_dept_recs
            if (r.get("enforcement_status") or {}).get("code") == "OVERDUE"
        ),
        open_sites_count=sum(
            1 for r in other_dept_recs if (r.get("enforcement_status") or {}).get("code") == "OPEN"
        ),
        lifted_sites_count=sum(
            1
            for r in other_dept_recs
            if (r.get("enforcement_status") or {}).get("code") == "LIFTED"
        ),
        suspension_risk_sites_count=sum(
            1 for r in other_dept_recs if (r.get("financial_exposure") or {}).get("suspension_risk")
        ),
        seveso_sites_count=sum(
            1
            for r in other_dept_recs
            if (r.get("classification") or {}).get("seveso_status") in {"SEUIL_HAUT", "SEUIL_BAS"}
        ),
        ied_sites_count=sum(
            1 for r in other_dept_recs if (r.get("classification") or {}).get("is_ied")
        ),
        national_priority_count=sum(
            1 for r in other_dept_recs if (r.get("site_profile") or {}).get("is_national_priority")
        ),
    )

    act_type_counts = probe.get("act_type_counts") or {}
    pool_acts_total = (
        sum(int(v) for v in act_type_counts.values()) if isinstance(act_type_counts, dict) else 0
    )
    timeline_inspections_total = int(
        probe.get("timeline_inspections_total")
        or sum(int((r.get("site_stats") or {}).get("inspections_total") or 0) for r in records)
    )
    timeline_acts_total = int(
        probe.get("timeline_acts_total")
        or sum(int((r.get("site_stats") or {}).get("acts_total") or 0) for r in records)
    )
    timeline_events_total = int(
        probe.get("timeline_events_total") or (timeline_inspections_total + timeline_acts_total)
    )
    national_ae_sites_total = int(
        probe.get("national_ae_sites_total")
        or census_meta.get("national_ae_sites_total")
        or probe.get("pool_sites_scanned")
        or total_sites
    )
    overdue_count = statuses.get("OVERDUE", 0)
    open_count = statuses.get("OPEN", 0)
    lifted_count = statuses.get("LIFTED", 0)
    sanctioned_count = statuses.get("SANCTIONED", 0)

    return ObservatoryMetrics(
        snapshot_date=snapshot_date,
        source_attribution=source_attribution,
        act_date_min=act_date_min,
        act_date_max=act_date_max,
        pool_sites_scanned=int(probe.get("pool_sites_scanned") or national_ae_sites_total),
        pool_sites_with_valid_siret=int(probe.get("sites_with_valid_siret") or valid_siret_sites),
        pool_siret_fill_rate_pct=float(
            probe.get("siret_fill_rate_pct") or _pct(valid_siret_sites, total_sites, 2)
        ),
        pool_acts_total=pool_acts_total,
        total_sites=total_sites,
        valid_siret_sites=valid_siret_sites,
        unique_sirets=unique_sirets,
        missing_siret_sites=missing_siret_sites,
        shared_siret_pairs=shared_siret_pairs,
        departments_covered=len(departments_all),
        autorisation_count=regimes.get("AUTORISATION", 0),
        enregistrement_count=regimes.get("ENREGISTREMENT", 0),
        seveso_seuil_haut_count=seveso_haut,
        seveso_seuil_bas_count=seveso_bas,
        seveso_total_count=seveso_haut + seveso_bas,
        ied_count=ied_count,
        national_priority_count=national_priority_count,
        primary_pdf_scanned_count=scanned_primary_count,
        primary_pdf_scanned_pct=_pct(scanned_primary_count, total_sites),
        primary_pdf_mean_pages=primary_mean_pages,
        probe_pdf_count=int(probe.get("pdf_count") or total_sites),
        probe_pdf_scanned_count=int(probe.get("pdf_scanned_count") or scanned_primary_count),
        probe_pdf_scanned_pct=float(
            probe.get("pdf_scanned_pct") or _pct(scanned_primary_count, total_sites)
        ),
        pdf_mean_pages=float(probe.get("pdf_mean_pages") or primary_mean_pages),
        pdf_mean_mb=float(probe.get("pdf_mean_mb") or 0.0),
        timeline_events_total=timeline_events_total,
        timeline_inspections_total=timeline_inspections_total,
        timeline_acts_total=timeline_acts_total,
        avg_inspections_per_site=avg_insp_all,
        l2_ocr_documents_extracted=int(probe.get("l2_ocr_documents_extracted") or 0),
        l2_ocr_sites_covered=int(probe.get("l2_ocr_sites_covered") or 0),
        total_non_conformities=total_ncs,
        ncs_per_site=round(total_ncs / total_sites, 2),
        short_deadline_ncs_count=short_all,
        short_deadline_ncs_pct=_pct(short_all, total_ncs),
        explicit_calendar_deadline_ncs_count=explicit_calendar_deadline_ncs,
        truly_unspecified_deadline_ncs_count=truly_unspecified_deadline_ncs,
        suspension_risk_count=suspension_risk_count,
        suspension_risk_pct=_pct(suspension_risk_count, total_sites),
        fine_or_astreinte_count=fine_count,
        overdue_count=overdue_count,
        overdue_pct=_pct(overdue_count, total_sites),
        open_count=open_count,
        open_pct=_pct(open_count, total_sites),
        lifted_count=lifted_count,
        lifted_pct=_pct(lifted_count, total_sites),
        sanctioned_count=sanctioned_count,
        categories=categories_all,
        deadline_buckets=deadline_buckets,
        motifs=tuple(motifs),
        top_rubriques=tuple(top_rubriques),
        observatory_rubriques=tuple(observatory_rubriques),
        top_departments=tuple(top_departments),
        other_departments_summary=other_departments_summary,
        primary_pdf_scanned_mean_pages=scanned_primary_mean_pages,
        short_calendar_deadline_ncs_count=short_calendar_deadline_ncs,
        is_exhaustive_census=is_exhaustive,
        national_ae_sites_total=national_ae_sites_total,
        indexable_dept_min_sites=indexable_dept_min,
    )


def validate_rendered_html(html_text: str, *, context: str = "") -> None:
    """Enforce strict CSP, zero-ampersand, zero-inline-style, and zero-PII invariants.

    Args:
        html_text: Rendered HTML document or fragment to audit.
        context: Optional page slug or identifier for actionable error messages.

    Raises:
        SeoBuildError: If any security, ampersand, inline-style, or PII invariant fails.
    """
    prefix = f"[{context}] " if context else ""
    if "&amp;" in html_text.lower():
        raise SeoBuildError(f"{prefix}Forbidden '&amp;' entity found in rendered HTML.")
    if _UNSAFE_AMP_RE.search(html_text):
        raise SeoBuildError(f"{prefix}Forbidden '&' character or entity found in rendered HTML.")
    if _INLINE_STYLE_RE.search(html_text):
        raise SeoBuildError(f"{prefix}Forbidden inline 'style=' attribute found in rendered HTML.")
    if _INLINE_HANDLER_RE.search(html_text):
        raise SeoBuildError(f"{prefix}Forbidden inline event handler ('on*=') found in HTML.")
    if "unsafe-inline" in html_text or "unsafe-eval" in html_text:
        raise SeoBuildError(f"{prefix}Forbidden CSP directive ('unsafe-inline'/'unsafe-eval').")
    if "varacca" in html_text.lower():
        raise SeoBuildError(f"{prefix}Forbidden personal name detected in rendered HTML.")
    emails = _EMAIL_RE.findall(html_text)
    if emails:
        raise SeoBuildError(f"{prefix}Forbidden email address detected in HTML: {emails[0]}")


def render_svg_bar_chart(
    title: str,
    aria_label: str,
    rows: Sequence[tuple[str, int, str, str]],
) -> str:
    """Render a CSP-safe horizontal SVG bar chart using CSS classes only.

    Args:
        title: Visible chart caption placed inside <figcaption>.
        aria_label: Accessible description placed on the <svg role="img"> element.
        rows: Sequence of (label_fr, numeric_value, formatted_value_text, bar_css_class).

    Returns:
        HTML <figure class="bar-chart-card"> fragment containing zero inline styles.
    """
    _require_no_ampersand(title, field_name="svg_title")
    _require_no_ampersand(aria_label, field_name="svg_aria_label")

    track_x = 220
    track_w = 340
    val_x = 572
    row_pitch = 32
    top_pad = 10
    svg_width = 680
    svg_height = max(52, top_pad + len(rows) * row_pitch + 8)
    max_val = max((value for _, value, _, _ in rows), default=1)
    if max_val <= 0:
        max_val = 1

    bar_nodes: list[str] = []
    for idx, (label, value, value_text, fill_class) in enumerate(rows):
        _require_no_ampersand(label, field_name="svg_row_label")
        _require_no_ampersand(value_text, field_name="svg_row_value")
        y = top_pad + idx * row_pitch
        fill_w = max(4, round((track_w * value) / max_val)) if value > 0 else 0
        bar_nodes.append(
            f'      <text x="0" y="{y + 13}" class="bar-svg-label">{_esc_text(label)}</text>\n'
            f'      <rect x="{track_x}" y="{y + 2}" width="{track_w}" height="14" rx="2" '
            f'class="bar-svg-track" />\n'
            f'      <rect x="{track_x}" y="{y + 2}" width="{fill_w}" height="14" rx="2" '
            f'class="{_esc_attr(fill_class)}" />\n'
            f'      <text x="{val_x}" y="{y + 13}" class="bar-svg-val">'
            f"{_esc_text(value_text)}</text>"
        )

    inner = "\n".join(bar_nodes)
    return (
        '  <figure class="bar-chart-card">\n'
        f'    <figcaption class="bar-chart-title">{_esc_text(title)}</figcaption>\n'
        f'    <svg class="bar-chart-svg" viewBox="0 0 {svg_width} {svg_height}" '
        f'width="{svg_width}" height="{svg_height}" role="img" '
        f'aria-label="{_esc_attr(aria_label)}">\n'
        f"      <title>{_esc_text(aria_label)}</title>\n"
        f"{inner}\n"
        "    </svg>\n"
        "  </figure>"
    )


def render_barometre_svg_charts(metrics: ObservatoryMetrics) -> tuple[str, str]:
    """Generate the two flagship inline SVG horizontal bar charts for the Baromètre."""
    cat_rows = [
        (
            cat.chart_label_fr,
            cat.count,
            f"{_fmt_int(cat.count)} ({_fmt_pct(cat.share_pct)})",
            cat.bar_class,
        )
        for cat in metrics.categories
    ]
    cat_svg = render_svg_bar_chart(
        title=(
            f"Répartition des {_fmt_int(metrics.total_non_conformities)} non-conformités "
            f"extraites ({_fmt_int(metrics.total_sites)} établissements)"
        ),
        aria_label=(
            f"Graphique à barres horizontales des {_fmt_int(metrics.total_non_conformities)} "
            "non-conformités ICPE classées par catégorie réglementaire"
        ),
        rows=cat_rows,
    )

    status_rows = [
        (
            "Échéance dépassée (sans levée)",
            metrics.overdue_count,
            f"{_fmt_int(metrics.overdue_count)} ({_fmt_pct(metrics.overdue_pct)})",
            "bar-svg-fill-fire",
        ),
        (
            "En cours (sans levée publiée)",
            metrics.open_count,
            f"{_fmt_int(metrics.open_count)} ({_fmt_pct(metrics.open_pct)})",
            "bar-svg-fill-warn",
        ),
        (
            "Levée publiée sur Géorisques",
            metrics.lifted_count,
            f"{_fmt_int(metrics.lifted_count)} ({_fmt_pct(metrics.lifted_pct)})",
            "bar-svg-fill-ok",
        ),
    ]
    if metrics.sanctioned_count > 0:
        sanctioned_pct = _pct(metrics.sanctioned_count, metrics.total_sites)
        status_rows.append(
            (
                "Sanction publiée sur Géorisques",
                metrics.sanctioned_count,
                f"{_fmt_int(metrics.sanctioned_count)} ({_fmt_pct(sanctioned_pct)})",
                "bar-svg-fill-fire",
            )
        )
    status_rows.append(
        (
            "Mention risque suspension L.171-8",
            metrics.suspension_risk_count,
            f"{_fmt_int(metrics.suspension_risk_count)} ({_fmt_pct(metrics.suspension_risk_pct)})",
            "bar-svg-fill",
        )
    )
    status_svg = render_svg_bar_chart(
        title=(
            f"Statut des échéances publiées et risque L.171-8 "
            f"({_fmt_int(metrics.total_sites)} établissements)"
        ),
        aria_label=(
            "Graphique à barres horizontales des statuts d'échéance publiés "
            "(échéance dépassée, en cours, levée publiée) et du risque de suspension L.171-8"
        ),
        rows=status_rows,
    )
    return cat_svg, status_svg


def _render_category_slice_svg(
    title: str,
    categories: Sequence[CategoryStat],
    max_items: int = 6,
) -> str:
    """Render a compact CSP-safe category breakdown bar chart for a hub slice."""
    rows = [
        (
            cat.chart_label_fr,
            cat.count,
            f"{_fmt_int(cat.count)} ({_fmt_pct(cat.share_pct)})",
            cat.bar_class,
        )
        for cat in categories[:max_items]
    ]
    caption = (
        f"{title} ({max_items} sur {len(categories)} catégories affichées)"
        if len(categories) > max_items
        else title
    )
    return render_svg_bar_chart(
        title=caption,
        aria_label=caption,
        rows=rows,
    )


def _organization_node() -> dict[str, Any]:
    """Return the shared Schema.org Organization node for VIGILSITE."""
    return {
        "@type": "Organization",
        "@id": f"{SITE_BASE_URL}/#organization",
        "name": "VIGILSITE",
        "alternateName": ["VigilSite", "vigilsite.com"],
        "url": f"{SITE_BASE_URL}/",
        "logo": f"{SITE_BASE_URL}/favicon.svg",
        "sameAs": [
            "https://www.linkedin.com/company/vigilsite",
            DATAGOUV_ORG_URL,
        ],
    }


def _breadcrumb_ld_node(
    breadcrumbs: Sequence[BreadcrumbItem],
    canonical_url: str,
) -> dict[str, Any]:
    """Build a valid Schema.org BreadcrumbList node matching visible breadcrumbs."""
    items: list[dict[str, Any]] = []
    for position, crumb in enumerate(breadcrumbs, start=1):
        if crumb.href:
            item_url = f"{SITE_BASE_URL}{crumb.href}" if crumb.href.startswith("/") else crumb.href
        else:
            item_url = canonical_url
        items.append(
            {
                "@type": "ListItem",
                "position": position,
                "name": crumb.label,
                "item": item_url,
            }
        )
    return {
        "@type": "BreadcrumbList",
        "itemListElement": items,
    }


def _faq_ld_node(faqs: Sequence[FaqItem]) -> dict[str, Any]:
    """Build a Schema.org FAQPage node matching visible <details> FAQs verbatim."""
    return {
        "@type": "FAQPage",
        "mainEntity": [
            {
                "@type": "Question",
                "name": faq.question,
                "acceptedAnswer": {
                    "@type": "Answer",
                    "text": faq.answer,
                },
            }
            for faq in faqs
        ],
    }


def _render_breadcrumbs(breadcrumbs: Sequence[BreadcrumbItem]) -> str:
    """Render the accessible breadcrumb trail aligned with styles.css."""
    parts: list[str] = []
    last_idx = len(breadcrumbs) - 1
    for idx, crumb in enumerate(breadcrumbs):
        if idx > 0:
            parts.append('          <li class="breadcrumb-sep" aria-hidden="true">/</li>')
        if idx == last_idx or not crumb.href:
            parts.append(
                '          <li class="breadcrumb-item">'
                f'<span aria-current="page">{_esc_text(crumb.label)}</span></li>'
            )
        else:
            parts.append(
                f'          <li class="breadcrumb-item">'
                f'<a href="{_esc_attr(crumb.href)}">{_esc_text(crumb.label)}</a></li>'
            )
    inner = "\n".join(parts)
    return (
        '      <nav class="breadcrumb-nav" aria-label="Fil d\'Ariane">\n'
        '        <ol class="breadcrumb-list">\n'
        f"{inner}\n"
        "        </ol>\n"
        "      </nav>"
    )


def _render_hero(
    eyebrow: str,
    h1: str,
    lead: str,
    published_date: str,
    meta_extra: str = "Source : API Géorisques (Etalab v2.0)",
) -> str:
    """Render the standardized SEO page hero block with idiomatic French date formatting."""
    return (
        '      <header class="seo-hero">\n'
        f'        <p class="eyebrow">{_esc_text(eyebrow)}</p>\n'
        f'        <h1 class="seo-title">{_esc_text(h1)}</h1>\n'
        f'        <p class="seo-lead">{_esc_text(lead)}</p>\n'
        '        <div class="seo-meta-row">\n'
        "          <span>Observatoire VigilSite</span>\n"
        '          <span aria-hidden="true">·</span>\n'
        f"          <span>Mis à jour le {_esc_text(format_french_date(published_date))}</span>\n"
        '          <span aria-hidden="true">·</span>\n'
        f"          <span>{_esc_text(meta_extra)}</span>\n"
        "        </div>\n"
        "      </header>"
    )


def _render_top_band(hero_html: str, kpi_html: str) -> str:
    """Wrap the page hero and 2x2 KPI grid inside a compact 2-column Option C top band."""
    if not kpi_html:
        return hero_html
    return f'      <div class="seo-top-band">\n{hero_html}\n{kpi_html}\n      </div>'


def _render_kpi_strip(kpis: Sequence[KpiItem]) -> str:
    """Render the horizontal hairline KPI metric strip."""
    if not kpis:
        return ""
    cells = "\n".join(
        '        <div class="seo-kpi-cell">\n'
        f'          <span class="seo-kpi-value">{_esc_text(kpi.value)}</span>\n'
        f'          <span class="seo-kpi-label">{_esc_text(kpi.label)}</span>\n'
        "        </div>"
        for kpi in kpis
    )
    return (
        '      <section class="seo-kpi-strip" aria-label="Indicateurs clés">\n'
        f"{cells}\n"
        "      </section>"
    )


def _render_table(
    headers: Sequence[str],
    rows: Sequence[Sequence[str]],
    *,
    raw_html_cells: bool = False,
    inline_code_cells: bool = False,
) -> str:
    """Render a responsive institutional data table wrapped in .table-wrap."""
    head_cells = "".join(f"<th>{_esc_text(header)}</th>" for header in headers)
    body_rows: list[str] = []
    for row in rows:
        if raw_html_cells:
            cells = "".join(f"<td>{cell}</td>" for cell in row)
        elif inline_code_cells:
            cells = "".join(f"<td>{_esc_inline_code(cell)}</td>" for cell in row)
        else:
            cells = "".join(f"<td>{_esc_text(cell)}</td>" for cell in row)
        body_rows.append(f"            <tr>{cells}</tr>")
    body_html = "\n".join(body_rows)
    return (
        '        <div class="table-wrap">\n'
        '          <table class="data-table">\n'
        f"            <thead><tr>{head_cells}</tr></thead>\n"
        "            <tbody>\n"
        f"{body_html}\n"
        "            </tbody>\n"
        "          </table>\n"
        "        </div>"
    )


def _render_faqs(faqs: Sequence[FaqItem]) -> str:
    """Render visible native <details> FAQ accordions paired with FAQPage JSON-LD."""
    if not faqs:
        return ""
    items = "\n".join(
        '          <details class="faq-item">\n'
        f'            <summary class="faq-summary">{_esc_text(faq.question)}</summary>\n'
        f'            <div class="faq-answer"><p>{_esc_text(faq.answer)}</p></div>\n'
        "          </details>"
        for faq in faqs
    )
    return (
        '      <section class="seo-section" aria-labelledby="faq-heading">\n'
        '        <h2 id="faq-heading" class="seo-section-heading">Questions fréquentes</h2>\n'
        '        <div class="faq-list">\n'
        f"{items}\n"
        "        </div>\n"
        "      </section>"
    )


def _render_related_links(links: Sequence[RelatedLink]) -> str:
    """Render the internal related-links grid aligned with styles.css."""
    if not links:
        return ""
    cards: list[str] = []
    for item in links:
        desc_html = (
            f"\n            <span>{_esc_text(item.description)}</span>" if item.description else ""
        )
        cards.append(
            f'          <a class="related-link-card" href="{_esc_attr(item.href)}">\n'
            f"            <strong>{_esc_text(item.label)}</strong>"
            f"{desc_html}\n"
            "          </a>"
        )
    inner = "\n".join(cards)
    return (
        '      <section class="seo-section" aria-labelledby="related-heading">\n'
        '        <h2 id="related-heading" class="seo-section-heading">Ressources associées</h2>\n'
        '        <div class="related-links-grid">\n'
        f"{inner}\n"
        "        </div>\n"
        "      </section>"
    )


def _render_cta(cta: CtaBlock) -> str:
    """Render the full-bleed conversion CTA band linking to the contact box or sandbox."""
    secondary_html = ""
    if cta.secondary_label and cta.secondary_href:
        secondary_html = (
            f'\n              <a class="btn-secondary" href="{_esc_attr(cta.secondary_href)}">'
            f"{_esc_text(cta.secondary_label)}</a>"
        )
    eyebrow_html = (
        f'              <p class="eyebrow">{_esc_text(cta.eyebrow)}</p>\n' if cta.eyebrow else ""
    )
    cta_event_attr = (
        ' data-umami-event="cta_platform_seo"'
        if cta.primary_href.startswith(APP_CONNEXION_URL)
        else ""
    )
    return (
        '      <section class="seo-cta-band" aria-labelledby="cta-heading">\n'
        '        <div class="container">\n'
        '          <div class="seo-cta-box">\n'
        '            <div class="seo-cta-copy">\n'
        f"{eyebrow_html}"
        '              <h2 id="cta-heading" class="seo-section-heading">'
        f"{_esc_text(cta.heading)}</h2>\n"
        f"              <p>{_esc_text(cta.copy)}</p>\n"
        "            </div>\n"
        '            <div class="seo-cta-actions">\n'
        f'              <a class="btn-primary" href="{_esc_attr(cta.primary_href)}"'
        f"{cta_event_attr}>"
        f"{_esc_text(cta.primary_label)}</a>"
        f"{secondary_html}\n"
        "            </div>\n"
        "          </div>\n"
        "        </div>\n"
        "      </section>"
    )


def _compare_to_baseline(
    value: float,
    baseline: float,
    *,
    tolerance: float = 4.0,
) -> str:
    """Return a concise French comparative qualifier relative to the 250-site panel baseline."""
    diff = value - baseline
    if diff >= tolerance:
        return "supérieure à la moyenne du panel"
    if diff <= -tolerance:
        return "inférieure à la moyenne du panel"
    return "proche de la moyenne du panel"


def render_page_shell(meta: PageMeta, body_html: str, *, cta_html: str = "") -> str:
    """Wrap page content in the audited strict-CSP HTML5 shell and validate output.

    Args:
        meta: Validated page metadata (title, description, canonical, JSON-LD).
        body_html: Rendered inner HTML placed inside .seo-main > .container.
        cta_html: Optional full-bleed .seo-cta-band rendered inside <main> below .seo-main.

    Returns:
        Complete HTML5 document string passing all security and ampersand checks.

    Raises:
        SeoBuildError: If metadata limits or HTML security/ampersand invariants fail.
    """
    _require_no_ampersand(meta.title, field_name=f"{meta.slug}.title")
    _require_no_ampersand(meta.meta_description, field_name=f"{meta.slug}.meta_description")
    if len(meta.title) > MAX_TITLE_LENGTH:
        raise SeoBuildError(
            f"[{meta.slug}] Title exceeds {MAX_TITLE_LENGTH} chars ({len(meta.title)}): "
            f"{meta.title!r}"
        )
    if len(meta.meta_description) > MAX_DESCRIPTION_LENGTH:
        raise SeoBuildError(
            f"[{meta.slug}] Meta description exceeds {MAX_DESCRIPTION_LENGTH} chars "
            f"({len(meta.meta_description)}): {meta.meta_description!r}"
        )

    ld_payload = {
        "@context": "https://schema.org",
        "@graph": list(meta.json_ld_graph),
    }
    # Escape closing script sequences inside JSON-LD defensively.
    ld_json = json.dumps(ld_payload, ensure_ascii=False, indent=2).replace("</", "<\\/")
    og_type = "article" if meta.schema_type in {"Article", "TechArticle"} else "website"
    og_image_url = meta.og_image or f"{SITE_BASE_URL}/assets/og-image.png"
    robots_content = INDEX_ROBOTS if meta.indexable else NOINDEX_ROBOTS
    obs_current = (
        ' aria-current="page"' if meta.slug == "fr/icpe" or meta.slug.startswith("fr/icpe/") else ""
    )
    api_current = ' aria-current="page"' if meta.slug in {"fr/api", "fr/mcp"} else ""

    drawer_primary_links: tuple[tuple[str, str, str], ...] = (
        ("Accueil", "/", ""),
        ("Observatoire ICPE", "/fr/icpe/", "fr/icpe"),
        ("Aperçu du portail", "/#siret-overview", ""),
        ("Diagnostic ICPE gratuit", "/fr/diagnostic-icpe/", "fr/diagnostic-icpe"),
        ("Tarifs et offres", "/fr/tarifs/", "fr/tarifs"),
        (
            "Baromètre national 2026",
            "/fr/etudes/barometre-apmd-icpe-2026/",
            "fr/etudes/barometre-apmd-icpe-2026",
        ),
    )
    drawer_solution_links: tuple[tuple[str, str, str], ...] = (
        (
            "Assureurs et courtiers",
            "/fr/solutions/assureurs-courtiers/",
            "fr/solutions/assureurs-courtiers",
        ),
        (
            "Foncières et logistique 1510",
            "/fr/solutions/foncieres-logistique/",
            "fr/solutions/foncieres-logistique",
        ),
        (
            "Bureaux d'études SSP",
            "/fr/solutions/bureaux-etudes-ssp/",
            "fr/solutions/bureaux-etudes-ssp",
        ),
        (
            "Avocats en environnement",
            "/fr/solutions/avocats-environnement/",
            "fr/solutions/avocats-environnement",
        ),
        (
            "Éditeurs SaaS EHS et ESG",
            "/fr/solutions/saas-ehs-esg/",
            "fr/solutions/saas-ehs-esg",
        ),
    )

    def _drawer_link_html(label: str, href: str, match_slug: str) -> str:
        is_current = bool(match_slug) and (
            meta.slug == match_slug
            or (match_slug == "fr/icpe" and meta.slug.startswith("fr/icpe/"))
        )
        cls = "mobile-drawer-link is-current" if is_current else "mobile-drawer-link"
        cur_attr = ' aria-current="page"' if is_current else ""
        return f'        <a class="{cls}" href="{href}"{cur_attr}>{label}</a>'

    drawer_links_html = "\n".join(
        [
            *(_drawer_link_html(label, href, slug) for label, href, slug in drawer_primary_links),
            '        <div class="mobile-drawer-group-title">Solutions par métier</div>',
            *(_drawer_link_html(label, href, slug) for label, href, slug in drawer_solution_links),
        ]
    )

    cta_section = f"\n{cta_html}\n" if cta_html else ""
    full_html = f"""<!DOCTYPE html>
<html lang="fr">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <meta
      http-equiv="Content-Security-Policy"
      content="{SUBPAGE_CSP}"
    />
    <meta
      name="description"
      content="{_esc_attr(meta.meta_description)}"
    />
    <meta name="robots" content="{robots_content}" />
    <meta name="theme-color" content="#143d2b" />
    <link rel="canonical" href="{_esc_attr(meta.canonical_url)}" />
    <link rel="alternate" hreflang="fr" href="{_esc_attr(meta.canonical_url)}" />
    <link rel="alternate" hreflang="x-default" href="{_esc_attr(meta.canonical_url)}" />
    <link rel="icon" type="image/svg+xml" href="/favicon.svg" />
    <meta property="og:type" content="{og_type}" />
    <meta property="og:locale" content="fr_FR" />
    <meta property="og:site_name" content="VIGILSITE" />
    <meta property="og:url" content="{_esc_attr(meta.canonical_url)}" />
    <meta property="og:title" content="{_esc_attr(meta.title)}" />
    <meta property="og:description" content="{_esc_attr(meta.meta_description)}" />
    <meta property="og:image" content="{_esc_attr(og_image_url)}" />
    <meta property="og:image:width" content="1200" />
    <meta property="og:image:height" content="630" />
    <meta name="twitter:card" content="summary_large_image" />
    <meta name="twitter:title" content="{_esc_attr(meta.title)}" />
    <meta name="twitter:description" content="{_esc_attr(meta.meta_description)}" />
    <meta name="twitter:image" content="{_esc_attr(og_image_url)}" />
    <title>{_esc_text(meta.title)}</title>
    <link rel="stylesheet" href="/styles.css" />
    <script type="application/ld+json">
{ld_json}
    </script>
    <script defer src="/assets/nav.js"></script>
{UMAMI_SCRIPT_TAG}
  </head>
  <body class="seo-page">
    <header class="topbar topbar-has-drawer">
      <div class="container topbar-inner">
        <div class="topbar-brand">
          <a class="brand-wordmark" href="/">
            <svg
              class="brand-mark"
              width="20"
              height="20"
              viewBox="0 0 32 32"
              fill="none"
              aria-hidden="true"
            >
              <rect width="32" height="32" rx="6" fill="#143D2B" />
              <path
                d="M9.5 10L16 23L22.5 10"
                stroke="#FFFFFF"
                stroke-width="2.8"
                stroke-linecap="square"
                stroke-linejoin="miter"
              />
            </svg>
            <span>VIGILSITE</span>
          </a>
          <span class="brand-sep" aria-hidden="true">·</span>
          <span class="brand-tagline">Veille réglementaire ICPE</span>
        </div>
        <nav class="topbar-nav" aria-label="Navigation principale">
          <a class="topbar-nav-link"{obs_current} href="/fr/icpe/">Observatoire</a>
          <a class="topbar-nav-link" href="/#siret-overview">Aperçu</a>
          <a class="topbar-nav-link" href="/fr/diagnostic-icpe/">Diagnostic</a>
          <a class="topbar-nav-link" href="/fr/tarifs/">Tarifs</a>
        </nav>
        <div class="topbar-actions">
          <a
            class="btn-primary topbar-cta"
            href="{APP_CONNEXION_URL}?source=seo_nav_cta"
            data-umami-event="cta_platform_seo"
          >Accéder à la plateforme</a>
        </div>
        <div class="topbar-mobile-controls">
          <a
            class="btn-primary topbar-mobile-cta"
            href="{APP_CONNEXION_URL}?source=seo_mobile_cta"
            data-umami-event="cta_platform_seo"
          >Plateforme</a>
          <button
            id="mobile-menu-open"
            type="button"
            class="topbar-burger"
            aria-controls="mobile-nav-drawer"
            aria-expanded="false"
            aria-label="Ouvrir le menu de navigation"
          >
            <svg
              width="18"
              height="18"
              viewBox="0 0 18 18"
              fill="none"
              stroke="currentColor"
              stroke-width="1.8"
              stroke-linecap="round"
              aria-hidden="true"
            >
              <line x1="2.5" y1="4.5" x2="15.5" y2="4.5" />
              <line x1="2.5" y1="9" x2="15.5" y2="9" />
              <line x1="2.5" y1="13.5" x2="15.5" y2="13.5" />
            </svg>
          </button>
        </div>
      </div>
    </header>

    <div id="mobile-drawer-backdrop" class="mobile-drawer-backdrop" hidden></div>
    <aside
      id="mobile-nav-drawer"
      class="mobile-drawer"
      role="dialog"
      aria-modal="true"
      aria-labelledby="mobile-drawer-title"
      hidden
    >
      <div class="mobile-drawer-head">
        <span id="mobile-drawer-title" class="mobile-drawer-title">Navigation VigilSite</span>
        <button
          id="mobile-menu-close"
          type="button"
          class="mobile-drawer-close"
          aria-label="Fermer le menu de navigation"
        >
          ✕
        </button>
      </div>
      <nav class="mobile-drawer-nav" aria-label="Menu mobile">
{drawer_links_html}
      </nav>
      <div class="mobile-drawer-footer">
        <a
          class="btn-primary"
          href="{APP_CONNEXION_URL}?source=seo_drawer_cta"
          data-umami-event="cta_platform_seo"
        >Accéder à la plateforme</a>
      </div>
    </aside>

    <main>
      <div class="seo-main">
        <div class="container">
{body_html}
        </div>
      </div>{cta_section}    </main>

    <footer class="site-footer">
      <div class="container footer-inner">
        <div class="footer-top">
          <div class="footer-copy">
            <svg
              class="footer-mark"
              width="16"
              height="16"
              viewBox="0 0 32 32"
              fill="none"
              aria-hidden="true"
            >
              <rect width="32" height="32" rx="6" fill="#143D2B" />
              <path
                d="M9.5 10L16 23L22.5 10"
                stroke="#FFFFFF"
                stroke-width="2.8"
                stroke-linecap="square"
                stroke-linejoin="miter"
              />
            </svg>
            <span>© 2026 VIGILSITE. Tous droits réservés.</span>
          </div>
          <nav
            class="footer-directory"
            aria-label="Navigation et informations réglementaires"
          >
            <a href="/fr/icpe/">Observatoire</a>
            <span class="footer-sep" aria-hidden="true">·</span>
            <a href="/fr/diagnostic-icpe/">Diagnostic gratuit</a>
            <span class="footer-sep" aria-hidden="true">·</span>
            <a href="/fr/tarifs/">Tarifs</a>
            <span class="footer-sep" aria-hidden="true">·</span>
            <a href="/fr/etudes/barometre-apmd-icpe-2026/">Étude 2026</a>
            <span class="footer-sep" aria-hidden="true">·</span>
            <a href="/fr/guides/mise-en-demeure-icpe-l171-8/">Guide L.171-8</a>
            <span class="footer-sep" aria-hidden="true">·</span>
            <a href="/fr/solutions/saas-ehs-esg/">SaaS EHS</a>
            <span class="footer-sep" aria-hidden="true">·</span>
            <a{api_current} href="/fr/api/">Intégration</a>
            <span class="footer-sep" aria-hidden="true">·</span>
            <a href="/fr/mcp/">MCP</a>
            <span class="footer-sep" aria-hidden="true">·</span>
            <a href="/mentions-legales">Mentions légales</a>
            <span class="footer-sep" aria-hidden="true">·</span>
            <a href="/conditions">Conditions</a>
            <span class="footer-sep" aria-hidden="true">·</span>
            <a href="/confidentialite">Confidentialité</a>
            <span class="footer-sep" aria-hidden="true">·</span>
            <a href="/sources">Sources et licence</a>
          </nav>
        </div>
        <p class="footer-note">
          Données publiques MTE / DREAL et DINUM réutilisées sous
          <strong>Licence Ouverte Etalab v2.0</strong>.<br />
          Synthèse automatisée à titre indicatif — seul l'arrêté PDF officiel fait foi.
        </p>
      </div>
    </footer>
  </body>
</html>
"""
    validate_rendered_html(full_html, context=meta.slug)
    return full_html


def _validate_json_tree_no_ampersands(node: Any, path: str) -> None:
    """Recursively ensure no string anywhere in a JSON content page contains '&'."""
    if isinstance(node, str):
        _require_no_ampersand(node, field_name=path)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _validate_json_tree_no_ampersands(item, f"{path}[{idx}]")
    elif isinstance(node, dict):
        for key, value in node.items():
            _validate_json_tree_no_ampersands(value, f"{path}.{key}")


def _render_content_section(section: dict[str, Any]) -> str:
    """Render one structured section block from verticals.json or guides.json."""
    heading = str(section.get("heading") or "").strip()
    if not heading:
        raise SeoBuildError("Content section is missing a non-empty 'heading'.")

    parts: list[str] = [f'          <h2 class="seo-section-heading">{_esc_text(heading)}</h2>']

    for para in section.get("paragraphs") or []:
        text = str(para).strip()
        if text:
            parts.append(f"          <p>{_esc_inline_code(text)}</p>")

    bullets = [str(b).strip() for b in (section.get("bullets") or []) if str(b).strip()]
    if bullets:
        items = "\n".join(f"            <li>{_esc_inline_code(bullet)}</li>" for bullet in bullets)
        parts.append(f'          <ul class="prose-list">\n{items}\n          </ul>')

    callout = section.get("callout")
    if isinstance(callout, str) and callout.strip():
        callout_html = _esc_inline_code(callout.strip())
        parts.append(f'          <aside class="callout-rail"><p>{callout_html}</p></aside>')
    elif isinstance(callout, dict):
        c_title = str(callout.get("title") or "").strip()
        c_text = str(callout.get("text") or callout.get("body") or "").strip()
        if c_text:
            prefix = f"<strong>{_esc_text(c_title)} :</strong> " if c_title else ""
            callout_html = _esc_inline_code(c_text)
            parts.append(
                f'          <aside class="callout-rail"><p>{prefix}{callout_html}</p></aside>'
            )

    table = section.get("table")
    if isinstance(table, dict):
        headers = [str(h) for h in (table.get("headers") or [])]
        rows = [[str(cell) for cell in row] for row in (table.get("rows") or [])]
        if headers and rows:
            parts.append(_render_table(headers, rows, inline_code_cells=True))

    raw_code_blocks: list[dict[str, Any]] = []
    if isinstance(section.get("code_block"), dict):
        raw_code_blocks.append(section["code_block"])
    for block in section.get("code_blocks") or []:
        if isinstance(block, dict):
            raw_code_blocks.append(block)
    for code_block in raw_code_blocks:
        code_text = str(code_block.get("code") or "")
        if code_text:
            label = str(code_block.get("label") or code_block.get("title") or "Exemple")
            parts.append(
                '          <div class="code-card">\n'
                f'            <div class="code-card-head"><span>{_esc_text(label)}</span></div>\n'
                f'            <pre class="code-block"><code>{_esc_text(code_text)}</code></pre>\n'
                "          </div>"
            )

    links = section.get("links") or []
    if links:
        link_items: list[str] = []
        for link in links:
            href = str(link.get("href") or "").strip()
            label = str(link.get("label") or "").strip()
            if href and label:
                link_items.append(
                    f'            <li><a href="{_esc_attr(href)}">{_esc_text(label)}</a></li>'
                )
        if link_items:
            parts.append(
                '          <ul class="prose-list">\n' + "\n".join(link_items) + "\n          </ul>"
            )

    inner = "\n".join(parts)
    return f'        <section class="seo-section">\n{inner}\n        </section>'


def render_content_page(page_data: dict[str, Any]) -> tuple[PageMeta, str]:
    """Validate and render a content page from verticals.json or guides.json."""
    slug = str(page_data.get("slug") or "").strip().strip("/")
    if not slug or not slug.startswith("fr/"):
        raise SeoBuildError(f"Invalid content page slug (must start with 'fr/'): {slug!r}")
    _validate_json_tree_no_ampersands(page_data, slug)

    schema_type = str(page_data.get("schema_type") or "")
    if schema_type not in ALLOWED_CONTENT_SCHEMA_TYPES:
        raise SeoBuildError(f"[{slug}] Unsupported schema_type: {schema_type!r}")

    title = str(page_data.get("title") or "").strip()
    meta_description = str(page_data.get("meta_description") or "").strip()
    eyebrow = str(page_data.get("eyebrow") or "").strip()
    h1 = str(page_data.get("h1") or "").strip()
    lead = str(page_data.get("lead") or "").strip()
    breadcrumb_label = str(page_data.get("breadcrumb_label") or h1).strip()
    published_date = str(page_data.get("published_date") or DEFAULT_PUBLISHED_DATE).strip()
    canonical_url = f"{SITE_BASE_URL}/{slug}/"

    if not all((title, meta_description, eyebrow, h1, lead)):
        raise SeoBuildError(f"[{slug}] Missing required core text fields.")

    breadcrumbs_list: list[BreadcrumbItem] = [BreadcrumbItem("Accueil", "/")]
    parent = page_data.get("breadcrumb_parent")
    if isinstance(parent, dict):
        p_label = str(parent.get("label") or "").strip()
        p_href = str(parent.get("href") or "").strip()
        if p_label and p_href and p_label.lower() != breadcrumb_label.lower():
            breadcrumbs_list.append(BreadcrumbItem(p_label, p_href))
    breadcrumbs_list.append(BreadcrumbItem(breadcrumb_label, None))
    breadcrumbs = tuple(breadcrumbs_list)

    kpis = tuple(
        KpiItem(str(item["value"]).strip(), str(item["label"]).strip())
        for item in (page_data.get("kpis") or [])
        if item.get("value") and item.get("label")
    )
    sections_raw = page_data.get("sections") or []
    if not sections_raw:
        raise SeoBuildError(f"[{slug}] Content page must define at least one section.")
    sections_html = "\n".join(_render_content_section(sec) for sec in sections_raw)

    faqs = tuple(
        FaqItem(str(f["question"]).strip(), str(f["answer"]).strip())
        for f in (page_data.get("faqs") or [])
        if f.get("question") and f.get("answer")
    )
    related_links = tuple(
        RelatedLink(
            label=str(r["label"]).strip(),
            href=str(r["href"]).strip(),
            description=str(r.get("description") or "").strip(),
        )
        for r in (page_data.get("related_links") or [])
        if r.get("label") and r.get("href")
    )

    cta_raw = page_data.get("cta")
    if not isinstance(cta_raw, dict):
        raise SeoBuildError(f"[{slug}] Missing required 'cta' block.")
    raw_primary_label = str(cta_raw.get("primary_label") or "").strip()
    raw_primary_href = str(cta_raw.get("primary_href") or "").strip()
    raw_secondary_label = (
        str(cta_raw["secondary_label"]).strip() if cta_raw.get("secondary_label") else None
    )
    raw_secondary_href = (
        str(cta_raw["secondary_href"]).strip() if cta_raw.get("secondary_href") else None
    )
    secondary_label: str | None
    secondary_href: str | None
    if slug.startswith("fr/guides/"):
        # Track 1 editorial guides route primary CTA directly to the free 5-SIRET workspace.
        guide_leaf = _SOURCE_SLUG_INVALID_RE.sub("-", slug.rsplit("/", 1)[-1].lower()).strip("-")
        guide_source = f"guide-{guide_leaf}"[:48]
        primary_label = "Ouvrir un espace gratuit (5 SIRET)"
        primary_href = f"{APP_CONNEXION_URL}?source={guide_source}"
        if raw_primary_href.startswith("/?from="):
            secondary_label = "Demander un cadrage sur lot"
            secondary_href = raw_primary_href
        else:
            secondary_label = "Voir les tarifs"
            secondary_href = "/fr/tarifs/"
    else:
        primary_label = raw_primary_label
        primary_href = raw_primary_href
        secondary_label = raw_secondary_label
        secondary_href = raw_secondary_href
    cta = CtaBlock(
        eyebrow=str(cta_raw.get("eyebrow") or "ACCÈS PILOTE").strip(),
        heading=str(cta_raw.get("heading") or "").strip(),
        copy=str(cta_raw.get("copy") or "").strip(),
        primary_label=primary_label,
        primary_href=primary_href,
        secondary_label=secondary_label,
        secondary_href=secondary_href,
    )

    main_node: dict[str, Any] = {
        "@type": schema_type,
        "@id": f"{canonical_url}#page",
        "url": canonical_url,
        "name": title,
        "headline": h1,
        "description": meta_description,
        "inLanguage": "fr-FR",
        "datePublished": published_date,
        "dateModified": published_date,
        "isPartOf": {"@id": f"{SITE_BASE_URL}/#website"},
        "publisher": {"@id": f"{SITE_BASE_URL}/#organization"},
    }
    if schema_type in {"Article", "TechArticle"}:
        main_node["author"] = {"@id": f"{SITE_BASE_URL}/#organization"}
        main_node["mainEntityOfPage"] = canonical_url

    graph: list[dict[str, Any]] = [
        _organization_node(),
        main_node,
        _breadcrumb_ld_node(breadcrumbs, canonical_url),
    ]
    if faqs:
        graph.append(_faq_ld_node(faqs))

    body_parts = [
        _render_breadcrumbs(breadcrumbs),
        _render_top_band(
            _render_hero(eyebrow, h1, lead, published_date),
            _render_kpi_strip(kpis),
        ),
        f'      <article class="prose-article">\n{sections_html}\n      </article>',
        _render_faqs(faqs),
        _render_related_links(related_links),
    ]
    body_html = "\n\n".join(part for part in body_parts if part)

    meta = PageMeta(
        slug=slug,
        title=title,
        meta_description=meta_description,
        schema_type=schema_type,
        published_date=published_date,
        breadcrumbs=breadcrumbs,
        json_ld_graph=tuple(graph),
        canonical_url=canonical_url,
    )
    return meta, render_page_shell(meta, body_html, cta_html=_render_cta(cta))


def _render_national_barometre_page(
    metrics: ObservatoryMetrics,
    published_date: str,
) -> tuple[PageMeta, str]:
    """Generate the exhaustive national 2025-2026 Baromètre /fr/etudes/barometre-apmd-icpe-2026/."""
    slug = "fr/etudes/barometre-apmd-icpe-2026"
    canonical_url = f"{SITE_BASE_URL}/{slug}/"
    title = "Baromètre national APMD ICPE 2025-2026 · VIGILSITE"
    meta_description = (
        f"Recensement national 2025-2026 : {_fmt_int(metrics.total_sites)} établissements ICPE "
        f"sous APMD ({_fmt_int(metrics.departments_covered)} départements), "
        f"{_fmt_int(metrics.total_non_conformities)} non-conformités et exports ouverts."
    )
    if len(meta_description) > MAX_DESCRIPTION_LENGTH:
        meta_description = (
            f"Baromètre ICPE 2025-2026 : {_fmt_int(metrics.total_sites)} sites sous APMD, "
            f"{_fmt_int(metrics.total_non_conformities)} non-conformités et exports Etalab v2.0."
        )
    breadcrumbs = (
        BreadcrumbItem("Accueil", "/"),
        BreadcrumbItem("Observatoire ICPE", "/fr/icpe/"),
        BreadcrumbItem("Baromètre APMD ICPE 2025-2026", None),
    )

    snapshot_fr = format_french_date(metrics.snapshot_date)
    date_min_fr = format_french_date(metrics.act_date_min)
    date_max_fr = format_french_date(metrics.act_date_max)
    cat_svg, status_svg = render_barometre_svg_charts(metrics)

    unspecified_total_ncs = (
        metrics.explicit_calendar_deadline_ncs_count + metrics.truly_unspecified_deadline_ncs_count
    )
    month_expressed_ncs = metrics.total_non_conformities - unspecified_total_ncs
    short_month_of_month_pct = _pct(metrics.short_deadline_ncs_count, month_expressed_ncs)
    other_depts = metrics.other_departments_summary

    kpis = (
        KpiItem(
            _fmt_int(metrics.total_sites),
            f"Établissements sous APMD 2025-2026 ({_fmt_int(metrics.departments_covered)} dép.)",
        ),
        KpiItem(
            _fmt_int(metrics.total_non_conformities),
            f"Non-conformités structurées ({_fmt_dec(metrics.ncs_per_site, 2)} / site)",
        ),
        KpiItem(
            _fmt_pct(metrics.overdue_pct),
            f"Échéances dépassées sans levée publiée ({_fmt_int(metrics.overdue_count)}/"
            f"{_fmt_int(metrics.total_sites)})",
        ),
        KpiItem(
            _fmt_pct(metrics.suspension_risk_pct),
            f"Mentions de suspension L.171-8 "
            f"({fr_count(metrics.suspension_risk_count, 'établissement', 'établissements')})",
        ),
    )

    top_cats = metrics.categories[:3]
    top_cat_summary = _format_french_list(
        [
            f"{_lowercase_sentence_start(c.label_fr)} ({_fmt_int(c.count)} constats, "
            f"{_fmt_pct(c.share_pct)})"
            for c in top_cats
        ]
    )

    pool_table = _render_table(
        headers=("Indicateur observé", "Valeur mesurée", "Portée du recensement national"),
        rows=(
            (
                "Parc national ICPE recensé (Autorisation et Enregistrement)",
                _fmt_int(metrics.national_ae_sites_total),
                f"France métropolitaine, hors DROM-COM (instantané Géorisques du {snapshot_fr})",
            ),
            (
                "Établissements visés par un APMD 2025-2026",
                _fmt_int(metrics.total_sites),
                f"{_fmt_int(metrics.unique_sirets)} SIRET uniques, "
                f"{_fmt_int(metrics.missing_siret_sites)} sans SIRET renseigné ; "
                f"{_fmt_int(metrics.autorisation_count)} Autorisation, "
                f"{_fmt_int(metrics.enregistrement_count)} Enregistrement, "
                f"{fr_count(metrics.seveso_total_count, 'site Seveso', 'sites Seveso')}, "
                f"{_fmt_int(metrics.ied_count)} IED",
            ),
            (
                "Part de PDF APMD principaux scannés image",
                _fmt_pct(metrics.primary_pdf_scanned_pct),
                f"{_fmt_int(metrics.primary_pdf_scanned_count)} sur "
                f"{_fmt_int(metrics.total_sites)} arrêtés "
                f"({_fmt_dec(metrics.primary_pdf_mean_pages, 2)} pages en moyenne)",
            ),
            (
                "Historique documentaire consolidé sur la cohorte APMD",
                f"{_fmt_int(metrics.timeline_events_total)} événements",
                f"{_fmt_int(metrics.timeline_inspections_total)} inspections DREAL et "
                f"{_fmt_int(metrics.timeline_acts_total)} actes administratifs publiés",
            ),
        ),
    )

    deadline_table = _render_table(
        headers=("Délai prescrit par l'arrêté", "Non-conformités", "Part des prescriptions"),
        rows=[
            (bucket.label_fr, _fmt_int(bucket.count), _fmt_pct(bucket.share_pct))
            for bucket in metrics.deadline_buckets
        ],
    )

    rub_rows = [
        (
            f'<a href="/fr/icpe/rubrique/{_esc_attr(r.code)}/">Rubrique {_esc_text(r.code)}</a>',
            _esc_text(r.short_label_fr),
            _esc_text(_fmt_int(r.sites_count)),
            _esc_text(_fmt_int(r.non_conformities_count)),
            _esc_text(_fmt_int(r.overdue_sites_count)),
            _esc_text(_fmt_int(r.suspension_risk_sites_count)),
        )
        for r in metrics.top_rubriques
    ]
    rub_table = _render_table(
        headers=(
            "Rubrique",
            "Activité ICPE",
            "Établissements",
            "Non-conformités",
            "Échéance dépassée",
            "Risque L.171-8",
        ),
        rows=rub_rows,
        raw_html_cells=True,
    )

    dept_rows = [
        (
            f'<a href="/fr/icpe/departement/{_esc_attr(d.slug)}/">'
            f"{_esc_text(d.name_fr)} ({_esc_text(d.code)})</a>",
            _esc_text(d.dreal_authority),
            _esc_text(_fmt_int(d.sites_count)),
            _esc_text(_fmt_int(d.non_conformities_count)),
            _esc_text(_fmt_int(d.overdue_sites_count)),
            _esc_text(_fmt_int(d.suspension_risk_sites_count)),
        )
        for d in metrics.top_departments
    ]
    dept_table = _render_table(
        headers=(
            "Département",
            "Autorité d'inspection",
            "Établissements",
            "Non-conformités",
            "Échéance dépassée",
            "Risque L.171-8",
        ),
        rows=dept_rows,
        raw_html_cells=True,
    )

    tidy_csv_links_html = "\n".join(
        f'            <li><a href="/data/datagouv/{_esc_attr(fname)}">'
        f"{_esc_text(fname)}</a> — {_esc_text(desc)}</li>"
        for fname, desc in _datagouv_tidy_csv_specs(metrics)
    )

    faqs = (
        FaqItem(
            question=(
                f"Pourquoi {_fmt_pct(metrics.primary_pdf_scanned_pct)} des arrêtés recensés "
                "échappent-ils aux recherches plein texte ?"
            ),
            answer=(
                f"Sur les {_fmt_int(metrics.total_sites)} arrêtés préfectoraux 2025-2026 "
                f"analysés, {_fmt_int(metrics.primary_pdf_scanned_count)} "
                f"({_fmt_pct(metrics.primary_pdf_scanned_pct)}) sont diffusés sur Géorisques sous "
                "forme de PDF scannés image sans couche texte exploitable. Une extraction OCR "
                "est indispensable pour structurer motifs, délais et références légales."
            ),
        ),
        FaqItem(
            question=(
                "Un statut « Échéance dépassée (sans levée publiée) » signifie-t-il que "
                "l'exploitant reste en infraction ?"
            ),
            answer=(
                "Non. Cet indicateur constate uniquement que la date limite mentionnée dans "
                "l'arrêté est échue sans qu'un arrêté préfectoral de levée ait été publié sur "
                "Géorisques à la date de l'instantané. Cet écart peut résulter d'un délai de mise "
                "en ligne ou d'une clôture constatée par simple rapport d'inspection. Seul "
                "l'arrêté PDF officiel fait foi."
            ),
        ),
        FaqItem(
            question=(
                "Les fichiers CSV et JSON publiés contiennent-ils des noms d'entreprises ou des "
                "SIRET ?"
            ),
            answer=(
                "Non. Les cinq tables CSV normalisées et les synthèses combinées CSV et JSON "
                "exposent exclusivement des agrégats statistiques anonymisés par indicateur, "
                "catégorie, délai, rubrique et département (regroupement AUTRES sous "
                f"{MIN_DEPARTMENT_SITES} établissements), sans nom d'exploitant ni SIRET."
            ),
        ),
        FaqItem(
            question="Sous quelle licence peut-on réutiliser ces agrégats nationaux ?",
            answer=(
                "Les agrégats sont issus des données publiques MTE / DREAL / BRGM (API "
                "Géorisques) publiées sous Licence Ouverte Etalab v2.0. Ils peuvent être cités "
                "et réutilisés librement avec mention de la source et de la date d'instantané "
                f"({snapshot_fr})."
            ),
        ),
        FaqItem(
            question="Quel est le périmètre exact du recensement national 2025-2026 ?",
            answer=(
                "Le recensement couvre l'ensemble des "
                f"{_fmt_int(metrics.national_ae_sites_total)} installations classées sous régime "
                "d'Autorisation ou d'Enregistrement publiées sur l'API Géorisques en France "
                f"métropolitaine (hors DROM-COM). Les {_fmt_int(metrics.total_sites)} "
                "établissements ayant reçu au moins un APMD entre le "
                f"{date_min_fr} et le {date_max_fr} ont été extraits et structurés par OCR."
            ),
        ),
    )

    related_links = (
        RelatedLink(
            label="Observatoire ICPE (vues agrégées)",
            href="/fr/icpe/",
            description="Navigation agrégée par motif de risque, rubrique et département.",
        ),
        RelatedLink(
            label="Guide juridique mise en demeure L.171-8",
            href="/fr/guides/mise-en-demeure-icpe-l171-8/",
            description="Procédure contradictoire, astreintes, suspension et arrêtés de levée.",
        ),
        RelatedLink(
            label="Documentation API REST et webhooks",
            href="/fr/api/",
            description="Endpoints, OpenAPI 3.1, schéma JSON et webhooks signés.",
        ),
    )

    cta = CtaBlock(
        eyebrow="ESPACE GRATUIT · VEILLE NATIONALE PAR SIRET",
        heading="Surveiller automatiquement votre portefeuille d'établissements ICPE",
        copy=(
            "Ouvrez un espace gratuit jusqu'à 5 SIRET (alertes hebdomadaires, exports CSV et "
            "diagnostic CSV agrégé), ou demandez un cadrage sur votre portefeuille."
        ),
        primary_label="Ouvrir un espace gratuit (5 SIRET)",
        primary_href=f"{APP_CONNEXION_URL}?source=barometre",
        secondary_label="Voir les tarifs ou demander un cadrage",
        secondary_href="/?from=barometre#audit-request-box",
    )

    other_depts_note = (
        "Tous les départements métropolitains couverts comptent au moins "
        f"{MIN_DEPARTMENT_SITES} établissements sous APMD dans ce recensement."
        if other_depts.departments_count == 0
        else (
            "Par précaution contre la ré-identification indirecte, les "
            f"{_fmt_int(other_depts.departments_count)} départements comptant moins de "
            f"{MIN_DEPARTMENT_SITES} établissements ({_fmt_int(other_depts.sites_count)} "
            f"établissements, {_fmt_int(other_depts.non_conformities_count)} non-conformités) "
            "sont regroupés dans la ligne AUTRES du fichier "
            "barometre_icpe_2026_departements_echantillon.csv."
        )
    )

    body_html = "\n\n".join(
        (
            _render_breadcrumbs(breadcrumbs),
            _render_top_band(
                _render_hero(
                    eyebrow="BAROMÈTRE NATIONAL · DONNÉES OUVERTES GÉORISQUES",
                    h1="Baromètre national des mises en demeure ICPE (2025-2026)",
                    lead=(
                        f"Recensement national exhaustif de {_fmt_int(metrics.total_sites)} "
                        "établissements ICPE (Autorisation et Enregistrement) visés par un arrêté "
                        f"préfectoral de mise en demeure entre le {date_min_fr} et le "
                        f"{date_max_fr}, identifiés parmi "
                        f"{_fmt_int(metrics.national_ae_sites_total)} installations recensées sur "
                        f"l'API Géorisques sur {_fmt_int(metrics.departments_covered)} "
                        f"départements métropolitains (instantané du {snapshot_fr})."
                    ),
                    published_date=published_date,
                    meta_extra=f"Instantané Géorisques du {snapshot_fr} · Etalab v2.0",
                ),
                _render_kpi_strip(kpis),
            ),
            (
                '      <article class="prose-article">\n'
                '        <section class="seo-section">\n'
                '          <h2 class="seo-section-heading">'
                "1. Couverture nationale Géorisques et verrou des PDF scannés</h2>\n"
                "          <p>"
                "L'article R.171-1 du Code de l'environnement prévoit la publication des arrêtés "
                "de mise en demeure sur le site internet des services de l'État dans le "
                "département pendant au moins deux mois. Sur "
                f"{_fmt_int(metrics.total_sites)} arrêtés préfectoraux 2025-2026 analysés "
                f"({_fmt_dec(metrics.primary_pdf_mean_pages, 2)} pages en moyenne), "
                f"{_fmt_int(metrics.primary_pdf_scanned_count)} "
                f"({_fmt_pct(metrics.primary_pdf_scanned_pct)}) sont diffusés en PDF scannés "
                "image sans couche texte exploitable."
                "</p>\n"
                f"{pool_table}\n"
                '          <aside class="callout-rail"><p>'
                "Seuls les arrêtés préfectoraux publiés sur Géorisques pour les installations "
                "en Autorisation et Enregistrement en France métropolitaine (hors DROM-COM) "
                "entrent dans ce périmètre ; les établissements uniquement soumis à Déclaration "
                "ne sont pas couverts exhaustivement par la base amont."
                "</p></aside>\n"
                "        </section>\n\n"
                '        <section class="seo-section">\n'
                '          <h2 class="seo-section-heading">'
                "2. Typologie nationale des non-conformités extraites</h2>\n"
                "          <p>"
                f"L'extraction OCR structure {_fmt_int(metrics.total_non_conformities)} "
                f"non-conformités distinctes sur {_fmt_int(metrics.total_sites)} établissements "
                f"({_fmt_dec(metrics.ncs_per_site, 2)} prescriptions par site en moyenne). "
                f"Les trois catégories dominantes sont {top_cat_summary}."
                "</p>\n"
                f"{cat_svg}\n"
                "        </section>\n\n"
                '        <section class="seo-section">\n'
                '          <h2 class="seo-section-heading">'
                "3. Échéances publiées, délais prescrits et mentions L.171-8</h2>\n"
                "          <p>"
                f"À la date de l'instantané ({snapshot_fr}), "
                f"{_fmt_int(metrics.overdue_count)} des {_fmt_int(metrics.total_sites)} dossiers "
                f"({_fmt_pct(metrics.overdue_pct)}) affichent une échéance dépassée sans arrêté "
                f"de levée publié sur Géorisques, contre "
                f"{fr_count(metrics.open_count, 'dossier en cours', 'dossiers en cours')} "
                f"({_fmt_pct(metrics.open_pct)}), "
                f"{fr_count(metrics.lifted_count, 'levée publiée', 'levées publiées')} "
                f"({_fmt_pct(metrics.lifted_pct)}) et "
                f"{fr_count(metrics.sanctioned_count, 'sanction publiée', 'sanctions publiées')} "
                f"({_fmt_pct(_pct(metrics.sanctioned_count, metrics.total_sites))}). Ce statut "
                "mesure uniquement l'état de publication sur Géorisques et ne prouve jamais une "
                "infraction persistante."
                "</p>\n"
                "          <p>"
                f"En complément, {fr_count(metrics.suspension_risk_count, 'arrêté', 'arrêtés')} "
                f"({_fmt_pct(metrics.suspension_risk_pct)}) mentionnent explicitement un risque "
                "de suspension d'exploitation au titre de l'article L.171-8 II, et "
                + fr_count(metrics.fine_or_astreinte_count, "arrêté prononce", "arrêtés prononcent")
                + " une amende ou une astreinte administrative dans leur dispositif."
                "</p>\n"
                f"{status_svg}\n"
                '          <p class="muted-note">'
                "Lecture : les statuts exclusifs (échéance dépassée, en cours, levée publiée, "
                f"sanction) totalisent {_fmt_int(metrics.total_sites)} établissements. La "
                "mention d'un risque de suspension L.171-8 est un attribut transversal."
                "</p>\n"
                '          <h3 class="seo-subsection-heading">'
                "Distribution nationale des délais prescrits</h3>\n"
                f"{deadline_table}\n"
                '          <p class="muted-note">'
                "Note méthodologique : tous les pourcentages du tableau sont calculés sur les "
                f"{_fmt_int(metrics.total_non_conformities)} non-conformités. Sur les "
                f"{_fmt_int(month_expressed_ncs)} délais exprimés en mois, "
                f"{_fmt_int(metrics.short_deadline_ncs_count)} "
                f"({_fmt_pct(metrics.short_deadline_ncs_pct)} du total ; "
                f"{_fmt_pct(short_month_of_month_pct)} des délais mensuels) sont fixés à 3 mois "
                "ou moins. La ligne « Date calendaire fixe ou non précisé » "
                f"({_fmt_int(unspecified_total_ncs)} constats) regroupe "
                f"{_fmt_int(metrics.explicit_calendar_deadline_ncs_count)} dates calendaires "
                f"explicites (dont {_fmt_int(metrics.short_calendar_deadline_ncs_count)} à 92 "
                "jours ou moins) et "
                f"{_fmt_int(metrics.truly_unspecified_deadline_ncs_count)} prescriptions sans "
                "délai chiffré."
                "</p>\n"
                "        </section>\n\n"
                '        <section class="seo-section">\n'
                '          <h2 class="seo-section-heading">'
                "4. Répartition nationale par rubrique ICPE et par département</h2>\n"
                "          <p>"
                "Les tables ci-dessous synthétisent les principales rubriques de la nomenclature "
                "ICPE et les départements métropolitains comptant au moins "
                f"{MIN_DEPARTMENT_SITES} établissements sous APMD 2025-2026 (un même "
                "établissement pouvant relever de plusieurs rubriques)."
                "</p>\n"
                '          <h3 class="seo-subsection-heading">'
                "Dix principales rubriques ICPE observées au niveau national</h3>\n"
                f"{rub_table}\n"
                '          <p class="muted-note">'
                "Effectifs non additifs (un établissement peut cumuler plusieurs rubriques)."
                "</p>\n"
                '          <h3 class="seo-subsection-heading">'
                f"Départements comptant au moins {MIN_DEPARTMENT_SITES} établissements "
                f"({len(metrics.top_departments)} sur {_fmt_int(metrics.departments_covered)})"
                "</h3>\n"
                f"{dept_table}\n"
                f'          <p class="muted-note">{_esc_text(other_depts_note)}</p>\n'
                "        </section>\n\n"
                '        <section class="seo-section">\n'
                '          <h2 class="seo-section-heading">'
                "5. Protocole de collecte et téléchargement open data (Etalab v2.0)</h2>\n"
                "          <p>"
                f"Les agrégats proviennent d'un recensement national daté du {snapshot_fr} "
                "réalisé sur l'API Géorisques (MTE / DREAL / BRGM) sous Licence Ouverte "
                "Etalab v2.0. L'ensemble du parc Autorisation et Enregistrement en France "
                f"métropolitaine ({_fmt_int(metrics.national_ae_sites_total)} installations) est "
                "indexé, puis tous les arrêtés préfectoraux d'exécution publiés en 2025-2026 "
                "(mises en demeure, levées, sanctions, mesures d'urgence) sont structurés par "
                "OCR ; les rapports d'inspection DREAL sont indexés par date avec lien vers le "
                "PDF officiel Géorisques. Les tables ouvertes ci-dessous "
                "contiennent exclusivement des agrégats "
                "anonymisés sans nom d'entreprise, sans SIRET et sans donnée personnelle."
                "</p>\n"
                '          <h3 class="seo-subsection-heading">'
                "Tables CSV normalisées (UTF-8 sans BOM, compatibles data.gouv.fr)</h3>\n"
                '          <ul class="prose-list">\n'
                f"{tidy_csv_links_html}\n"
                "          </ul>\n"
                '          <h3 class="seo-subsection-heading">'
                "Synthèses combinées et documentation des sources</h3>\n"
                '          <ul class="prose-list">\n'
                '            <li><a href="/data/barometre_icpe_2026_agregat.csv">'
                "barometre_icpe_2026_agregat.csv</a> — Table combinée (UTF-8 sans BOM)</li>\n"
                '            <li><a href="/data/barometre_icpe_2026_agregat.json">'
                "barometre_icpe_2026_agregat.json</a> — Synthèse JSON et métadonnées</li>\n"
                f'            <li><a href="{DATAGOUV_ORG_URL}" target="_blank" '
                'rel="noopener noreferrer">Organisation VigilSite sur data.gouv.fr</a></li>\n'
                '            <li><a href="/sources">'
                "Consulter le détail des sources officielles et de la licence Etalab v2.0"
                "</a></li>\n"
                "          </ul>\n"
                '          <aside class="callout-rail"><p>'
                "Clause de non-opposabilité : VigilSite est un service privé indépendant, non "
                "affilié à l'État français. Pour toute analyse juridique, assurantielle ou "
                "foncière, seul l'arrêté PDF officiel publié sur Géorisques (art. R.171-1) "
                "fait foi."
                "</p></aside>\n"
                "        </section>\n"
                "      </article>"
            ),
            _render_faqs(faqs),
            _render_related_links(related_links),
        )
    )

    dataset_distributions = [
        {
            "@type": "DataDownload",
            "encodingFormat": "text/csv",
            "name": desc,
            "contentUrl": f"{SITE_BASE_URL}/data/datagouv/{fname}",
        }
        for fname, desc in _datagouv_tidy_csv_specs(metrics)
    ] + [
        {
            "@type": "DataDownload",
            "encodingFormat": "text/csv",
            "name": "Synthèse combinée CSV (UTF-8 sans BOM)",
            "contentUrl": f"{SITE_BASE_URL}/data/barometre_icpe_2026_agregat.csv",
        },
        {
            "@type": "DataDownload",
            "encodingFormat": "application/json",
            "name": "Synthèse structurée JSON et métadonnées méthodologiques",
            "contentUrl": f"{SITE_BASE_URL}/data/barometre_icpe_2026_agregat.json",
        },
    ]

    graph: tuple[dict[str, Any], ...] = (
        _organization_node(),
        {
            "@type": "Article",
            "@id": f"{canonical_url}#article",
            "url": canonical_url,
            "headline": "Baromètre national des mises en demeure ICPE (2025-2026)",
            "description": meta_description,
            "image": BAROMETRE_COVER_URL,
            "inLanguage": "fr-FR",
            "datePublished": published_date,
            "dateModified": published_date,
            "author": {"@id": f"{SITE_BASE_URL}/#organization"},
            "publisher": {"@id": f"{SITE_BASE_URL}/#organization"},
            "mainEntityOfPage": canonical_url,
        },
        {
            "@type": "Dataset",
            "@id": f"{canonical_url}#dataset",
            "name": (
                "Baromètre national APMD ICPE 2025-2026 — "
                f"{_fmt_int(metrics.total_sites)} établissements (agrégats anonymisés)"
            ),
            "description": (
                "Agrégats statistiques nationaux anonymisés issus du recensement exhaustif "
                f"des installations classées A et E ({_fmt_int(metrics.total_sites)} "
                f"établissements sous APMD 2025-2026, instantané du {snapshot_fr}) : "
                f"{_fmt_int(metrics.total_non_conformities)} non-conformités, délais, rubriques "
                "et départements (zéro nom d'entreprise, zéro SIRET)."
            ),
            "inLanguage": "fr-FR",
            "spatialCoverage": "France métropolitaine",
            "isAccessibleForFree": True,
            "license": ETALAB_LICENSE_URL,
            "sameAs": DATAGOUV_ORG_URL,
            "isBasedOn": DATAGOUV_BRGM_ICPE_DATASET_URL,
            "creator": {"@id": f"{SITE_BASE_URL}/#organization"},
            "distribution": dataset_distributions,
        },
        _breadcrumb_ld_node(breadcrumbs, canonical_url),
        _faq_ld_node(faqs),
    )

    meta = PageMeta(
        slug=slug,
        title=title,
        meta_description=meta_description,
        schema_type="Article",
        published_date=published_date,
        breadcrumbs=breadcrumbs,
        json_ld_graph=graph,
        canonical_url=canonical_url,
        og_image=BAROMETRE_COVER_URL,
    )
    return meta, render_page_shell(meta, body_html, cta_html=_render_cta(cta))


def render_barometre_page(
    metrics: ObservatoryMetrics,
    published_date: str = DEFAULT_PUBLISHED_DATE,
) -> tuple[PageMeta, str]:
    """Generate the flagship open-data study /fr/etudes/barometre-apmd-icpe-2026/."""
    if metrics.is_exhaustive_census:
        return _render_national_barometre_page(metrics, published_date=published_date)
    slug = "fr/etudes/barometre-apmd-icpe-2026"
    canonical_url = f"{SITE_BASE_URL}/{slug}/"
    title = "Étude APMD ICPE (250 établissements, 2025-2026) · VIGILSITE"
    meta_description = (
        f"Étude exploratoire sur {_fmt_int(metrics.total_sites)} établissements ICPE "
        f"({_fmt_int(metrics.unique_sirets)} SIRET uniques) : "
        f"{_fmt_pct(metrics.primary_pdf_scanned_pct)} de PDF scannés, "
        f"{_fmt_int(metrics.total_non_conformities)} non-conformités et "
        f"{_fmt_pct(metrics.suspension_risk_pct)} de risque L.171-8."
    )
    breadcrumbs = (
        BreadcrumbItem("Accueil", "/"),
        BreadcrumbItem("Observatoire ICPE", "/fr/icpe/"),
        BreadcrumbItem("Étude APMD ICPE 2025-2026", None),
    )

    snapshot_fr = format_french_date(metrics.snapshot_date)
    date_min_fr = format_french_date(metrics.act_date_min)
    date_max_fr = format_french_date(metrics.act_date_max)
    cat_svg, status_svg = render_barometre_svg_charts(metrics)

    unspecified_total_ncs = (
        metrics.explicit_calendar_deadline_ncs_count + metrics.truly_unspecified_deadline_ncs_count
    )
    month_expressed_ncs = metrics.total_non_conformities - unspecified_total_ncs
    short_month_of_month_pct = _pct(metrics.short_deadline_ncs_count, month_expressed_ncs)
    other_depts = metrics.other_departments_summary

    kpis = (
        KpiItem(
            _fmt_pct(metrics.primary_pdf_scanned_pct),
            f"PDF APMD scannés ({_fmt_int(metrics.primary_pdf_scanned_count)}/"
            f"{_fmt_int(metrics.total_sites)} arrêtés)",
        ),
        KpiItem(
            _fmt_int(metrics.total_non_conformities),
            f"Non-conformités extraites ({_fmt_int(metrics.departments_covered)} départements)",
        ),
        KpiItem(
            _fmt_pct(metrics.overdue_pct),
            f"Échéances dépassées sans levée publiée ({_fmt_int(metrics.overdue_count)}/"
            f"{_fmt_int(metrics.total_sites)})",
        ),
        KpiItem(
            _fmt_pct(metrics.suspension_risk_pct),
            f"Mentions de suspension L.171-8 "
            f"({fr_count(metrics.suspension_risk_count, 'établissement', 'établissements')})",
        ),
    )

    pool_table = _render_table(
        headers=("Indicateur observé", "Valeur mesurée", "Portée de l'observation"),
        rows=(
            (
                "Établissements sondés sur API Géorisques",
                _fmt_int(metrics.pool_sites_scanned),
                f"13 régions métropolitaines, arrêt précoce par quota (instantané du {snapshot_fr}"
                " ; hors amorçage sectoriel de 550 sites)",
            ),
            (
                "Établissements comportant un SIRET renseigné (format à 14 chiffres)",
                _fmt_pct(metrics.pool_siret_fill_rate_pct, 2),
                f"{_fmt_int(metrics.pool_sites_with_valid_siret)} sur "
                f"{_fmt_int(metrics.pool_sites_scanned)} établissements dans le lot sondé",
            ),
            (
                "Actes et inspections recensés dans le lot sondé",
                _fmt_int(metrics.pool_acts_total),
                "Rapports d'inspection DREAL, APMD, APC, autorisations, levées et sanctions",
            ),
            (
                "Échantillon exploratoire (stratifié, non probabiliste)",
                f"{_fmt_int(metrics.total_sites)} établissements",
                f"{_fmt_int(metrics.unique_sirets)} SIRET uniques, "
                f"{_fmt_int(metrics.missing_siret_sites)} sans SIRET renseigné "
                f"({_fmt_int(metrics.shared_siret_pairs)} paires à SIRET partagé) ; "
                f"{_fmt_int(metrics.autorisation_count)} Autorisation, "
                f"{_fmt_int(metrics.enregistrement_count)} Enregistrement, "
                f"{fr_count(metrics.seveso_total_count, 'site Seveso', 'sites Seveso')}, "
                f"{_fmt_int(metrics.ied_count)} IED",
            ),
            (
                f"PDF APMD principaux scannés ({_fmt_int(metrics.total_sites)} établissements)",
                _fmt_pct(metrics.primary_pdf_scanned_pct),
                f"{_fmt_int(metrics.primary_pdf_scanned_count)} sur "
                f"{_fmt_int(metrics.total_sites)} arrêtés "
                f"({_fmt_dec(metrics.primary_pdf_mean_pages, 2)} pages en moyenne ; médiane 4,0)",
            ),
            (
                "Sondage volumétrique PDF préalable",
                f"{_fmt_dec(metrics.pdf_mean_pages, 2)} pages · "
                f"{_fmt_dec(metrics.pdf_mean_mb, 3)} Mo",
                f"Mesuré sur {_fmt_int(metrics.probe_pdf_count)} PDF sondés avant sélection "
                f"finale des {_fmt_int(metrics.total_sites)} APMD "
                f"({_fmt_int(metrics.probe_pdf_scanned_count)} scannés, soit "
                f"{_fmt_pct(metrics.probe_pdf_scanned_pct, 2)})",
            ),
            (
                "Historique documentaire reconstitué",
                f"{_fmt_int(metrics.timeline_events_total)} événements",
                f"{_fmt_int(metrics.timeline_inspections_total)} inspections DREAL, "
                f"{_fmt_int(metrics.timeline_acts_total)} actes administratifs, "
                f"{_fmt_int(metrics.l2_ocr_documents_extracted)} documents complémentaires "
                f"extraits (290 texte natif et 136 OCR ; "
                f"{_fmt_int(metrics.l2_ocr_sites_covered)} des "
                f"{_fmt_int(metrics.total_sites)} établissements)",
            ),
        ),
    )

    deadline_table = _render_table(
        headers=("Délai prescrit par l'arrêté", "Non-conformités", "Part des prescriptions"),
        rows=[
            (bucket.label_fr, _fmt_int(bucket.count), _fmt_pct(bucket.share_pct))
            for bucket in metrics.deadline_buckets
        ],
    )

    rub_rows = [
        (
            f'<a href="/fr/icpe/rubrique/{_esc_attr(r.code)}/">Rubrique {_esc_text(r.code)}</a>',
            _esc_text(r.short_label_fr),
            _esc_text(_fmt_int(r.sites_count)),
            _esc_text(_fmt_int(r.non_conformities_count)),
            _esc_text(_fmt_int(r.overdue_sites_count)),
            _esc_text(_fmt_int(r.suspension_risk_sites_count)),
        )
        for r in metrics.top_rubriques
    ]
    rub_table = _render_table(
        headers=(
            "Rubrique",
            "Activité ICPE",
            "Établissements",
            "Non-conformités",
            "Échéance dépassée",
            "Risque L.171-8",
        ),
        rows=rub_rows,
        raw_html_cells=True,
    )

    dept_rows = [
        (
            f'<a href="/fr/icpe/departement/{_esc_attr(d.slug)}/">'
            f"{_esc_text(d.name_fr)} ({_esc_text(d.code)})</a>",
            _esc_text(d.dreal_authority),
            _esc_text(_fmt_int(d.sites_count)),
            _esc_text(_fmt_int(d.non_conformities_count)),
            _esc_text(_fmt_int(d.overdue_sites_count)),
            _esc_text(_fmt_int(d.suspension_risk_sites_count)),
        )
        for d in metrics.top_departments
    ]
    dept_table = _render_table(
        headers=(
            "Département",
            "Autorité d'inspection",
            "Établissements",
            "Non-conformités",
            "Échéance dépassée",
            "Risque L.171-8",
        ),
        rows=dept_rows,
        raw_html_cells=True,
    )

    tidy_csv_links_html = "\n".join(
        f'            <li><a href="/data/datagouv/{_esc_attr(fname)}">'
        f"{_esc_text(fname)}</a> — {_esc_text(desc)}</li>"
        for fname, desc in DATAGOUV_TIDY_CSV_SPECS
    )

    faqs = (
        FaqItem(
            question=(
                "Pourquoi 90,4 % des arrêtés analysés échappent-ils aux recherches plein texte ?"
            ),
            answer=(
                f"Sur les {_fmt_int(metrics.total_sites)} arrêtés examinés, "
                f"{_fmt_int(metrics.primary_pdf_scanned_count)} "
                f"({_fmt_pct(metrics.primary_pdf_scanned_pct)}) sont publiés sur Géorisques sous "
                "forme de PDF scannés image sans couche texte exploitable. Une extraction OCR "
                "est nécessaire pour une indexation ou une analyse automatisée des motifs, "
                "délais et articles cités."
            ),
        ),
        FaqItem(
            question=(
                "Un statut « Échéance dépassée (sans levée publiée) » signifie-t-il que "
                "l'exploitant reste en infraction ?"
            ),
            answer=(
                "Non. Cet indicateur constate uniquement que la date limite mentionnée dans "
                "l'arrêté est échue sans qu'un arrêté préfectoral de levée ait été publié sur "
                "Géorisques à la date de l'instantané. Cet écart peut résulter d'un délai de mise "
                "en ligne ou d'une clôture constatée par simple rapport d'inspection. Seul le "
                "dossier complet et l'arrêté PDF officiel font foi."
            ),
        ),
        FaqItem(
            question=(
                "Les fichiers CSV et JSON publiés contiennent-ils des noms d'entreprises ou des "
                "SIRET ?"
            ),
            answer=(
                "Non. Les cinq tables CSV normalisées et les synthèses combinées CSV et JSON "
                "exposent exclusivement des agrégats statistiques par indicateur, catégorie, "
                "délai, rubrique et département (avec regroupement AUTRES sous 6 établissements), "
                "sans aucune dénomination d'exploitant, sans SIRET et sans donnée personnelle."
            ),
        ),
        FaqItem(
            question="Sous quelle licence peut-on réutiliser ces données agrégées ?",
            answer=(
                "Les agrégats sont issus des données publiques MTE / DREAL / BRGM (API "
                "Géorisques) et DINUM / INSEE publiées sous Licence Ouverte Etalab v2.0. Ils "
                "peuvent être cités et réutilisés librement avec mention de la source et de la "
                f"date d'instantané ({snapshot_fr})."
            ),
        ),
        FaqItem(
            question=(
                "L'échantillon de 250 établissements est-il représentatif de l'ensemble des ICPE "
                "en France ?"
            ),
            answer=(
                "Non. L'échantillon suit un protocole stratifié non probabiliste limité aux "
                "établissements de France métropolitaine (hors DROM-COM) ayant reçu un APMD en "
                "2025-2026 (régimes Autorisation et Enregistrement uniquement, 0 Déclaration). "
                "Il associe 50 sites pré-sélectionnés par filière (17 logistique 1510, 17 déchets, "
                "16 chimie et agroalimentaire, issus d'un lot distinct de 550 sites) et 200 sites "
                "tirés d'un sondage de 2 700 sites inspectés depuis le 1er janvier 2025, selon "
                "des quotas cibles quasi égaux (16 à 17 par région continentale, plafonné à 6 en "
                "Corse), avec tri priorisant les SIRET renseignés et arrêt précoce dans la "
                "pagination API Géorisques. Ces chiffres ne forment pas un classement national."
            ),
        ),
    )

    related_links = (
        RelatedLink(
            label="Observatoire ICPE (vues agrégées)",
            href="/fr/icpe/",
            description="Navigation agrégée par motif de risque, rubrique et département.",
        ),
        RelatedLink(
            label="Guide juridique mise en demeure L.171-8",
            href="/fr/guides/mise-en-demeure-icpe-l171-8/",
            description="Procédure contradictoire, astreintes, suspension et arrêtés de levée.",
        ),
        RelatedLink(
            label="Documentation API REST et webhooks",
            href="/fr/api/",
            description=(
                "Endpoints, OpenAPI 3.1, jeu public de 250 établissements et webhooks signés."
            ),
        ),
    )

    cta = CtaBlock(
        eyebrow="ESPACE GRATUIT · EXPLORATION ET RÉUTILISATION",
        heading="Surveiller vos premiers SIRET ou demander un cadrage",
        copy=(
            "Ouvrez un espace gratuit jusqu'à 5 SIRET (alertes hebdomadaires, exports CSV et "
            "diagnostic CSV agrégé), ou transmettez un besoin de cadrage sur votre portefeuille."
        ),
        primary_label="Ouvrir un espace gratuit (5 SIRET)",
        primary_href=f"{APP_CONNEXION_URL}?source=barometre",
        secondary_label="Demander un cadrage sur lot",
        secondary_href="/?from=barometre#audit-request-box",
    )

    body_html = "\n\n".join(
        (
            _render_breadcrumbs(breadcrumbs),
            _render_top_band(
                _render_hero(
                    eyebrow="ÉTUDE EXPLORATOIRE · DONNÉES OUVERTES GÉORISQUES",
                    h1=(
                        "Étude exploratoire sur les mises en demeure ICPE (2025-2026) "
                        "— 250 établissements"
                    ),
                    lead=(
                        f"Analyse exploratoire de {_fmt_int(metrics.total_sites)} établissements "
                        "ICPE ayant reçu un arrêté préfectoral de mise en demeure entre le "
                        f"{date_min_fr} et le {date_max_fr} "
                        f"({_fmt_int(metrics.unique_sirets)} SIRET uniques, "
                        f"{_fmt_int(metrics.missing_siret_sites)} sans SIRET renseigné, "
                        f"{_fmt_int(metrics.shared_siret_pairs)} paires à SIRET partagé). Cette "
                        "cohorte stratifiée non probabiliste réunit 50 sites issus d'un amorçage "
                        "sectoriel (550 sites sondés) et 200 sites tirés d'un sondage régional de "
                        f"{_fmt_int(metrics.pool_sites_scanned)} établissements sur l'API "
                        f"Géorisques (instantané du {snapshot_fr})."
                    ),
                    published_date=published_date,
                    meta_extra=f"Instantané Géorisques du {snapshot_fr} · Etalab v2.0",
                ),
                _render_kpi_strip(kpis),
            ),
            (
                '      <article class="prose-article">\n'
                '        <section class="seo-section">\n'
                '          <h2 class="seo-section-heading">'
                "1. Qualité des données Géorisques et lisibilité des PDF</h2>\n"
                "          <p>"
                "L'article R.171-1 du Code de l'environnement prévoit la publication des arrêtés "
                "de mise en demeure sur le site internet des services de l'État dans le "
                "département pendant au moins deux mois. Leur diffusion ouverte sur Géorisques "
                "laisse encore un écart net entre mise en ligne et réutilisation "
                "automatisée. Sur "
                f"{_fmt_int(metrics.total_sites)} arrêtés préfectoraux analysés "
                f"({_fmt_dec(metrics.primary_pdf_mean_pages, 2)} pages en moyenne sur l'ensemble "
                f"des {_fmt_int(metrics.total_sites)} APMD), "
                f"{_fmt_int(metrics.primary_pdf_scanned_count)} "
                f"({_fmt_pct(metrics.primary_pdf_scanned_pct)}) sont des PDF scannés image "
                f"d'une longueur moyenne de "
                f"{_fmt_dec(metrics.primary_pdf_scanned_mean_pages, 2)} pages "
                f"(3,25 pages sur les 24 PDF natifs ; {_fmt_dec(metrics.pdf_mean_pages, 2)} pages "
                f"et {_fmt_dec(metrics.pdf_mean_mb, 3)} Mo sur un sondage volumétrique préalable "
                f"de {_fmt_int(metrics.probe_pdf_count)} PDF)."
                "</p>\n"
                f"{pool_table}\n"
                '          <aside class="callout-rail"><p>'
                "Périmètre d'extraction : OCR structuré sur les arrêtés de police 2025-2026 "
                "(mises en demeure, levées, sanctions) ; rapports d'inspection DREAL indexés par "
                "date avec lien vers le PDF officiel Géorisques."
                "</p></aside>\n"
                "        </section>\n\n"
                '        <section class="seo-section">\n'
                '          <h2 class="seo-section-heading">'
                "2. Typologie des non-conformités extraites</h2>\n"
                "          <p>"
                f"L'analyse recense {_fmt_int(metrics.total_non_conformities)} non-conformités "
                f"distinctes sur {_fmt_int(metrics.total_sites)} établissements "
                f"({_fmt_dec(metrics.ncs_per_site, 2)} par établissement en moyenne, un même "
                "arrêté pouvant cumuler plusieurs prescriptions). La sécurité incendie (151 "
                "constats sur 99 établissements) et la rétention ou confinement des eaux (60 "
                "constats sur 53 établissements) forment le premier bloc."
                "</p>\n"
                "          <p>"
                "La deuxième catégorie, Autres prescriptions techniques (96 constats, soit "
                "17,6 %, sur 62 établissements), regroupe les écarts hors incendie, eau, air, "
                "déchets, bruit et démarches administratives. Une relecture qualitative des 96 "
                "libellés distingue : POI et sécurité des procédés (22), équipements sous "
                "pression (ESP) et tuyauteries (16), électricité et foudre (16), carrières et "
                "stabilité géotechnique (12), suivis environnementaux spécifiques (10), zones "
                "ATEX (6), toitures et génie civil (6), tours aéroréfrigérantes (4) et "
                "obligations d'exploitation diverses (4). Dans les fichiers CSV ouverts, cette "
                "catégorie est isolée sous le groupe "
                "AUTRES_TECHNIQUES ; sur le site, la vue agrégée "
                '<a href="/fr/icpe/motif/regularisation-suspension/">Régularisation et autres '
                "prescriptions</a> (122 établissements, 180 constats) l'associe aux motifs "
                "administratifs et bruit (76 établissements, 84 constats ; 16 sites en commun)."
                "</p>\n"
                f"{cat_svg}\n"
                "        </section>\n\n"
                '        <section class="seo-section">\n'
                '          <h2 class="seo-section-heading">'
                "3. Suivi des échéances publiées, délais et mentions L.171-8</h2>\n"
                "          <p>"
                f"À la date de l'instantané ({snapshot_fr}), "
                f"{_fmt_int(metrics.overdue_count)} des {_fmt_int(metrics.total_sites)} dossiers "
                f"({_fmt_pct(metrics.overdue_pct)}) affichent une échéance dépassée sans arrêté "
                f"de levée publié sur Géorisques, contre "
                f"{fr_count(metrics.open_count, 'dossier en cours', 'dossiers en cours')} "
                f"({_fmt_pct(metrics.open_pct)}, dont 7 sans date limite chiffrée) et "
                f"{fr_count(metrics.lifted_count, 'levée publiée', 'levées publiées')} "
                f"({_fmt_pct(metrics.lifted_pct)}). Ce statut bascule dès le dépassement de la "
                "première échéance de l'arrêté : 18 des 170 dossiers concernés comportent encore "
                f"au moins une prescription postérieure au {snapshot_fr}. Par ailleurs, 66 de "
                "ces 170 sites disposent d'un rapport d'inspection DREAL postérieur à l'APMD, "
                "dont 16 classés conformes lors de l'extraction documentaire. Enfin, la sélection "
                "privilégiant l'APMD le plus récent (57 arrêtés sur 250 ont 90 jours ou moins) "
                "entraîne une censure à droite : les levées publiées passent de 1 sur 57 (0 à "
                "90 jours) à 11 sur 71 (15,5 %) au-delà d'un an. Ce taux mesure donc un état de "
                "publication, jamais une preuve d'infraction persistante."
                "</p>\n"
                "          <p>"
                f"En complément, {fr_count(metrics.suspension_risk_count, 'arrêté', 'arrêtés')} "
                f"({_fmt_pct(metrics.suspension_risk_pct)}) mentionnent un risque de suspension "
                "au titre de l'article L.171-8. Trois des 250 arrêtés classés en mise en demeure "
                "sur Géorisques intègrent directement une amende administrative dans leur "
                "dispositif (15 000 EUR, 10 000 EUR et 6 000 EUR, dont deux sur des manquements "
                "déchets au titre de l'article L.541-2). En revanche, "
                f"{_fmt_int(metrics.sanctioned_count)} arrêté de sanction distinct publié "
                "postérieurement à l'APMD suivi n'apparaît dans l'instantané (1 arrêté de mesures "
                "d'urgence antérieur à l'APMD est classé en catégorie sanction dans l'historique "
                "d'un site, à côté de huit autres arrêtés de mesures d'urgence classés en arrêtés "
                "complémentaires)."
                "</p>\n"
                f"{status_svg}\n"
                '          <p class="muted-note">'
                "Lecture : les trois premiers statuts sont mutuellement exclusifs et totalisent "
                f"100 % des {_fmt_int(metrics.total_sites)} établissements "
                f"({_fmt_int(metrics.overdue_count)} + {_fmt_int(metrics.open_count)} + "
                f"{_fmt_int(metrics.lifted_count)}). La quatrième barre (mention de risque de "
                f"suspension L.171-8 : "
                f"{_fmt_int(metrics.suspension_risk_count)}, soit "
                f"{_fmt_pct(metrics.suspension_risk_pct)}) est un attribut transversal qui se "
                "superpose à ces statuts."
                "</p>\n"
                '          <h3 class="seo-subsection-heading">'
                "Distribution des délais prescrits par l'arrêté</h3>\n"
                f"{deadline_table}\n"
                '          <p class="muted-note">'
                "Note méthodologique : tous les pourcentages du tableau sont calculés sur les "
                f"{_fmt_int(metrics.total_non_conformities)} non-conformités. Les cinq tranches "
                f"mensuelles couvrent les {_fmt_int(month_expressed_ncs)} prescriptions "
                f"assorties d'un délai exprimé en mois : "
                f"{_fmt_int(metrics.short_deadline_ncs_count)} "
                f"({_fmt_pct(metrics.short_deadline_ncs_pct)} des "
                f"{_fmt_int(metrics.total_non_conformities)}, écart de 0,1 point avec 13,1 % + "
                f"48,2 % lié aux arrondis ; soit {_fmt_pct(short_month_of_month_pct)} des "
                f"{_fmt_int(month_expressed_ncs)} délais mensuels) sont fixées à 3 mois ou moins. "
                "La ligne « Date calendaire fixe ou non précisé » "
                f"({_fmt_int(unspecified_total_ncs)} constats) regroupe "
                f"{_fmt_int(metrics.explicit_calendar_deadline_ncs_count)} dates calendaires "
                f"explicites (dont {_fmt_int(metrics.short_calendar_deadline_ncs_count)} situées "
                "à 92 jours ou moins de l'arrêté) et "
                f"{_fmt_int(metrics.truly_unspecified_deadline_ncs_count)} "
                "prescriptions sans délai chiffré."
                "</p>\n"
                "        </section>\n\n"
                '        <section class="seo-section">\n'
                '          <h2 class="seo-section-heading">'
                "4. Composition de l'échantillon par rubrique ICPE et par département</h2>\n"
                "          <p>"
                "Les tableaux ci-dessous décrivent uniquement la composition de cette cohorte "
                f"de {_fmt_int(metrics.total_sites)} établissements tous visés par un APMD "
                "2025-2026 (régimes Autorisation et Enregistrement uniquement, aucun site en "
                "Déclaration, France métropolitaine hors DROM-COM). Elle associe 50 sites "
                "pré-sélectionnés par filière (17 logistique 1510, 17 déchets, 16 chimie et "
                "agroalimentaire, issus d'un lot distinct de 550 sites) et 200 sites tirés d'un "
                f"sondage de {_fmt_int(metrics.pool_sites_scanned)} sites inspectés depuis le "
                "1er janvier 2025, selon des quotas cibles quasi égaux (16 à 17 par région "
                "continentale, plafonné à 6 en Corse, avec report du reliquat). L'extraction "
                "privilégie les sites disposant d'un SIRET à 14 chiffres et s'arrête dès que le "
                "quota est atteint dans l'ordre de pagination de l'API Géorisques. Ces effectifs "
                "ne constituent pas un classement national des secteurs ou départements les plus "
                "contrôlés."
                "</p>\n"
                "          <p>"
                "L'arrêt précoce par quota régional concentre certaines régions sur les premiers "
                "départements renvoyés par l'API : les 15 établissements d'Île-de-France se "
                "situent tous en Seine-et-Marne (77), et l'Eure-et-Loir rassemble 14 "
                "établissements contre 2 dans les Bouches-du-Rhône et 2 dans le Rhône. Un même "
                "établissement relevant souvent de plusieurs rubriques ICPE, la somme des "
                "effectifs par rubrique dépasse 250."
                "</p>\n"
                '          <h3 class="seo-subsection-heading">'
                "Principales rubriques ICPE de l'échantillon</h3>\n"
                f"{rub_table}\n"
                '          <p class="muted-note">'
                "Effectifs non additifs (un établissement peut relever de plusieurs rubriques). "
                "Au 10e rang de l'échantillon, les rubriques 2662 et 2663 sont ex aequo "
                "(24 établissements et 48 non-conformités chacune) ; la rubrique 2663 est "
                "présentée dans cette table."
                "</p>\n"
                '          <h3 class="seo-subsection-heading">'
                f"Départements comptant au moins {MIN_DEPARTMENT_SITES} établissements dans "
                f"l'échantillon ({len(metrics.top_departments)} sur "
                f"{_fmt_int(metrics.departments_covered)})</h3>\n"
                f"{dept_table}\n"
                '          <p class="muted-note">'
                "Par précaution contre la ré-identification indirecte, les "
                f"{_fmt_int(other_depts.departments_count)} départements comptant moins de "
                f"{MIN_DEPARTMENT_SITES} établissements ({_fmt_int(other_depts.sites_count)} "
                f"établissements, {_fmt_int(other_depts.non_conformities_count)} "
                "non-conformités) sont regroupés dans la ligne AUTRES du fichier "
                "barometre_icpe_2026_departements_echantillon.csv."
                "</p>\n"
                "        </section>\n\n"
                '        <section class="seo-section">\n'
                '          <h2 class="seo-section-heading">'
                "5. Protocole de collecte et téléchargement open data (Etalab v2.0)</h2>\n"
                "          <p>"
                f"Les agrégats proviennent d'un instantané daté du {snapshot_fr} collecté via "
                "l'API Géorisques (MTE / DREAL / BRGM) et l'API Recherche d'entreprises "
                "(DINUM / INSEE) sous Licence Ouverte Etalab v2.0. Le protocole en deux étapes "
                "(50 sites ciblés par filière et 200 sites à quotas régionaux quasi égaux, "
                "plafonné à 6 en Corse, PDF limités à 15 Mo) reconstitue l'historique "
                "documentaire publié à cette date : il s'agit d'une étude exploratoire "
                "ponctuelle, non d'un panel probabiliste. L'extraction OCR et la catégorisation "
                "sont automatisées et indicatives, sans mesure formelle de précision et de rappel "
                "sur échantillon annoté humain à ce stade exploratoire. Les grands agrégats "
                "(effectifs, catégories, délais, rubriques, départements) sont publiés dans les "
                "tables ouvertes ci-dessous sans nom d'entreprise, sans SIRET et sans donnée "
                "personnelle ; la ventilation en neuf sous-thèmes des 96 constats « Autres "
                "prescriptions techniques » relève de contrôles complémentaires documentés "
                "dans l'étude."
                "</p>\n"
                '          <h3 class="seo-subsection-heading">'
                "Tables CSV normalisées (UTF-8 sans BOM, compatibles data.gouv.fr)</h3>\n"
                '          <ul class="prose-list">\n'
                f"{tidy_csv_links_html}\n"
                "          </ul>\n"
                '          <h3 class="seo-subsection-heading">'
                "Synthèses combinées et documentation des sources</h3>\n"
                '          <ul class="prose-list">\n'
                '            <li><a href="/data/barometre_icpe_2026_agregat.csv">'
                "barometre_icpe_2026_agregat.csv</a> — Table combinée rétrocompatible "
                "(UTF-8 sans BOM, dénominateurs explicites)</li>\n"
                '            <li><a href="/data/barometre_icpe_2026_agregat.json">'
                "barometre_icpe_2026_agregat.json</a> — Synthèse JSON avec métadonnées "
                "méthodologiques et plan d'échantillonnage</li>\n"
                f'            <li><a href="{DATAGOUV_DATASET_URL}" target="_blank" '
                'rel="noopener noreferrer">Jeu de données publié sur data.gouv.fr</a> — '
                "Accès aux 5 tables CSV et à l'explorateur tabulaire Etalab</li>\n"
                f'            <li><a href="{DATAGOUV_REUSE_URL}" target="_blank" '
                'rel="noopener noreferrer">Fiche de réutilisation officielle sur data.gouv.fr'
                "</a> — Rattachée à l'API Géorisques (BRGM) et à l'API Recherche d'entreprises"
                "</li>\n"
                '            <li><a href="/sources">'
                "Consulter le détail des sources officielles et de la licence Etalab v2.0"
                "</a></li>\n"
                "          </ul>\n"
                '          <aside class="callout-rail"><p>'
                "Clause de non-opposabilité : VigilSite est un service privé indépendant, non "
                "affilié à l'État français. Ces agrégats forment un repère exploratoire : "
                "pour toute analyse juridique, assurantielle ou foncière, seul l'arrêté PDF "
                "officiel publié sur Géorisques (art. R.171-1) fait foi."
                "</p></aside>\n"
                "        </section>\n"
                "      </article>"
            ),
            _render_faqs(faqs),
            _render_related_links(related_links),
        )
    )

    dataset_distributions = [
        {
            "@type": "DataDownload",
            "encodingFormat": "text/csv",
            "name": desc,
            "contentUrl": f"{SITE_BASE_URL}/data/datagouv/{fname}",
        }
        for fname, desc in DATAGOUV_TIDY_CSV_SPECS
    ] + [
        {
            "@type": "DataDownload",
            "encodingFormat": "text/csv",
            "name": "Synthèse combinée CSV (UTF-8 sans BOM)",
            "contentUrl": f"{SITE_BASE_URL}/data/barometre_icpe_2026_agregat.csv",
        },
        {
            "@type": "DataDownload",
            "encodingFormat": "application/json",
            "name": "Synthèse structurée JSON et métadonnées méthodologiques",
            "contentUrl": f"{SITE_BASE_URL}/data/barometre_icpe_2026_agregat.json",
        },
    ]

    graph: tuple[dict[str, Any], ...] = (
        _organization_node(),
        {
            "@type": "Article",
            "@id": f"{canonical_url}#article",
            "url": canonical_url,
            "headline": (
                "Étude exploratoire sur les mises en demeure ICPE (2025-2026) — 250 établissements"
            ),
            "description": meta_description,
            "image": BAROMETRE_COVER_URL,
            "inLanguage": "fr-FR",
            "datePublished": published_date,
            "dateModified": published_date,
            "author": {"@id": f"{SITE_BASE_URL}/#organization"},
            "publisher": {"@id": f"{SITE_BASE_URL}/#organization"},
            "mainEntityOfPage": canonical_url,
        },
        {
            "@type": "Dataset",
            "@id": f"{canonical_url}#dataset",
            "name": (
                "Étude exploratoire APMD ICPE 2025-2026 — 250 établissements (agrégats anonymisés)"
            ),
            "description": (
                "Agrégats statistiques anonymisés issus d'un échantillon stratifié non "
                "probabiliste de 250 établissements ICPE (246 SIRET uniques, instantané du "
                f"{snapshot_fr}) : lisibilité des PDF, "
                f"{metrics.total_non_conformities} non-conformités, délais et composition "
                "par rubrique et département (zéro nom d'entreprise, zéro SIRET, zéro donnée "
                "personnelle)."
            ),
            "inLanguage": "fr-FR",
            "spatialCoverage": "France métropolitaine",
            "isAccessibleForFree": True,
            "license": ETALAB_LICENSE_URL,
            "sameAs": DATAGOUV_ORG_URL if metrics.is_exhaustive_census else DATAGOUV_DATASET_URL,
            "isBasedOn": DATAGOUV_BRGM_ICPE_DATASET_URL,
            "creator": {"@id": f"{SITE_BASE_URL}/#organization"},
            "distribution": dataset_distributions,
        },
        _breadcrumb_ld_node(breadcrumbs, canonical_url),
        _faq_ld_node(faqs),
    )

    meta = PageMeta(
        slug=slug,
        title=title,
        meta_description=meta_description,
        schema_type="Article",
        published_date=published_date,
        breadcrumbs=breadcrumbs,
        json_ld_graph=graph,
        canonical_url=canonical_url,
        og_image=BAROMETRE_COVER_URL,
    )
    return meta, render_page_shell(meta, body_html, cta_html=_render_cta(cta))


def _render_observatory_master(
    metrics: ObservatoryMetrics,
    published_date: str,
) -> tuple[PageMeta, str]:
    """Render the master Observatory hub /fr/icpe/ linking all motifs, rubriques, depts, guides."""
    slug = "fr/icpe"
    canonical_url = f"{SITE_BASE_URL}/{slug}/"
    title = "Base ICPE : liste, carte et mises en demeure · VIGILSITE"
    meta_description = (
        f"Base ICPE et observatoire agrégé de {_fmt_int(metrics.total_sites)} établissements "
        f"sur {_fmt_int(metrics.departments_covered)} départements : liste par rubrique, motif "
        "et territoire. Sources Géorisques Etalab v2.0."
    )
    breadcrumbs = (
        BreadcrumbItem("Accueil", "/"),
        BreadcrumbItem("Observatoire ICPE", None),
    )
    snapshot_fr = format_french_date(metrics.snapshot_date)

    kpis = (
        KpiItem(_fmt_int(metrics.total_sites), "Établissements ICPE analysés"),
        KpiItem(_fmt_int(metrics.departments_covered), "Départements couverts"),
        KpiItem(_fmt_int(metrics.total_non_conformities), "Non-conformités structurées"),
        KpiItem(_fmt_pct(metrics.overdue_pct), "Échéances dépassées sans levée publiée"),
    )

    motif_cards = "\n".join(
        f'          <a class="hub-card" href="/fr/icpe/motif/{_esc_attr(m.slug)}/">\n'
        f'            <span class="hub-card-eyebrow">MOTIF · {_esc_text(m.short_label_fr.upper())}'
        "</span>\n"
        f'            <span class="hub-card-title">{_esc_text(m.label_fr)}</span>\n'
        f'            <span class="hub-card-meta">'
        f"{fr_count(m.sites_count, 'établissement', 'établissements')} · "
        f"{fr_count(m.non_conformities_count, 'non-conformité', 'non-conformités')} · "
        f"{fr_count(m.suspension_risk_sites_count, 'risque L.171-8', 'risques L.171-8')}</span>\n"
        "          </a>"
        for m in metrics.motifs
    )

    rubrique_cards = "\n".join(
        f'          <a class="hub-card" href="/fr/icpe/rubrique/{_esc_attr(r.code)}/">\n'
        f'            <span class="hub-card-eyebrow">RUBRIQUE {_esc_text(r.code)}</span>\n'
        f'            <span class="hub-card-title">{_esc_text(r.short_label_fr)}</span>\n'
        f'            <span class="hub-card-meta">'
        f"{fr_count(r.sites_count, 'établissement', 'établissements')} · "
        f"{fr_count(r.non_conformities_count, 'non-conformité', 'non-conformités')} · "
        f"{fr_count(r.overdue_sites_count, 'échéance dépassée', 'échéances dépassées')}"
        "</span>\n"
        "          </a>"
        for r in metrics.observatory_rubriques
    )

    dept_cards = "\n".join(
        f'          <a class="hub-card" href="/fr/icpe/departement/{_esc_attr(d.slug)}/">\n'
        f'            <span class="hub-card-eyebrow">DÉPARTEMENT {_esc_text(d.code)} · '
        f"{_esc_text(d.dreal_authority)}</span>\n"
        f'            <span class="hub-card-title">{_esc_text(d.name_fr)}</span>\n'
        f'            <span class="hub-card-meta">'
        f"{fr_count(d.sites_count, 'établissement', 'établissements')} · "
        f"{fr_count(d.non_conformities_count, 'non-conformité', 'non-conformités')} · "
        f"{fr_count(d.suspension_risk_sites_count, 'risque L.171-8', 'risques L.171-8')}</span>\n"
        "          </a>"
        for d in metrics.top_departments
    )

    guide_cards = "\n".join(
        (
            '          <a class="hub-card" href="/fr/etudes/barometre-apmd-icpe-2026/">\n'
            '            <span class="hub-card-eyebrow">'
            f"{'BAROMÈTRE NATIONAL' if metrics.is_exhaustive_census else 'ÉTUDE EMPIRIQUE'}"
            "</span>\n"
            '            <span class="hub-card-title">'
            + (
                "Baromètre national APMD ICPE 2025-2026"
                if metrics.is_exhaustive_census
                else "Étude exploratoire APMD ICPE 2025-2026"
            )
            + "</span>\n"
            '            <span class="hub-card-meta">Graphiques SVG, statistiques OCR et exports '
            "CSV/JSON ouverts</span>\n"
            "          </a>",
            '          <a class="hub-card" href="/fr/guides/mise-en-demeure-icpe-l171-8/">\n'
            '            <span class="hub-card-eyebrow">GUIDE RÉGLEMENTAIRE</span>\n'
            '            <span class="hub-card-title">Mise en demeure ICPE (L.171-7 et L.171-8)'
            "</span>\n"
            '            <span class="hub-card-meta">Délais, astreintes, suspension et levées'
            "</span>\n"
            "          </a>",
            '          <a class="hub-card" href="/fr/guides/rubrique-1510-entrepot-incendie/">\n'
            '            <span class="hub-card-eyebrow">GUIDE SECTORIEL</span>\n'
            '            <span class="hub-card-title">'
            "Guide ICPE 1510 : entrepôts et incendie</span>\n"
            '            <span class="hub-card-meta">AM 11/04/2017, sprinklage, rétention et SDIS'
            "</span>\n"
            "          </a>",
            '          <a class="hub-card" href="/fr/guides/audit-icpe-due-diligence-ssp-ma/">\n'
            '            <span class="hub-card-eyebrow">GUIDE DUE DILIGENCE</span>\n'
            '            <span class="hub-card-title">Audit ICPE : due diligence SSP et cession'
            "</span>\n"
            '            <span class="hub-card-meta">Croisement SIRET, BASIAS, BASOL et DREAL'
            "</span>\n"
            "          </a>",
            '          <a class="hub-card" href="/fr/guides/basias-basol-casias-icpe/">\n'
            '            <span class="hub-card-eyebrow">GUIDE BASES PUBLIQUES</span>\n'
            '            <span class="hub-card-title">BASIAS, BASOL, CASIAS, SIS et Base ICPE'
            "</span>\n"
            '            <span class="hub-card-meta">Croiser les 4 référentiels en audit sols'
            "</span>\n"
            "          </a>",
            '          <a class="hub-card" href="/fr/guides/porter-a-connaissance-icpe/">\n'
            '            <span class="hub-card-eyebrow">GUIDE PROCÉDURE</span>\n'
            '            <span class="hub-card-title">Porter à connaissance ICPE (R.181-46)'
            "</span>\n"
            '            <span class="hub-card-meta">Modification notable, substantielle et DREAL'
            "</span>\n"
            "          </a>",
            '          <a class="hub-card" href="/fr/guides/inspection-icpe-dreal/">\n'
            '            <span class="hub-card-eyebrow">GUIDE CONTRÔLE</span>\n'
            '            <span class="hub-card-title">Inspection ICPE DREAL et suites'
            "</span>\n"
            '            <span class="hub-card-meta">Visite, contradictoire L.171-6 et APMD'
            "</span>\n"
            "          </a>",
            '          <a class="hub-card" href="/fr/guides/garanties-financieres-icpe/">\n'
            '            <span class="hub-card-eyebrow">GUIDE RÉFORME</span>\n'
            '            <span class="hub-card-title">Garanties financières ICPE (L.516-1)'
            "</span>\n"
            '            <span class="hub-card-meta">Loi Industrie Verte, décret 2024-742 et Seveso'
            "</span>\n"
            "          </a>",
        )
    )

    other_depts = metrics.other_departments_summary
    motif_sites_sum = sum(m.sites_count for m in metrics.motifs)
    rub_sites_sum = sum(r.sites_count for r in metrics.observatory_rubriques)
    top_dept_sites_sum = sum(d.sites_count for d in metrics.top_departments)

    faqs = (
        FaqItem(
            question="Que recense l'Observatoire ICPE VigilSite ?",
            answer=(
                f"L'observatoire agrège les statistiques issues de {_fmt_int(metrics.total_sites)} "
                "dossiers d'arrêtés préfectoraux de mise en demeure (APMD) extraits de Géorisques "
                f"sur {_fmt_int(metrics.departments_covered)} départements métropolitains, "
                "ventilés par motif de risque, rubrique ICPE et territoire."
            ),
        ),
        FaqItem(
            question=(
                "Pourquoi les pages de l'observatoire ne listent-elles aucun nom d'entreprise ?"
            ),
            answer=(
                "Par rigueur méthodologique sur un instantané daté, toutes les pages publiques de "
                "l'observatoire présentent exclusivement des indicateurs agrégés et anonymisés. "
                "La consultation par SIRET individuel renvoie systématiquement vers l'arrêté PDF "
                "officiel dans le portail de démonstration."
            ),
        ),
        FaqItem(
            question=(
                f"Comment sont sélectionnés les {len(metrics.top_departments)} départements "
                "disposant d'une page dédiée ?"
            ),
            answer=(
                (
                    "Par précaution contre la ré-identification indirecte, tous les "
                    "départements comptant au moins "
                    f"{MIN_DEPARTMENT_SITES} établissements sous APMD 2025-2026 disposent "
                    f"d'une page dédiée ({_fmt_int(top_dept_sites_sum)} sites). Les "
                    f"{_fmt_int(other_depts.departments_count)} départements sous ce seuil "
                    f"({_fmt_int(other_depts.sites_count)} sites) figurent sous AUTRES dans "
                    "l'export ouvert."
                )
                if metrics.is_exhaustive_census
                else (
                    "Par précaution contre la ré-identification indirecte, seuls les "
                    f"départements comptant au moins {MIN_DEPARTMENT_SITES} établissements dans "
                    f"l'échantillon disposent d'une page dédiée ({_fmt_int(top_dept_sites_sum)} "
                    f"sites au total). Les {_fmt_int(other_depts.departments_count)} autres "
                    f"départements ({_fmt_int(other_depts.sites_count)} sites) sont regroupés "
                    "sous AUTRES dans l'export ouvert. Ces petits effectifs restent descriptifs "
                    "et ne forment pas un classement territorial."
                )
            ),
        ),
        FaqItem(
            question="Peut-on surveiller un portefeuille de SIRET sur toute la France ?",
            answer=(
                "En France métropolitaine, oui (hors DROM-COM / DEAL). Le périmètre de veille "
                "couvre l'ensemble des DREAL et la DRIEAT via API Géorisques, avec livraison par "
                "export CSV, API REST JSON, Webhook ou contrat MCP."
            ),
        ),
    )

    cta = CtaBlock(
        eyebrow="ESPACE GRATUIT · VEILLE PAR PORTEFEUILLE SIRET",
        heading=(
            "Passer des agrégats nationaux au suivi de vos sites"
            if metrics.is_exhaustive_census
            else "Passer des agrégats exploratoires au suivi de vos sites"
        ),
        copy=(
            "Ouvrez un espace gratuit jusqu'à 5 SIRET (alertes hebdomadaires, exports CSV et "
            "diagnostic CSV agrégé), ou demandez un cadrage sur votre portefeuille."
        ),
        primary_label="Ouvrir un espace gratuit (5 SIRET)",
        primary_href=f"{APP_CONNEXION_URL}?source=observatoire",
        secondary_label="Voir les tarifs ou demander un cadrage",
        secondary_href="/?from=observatoire#audit-request-box",
    )

    obs_lead = (
        (
            "Observatoire agrégé et anonymisé issu du recensement national des "
            "installations classées (Géorisques) sur "
            f"{_fmt_int(metrics.total_sites)} établissements ICPE visés par un APMD 2025-2026 "
            f"({_fmt_int(metrics.unique_sirets)} SIRET uniques, "
            f"{_fmt_int(metrics.total_non_conformities)} non-conformités, parmi "
            f"{_fmt_int(metrics.national_ae_sites_total)} sites Autorisation et Enregistrement) : "
            "explorez la répartition par motif de risque, rubrique réglementaire et département."
        )
        if metrics.is_exhaustive_census
        else (
            "Observatoire agrégé et anonymisé issu de la base publique des "
            "installations classées (Géorisques) sur un échantillon exploratoire "
            f"non probabiliste de {_fmt_int(metrics.total_sites)} établissements ICPE "
            f"visés par un APMD 2025-2026 ({_fmt_int(metrics.unique_sirets)} SIRET "
            f"uniques, {_fmt_int(metrics.total_non_conformities)} non-conformités) : "
            "explorez la répartition par motif de risque, rubrique réglementaire et "
            "département (DREAL et DRIEAT)."
        )
    )
    obs_scanned_sentence = (
        f"{_fmt_pct(metrics.primary_pdf_scanned_pct)} des arrêtés de mise en demeure 2025-2026 "
        "recensés au niveau national sont publiés en PDF scannés image sans texte exploitable."
        if metrics.is_exhaustive_census
        else (
            "90,4 % des arrêtés de mise en demeure analysés dans l'échantillon sont publiés en "
            "PDF scannés image sans texte exploitable."
        )
    )
    obs_dept_note = (
        (
            f"Ces {len(metrics.top_departments)} territoires regroupent "
            f"{_fmt_int(top_dept_sites_sum)} sites sous APMD 2025-2026 ; les "
            f"{_fmt_int(other_depts.departments_count)} départements sous le seuil de "
            f"{MIN_DEPARTMENT_SITES} établissements ({_fmt_int(other_depts.sites_count)} sites) "
            "figurent sous AUTRES dans l'export ouvert."
        )
        if metrics.is_exhaustive_census
        else (
            f"Ces {len(metrics.top_departments)} territoires regroupent "
            f"{_fmt_int(top_dept_sites_sum)} sites ; les "
            f"{_fmt_int(other_depts.departments_count)} autres départements "
            f"({_fmt_int(other_depts.sites_count)} sites à moins de {MIN_DEPARTMENT_SITES} "
            "établissements) figurent sous AUTRES dans l'export ouvert. Répartition issue "
            "d'une pagination API à arrêt précoce, sans valeur de classement national."
        )
    )
    obs_guides_heading = (
        "Baromètre national et guides de référence"
        if metrics.is_exhaustive_census
        else "Étude exploratoire et guides de référence"
    )

    body_html = "\n\n".join(
        (
            _render_breadcrumbs(breadcrumbs),
            _render_top_band(
                _render_hero(
                    eyebrow="BASE ICPE · OBSERVATOIRE AGRÉGÉ",
                    h1="Base ICPE : liste par rubrique, cartographie et mises en demeure",
                    lead=obs_lead,
                    published_date=published_date,
                    meta_extra=f"Instantané du {snapshot_fr} · Zéro nom d'entreprise",
                ),
                _render_kpi_strip(kpis),
            ),
            (
                '      <section class="seo-section" aria-labelledby="base-icpe-heading">\n'
                '        <h2 id="base-icpe-heading" class="seo-section-heading">'
                "Interroger la base de données ICPE au-delà des PDF scannés</h2>\n"
                '        <div class="prose-article">\n'
                "          <p>La base nationale des installations classées (Base ICPE) diffusée "
                "sur Géorisques recense le régime administratif, les rubriques, le statut Seveso "
                "ou IED ainsi que les rapports d'inspection et arrêtés préfectoraux. En pratique, "
                "le contrôle d'un portefeuille d'actifs ou d'un territoire reste freiné par un "
                f"verrou documentaire : {obs_scanned_sentence}</p>\n"
                "          <p>Cette page rassemble les agrégats publics par motif, sur "
                f"{len(metrics.observatory_rubriques)} rubriques clés et sur "
                f"{len(metrics.top_departments)} départements. Pour consulter la cartographie "
                "interactive par établissement ou tester la recherche par SIRET, accédez au "
                '<a href="/#sandbox">portail interactif VigilSite</a>, ou comparez la Base ICPE '
                "avec les référentiels sols dans le guide "
                '<a href="/fr/guides/basias-basol-casias-icpe/">'
                "BASIAS, BASOL, CASIAS et ICPE</a>.</p>\n"
                "        </div>\n"
                "      </section>"
            ),
            (
                '      <section class="seo-section" aria-labelledby="motifs-heading">\n'
                '        <h2 id="motifs-heading" class="seo-section-heading">'
                "Explorer par motif de non-conformité</h2>\n"
                '        <div class="hub-card-grid">\n'
                f"{motif_cards}\n"
                "        </div>\n"
                '        <p class="muted-note">'
                "Effectifs non additifs : un même site peut cumuler plusieurs motifs "
                f"({_fmt_int(motif_sites_sum)} occurrences pour {_fmt_int(metrics.total_sites)} "
                "établissements). Les mentions « risque L.171-8 » désignent le risque de "
                "suspension ; une échéance dépassée sans levée publiée ne prouve pas une "
                "infraction persistante."
                "</p>\n"
                "      </section>"
            ),
            (
                '      <section class="seo-section" aria-labelledby="rubriques-heading">\n'
                '        <h2 id="rubriques-heading" class="seo-section-heading">'
                "Principales rubriques ICPE observées</h2>\n"
                '        <div class="hub-card-grid">\n'
                f"{rubrique_cards}\n"
                "        </div>\n"
                '        <p class="muted-note">'
                "Effectifs non additifs : un établissement multi-rubriques apparaît dans chaque "
                f"rubrique détenue ({_fmt_int(rub_sites_sum)} occurrences cumulées sur les "
                f"{len(metrics.observatory_rubriques)} rubriques suivies)."
                "</p>\n"
                "      </section>"
            ),
            (
                '      <section class="seo-section" aria-labelledby="depts-heading">\n'
                '        <h2 id="depts-heading" class="seo-section-heading">'
                f"Départements suivis ({len(metrics.top_departments)} territoires à "
                f"{MIN_DEPARTMENT_SITES} établissements ou plus)</h2>\n"
                '        <div class="hub-card-grid">\n'
                f"{dept_cards}\n"
                "        </div>\n"
                f'        <p class="muted-note">{_esc_text(obs_dept_note)}</p>\n'
                "      </section>"
            ),
            (
                '      <section class="seo-section" aria-labelledby="guides-heading">\n'
                f'        <h2 id="guides-heading" class="seo-section-heading">'
                f"{_esc_text(obs_guides_heading)}</h2>\n"
                '        <div class="hub-card-grid">\n'
                f"{guide_cards}\n"
                "        </div>\n"
                "      </section>"
            ),
            _render_faqs(faqs),
        )
    )

    graph: tuple[dict[str, Any], ...] = (
        _organization_node(),
        {
            "@type": "CollectionPage",
            "@id": f"{canonical_url}#page",
            "url": canonical_url,
            "name": title,
            "description": meta_description,
            "inLanguage": "fr-FR",
            "datePublished": published_date,
            "dateModified": published_date,
            "publisher": {"@id": f"{SITE_BASE_URL}/#organization"},
        },
        {
            "@type": "Dataset",
            "@id": f"{canonical_url}#dataset",
            "name": "Observatoire agrégé des mises en demeure ICPE France métropolitaine",
            "description": meta_description,
            "inLanguage": "fr-FR",
            "spatialCoverage": "France métropolitaine",
            "isAccessibleForFree": True,
            "license": ETALAB_LICENSE_URL,
            "sameAs": DATAGOUV_ORG_URL if metrics.is_exhaustive_census else DATAGOUV_DATASET_URL,
            "isBasedOn": DATAGOUV_BRGM_ICPE_DATASET_URL,
            "creator": {"@id": f"{SITE_BASE_URL}/#organization"},
            "distribution": [
                {
                    "@type": "DataDownload",
                    "encodingFormat": "text/csv",
                    "contentUrl": f"{SITE_BASE_URL}/data/barometre_icpe_2026_agregat.csv",
                },
                {
                    "@type": "DataDownload",
                    "encodingFormat": "application/json",
                    "contentUrl": f"{SITE_BASE_URL}/data/barometre_icpe_2026_agregat.json",
                },
            ],
        },
        _breadcrumb_ld_node(breadcrumbs, canonical_url),
        _faq_ld_node(faqs),
    )

    meta = PageMeta(
        slug=slug,
        title=title,
        meta_description=meta_description,
        schema_type="CollectionPage",
        published_date=published_date,
        breadcrumbs=breadcrumbs,
        json_ld_graph=graph,
        canonical_url=canonical_url,
    )
    return meta, render_page_shell(meta, body_html, cta_html=_render_cta(cta))


def _render_motif_hub(
    motif: MotifMetrics,
    spec: MotifSpec,
    metrics: ObservatoryMetrics,
    top_dept_slugs: dict[str, str],
    published_date: str,
) -> tuple[PageMeta, str]:
    """Render one of the four strictly aggregated Risk Motif Observatory hubs."""
    slug = f"fr/icpe/motif/{motif.slug}"
    canonical_url = f"{SITE_BASE_URL}/{slug}/"
    snapshot_fr = format_french_date(metrics.snapshot_date)
    meta_description = (
        f"Observatoire ICPE {spec.meta_topic_fr} : "
        f"{fr_count(motif.sites_count, 'établissement', 'établissements')} "
        f"({_fmt_pct(motif.sites_share_pct)}), "
        f"{fr_count(motif.non_conformities_count, 'non-conformité', 'non-conformités')} et "
        f"{fr_count(motif.suspension_risk_sites_count, 'risque L.171-8', 'risques L.171-8')}."
    )
    breadcrumbs = (
        BreadcrumbItem("Accueil", "/"),
        BreadcrumbItem("Observatoire ICPE", "/fr/icpe/"),
        BreadcrumbItem(spec.short_label_fr, None),
    )

    kpis = (
        KpiItem(
            _fmt_int(motif.sites_count),
            f"Établissements concernés ({_fmt_pct(motif.sites_share_pct)} "
            f"{'du recensement' if metrics.is_exhaustive_census else "de l'échantillon"})",
        ),
        KpiItem(
            _fmt_int(motif.non_conformities_count),
            _fr_label(
                motif.non_conformities_count,
                "Non-conformité extraite sur ce motif",
                "Non-conformités extraites sur ce motif",
            ),
        ),
        KpiItem(
            _fmt_int(motif.overdue_sites_count),
            _fr_label(
                motif.overdue_sites_count,
                "Échéance dépassée sans levée publiée",
                "Échéances dépassées sans levée publiée",
            ),
        ),
        KpiItem(
            _fmt_int(motif.suspension_risk_sites_count),
            _fr_label(
                motif.suspension_risk_sites_count,
                "Établissement citant un risque de suspension L.171-8",
                "Établissements citant un risque de suspension L.171-8",
            ),
        ),
    )

    chart_html = _render_category_slice_svg(
        title=f"Sous-catégories observées : {spec.short_label_fr}",
        categories=motif.category_breakdown,
    )

    shown_rubs = _take_top_with_ties(motif.top_rubriques, limit=6)
    rub_rows: list[tuple[str, str, str]] = []
    for code, count in shown_rubs:
        if code in RUBRIQUE_SPECS:
            code_cell = (
                f'<a href="/fr/icpe/rubrique/{_esc_attr(code)}/">Rubrique {_esc_text(code)}</a>'
            )
        else:
            code_cell = f"Rubrique {_esc_text(code)}"
        rub_rows.append(
            (
                code_cell,
                _esc_text(_rubrique_label(code, allow_fallback=metrics.is_exhaustive_census)),
                _esc_text(_fmt_int(count)),
            )
        )
    rub_table = _render_table(
        headers=("Rubrique ICPE", "Intitulé nomenclature", "Établissements concernés"),
        rows=rub_rows,
        raw_html_cells=True,
    )

    eligible_depts = [pair for pair in motif.top_departments if pair[1] >= MIN_CROSSTAB_SITES]
    hidden_depts_count = len(motif.top_departments) - len(eligible_depts)
    shown_depts = _take_top_with_ties(eligible_depts, limit=6)
    dept_rows: list[tuple[str, str, str]] = []
    for code, count in shown_depts:
        dspec = _department_spec(code)
        if code in top_dept_slugs:
            dept_cell = (
                f'<a href="/fr/icpe/departement/{_esc_attr(top_dept_slugs[code])}/">'
                f"{_esc_text(dspec.name_fr)} ({_esc_text(code)})</a>"
            )
        else:
            dept_cell = f"{_esc_text(dspec.name_fr)} ({_esc_text(code)})"
        dept_rows.append((dept_cell, _esc_text(dspec.dreal_authority), _esc_text(_fmt_int(count))))
    dept_table = _render_table(
        headers=("Département", "Autorité d'inspection", "Établissements concernés"),
        rows=dept_rows,
        raw_html_cells=True,
    )
    if metrics.is_exhaustive_census:
        dept_tie_note = (
            f"Seuls les départements à {MIN_CROSSTAB_SITES} établissements ou plus sur ce motif "
            f"sont affichés ({len(shown_depts)} lignes affichées ; "
            f"{fr_count(hidden_depts_count, 'département', 'départements')} sous ce seuil non "
            "détaillés). Les liens renvoient vers les départements comptant au moins "
            f"{MIN_DEPARTMENT_SITES} établissements sous APMD 2025-2026."
        )
    else:
        dept_tie_note = (
            f"Seuls les départements à {MIN_CROSSTAB_SITES} établissements ou plus sur ce motif "
            f"sont affichés, avec tous les ex aequo au seuil de coupure ({len(shown_depts)} "
            f"lignes affichées ; {fr_count(hidden_depts_count, 'département', 'départements')} "
            f"à moins de {MIN_CROSSTAB_SITES} sites non détaillés). Les liens renvoient vers les "
            f"départements comptant au moins {MIN_DEPARTMENT_SITES} sites sur le panel global. "
            "Répartition soumise à l'arrêt précoce de pagination API, sans valeur de classement "
            "national."
        )

    admin_extra = ""
    if motif.key == "ADMIN":
        scope_noun = (
            "du recensement national"
            if metrics.is_exhaustive_census
            else ("de l'échantillon global")
        )
        admin_extra = (
            "          <p>"
            f"À l'échelle des {_fmt_int(metrics.total_sites)} établissements {scope_noun}, "
            f"{fr_count(metrics.suspension_risk_count, 'arrêté', 'arrêtés')} "
            f"({_fmt_pct(metrics.suspension_risk_pct)}) mentionnent explicitement un risque de "
            "suspension d'activité en application de l'article L.171-8 (attribut transversal à "
            "tous les motifs), dont "
            f"{_fmt_int(motif.suspension_risk_sites_count)} sur ce périmètre."
            "</p>\n"
            "          <p>"
            "Pour l'analyse complète du cadre juridique, des délais et des sanctions, "
            "consulter la page de référence "
            '<a href="/fr/guides/mise-en-demeure-icpe-l171-8/">'
            "Arrêté de mise en demeure ICPE (L.171-7 et L.171-8)</a>."
            "</p>\n"
        )

    related_links = (
        RelatedLink(
            label=spec.related_guide_label,
            href=spec.related_guide_href,
            description="Cadre juridique, délais de conformité et points de contrôle DREAL.",
        ),
        RelatedLink(
            label=spec.related_solution_label,
            href=spec.related_solution_href,
            description="Intégrer la veille sur ce motif dans vos processus métier.",
        ),
        RelatedLink(
            label=(
                "Baromètre national APMD ICPE 2025-2026"
                if metrics.is_exhaustive_census
                else "Étude exploratoire APMD ICPE 2025-2026"
            ),
            href="/fr/etudes/barometre-apmd-icpe-2026/",
            description="Méthodologie complète et téléchargements CSV / JSON agrégés.",
        ),
    )

    cta = CtaBlock(
        eyebrow="ESPACE GRATUIT · ALERTES PAR MOTIF DE RISQUE",
        heading=f"Détecter les arrêtés « {spec.short_label_fr} » sur vos SIRET",
        copy=(
            "Ouvrez un espace gratuit jusqu'à 5 SIRET pour suivre les mises en demeure "
            "pertinentes sur votre portefeuille, ou demandez un cadrage dédié."
        ),
        primary_label="Ouvrir un espace gratuit (5 SIRET)",
        primary_href=f"{APP_CONNEXION_URL}?source=obs-motif-{motif.key.lower()}",
        secondary_label="Demander un cadrage sur lot",
        secondary_href=f"/?from=obs-motif-{motif.key.lower()}#audit-request-box",
    )

    motif_sites_txt = fr_count(
        motif.sites_count, "établissement concerné", "établissements concernés"
    )
    motif_seveso_txt = fr_count(
        motif.seveso_sites_count, "site classé Seveso", "sites classés Seveso"
    )
    motif_ied_txt = fr_count(motif.ied_sites_count, "installation IED", "installations IED")
    motif_ov_txt = fr_count(
        motif.overdue_sites_count,
        "échéance dépassée sans levée publiée",
        "échéances dépassées sans levée publiée",
    )
    motif_open_txt = fr_count(motif.open_sites_count, "dossier en cours", "dossiers en cours")
    motif_lift_txt = fr_count(motif.lifted_sites_count, "levée publiée", "levées publiées")

    motif_excl_txt = fr_count(motif.exclusive_sites_count, "ne porte que", "ne portent que")
    motif_multi_pct = _fmt_pct(_pct(motif.multi_motif_sites_count, motif.sites_count))
    if metrics.is_exhaustive_census:
        motif_lead = (
            f"Synthèse nationale agrégée des non-conformités portant sur {spec.meta_topic_fr} "
            f"au sein du recensement 2025-2026 ({_fmt_int(metrics.total_sites)} établissements "
            f"ICPE sous APMD sur {_fmt_int(metrics.departments_covered)} départements)."
        )
        breakdown_clauses = _format_french_list(
            [
                f"{_lowercase_sentence_start(c.label_fr)} ({_fmt_int(c.count)} constats, "
                f"{_fmt_pct(c.share_pct)})"
                for c in motif.category_breakdown
            ]
        )
        motif_focus = (
            f"Au niveau national, ce motif rassemble {_fmt_int(motif.non_conformities_count)} "
            f"non-conformités réparties sur {motif_sites_txt} "
            f"({_fmt_pct(motif.sites_share_pct)} des établissements sous APMD 2025-2026) : "
            f"{breakdown_clauses}."
            if breakdown_clauses
            else spec.operational_focus_fr
        )
        if spec.faqs:
            top_rub_codes = ", ".join(code for code, _ in motif.top_rubriques[:3]) or "1510"
            motif_faqs: tuple[FaqItem, ...] = (
                FaqItem(
                    question=(
                        f"Quelle est la part du motif « {spec.short_label_fr} » dans les "
                        "mises en demeure ICPE 2025-2026 ?"
                    ),
                    answer=(
                        f"Dans le recensement national 2025-2026 ({_fmt_int(metrics.total_sites)} "
                        f"établissements sous APMD), ce motif concerne {motif_sites_txt} "
                        f"({_fmt_pct(motif.sites_share_pct)}) et totalise "
                        f"{_fmt_int(motif.non_conformities_count)} prescriptions extraites par "
                        f"OCR, dont {motif_seveso_txt} et {motif_ied_txt}."
                    ),
                ),
                FaqItem(
                    question=(
                        f"Quelles activités ICPE concentrent les écarts « {spec.short_label_fr} » ?"
                    ),
                    answer=(
                        f"Les principales rubriques observées sur ce motif au niveau national "
                        f"incluent les codes {top_rub_codes}. Parmi les {motif_sites_txt}, "
                        f"{_fmt_int(motif.multi_motif_sites_count)} ({motif_multi_pct}) cumulent "
                        "au moins un autre motif dans le même arrêté préfectoral."
                    ),
                ),
                FaqItem(
                    question=(
                        "Comment interpréter les échéances dépassées et le risque L.171-8 "
                        "sur ce motif ?"
                    ),
                    answer=(
                        f"À l'instantané du {snapshot_fr}, on relève {motif_ov_txt}, "
                        f"{motif_open_txt} et {motif_lift_txt}, ainsi que "
                        + fr_count(
                            motif.suspension_risk_sites_count, "arrêté citant", "arrêtés citant"
                        )
                        + " un risque de suspension L.171-8 II. L'absence de levée publiée sur "
                        "Géorisques ne constitue pas la preuve d'une infraction persistante : "
                        "seul l'arrêté PDF officiel fait foi."
                    ),
                ),
            )
        else:
            motif_faqs = ()
    else:
        motif_lead = spec.lead_fr
        motif_focus = spec.operational_focus_fr
        motif_faqs = spec.faqs

    body_parts: list[str] = [
        _render_breadcrumbs(breadcrumbs),
        _render_top_band(
            _render_hero(
                eyebrow=spec.eyebrow_fr,
                h1=spec.h1_fr,
                lead=motif_lead,
                published_date=published_date,
                meta_extra=f"Agrégats anonymisés · Instantané du {snapshot_fr}",
            ),
            _render_kpi_strip(kpis),
        ),
        (
            '      <article class="prose-article">\n'
            '        <section class="seo-section">\n'
            '          <h2 class="seo-section-heading">'
            "1. Répartition des non-conformités sur ce motif</h2>\n"
            f"          <p>{_esc_text(motif_focus)}</p>\n"
            f"{admin_extra}"
            f"{chart_html}\n"
            '          <aside class="callout-rail"><p>'
            f"Références réglementaires dominantes : {_esc_text(spec.legal_context_fr)}"
            "</p></aside>\n"
            "        </section>\n\n"
            '        <section class="seo-section">\n'
            '          <h2 class="seo-section-heading">'
            "2. Profils statutaires et rubriques associées</h2>\n"
            "          <p>"
            f"Parmi les {motif_sites_txt}, {motif_excl_txt} ce motif et "
            f"{_fmt_int(motif.multi_motif_sites_count)} ({motif_multi_pct}) cumulent au moins "
            f"un autre motif dans le même arrêté. On dénombre {motif_seveso_txt} et "
            f"{motif_ied_txt}. Mesurés à l'échelle globale de chaque établissement, les "
            f"statuts publiés comptent {motif_ov_txt} (état de publication Géorisques, et "
            f"non preuve d'infraction persistante), {motif_open_txt} et {motif_lift_txt}."
            "</p>\n"
            f"{rub_table}\n"
            '          <p class="muted-note">'
            "Effectifs non additifs (sites multi-rubriques). Les 6 principales rubriques "
            "sont affichées avec tous les ex aequo au 6e rang."
            "</p>\n"
            "        </section>\n\n"
            '        <section class="seo-section">\n'
            '          <h2 class="seo-section-heading">'
            "3. Principaux départements observés (comptages agrégés)</h2>\n"
            f"{dept_table}\n"
            f'          <p class="muted-note">{_esc_text(dept_tie_note)}</p>\n'
            "        </section>\n"
            "      </article>"
        ),
    ]
    if motif_faqs:
        body_parts.append(_render_faqs(motif_faqs))
    body_parts.append(_render_related_links(related_links))
    body_html = "\n\n".join(body_parts)

    graph_nodes: list[dict[str, Any]] = [
        _organization_node(),
        {
            "@type": "CollectionPage",
            "@id": f"{canonical_url}#page",
            "url": canonical_url,
            "name": spec.title_fr,
            "description": meta_description,
            "inLanguage": "fr-FR",
            "datePublished": published_date,
            "dateModified": published_date,
            "publisher": {"@id": f"{SITE_BASE_URL}/#organization"},
        },
        _breadcrumb_ld_node(breadcrumbs, canonical_url),
    ]
    if motif_faqs:
        graph_nodes.append(_faq_ld_node(motif_faqs))
    graph = tuple(graph_nodes)

    meta = PageMeta(
        slug=slug,
        title=spec.title_fr,
        meta_description=meta_description,
        schema_type="CollectionPage",
        published_date=published_date,
        breadcrumbs=breadcrumbs,
        json_ld_graph=graph,
        canonical_url=canonical_url,
        indexable=spec.indexable,
    )
    return meta, render_page_shell(meta, body_html, cta_html=_render_cta(cta))


def _render_rubrique_hub(
    rubrique: RubriqueMetrics,
    spec: RubriqueSpec,
    metrics: ObservatoryMetrics,
    top_dept_slugs: dict[str, str],
    published_date: str,
) -> tuple[PageMeta, str]:
    """Render one of the ten enriched, data-grounded Top Rubrique Observatory hubs."""
    slug = f"fr/icpe/rubrique/{rubrique.code}"
    canonical_url = f"{SITE_BASE_URL}/{slug}/"
    snapshot_fr = format_french_date(metrics.snapshot_date)
    ref_scope_label = (
        f"recensement 2025-2026, {_fmt_int(metrics.total_sites)} sites"
        if metrics.is_exhaustive_census
        else f"panel de {_fmt_int(metrics.total_sites)}"
    )
    meta_description = (
        f"Rubrique ICPE {rubrique.code} ({_lowercase_sentence_start(spec.short_label_fr)}) : "
        f"{fr_count(rubrique.sites_count, 'site', 'sites')} "
        f"({ref_scope_label}), "
        f"{fr_count(rubrique.non_conformities_count, 'non-conformité', 'non-conformités')}, "
        f"{fr_count(rubrique.overdue_sites_count, 'échéance dépassée', 'échéances dépassées')}. "
        "Géorisques."
    )
    if len(meta_description) > MAX_DESCRIPTION_LENGTH:
        meta_description = (
            f"Rubrique ICPE {rubrique.code} : "
            f"{fr_count(rubrique.sites_count, 'site', 'sites')} "
            f"({ref_scope_label}), "
            f"{fr_count(rubrique.non_conformities_count, 'non-conformité', 'non-conformités')}, "
            f"{fr_count(rubrique.overdue_sites_count, 'échéance dépassée', 'échéances dépassées')}."
        )
    breadcrumbs = (
        BreadcrumbItem("Accueil", "/"),
        BreadcrumbItem("Observatoire ICPE", "/fr/icpe/"),
        BreadcrumbItem(f"Rubrique {rubrique.code}", None),
    )

    kpis = (
        KpiItem(
            _fmt_int(rubrique.sites_count),
            f"Établissements distincts ({_fmt_pct(rubrique.sites_share_pct)} "
            f"{'du recensement' if metrics.is_exhaustive_census else "de l'échantillon"})",
        ),
        KpiItem(
            _fmt_int(rubrique.non_conformities_count),
            f"Non-conformités ({_fmt_dec(rubrique.ncs_per_site, 2)} par site)",
        ),
        KpiItem(
            _fmt_pct(rubrique.overdue_pct),
            f"{fr_count(rubrique.overdue_sites_count, 'échéance dépassée', 'échéances dépassées')} "
            "sans levée publiée",
        ),
        KpiItem(
            _fmt_pct(rubrique.suspension_risk_pct),
            f"{fr_count(rubrique.suspension_risk_sites_count, 'risque', 'risques')} "
            "de suspension L.171-8",
        ),
    )

    chart_html = _render_category_slice_svg(
        title=f"Motifs relevés sur les sites portant la rubrique {rubrique.code}",
        categories=rubrique.category_breakdown,
    )

    benchmark_table = _render_table(
        headers=(
            "Indicateur comparatif",
            f"Rubrique {rubrique.code}",
            (
                f"Recensement national ({_fmt_int(metrics.total_sites)})"
                if metrics.is_exhaustive_census
                else f"Panel de référence ({_fmt_int(metrics.total_sites)})"
            ),
        ),
        rows=(
            (
                "Non-conformités par établissement",
                _fmt_dec(rubrique.ncs_per_site, 2),
                _fmt_dec(metrics.ncs_per_site, 2),
            ),
            (
                "Part d'échéances dépassées sans levée publiée",
                _fmt_pct(rubrique.overdue_pct),
                _fmt_pct(metrics.overdue_pct),
            ),
            (
                "Part citant un risque de suspension L.171-8",
                _fmt_pct(rubrique.suspension_risk_pct),
                _fmt_pct(metrics.suspension_risk_pct),
            ),
            (
                "Délais exprimés en mois ≤ 3 mois (hors dates fixes)",
                f"{_fmt_pct(rubrique.short_deadline_ncs_pct)} "
                f"({rubrique.short_deadline_ncs_count}/{rubrique.non_conformities_count})",
                f"{_fmt_pct(metrics.short_deadline_ncs_pct)} "
                f"({metrics.short_deadline_ncs_count}/{metrics.total_non_conformities})",
            ),
            (
                "Part de PDF APMD principaux scannés",
                _fmt_pct(rubrique.scanned_sites_pct),
                _fmt_pct(metrics.primary_pdf_scanned_pct),
            ),
            (
                "Inspections DREAL ou DRIEAT archivées par site (moyenne)",
                _fmt_dec(rubrique.avg_inspections_per_site, 1),
                _fmt_dec(metrics.avg_inspections_per_site, 1),
            ),
        ),
    )

    dept_rows: list[tuple[str, str, str]] = []
    for code, count in rubrique.top_departments[:6]:
        dspec = _department_spec(code)
        if code in top_dept_slugs:
            dept_cell = (
                f'<a href="/fr/icpe/departement/{_esc_attr(top_dept_slugs[code])}/">'
                f"{_esc_text(dspec.name_fr)} ({_esc_text(code)})</a>"
            )
        else:
            dept_cell = f"{_esc_text(dspec.name_fr)} ({_esc_text(code)})"
        dept_rows.append((dept_cell, _esc_text(dspec.dreal_authority), _esc_text(_fmt_int(count))))
    dept_table = _render_table(
        headers=("Département", "Autorité d'inspection", "Établissements observés"),
        rows=dept_rows,
        raw_html_cells=True,
    )

    overdue_cmp = _compare_to_baseline(rubrique.overdue_pct, metrics.overdue_pct)
    susp_cmp = _compare_to_baseline(rubrique.suspension_risk_pct, metrics.suspension_risk_pct)
    top_dept_label = ""
    if rubrique.top_departments:
        first_count = rubrique.top_departments[0][1]
        tied_depts = [
            f"{_dept_with_article(_department_spec(code))} ({code})"
            for code, cnt in rubrique.top_departments
            if cnt == first_count
        ]
        if len(tied_depts) == 1:
            sole_dept = tied_depts[0]
            sole_phrase = (
                f"celui des {sole_dept[4:]}" if sole_dept.startswith("les ") else sole_dept
            )
            top_dept_label = (
                " Le département le plus représenté dans le panel pour cette rubrique est "
                f"{sole_phrase}, avec "
                f"{fr_count(first_count, 'établissement suivi', 'établissements suivis')}."
            )
        else:
            top_dept_label = (
                " Les départements les plus représentés ex aequo dans le panel pour cette "
                f"rubrique sont {_format_french_list(tied_depts)}, avec "
                f"{fr_count(first_count, 'établissement suivi', 'établissements suivis')} chacun."
            )

    if overdue_cmp == susp_cmp:
        cmp_plural = overdue_cmp.replace(" ", "s ", 1)
        rub_cmp_clause = (
            f"la rubrique {rubrique.code} affiche une part d'échéances dépassées sans levée "
            f"publiée ({_fmt_pct(rubrique.overdue_pct)}) et une part évoquant un risque de "
            f"suspension ({_fmt_pct(rubrique.suspension_risk_pct)}) toutes deux {cmp_plural}"
        )
    else:
        rub_cmp_clause = (
            f"la rubrique {rubrique.code} présente une part d'échéances dépassées sans levée "
            f"publiée {overdue_cmp} ({_fmt_pct(rubrique.overdue_pct)}) et une part évoquant un "
            f"risque de suspension {susp_cmp} ({_fmt_pct(rubrique.suspension_risk_pct)})"
        )
    nc_unit = "non-conformité" if rubrique.ncs_per_site < 2.0 else "non-conformités"
    rub_bench_label = (
        "au recensement national" if metrics.is_exhaustive_census else "au panel de référence"
    )
    comparative_prose = (
        f"Comparée {rub_bench_label} (N = {_fmt_int(metrics.total_sites)} : "
        f"{_fmt_pct(metrics.overdue_pct)} d'échéances dépassées sans levée publiée et "
        f"{_fmt_pct(metrics.suspension_risk_pct)} d'arrêtés évoquant un risque de suspension "
        f"L.171-8), {rub_cmp_clause}. En moyenne, chaque site cumule "
        f"{_fmt_dec(rubrique.ncs_per_site, 2)} {nc_unit} et "
        f"{_fmt_dec(rubrique.avg_inspections_per_site, 1)} inspections DREAL ou DRIEAT "
        f"archivées, avec {_fmt_pct(rubrique.short_deadline_ncs_pct)} de prescriptions "
        "assorties d'un délai exprimé en mois de 3 mois ou moins "
        f"({rubrique.short_deadline_ncs_count}/{rubrique.non_conformities_count})."
        f"{top_dept_label}"
    )

    rub_sites_txt = fr_count(rubrique.sites_count, "établissement", "établissements")
    rub_ov_full = fr_count(
        rubrique.overdue_sites_count,
        "échéance dépassée sans levée publiée",
        "échéances dépassées sans levée publiée",
    )
    rub_open_txt = fr_count(rubrique.open_sites_count, "dossier en cours", "dossiers en cours")
    rub_lift_txt = fr_count(rubrique.lifted_sites_count, "levée publiée", "levées publiées")
    rub_ied_txt = fr_count(rubrique.ied_sites_count, "installation IED", "installations IED")

    if metrics.is_exhaustive_census:
        top_rub_cats = _format_french_list(
            [
                f"{_lowercase_sentence_start(c.label_fr)} ({_fmt_int(c.count)})"
                for c in rubrique.category_breakdown[:3]
            ]
        )
        cat_clause = (
            f"Les prescriptions se concentrent sur {top_rub_cats}, avec "
            if top_rub_cats
            else "Elles affichent "
        )
        faqs = (
            FaqItem(question=spec.faq_regulatory_q, answer=spec.faq_regulatory_a),
            FaqItem(
                question=(
                    f"Quels griefs dominent les mises en demeure 2025-2026 sur la rubrique "
                    f"{rubrique.code} ?"
                ),
                answer=(
                    f"Dans le recensement national 2025-2026, les {rub_sites_txt} portant la "
                    f"rubrique {rubrique.code} ({_fmt_int(rubrique.autorisation_count)} en "
                    f"Autorisation et {_fmt_int(rubrique.enregistrement_count)} en "
                    f"Enregistrement) totalisent "
                    + fr_count(rubrique.non_conformities_count, "non-conformité", "non-conformités")
                    + f". {cat_clause}{_fmt_pct(rubrique.short_deadline_ncs_pct)} de délais "
                    + "mensuels à 3 mois ou moins et "
                    + fr_count(
                        rubrique.suspension_risk_sites_count, "arrêté citant", "arrêtés citant"
                    )
                    + " un risque de suspension L.171-8 II."
                ),
            ),
        )
    else:
        faqs = (
            FaqItem(question=spec.faq_regulatory_q, answer=spec.faq_regulatory_a),
            FaqItem(question=spec.faq_operational_q, answer=spec.faq_operational_a),
        )

    reg_overview = spec.regulatory_overview_fr
    if metrics.is_exhaustive_census and rubrique.code == "2663":
        reg_overview = (
            "La rubrique 2663 régit les stockages de pneumatiques et produits dont au moins "
            "50 % de la masse totale unitaire est composée de polymères (plastiques, "
            "caoutchoucs, résines, mousses alvéolaires). Bien que le décret n° 2020-1169 "
            "écarte le double classement avec la rubrique 1510, les deux codes coexistent "
            "encore sur de nombreux établissements (titres antérieurs ou stockages extérieurs "
            "distincts)."
        )
    rub_lead = (
        (
            f"Synthèse nationale agrégée des {rub_sites_txt} comportant la rubrique "
            f"{rubrique.code} au sein des {_fmt_int(metrics.total_sites)} sites sous APMD "
            f"2025-2026 ({_fmt_int(rubrique.autorisation_count)} Autorisation, "
            f"{_fmt_int(rubrique.enregistrement_count)} Enregistrement ; "
            f"{fr_count(rubrique.seveso_sites_count, 'site Seveso', 'sites Seveso')}). "
            "Les non-conformités couvrent l'ensemble de chaque site multi-rubriques "
            f"et peuvent viser une autre rubrique que la {rubrique.code}."
        )
        if metrics.is_exhaustive_census
        else (
            f"Synthèse agrégée des {rub_sites_txt} comportant la rubrique "
            f"{rubrique.code} dans le panel de {_fmt_int(metrics.total_sites)} sites "
            f"({_fmt_int(rubrique.autorisation_count)} Autorisation, "
            f"{_fmt_int(rubrique.enregistrement_count)} Enregistrement en régime "
            "principal d'établissement, hors sites uniquement déclarés absents du "
            "panel ; "
            f"{fr_count(rubrique.seveso_sites_count, 'site Seveso', 'sites Seveso')}). "
            "Les non-conformités couvrent l'ensemble de chaque site multi-rubriques "
            f"et peuvent viser une autre rubrique que la {rubrique.code}."
        )
    )

    # Related links: bespoke guide + mapped domain risk motif + matching vertical solution.
    related_motif_spec = MOTIF_SLUG_MAP[spec.related_motif_slug]
    related_links = (
        RelatedLink(
            label=spec.related_guide_label,
            href=spec.related_guide_href,
            description="Analyse réglementaire et points de vérification opérationnels.",
        ),
        RelatedLink(
            label=f"Motif : {related_motif_spec.short_label_fr}",
            href=f"/fr/icpe/motif/{related_motif_spec.slug}/",
            description="Agrégats du panel sur la famille de non-conformités associée.",
        ),
        RelatedLink(
            label=spec.related_solution_label,
            href=spec.related_solution_href,
            description="Intégrer la veille sur cette filière dans vos processus métier.",
        ),
    )

    cta = CtaBlock(
        eyebrow=f"ESPACE GRATUIT · SURVEILLANCE RUBRIQUE {rubrique.code}",
        heading=f"Suivre vos établissements classés rubrique {rubrique.code}",
        copy=(
            "Ouvrez un espace gratuit jusqu'à 5 SIRET pour suivre les arrêtés de mise en "
            "demeure, prescriptions techniques et délais sans dépouillement manuel des PDF."
        ),
        primary_label="Ouvrir un espace gratuit (5 SIRET)",
        primary_href=f"{APP_CONNEXION_URL}?source=obs-rubrique-{rubrique.code}",
        secondary_label="Demander un cadrage sur lot",
        secondary_href=f"/?from=obs-rubrique-{rubrique.code}#audit-request-box",
    )

    body_html = "\n\n".join(
        (
            _render_breadcrumbs(breadcrumbs),
            _render_top_band(
                _render_hero(
                    eyebrow=f"OBSERVATOIRE ICPE · RUBRIQUE {rubrique.code}",
                    h1=f"Rubrique ICPE {rubrique.code} : {spec.label_fr}",
                    lead=rub_lead,
                    published_date=published_date,
                    meta_extra=f"Agrégats anonymisés · Instantané du {snapshot_fr}",
                ),
                _render_kpi_strip(kpis),
            ),
            (
                '      <article class="prose-article">\n'
                '        <section class="seo-section">\n'
                '          <h2 class="seo-section-heading">'
                f"1. Seuils et contrôles en rubrique {rubrique.code}</h2>\n"
                f"          <p>{_esc_text(reg_overview)}</p>\n"
                f"          <p>{_esc_text(spec.inspection_points_fr)}</p>\n"
                f"          <p>{_esc_text(spec.buyer_exposure_fr)}</p>\n"
                '          <aside class="callout-rail"><p>'
                f"Texte de référence : {_esc_text(spec.ministerial_order)}. "
                "L'absence de levée publiée sur Géorisques ne prouve pas un manquement toujours "
                "actif (délai de récolement ou de mise en ligne) ; seul l'arrêté PDF officiel "
                "fait foi."
                "</p></aside>\n"
                "        </section>\n\n"
                '        <section class="seo-section">\n'
                '          <h2 class="seo-section-heading">'
                f"2. Comparatif et motifs pour la rubrique {rubrique.code}</h2>\n"
                f"          <p>{_esc_text(comparative_prose)}</p>\n"
                "          <p>"
                f"Sur ces {rub_sites_txt} (dont {rub_ied_txt}), les statuts publiés se "
                f"répartissent en {rub_ov_full}, {rub_open_txt} et {rub_lift_txt}, avec "
                f"{_fmt_pct(rubrique.scanned_sites_pct)} de PDF APMD scannés."
                "</p>\n"
                f"{chart_html}\n"
                f"{benchmark_table}\n"
                "        </section>\n\n"
                '        <section class="seo-section">\n'
                '          <h2 class="seo-section-heading">'
                f"3. Principaux départements observés pour la rubrique {rubrique.code}</h2>\n"
                "          <p>"
                "Comptages strictement agrégés par département, sans mention individuelle "
                "d'exploitant ni de SIRET."
                "</p>\n"
                f"{dept_table}\n"
                "        </section>\n"
                "      </article>"
            ),
            _render_faqs(faqs),
            _render_related_links(related_links),
        )
    )

    graph: tuple[dict[str, Any], ...] = (
        _organization_node(),
        {
            "@type": "CollectionPage",
            "@id": f"{canonical_url}#page",
            "url": canonical_url,
            "name": spec.title_fr,
            "description": meta_description,
            "inLanguage": "fr-FR",
            "datePublished": published_date,
            "dateModified": published_date,
            "publisher": {"@id": f"{SITE_BASE_URL}/#organization"},
        },
        _breadcrumb_ld_node(breadcrumbs, canonical_url),
        _faq_ld_node(faqs),
    )

    meta = PageMeta(
        slug=slug,
        title=spec.title_fr,
        meta_description=meta_description,
        schema_type="CollectionPage",
        published_date=published_date,
        breadcrumbs=breadcrumbs,
        json_ld_graph=graph,
        canonical_url=canonical_url,
    )
    return meta, render_page_shell(meta, body_html, cta_html=_render_cta(cta))


def _render_department_hub(
    dept: DepartmentMetrics,
    metrics: ObservatoryMetrics,
    published_date: str,
) -> tuple[PageMeta, str]:
    """Render one of the seventeen enriched, data-grounded Department Observatory hubs."""
    slug = f"fr/icpe/departement/{dept.slug}"
    canonical_url = f"{SITE_BASE_URL}/{slug}/"
    snapshot_fr = format_french_date(metrics.snapshot_date)
    title = f"Mises en demeure ICPE {dept.name_fr} ({dept.code}) · VIGILSITE"
    if len(title) > MAX_TITLE_LENGTH:
        title = f"ICPE {dept.name_fr} ({dept.code}) : APMD · VIGILSITE"

    dept_ref_label = (
        f"recensement {_fmt_int(metrics.total_sites)}"
        if metrics.is_exhaustive_census
        else f"panel de {_fmt_int(metrics.total_sites)}"
    )
    meta_description = (
        f"ICPE {dept.in_fr} ({dept.code}) : "
        f"{fr_count(dept.sites_count, 'site suivi', 'sites suivis')} "
        f"({dept_ref_label}), "
        f"{fr_count(dept.non_conformities_count, 'non-conformité', 'non-conformités')} et "
        f"{fr_count(dept.overdue_sites_count, 'échéance dépassée', 'échéances dépassées')}."
    )
    if len(meta_description) > MAX_DESCRIPTION_LENGTH:
        meta_description = (
            f"ICPE {dept.name_fr} ({dept.code}) : "
            f"{fr_count(dept.sites_count, 'site', 'sites')}, "
            f"{fr_count(dept.non_conformities_count, 'non-conformité', 'non-conformités')} et "
            f"{fr_count(dept.overdue_sites_count, 'échéance dépassée', 'échéances dépassées')}."
        )

    breadcrumbs = (
        BreadcrumbItem("Accueil", "/"),
        BreadcrumbItem("Observatoire ICPE", "/fr/icpe/"),
        BreadcrumbItem(f"{dept.name_fr} ({dept.code})", None),
    )

    is_small_n = dept.sites_count < 15
    nc_med_txt = _fmt_median(dept.median_ncs_per_site)
    insp_med_txt = _fmt_median(dept.median_inspections_per_site)
    insp_authority = "DRIEAT" if dept.dreal_authority.startswith("DRIEAT") else "DREAL"
    if is_small_n:
        kpis = (
            KpiItem(
                _fmt_int(dept.sites_count),
                (
                    f"Établissements sous APMD (sur {_fmt_int(metrics.total_sites)} en France)"
                    if metrics.is_exhaustive_census
                    else f"Établissements suivis (sur {_fmt_int(metrics.total_sites)} du panel)"
                ),
            ),
            KpiItem(
                _fmt_int(dept.non_conformities_count),
                f"Non-conformités (moy. {_fmt_dec(dept.ncs_per_site, 1)}, "
                f"méd. {nc_med_txt} / site)",
            ),
            KpiItem(
                f"{_fmt_int(dept.overdue_sites_count)} / {_fmt_int(dept.sites_count)}",
                f"{_fr_label(dept.overdue_sites_count, 'échéance dépassée', 'échéances dépassées')}"
                f" sans levée publiée ({_fmt_pct(dept.overdue_pct, 0)})",
            ),
            KpiItem(
                f"{_fmt_int(dept.suspension_risk_sites_count)} / {_fmt_int(dept.sites_count)}",
                f"{_fr_label(dept.suspension_risk_sites_count, 'risque', 'risques')} "
                f"de suspension L.171-8 ({_fmt_pct(dept.suspension_risk_pct, 0)})",
            ),
        )
    else:
        kpis = (
            KpiItem(
                _fmt_int(dept.sites_count),
                f"Établissements suivis ({_fmt_pct(dept.sites_share_pct)} "
                f"{'du total national' if metrics.is_exhaustive_census else 'du panel'})",
            ),
            KpiItem(
                _fmt_int(dept.non_conformities_count),
                f"Non-conformités ({_fmt_dec(dept.ncs_per_site, 2)} / site, méd. {nc_med_txt})",
            ),
            KpiItem(
                _fmt_pct(dept.overdue_pct),
                f"{fr_count(dept.overdue_sites_count, 'échéance dépassée', 'échéances dépassées')} "
                "sans levée publiée",
            ),
            KpiItem(
                _fmt_pct(dept.suspension_risk_pct),
                f"{fr_count(dept.suspension_risk_sites_count, 'risque', 'risques')} "
                "de suspension L.171-8",
            ),
        )

    chart_html = _render_category_slice_svg(
        title=f"Typologie des non-conformités ICPE {dept.in_fr} ({dept.code})",
        categories=dept.category_breakdown,
    )

    if is_small_n:
        nc_cell = f"{_fmt_dec(dept.ncs_per_site, 1)} (méd. {nc_med_txt})"
        ov_cell = f"{dept.overdue_sites_count}/{dept.sites_count} ({_fmt_pct(dept.overdue_pct, 0)})"
        susp_cell = (
            f"{dept.suspension_risk_sites_count}/{dept.sites_count} "
            f"({_fmt_pct(dept.suspension_risk_pct, 0)})"
        )
        short_cell = (
            f"{dept.short_deadline_ncs_count}/{dept.non_conformities_count} "
            f"({_fmt_pct(dept.short_deadline_ncs_pct, 0)})"
        )
        scan_cell = (
            f"{dept.scanned_sites_count}/{dept.sites_count} ({_fmt_pct(dept.scanned_sites_pct, 0)})"
        )
    else:
        nc_cell = f"{_fmt_dec(dept.ncs_per_site, 2)} (méd. {nc_med_txt})"
        ov_cell = _fmt_pct(dept.overdue_pct)
        susp_cell = _fmt_pct(dept.suspension_risk_pct)
        short_cell = (
            f"{_fmt_pct(dept.short_deadline_ncs_pct)} "
            f"({dept.short_deadline_ncs_count}/{dept.non_conformities_count})"
        )
        scan_cell = _fmt_pct(dept.scanned_sites_pct)
    insp_cell = f"{_fmt_dec(dept.avg_inspections_per_site, 1)} (méd. {insp_med_txt})"

    benchmark_table = _render_table(
        headers=(
            "Indicateur comparatif",
            f"{dept.name_fr} ({dept.code})",
            (
                f"Recensement national ({_fmt_int(metrics.total_sites)})"
                if metrics.is_exhaustive_census
                else f"Panel de référence ({_fmt_int(metrics.total_sites)})"
            ),
        ),
        rows=(
            (
                "Non-conformités par établissement",
                nc_cell,
                _fmt_dec(metrics.ncs_per_site, 2),
            ),
            (
                "Part d'échéances dépassées sans levée publiée",
                ov_cell,
                _fmt_pct(metrics.overdue_pct),
            ),
            (
                "Part citant un risque de suspension L.171-8",
                susp_cell,
                _fmt_pct(metrics.suspension_risk_pct),
            ),
            (
                "Délais exprimés en mois ≤ 3 mois (hors dates fixes)",
                short_cell,
                f"{_fmt_pct(metrics.short_deadline_ncs_pct)} "
                f"({metrics.short_deadline_ncs_count}/{metrics.total_non_conformities})",
            ),
            (
                "Part de PDF APMD principaux scannés",
                scan_cell,
                _fmt_pct(metrics.primary_pdf_scanned_pct),
            ),
            (
                f"Inspections {insp_authority} archivées par site (moyenne)",
                insp_cell,
                _fmt_dec(metrics.avg_inspections_per_site, 1),
            ),
        ),
    )

    rub_rows: list[tuple[str, str, str]] = []
    for code, count in dept.top_rubriques[:6]:
        if code in RUBRIQUE_SPECS:
            code_cell = (
                f'<a href="/fr/icpe/rubrique/{_esc_attr(code)}/">Rubrique {_esc_text(code)}</a>'
            )
        else:
            code_cell = f"Rubrique {_esc_text(code)}"
        rub_rows.append(
            (
                code_cell,
                _esc_text(_rubrique_label(code, allow_fallback=metrics.is_exhaustive_census)),
                _esc_text(_fmt_int(count)),
            )
        )
    rub_table = _render_table(
        headers=("Rubrique ICPE", "Activité classée", "Établissements observés"),
        rows=rub_rows,
        raw_html_cells=True,
    )

    if dept.category_breakdown:
        top_cat_cnt = dept.category_breakdown[0].count
        tied_cats = [
            f"« {_lowercase_sentence_start(cat.label_fr)} »"
            for cat in dept.category_breakdown
            if cat.count == top_cat_cnt
        ]
        if len(tied_cats) == 1:
            cat_lead_phrase = f"Le premier motif relevé porte sur {tied_cats[0]}"
            if dept.category_breakdown[0].code == "OTHER" and len(dept.category_breakdown) > 1:
                next_cat = _lowercase_sentence_start(dept.category_breakdown[1].label_fr)
                cat_lead_phrase += f" (suivi de « {next_cat} »)"
        else:
            cat_lead_phrase = (
                f"Les motifs {_format_french_list(tied_cats)} arrivent en tête ex aequo "
                f"({top_cat_cnt} NC chacun)"
            )
    else:
        cat_lead_phrase = "Le premier motif relevé porte sur « prescriptions techniques »"

    if dept.top_rubriques:
        top_rub_cnt = dept.top_rubriques[0][1]
        tied_rubs = [code for code, cnt in dept.top_rubriques if cnt == top_rub_cnt]
        if len(tied_rubs) == 1:
            dominant_rub = tied_rubs[0]
            dominant_rub_label = _lowercase_sentence_start(
                _rubrique_label(dominant_rub, allow_fallback=metrics.is_exhaustive_census)
            )
            rub_lead_phrase = (
                f"la rubrique {dominant_rub} ({dominant_rub_label}) arrive en tête "
                f"({fr_count(top_rub_cnt, 'site', 'sites')})"
            )
        elif len(tied_rubs) <= 4:
            rub_lead_phrase = (
                f"les rubriques {_format_french_list(tied_rubs)} arrivent en tête ex aequo "
                f"({fr_count(top_rub_cnt, 'site chacune', 'sites chacune')})"
            )
        else:
            sample_codes = ", ".join(tied_rubs[:4])
            rub_lead_phrase = (
                f"{len(tied_rubs)} rubriques arrivent en tête ex aequo "
                f"({fr_count(top_rub_cnt, 'site chacune', 'sites chacune')}, "
                f"dont {sample_codes})"
            )
    else:
        dominant_rub = "1510"
        dominant_rub_label = _lowercase_sentence_start(
            _rubrique_label(dominant_rub, allow_fallback=metrics.is_exhaustive_census)
        )
        rub_lead_phrase = f"la rubrique {dominant_rub} ({dominant_rub_label}) arrive en tête"

    authority_phrase = (
        dept.dreal_authority
        if dept.region_fr in dept.dreal_authority
        else f"{dept.dreal_authority} ({dept.region_fr})"
    )
    editorial_profile = (
        None if metrics.is_exhaustive_census else _DEPT_EDITORIAL_PROFILES.get(dept.code)
    )
    context_note = (
        editorial_profile.industrial_profile_fr
        if editorial_profile is not None
        else (
            f"Le tissu industriel suivi {dept.in_fr} ({dept.code}) est marqué par "
            f"{rub_lead_phrase}, sous l'inspection de la {authority_phrase}."
        )
    )
    fallback_nc_unit = "non-conformité" if dept.ncs_per_site < 2.0 else "non-conformités"
    fallback_nc_dec = 1 if is_small_n else 2
    enforcement_reading = (
        editorial_profile.enforcement_reading_fr
        if editorial_profile is not None
        else (
            f"Les dossiers suivis {dept.in_fr} cumulent "
            f"{_fmt_dec(dept.ncs_per_site, fallback_nc_dec)} {fallback_nc_unit} par site et "
            f"{dept.short_deadline_ncs_count}/{dept.non_conformities_count} délais exprimés en "
            "mois fixés à trois mois ou moins."
        )
    )

    dept_auto_txt = fr_count(
        dept.autorisation_count, "site en Autorisation", "sites en Autorisation"
    )
    dept_enreg_txt = fr_count(
        dept.enregistrement_count, "site en Enregistrement", "sites en Enregistrement"
    )
    dept_seveso_txt = fr_count(dept.seveso_sites_count, "site Seveso", "sites Seveso")
    dept_ied_txt = fr_count(dept.ied_sites_count, "installation IED", "installations IED")
    dept_prio_txt = fr_count(
        dept.national_priority_count,
        "site à priorité nationale (Géorisques)",
        "sites à priorité nationale (Géorisques)",
    )
    dept_ncs_txt = fr_count(
        dept.non_conformities_count, "non-conformité extraite", "non-conformités extraites"
    )
    dept_ov_txt = fr_count(
        dept.overdue_sites_count,
        "échéance dépassée sans levée publiée",
        "échéances dépassées sans levée publiée",
    )
    dept_open_txt = fr_count(dept.open_sites_count, "dossier en cours", "dossiers en cours")
    dept_lift_txt = fr_count(dept.lifted_sites_count, "levée publiée", "levées publiées")

    scope_prefix = (
        "Le recensement national 2025-2026" if metrics.is_exhaustive_census else "L'échantillon"
    )
    territorial_profile = (
        f"{scope_prefix} "
        f"{dept.of_fr} ({dept.code}) regroupe {dept_auto_txt} et {dept_enreg_txt} "
        f"contrôlés par la {authority_phrase}, incluant {dept_seveso_txt}, {dept_ied_txt} et "
        f"{dept_prio_txt}. {cat_lead_phrase}, et {rub_lead_phrase}."
    )

    ref_bench_label = (
        f"le recensement national (N = {_fmt_int(metrics.total_sites)})"
        if metrics.is_exhaustive_census
        else f"le panel de référence (N = {_fmt_int(metrics.total_sites)})"
    )
    face_ref_label = (
        f"au recensement national (N = {_fmt_int(metrics.total_sites)})"
        if metrics.is_exhaustive_census
        else f"au panel de référence (N = {_fmt_int(metrics.total_sites)})"
    )
    if is_small_n:
        comparative_prose = (
            f"{enforcement_reading} En repère, {ref_bench_label} compte "
            f"{_fmt_pct(metrics.overdue_pct)} d'échéances dépassées sans levée publiée et "
            f"{_fmt_pct(metrics.suspension_risk_pct)} d'arrêtés évoquant un risque de suspension "
            f"L.171-8 ; {dept.in_fr}, on observe {dept.overdue_sites_count} sur "
            f"{dept.sites_count} et {dept.suspension_risk_sites_count} sur {dept.sites_count} "
            f"(écart indicatif vu l'effectif réduit de {dept.sites_count} sites), avec "
            f"{dept.scanned_sites_count} sur {dept.sites_count} PDF APMD scannés."
        )
    else:
        overdue_cmp = _compare_to_baseline(dept.overdue_pct, metrics.overdue_pct)
        susp_cmp = _compare_to_baseline(dept.suspension_risk_pct, metrics.suspension_risk_pct)
        if overdue_cmp == susp_cmp:
            cmp_plural = overdue_cmp.replace(" ", "s ", 1)
            dept_cmp_clause = (
                f"une part d'échéances dépassées sans levée publiée "
                f"({_fmt_pct(dept.overdue_pct)}) et une part évoquant une suspension L.171-8 "
                f"({_fmt_pct(dept.suspension_risk_pct)}) toutes deux {cmp_plural}"
            )
        else:
            dept_cmp_clause = (
                f"une part d'échéances dépassées sans levée publiée {overdue_cmp} "
                f"({_fmt_pct(dept.overdue_pct)}) et une part évoquant une suspension L.171-8 "
                f"{susp_cmp} ({_fmt_pct(dept.suspension_risk_pct)})"
            )
        comparative_prose = (
            f"{enforcement_reading} Face {face_ref_label} "
            f"({_fmt_pct(metrics.overdue_pct)} d'échéances dépassées sans levée publiée, "
            f"{_fmt_pct(metrics.suspension_risk_pct)} d'arrêtés évoquant un risque de suspension "
            f"L.171-8), le département {dept.of_fr} présente {dept_cmp_clause}, avec "
            f"{_fmt_pct(dept.scanned_sites_pct)} de PDF APMD scannés."
        )

    if editorial_profile is not None:
        faqs = (
            FaqItem(question=editorial_profile.faq_q1, answer=editorial_profile.faq_a1),
            FaqItem(question=editorial_profile.faq_q2, answer=editorial_profile.faq_a2),
        )
    else:
        faqs = (
            FaqItem(
                question=(
                    f"Quelle autorité instruit les arrêtés ICPE {dept.in_fr} ({dept.code}) ?"
                ),
                answer=(
                    f"Les contrôles relèvent de la {dept.dreal_authority} ; les arrêtés sont "
                    "publiés par la préfecture (art. R.171-1) puis diffusés sur Géorisques. "
                    f"Sur les {fr_count(dept.sites_count, 'site recensé', 'sites recensés')} "
                    f"en 2025-2026, {rub_lead_phrase}."
                ),
            ),
            FaqItem(
                question=f"Quels délais dominent les arrêtés {dept.in_fr} ({dept.code}) ?",
                answer=(
                    f"Sur {_fmt_int(dept.non_conformities_count)} non-conformités extraites "
                    f"{dept.in_fr}, {_fmt_pct(dept.short_deadline_ncs_pct)} fixent un délai "
                    f"exprimé en mois de 3 mois ou moins, et {_fmt_pct(dept.scanned_sites_pct)} "
                    "des arrêtés principaux sont des PDF scannés image."
                ),
            ),
        )

    # Dynamic related links: top linked rubrique (if top 10) + dominant motif + matching vertical.
    dominant_motif_spec = MOTIF_SPEC_MAP[dept.dominant_motif_key]
    linked_rub_pair = next(((c, cnt) for c, cnt in dept.top_rubriques if c in RUBRIQUE_SPECS), None)
    dynamic_links: list[RelatedLink] = []
    if linked_rub_pair is not None:
        linked_rub_code, linked_rub_count = linked_rub_pair
        rspec = RUBRIQUE_SPECS[linked_rub_code]
        dynamic_links.append(
            RelatedLink(
                label=f"Rubrique ICPE {linked_rub_code} : {rspec.short_label_fr}",
                href=f"/fr/icpe/rubrique/{linked_rub_code}/",
                description=(
                    "Fiche nationale dédiée à cette rubrique de l'observatoire "
                    f"({fr_count(linked_rub_count, 'site suivi', 'sites suivis')} "
                    f"{dept.in_fr})."
                ),
            )
        )
    else:
        dynamic_links.append(
            RelatedLink(
                label=(
                    "Baromètre national APMD ICPE 2025-2026"
                    if metrics.is_exhaustive_census
                    else "Étude exploratoire APMD ICPE 2025-2026"
                ),
                href="/fr/etudes/barometre-apmd-icpe-2026/",
                description="Statistiques nationales et fichiers open data CSV / JSON.",
            )
        )
    dynamic_links.append(
        RelatedLink(
            label=f"Motif dominant : {dominant_motif_spec.short_label_fr}",
            href=f"/fr/icpe/motif/{dominant_motif_spec.slug}/",
            description="Vue agrégée du panel sur cette famille de non-conformités.",
        )
    )
    dynamic_links.append(
        RelatedLink(
            label=dominant_motif_spec.related_solution_label,
            href=dominant_motif_spec.related_solution_href,
            description="Suivi automatisé par portefeuille SIRET adapté à ce profil de risque.",
        )
    )

    cta = CtaBlock(
        eyebrow=f"ESPACE GRATUIT · VEILLE TERRITORIALE ({dept.code})",
        heading=f"Surveiller vos SIRET ICPE {dept.in_fr} ({dept.code})",
        copy=(
            f"Ouvrez un espace gratuit jusqu'à 5 SIRET pour suivre les arrêtés préfectoraux "
            f"(instructions {dept.dreal_authority}), échéances et levées sur vos établissements."
        ),
        primary_label="Ouvrir un espace gratuit (5 SIRET)",
        primary_href=f"{APP_CONNEXION_URL}?source=obs-dept-{dept.code.lower()}",
        secondary_label="Demander un cadrage sur lot",
        secondary_href=f"/?from=obs-dept-{dept.code.lower()}#audit-request-box",
    )

    small_n_note_html = ""
    if dept.sites_count < 10:
        unit_weight = round(100 / dept.sites_count)
        small_n_note_html = (
            '          <p class="muted-note">'
            f"Effectif réduit ({_esc_text(dept.name_fr)}, {dept.sites_count} sites) : "
            f"1 site pèse {unit_weight} points ; ces chiffres ne représentent pas le parc ICPE "
            f"{_esc_text(dept.of_fr)} (panel A et E sous APMD 2025-2026)."
            "</p>\n"
        )
    dept_sites_txt = fr_count(dept.sites_count, "établissement suivi", "établissements suivis")
    body_html = "\n\n".join(
        (
            _render_breadcrumbs(breadcrumbs),
            _render_top_band(
                _render_hero(
                    eyebrow=f"OBSERVATOIRE ICPE · {dept.dreal_authority.upper()}",
                    h1=f"Mises en demeure ICPE {dept.in_fr} ({dept.code})",
                    lead=(
                        f"Synthèse agrégée et anonymisée de {dept_sites_txt} "
                        f"{dept.in_fr} ({dept_ncs_txt}, {dept_ov_txt})."
                    ),
                    published_date=published_date,
                    meta_extra=f"{dept.dreal_authority} · Instantané du {snapshot_fr}",
                ),
                _render_kpi_strip(kpis),
            ),
            (
                '      <article class="prose-article">\n'
                '        <section class="seo-section">\n'
                '          <h2 class="seo-section-heading">'
                f"1. Profil réglementaire du département {dept.of_fr} ({dept.code})</h2>\n"
                f"          <p>{_esc_text(context_note)}</p>\n"
                f"          <p>{_esc_text(territorial_profile)}</p>\n"
                '          <aside class="callout-rail"><p>'
                f"Statuts publiés au {snapshot_fr} : {dept_ov_txt}, {dept_open_txt} et "
                f"{dept_lift_txt}. L'absence de levée publiée sur Géorisques ne prouve pas un "
                "manquement actif ; aucune dénomination d'établissement n'est publiée ici."
                "</p></aside>\n"
                f"{small_n_note_html}"
                "        </section>\n\n"
                '        <section class="seo-section">\n'
                '          <h2 class="seo-section-heading">'
                f"2. Comparatif et motifs {dept.in_fr} ({dept.code})</h2>\n"
                f"          <p>{_esc_text(comparative_prose)}</p>\n"
                f"{chart_html}\n"
                f"{benchmark_table}\n"
                "        </section>\n\n"
                '        <section class="seo-section">\n'
                '          <h2 class="seo-section-heading">'
                f"3. Rubriques ICPE les plus fréquentes {dept.in_fr}</h2>\n"
                "          <p>"
                "Ventilation par rubrique de la nomenclature ICPE (comptages d'établissements "
                "strictement anonymisés ; un même site peut relever de plusieurs rubriques)."
                "</p>\n"
                f"{rub_table}\n"
                "        </section>\n"
                "      </article>"
            ),
            _render_faqs(faqs),
            _render_related_links(dynamic_links),
        )
    )

    graph: tuple[dict[str, Any], ...] = (
        _organization_node(),
        {
            "@type": "CollectionPage",
            "@id": f"{canonical_url}#page",
            "url": canonical_url,
            "name": title,
            "description": meta_description,
            "inLanguage": "fr-FR",
            "datePublished": published_date,
            "dateModified": published_date,
            "publisher": {"@id": f"{SITE_BASE_URL}/#organization"},
        },
        _breadcrumb_ld_node(breadcrumbs, canonical_url),
        _faq_ld_node(faqs),
    )

    meta = PageMeta(
        slug=slug,
        title=title,
        meta_description=meta_description,
        schema_type="CollectionPage",
        published_date=published_date,
        breadcrumbs=breadcrumbs,
        json_ld_graph=graph,
        canonical_url=canonical_url,
        indexable=dept.sites_count >= metrics.indexable_dept_min_sites,
    )
    return meta, render_page_shell(meta, body_html, cta_html=_render_cta(cta))


def render_observatory_pages(
    metrics: ObservatoryMetrics,
    published_date: str = DEFAULT_PUBLISHED_DATE,
) -> list[tuple[PageMeta, str]]:
    """Render all 38 strictly aggregated Observatory hubs under /fr/icpe/."""
    top_dept_slugs = {d.code: d.slug for d in metrics.top_departments}

    pages: list[tuple[PageMeta, str]] = [_render_observatory_master(metrics, published_date)]
    for motif in metrics.motifs:
        pages.append(
            _render_motif_hub(
                motif,
                MOTIF_SPEC_MAP[motif.key],
                metrics,
                top_dept_slugs,
                published_date,
            )
        )
    for rubrique in metrics.observatory_rubriques:
        pages.append(
            _render_rubrique_hub(
                rubrique,
                RUBRIQUE_SPECS[rubrique.code],
                metrics,
                top_dept_slugs,
                published_date,
            )
        )
    for dept in metrics.top_departments:
        pages.append(_render_department_hub(dept, metrics, published_date))
    return pages


def _write_tidy_csv(
    out_path: Path,
    fieldnames: Sequence[str],
    rows: Sequence[dict[str, object]],
) -> Path:
    """Write a UTF-8 (no BOM), LF-terminated, comma-delimited, formula-safe CSV file."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, lineterminator="\n")
        writer.writeheader()
        for row in rows:
            writer.writerow({key: sanitize_csv_cell(row.get(key)) for key in fieldnames})
    return out_path


def export_datagouv_tidy_csvs(
    metrics: ObservatoryMetrics,
    datagouv_dir: Path,
) -> tuple[Path, ...]:
    """Emit the 5 normalized single-grain tidy CSVs for data.gouv.fr Tabular Explorer.

    All files use UTF-8 without BOM, LF line endings, comma delimiter, ASCII snake_case
    headers (<= 63 bytes), period decimal separators, and zero company/SIRET/PII leaks.
    """
    datagouv_dir.mkdir(parents=True, exist_ok=True)
    snap = metrics.snapshot_date
    other_depts = metrics.other_departments_summary

    # 1. indicateurs_globaux.csv (strictly numeric 'value' column).
    indicateurs_fields = (
        "metric_code",
        "label_fr",
        "value",
        "unit",
        "denominator_label",
        "snapshot_date",
        "scope_note",
    )
    cohort_denom = (
        f"recensement_{metrics.total_sites}"
        if metrics.is_exhaustive_census
        else f"echantillon_{metrics.total_sites}"
    )
    status_sum_note = (
        "Statut exclusif (OVERDUE + OPEN + LIFTED + SANCTIONED = 100 %)"
        if metrics.sanctioned_count > 0
        else "Statut exclusif (OVERDUE + OPEN + LIFTED = 100 %)"
    )
    cohort_noun = "du recensement" if metrics.is_exhaustive_census else "de l'échantillon"
    indicateurs_rows: list[dict[str, object]] = [
        {
            "metric_code": "POOL_SITES_SCANNED",
            "label_fr": (
                "Parc national ICPE recensé sur API Géorisques (Autorisation et Enregistrement)"
                if metrics.is_exhaustive_census
                else "Établissements sondés sur API Géorisques (lot régional)"
            ),
            "value": metrics.pool_sites_scanned,
            "unit": "etablissements",
            "denominator_label": (
                "parc_national_ae_metropole"
                if metrics.is_exhaustive_census
                else "lot_sonde_regional_13_regions"
            ),
            "snapshot_date": snap,
            "scope_note": (
                "Recensement exhaustif des sites Autorisation et Enregistrement en France "
                "métropolitaine (hors DROM-COM)"
                if metrics.is_exhaustive_census
                else (
                    "13 régions métropolitaines, arrêt précoce par quota "
                    "(hors lot d'amorçage sectoriel de 550 sites)"
                )
            ),
        },
        {
            "metric_code": "POOL_VALID_SIRET_SITES",
            "label_fr": (
                (
                    "Établissements du parc recensé comportant un SIRET renseigné "
                    "(format à 14 chiffres)"
                )
                if metrics.is_exhaustive_census
                else (
                    "Établissements du lot sondé comportant un SIRET renseigné "
                    "(format à 14 chiffres)"
                )
            ),
            "value": metrics.pool_sites_with_valid_siret,
            "unit": "etablissements",
            "denominator_label": f"lot_sonde_{metrics.pool_sites_scanned}",
            "snapshot_date": snap,
            "scope_note": (
                "Mesure sur le recensement national via API Géorisques v1"
                if metrics.is_exhaustive_census
                else "Mesure sur le lot régional amont sondé via API Géorisques v1"
            ),
        },
        {
            "metric_code": "POOL_VALID_SIRET_PCT",
            "label_fr": (
                "Part d'établissements du parc recensé comportant un SIRET renseigné"
                if metrics.is_exhaustive_census
                else "Part d'établissements du lot sondé comportant un SIRET renseigné"
            ),
            "value": metrics.pool_siret_fill_rate_pct,
            "unit": "pourcent",
            "denominator_label": f"lot_sonde_{metrics.pool_sites_scanned}",
            "snapshot_date": snap,
            "scope_note": (
                "Part calculée sur le parc national recensé"
                if metrics.is_exhaustive_census
                else "Part calculée sur les établissements du lot régional amont"
            ),
        },
        {
            "metric_code": "POOL_ACTS_TOTAL",
            "label_fr": "Actes administratifs et inspections recensés dans le lot sondé",
            "value": metrics.pool_acts_total,
            "unit": "actes_et_inspections",
            "denominator_label": f"lot_sonde_{metrics.pool_sites_scanned}",
            "snapshot_date": snap,
            "scope_note": (
                "Rapports d'inspection DREAL, APMD, APC, autorisations, levées et sanctions"
            ),
        },
        {
            "metric_code": "SAMPLE_ESTABLISHMENTS",
            "label_fr": (
                "Établissements ICPE visés par un APMD 2025-2026 (recensement national)"
                if metrics.is_exhaustive_census
                else "Établissements ICPE de l'échantillon exploratoire"
            ),
            "value": metrics.total_sites,
            "unit": "etablissements",
            "denominator_label": (
                "recensement_national_apmd"
                if metrics.is_exhaustive_census
                else "echantillon_exploratoire"
            ),
            "snapshot_date": snap,
            "scope_note": (
                "Recensement national exhaustif des établissements Autorisation et Enregistrement "
                "ayant reçu au moins un APMD publié sur Géorisques en 2025-2026 (France "
                "métropolitaine, hors DROM-COM)"
                if metrics.is_exhaustive_census
                else (
                    "Échantillon stratifié non probabiliste : 50 sites ciblés par filière "
                    "et 200 quotas cibles quasi égaux (16 à 17 par région continentale, plafonné à "
                    "6 en Corse) à arrêt précoce ; cohorte filtrée sur APMD 2025-2026 "
                    "(0 Déclaration)"
                )
            ),
        },
        {
            "metric_code": "SAMPLE_VALID_SIRET_SITES",
            "label_fr": f"Établissements {cohort_noun} comportant un SIRET renseigné",
            "value": metrics.valid_siret_sites,
            "unit": "etablissements",
            "denominator_label": cohort_denom,
            "snapshot_date": snap,
            "scope_note": "Établissements disposant d'un SIRET renseigné (format à 14 chiffres)",
        },
        {
            "metric_code": "SAMPLE_UNIQUE_SIRETS",
            "label_fr": (
                "Numéros SIRET uniques dans le recensement"
                if metrics.is_exhaustive_census
                else "Numéros SIRET uniques dans l'échantillon"
            ),
            "value": metrics.unique_sirets,
            "unit": "siret_uniques",
            "denominator_label": cohort_denom,
            "snapshot_date": snap,
            "scope_note": (
                f"{metrics.shared_siret_pairs} paires d'établissements distincts partagent "
                "un même numéro SIRET"
            ),
        },
        {
            "metric_code": "SAMPLE_MISSING_SIRET_SITES",
            "label_fr": f"Établissements {cohort_noun} sans SIRET renseigné",
            "value": metrics.missing_siret_sites,
            "unit": "etablissements",
            "denominator_label": cohort_denom,
            "snapshot_date": snap,
            "scope_note": "Établissements identifiés par code AIOT sans SIRET sur Géorisques",
        },
        {
            "metric_code": "DEPARTMENTS_COVERED",
            "label_fr": (
                "Départements métropolitains couverts par le recensement"
                if metrics.is_exhaustive_census
                else "Départements métropolitains représentés dans l'échantillon"
            ),
            "value": metrics.departments_covered,
            "unit": "departements",
            "denominator_label": cohort_denom,
            "snapshot_date": snap,
            "scope_note": (
                f"{len(metrics.top_departments)} départements comptent au moins "
                f"{MIN_DEPARTMENT_SITES} établissements ; {other_depts.departments_count} "
                "regroupés sous AUTRES"
            ),
        },
        {
            "metric_code": "REGIME_AUTORISATION_SITES",
            "label_fr": "Établissements soumis au régime d'Autorisation ICPE",
            "value": metrics.autorisation_count,
            "unit": "etablissements",
            "denominator_label": cohort_denom,
            "snapshot_date": snap,
            "scope_note": "Régime administratif principal dans Géorisques",
        },
        {
            "metric_code": "REGIME_ENREGISTREMENT_SITES",
            "label_fr": "Établissements soumis au régime d'Enregistrement ICPE",
            "value": metrics.enregistrement_count,
            "unit": "etablissements",
            "denominator_label": cohort_denom,
            "snapshot_date": snap,
            "scope_note": "Régime administratif principal dans Géorisques",
        },
        {
            "metric_code": "SEVESO_TOTAL_SITES",
            "label_fr": "Établissements classés Seveso (Seuil Haut et Seuil Bas)",
            "value": metrics.seveso_total_count,
            "unit": "etablissements",
            "denominator_label": cohort_denom,
            "snapshot_date": snap,
            "scope_note": (
                f"{metrics.seveso_seuil_haut_count} Seuil Haut et "
                f"{metrics.seveso_seuil_bas_count} Seuil Bas"
            ),
        },
        {
            "metric_code": "SEVESO_SEUIL_HAUT_SITES",
            "label_fr": "Établissements classés Seveso Seuil Haut",
            "value": metrics.seveso_seuil_haut_count,
            "unit": "etablissements",
            "denominator_label": cohort_denom,
            "snapshot_date": snap,
            "scope_note": f"Sous-ensemble des sites Seveso {cohort_noun}",
        },
        {
            "metric_code": "SEVESO_SEUIL_BAS_SITES",
            "label_fr": "Établissements classés Seveso Seuil Bas",
            "value": metrics.seveso_seuil_bas_count,
            "unit": "etablissements",
            "denominator_label": cohort_denom,
            "snapshot_date": snap,
            "scope_note": f"Sous-ensemble des sites Seveso {cohort_noun}",
        },
        {
            "metric_code": "IED_SITES",
            "label_fr": "Établissements relevant de la directive européenne IED",
            "value": metrics.ied_count,
            "unit": "etablissements",
            "denominator_label": cohort_denom,
            "snapshot_date": snap,
            "scope_note": "Indicateur IED issu des métadonnées Géorisques",
        },
        {
            "metric_code": "NATIONAL_PRIORITY_SITES",
            "label_fr": "Établissements classés Priorité nationale",
            "value": metrics.national_priority_count,
            "unit": "etablissements",
            "denominator_label": cohort_denom,
            "snapshot_date": snap,
            "scope_note": "Indicateur Priorité nationale issu de Géorisques",
        },
        {
            "metric_code": "PRIMARY_APMD_SCANNED_COUNT",
            "label_fr": "Arrêtés APMD principaux publiés en PDF scanné image",
            "value": metrics.primary_pdf_scanned_count,
            "unit": "arretes_pdf",
            "denominator_label": f"apmd_{metrics.total_sites}",
            "snapshot_date": snap,
            "scope_note": "PDF sans couche texte exploitable (seuil inférieur à 100 car./page)",
        },
        {
            "metric_code": "PRIMARY_APMD_SCANNED_PCT",
            "label_fr": "Part d'arrêtés APMD principaux publiés en PDF scanné image",
            "value": metrics.primary_pdf_scanned_pct,
            "unit": "pourcent",
            "denominator_label": f"apmd_{metrics.total_sites}",
            "snapshot_date": snap,
            "scope_note": (
                f"Calculé sur les {metrics.total_sites} arrêtés de mise en demeure principaux"
            ),
        },
        {
            "metric_code": "PRIMARY_APMD_MEAN_PAGES",
            "label_fr": "Nombre moyen de pages par APMD principal",
            "value": metrics.primary_pdf_mean_pages,
            "unit": "pages",
            "denominator_label": f"apmd_{metrics.total_sites}",
            "snapshot_date": snap,
            "scope_note": (
                f"Moyenne mesurée sur les {metrics.total_sites} APMD principaux"
                if metrics.is_exhaustive_census
                else "Médiane 4,0 pages ; étendue 2 à 10 pages sur les 250 APMD"
            ),
        },
        {
            "metric_code": "PROBE_PDF_COUNT",
            "label_fr": "PDF mesurés lors du sondage volumétrique préalable",
            "value": metrics.probe_pdf_count,
            "unit": "arretes_pdf",
            "denominator_label": f"sondage_pdf_{metrics.probe_pdf_count}",
            "snapshot_date": snap,
            "scope_note": (
                f"PDF analysés sur les {metrics.total_sites} APMD recensés"
                if metrics.is_exhaustive_census
                else "Lot préalable avant sélection finale des 250 APMD retenus"
            ),
        },
        {
            "metric_code": "PROBE_PDF_MEAN_PAGES",
            "label_fr": "Nombre moyen de pages sur le sondage volumétrique préalable",
            "value": metrics.pdf_mean_pages,
            "unit": "pages",
            "denominator_label": f"sondage_pdf_{metrics.probe_pdf_count}",
            "snapshot_date": snap,
            "scope_note": (
                f"Moyenne calculée sur {metrics.probe_pdf_count} PDF analysés"
                if metrics.is_exhaustive_census
                else "Médiane 4,0 pages sur le lot préalable de 262 PDF"
            ),
        },
        {
            "metric_code": "PROBE_PDF_MEAN_MB",
            "label_fr": "Poids moyen des PDF sur le sondage volumétrique préalable",
            "value": metrics.pdf_mean_mb,
            "unit": "megaoctets",
            "denominator_label": f"sondage_pdf_{metrics.probe_pdf_count}",
            "snapshot_date": snap,
            "scope_note": (
                f"Moyenne calculée sur {metrics.probe_pdf_count} PDF analysés"
                if metrics.is_exhaustive_census
                else "Médiane 0,87 Mo sur le lot préalable de 262 PDF (plafond 15 Mo)"
            ),
        },
        {
            "metric_code": "TIMELINE_EVENTS_TOTAL",
            "label_fr": (
                "Événements documentaires reconstitués sur les "
                f"{metrics.total_sites} établissements"
            ),
            "value": metrics.timeline_events_total,
            "unit": "evenements",
            "denominator_label": cohort_denom,
            "snapshot_date": snap,
            "scope_note": "Historique public cumulé (inspections DREAL et actes administratifs)",
        },
        {
            "metric_code": "TIMELINE_INSPECTIONS_TOTAL",
            "label_fr": "Rapports d'inspection DREAL recensés dans l'historique",
            "value": metrics.timeline_inspections_total,
            "unit": "inspections",
            "denominator_label": cohort_denom,
            "snapshot_date": snap,
            "scope_note": (
                f"Moyenne de {_fmt_dec(metrics.avg_inspections_per_site, 1)} inspections/site"
            ),
        },
        {
            "metric_code": "TIMELINE_ACTS_TOTAL",
            "label_fr": "Actes administratifs recensés dans l'historique",
            "value": metrics.timeline_acts_total,
            "unit": "actes",
            "denominator_label": cohort_denom,
            "snapshot_date": snap,
            "scope_note": "APC, APMD, autorisations, arrêtés de levée et sanctions publiés",
        },
        {
            "metric_code": "COMPLEMENTARY_OCR_DOCS",
            "label_fr": "Documents complémentaires traités par extraction OCR",
            "value": metrics.l2_ocr_documents_extracted,
            "unit": "documents_pdf",
            "denominator_label": cohort_denom,
            "snapshot_date": snap,
            "scope_note": (
                "Arrêtés de police complémentaires 2025-2026 (levées et sanctions) ; "
                "rapports d'inspection DREAL indexés par date avec lien PDF officiel"
            ),
        },
        {
            "metric_code": "COMPLEMENTARY_OCR_SITES",
            "label_fr": "Établissements couverts par au moins un document complémentaire OCR",
            "value": metrics.l2_ocr_sites_covered,
            "unit": "etablissements",
            "denominator_label": cohort_denom,
            "snapshot_date": snap,
            "scope_note": f"{metrics.l2_ocr_sites_covered} des {metrics.total_sites} sites",
        },
        {
            "metric_code": "NON_CONFORMITIES_TOTAL",
            "label_fr": "Total des non-conformités distinctes extraites",
            "value": metrics.total_non_conformities,
            "unit": "non_conformites",
            "denominator_label": cohort_denom,
            "snapshot_date": snap,
            "scope_note": f"Extraits structurés issus des {metrics.total_sites} APMD principaux",
        },
        {
            "metric_code": "NON_CONFORMITIES_PER_SITE",
            "label_fr": "Nombre moyen de non-conformités par établissement",
            "value": metrics.ncs_per_site,
            "unit": "non_conformites_par_site",
            "denominator_label": cohort_denom,
            "snapshot_date": snap,
            "scope_note": (
                f"Moyenne sur les {metrics.total_sites} établissements sous APMD 2025-2026"
                if metrics.is_exhaustive_census
                else "Médiane 2,0 ; étendue 1 à 8 non-conformités par APMD"
            ),
        },
        {
            "metric_code": "SHORT_DEADLINE_NCS_COUNT",
            "label_fr": "Non-conformités à délai exprimé en mois inférieur ou égal à 3 mois",
            "value": metrics.short_deadline_ncs_count,
            "unit": "non_conformites",
            "denominator_label": f"non_conformites_{metrics.total_non_conformities}",
            "snapshot_date": snap,
            "scope_note": "Hors échéances exprimées uniquement en date calendaire fixe",
        },
        {
            "metric_code": "SHORT_DEADLINE_NCS_PCT",
            "label_fr": "Part des non-conformités à délai exprimé en mois <= 3 mois",
            "value": metrics.short_deadline_ncs_pct,
            "unit": "pourcent",
            "denominator_label": f"non_conformites_{metrics.total_non_conformities}",
            "snapshot_date": snap,
            "scope_note": (
                f"Calculé sur l'ensemble des {metrics.total_non_conformities} "
                "non-conformités extraites"
            ),
        },
        {
            "metric_code": "STATUS_OVERDUE_SITES",
            "label_fr": "Dossiers à échéance dépassée sans arrêté de levée publié",
            "value": metrics.overdue_count,
            "unit": "etablissements",
            "denominator_label": cohort_denom,
            "snapshot_date": snap,
            "scope_note": (
                "Absence d'acte de levée publié sur Géorisques (délai de publication ou "
                "clôture par rapport d'inspection) ; ne prouve pas une infraction persistante"
            ),
        },
        {
            "metric_code": "STATUS_OVERDUE_PCT",
            "label_fr": "Part de dossiers à échéance dépassée sans levée publiée",
            "value": metrics.overdue_pct,
            "unit": "pourcent",
            "denominator_label": cohort_denom,
            "snapshot_date": snap,
            "scope_note": status_sum_note,
        },
        {
            "metric_code": "STATUS_OPEN_SITES",
            "label_fr": (
                "Dossiers en cours (échéance non échue ou non précisée, sans levée publiée)"
            ),
            "value": metrics.open_count,
            "unit": "etablissements",
            "denominator_label": cohort_denom,
            "snapshot_date": snap,
            "scope_note": (
                "Statut exclusif observé à la date de l'instantané"
                if metrics.is_exhaustive_census
                else (
                    "Statut exclusif observé à la date de l'instantané "
                    "(inclut 7 dossiers sans date limite chiffrée)"
                )
            ),
        },
        {
            "metric_code": "STATUS_OPEN_PCT",
            "label_fr": "Part de dossiers en cours (échéance non échue ou non précisée)",
            "value": metrics.open_pct,
            "unit": "pourcent",
            "denominator_label": cohort_denom,
            "snapshot_date": snap,
            "scope_note": status_sum_note,
        },
        {
            "metric_code": "STATUS_LIFTED_SITES",
            "label_fr": "Dossiers disposant d'un arrêté de levée publié sur Géorisques",
            "value": metrics.lifted_count,
            "unit": "etablissements",
            "denominator_label": cohort_denom,
            "snapshot_date": snap,
            "scope_note": "Statut exclusif observé à la date de l'instantané",
        },
        {
            "metric_code": "STATUS_LIFTED_PCT",
            "label_fr": "Part de dossiers disposant d'un arrêté de levée publié",
            "value": metrics.lifted_pct,
            "unit": "pourcent",
            "denominator_label": cohort_denom,
            "snapshot_date": snap,
            "scope_note": status_sum_note,
        },
        {
            "metric_code": "STATUS_POST_APMD_SANCTIONED_SITES",
            "label_fr": "Arrêtés de sanction distincts publiés postérieurement à l'APMD suivi",
            "value": metrics.sanctioned_count,
            "unit": "etablissements",
            "denominator_label": cohort_denom,
            "snapshot_date": snap,
            "scope_note": (
                f"{metrics.sanctioned_count} dossiers avec arrêté de sanction postérieur à l'APMD "
                f"({_fmt_pct(_pct(metrics.sanctioned_count, metrics.total_sites))} ; "
                f"{status_sum_note})"
                if metrics.is_exhaustive_census
                else (
                    "0 arrêté de sanction distinct postérieur à l'APMD suivi (1 arrêté de mesures "
                    "d'urgence antérieur à l'APMD est classé en catégorie sanction, à côté de "
                    "8 autres classés en APC)"
                )
            ),
        },
        {
            "metric_code": "APMD_TEXT_FINE_OR_ASTREINTE_SITES",
            "label_fr": "APMD prononçant directement une amende administrative dans leur texte",
            "value": metrics.fine_or_astreinte_count,
            "unit": "etablissements",
            "denominator_label": cohort_denom,
            "snapshot_date": snap,
            "scope_note": (
                "Amendes ou astreintes prononcées directement dans le texte de l'APMD"
                if metrics.is_exhaustive_census
                else (
                    "Amendes prononcées dans le texte même de l'APMD (15 000 EUR, 10 000 EUR et "
                    "6 000 EUR), distinctes des arrêtés de sanction postérieurs"
                )
            ),
        },
        {
            "metric_code": "SUSPENSION_RISK_L171_8_SITES",
            "label_fr": "Arrêtés mentionnant un risque de suspension au titre de L.171-8",
            "value": metrics.suspension_risk_count,
            "unit": "etablissements",
            "denominator_label": cohort_denom,
            "snapshot_date": snap,
            "scope_note": "Attribut transversal non exclusif des statuts d'échéance",
        },
        {
            "metric_code": "SUSPENSION_RISK_L171_8_PCT",
            "label_fr": "Part d'arrêtés mentionnant un risque de suspension L.171-8",
            "value": metrics.suspension_risk_pct,
            "unit": "pourcent",
            "denominator_label": cohort_denom,
            "snapshot_date": snap,
            "scope_note": f"Attribut transversal calculé sur {metrics.total_sites} établissements",
        },
    ]
    p_ind = _write_tidy_csv(
        datagouv_dir / "barometre_icpe_2026_indicateurs_globaux.csv",
        indicateurs_fields,
        indicateurs_rows,
    )

    # 2. categories_nc.csv
    categories_fields = (
        "category_code",
        "label_fr",
        "motif_group",
        "nc_count",
        "nc_share_pct",
        "sites_affected_count",
        "sites_affected_pct",
    )
    categories_rows: list[dict[str, object]] = [
        {
            "category_code": cat.code,
            "label_fr": cat.label_fr,
            "motif_group": cat.csv_motif_group,
            "nc_count": cat.count,
            "nc_share_pct": cat.share_pct,
            "sites_affected_count": cat.sites_affected_count,
            "sites_affected_pct": cat.sites_affected_pct,
        }
        for cat in metrics.categories
    ]
    p_cat = _write_tidy_csv(
        datagouv_dir / "barometre_icpe_2026_categories_nc.csv",
        categories_fields,
        categories_rows,
    )

    # 3. delais_nc.csv
    deadline_csv_labels = {
        "LE_1M": "Immédiat à 1 mois (délai exprimé en mois)",
        "2_3M": "2 à 3 mois (délai exprimé en mois)",
        "4_6M": "4 à 6 mois (délai exprimé en mois)",
        "7_12M": "7 à 12 mois (délai exprimé en mois)",
        "GT_12M": "Plus de 12 mois (délai exprimé en mois)",
        "UNSPECIFIED": "Date calendaire fixe ou non précisé (hors délais exprimés en mois)",
    }
    delais_fields = ("deadline_bucket", "label_fr", "nc_count", "nc_share_pct")
    delais_rows: list[dict[str, object]] = [
        {
            "deadline_bucket": bucket.code,
            "label_fr": deadline_csv_labels.get(bucket.code, bucket.label_fr),
            "nc_count": bucket.count,
            "nc_share_pct": bucket.share_pct,
        }
        for bucket in metrics.deadline_buckets
    ]
    p_del = _write_tidy_csv(
        datagouv_dir / "barometre_icpe_2026_delais_nc.csv",
        delais_fields,
        delais_rows,
    )

    # 4. rubriques_echantillon.csv
    rub_fields = (
        "rubrique_code",
        "label_fr",
        "ministerial_order",
        "sites_count",
        "sites_share_pct",
        "nc_count",
        "overdue_sites_count",
        "open_sites_count",
        "lifted_sites_count",
        "suspension_risk_sites_count",
        "seveso_sites_count",
        "ied_sites_count",
        "multi_label_note",
    )
    base_rub_note = (
        "Effectifs non additifs (un même établissement peut cumuler plusieurs rubriques ICPE) "
        "sur le recensement national 2025-2026 (Autorisation et Enregistrement, France "
        "métropolitaine hors DROM-COM)."
        if metrics.is_exhaustive_census
        else (
            "Effectifs non additifs (multi-rubriques) sur échantillon stratifié non probabiliste "
            "(50 sites ciblés 1510/déchets/chimie et 200 quotas régionaux) ; ne constitue pas un "
            "classement national."
        )
    )
    rub_rows: list[dict[str, object]] = []
    for rub in metrics.top_rubriques:
        note = base_rub_note
        if not metrics.is_exhaustive_census and rub.code == "2663":
            note = (
                f"{base_rub_note} Ex aequo au 10e rang avec la rubrique 2662 "
                "(24 établissements et 48 non-conformités chacune)."
            )
        rub_rows.append(
            {
                "rubrique_code": rub.code,
                "label_fr": rub.label_fr,
                "ministerial_order": rub.ministerial_order,
                "sites_count": rub.sites_count,
                "sites_share_pct": rub.sites_share_pct,
                "nc_count": rub.non_conformities_count,
                "overdue_sites_count": rub.overdue_sites_count,
                "open_sites_count": rub.open_sites_count,
                "lifted_sites_count": rub.lifted_sites_count,
                "suspension_risk_sites_count": rub.suspension_risk_sites_count,
                "seveso_sites_count": rub.seveso_sites_count,
                "ied_sites_count": rub.ied_sites_count,
                "multi_label_note": note,
            }
        )
    p_rub = _write_tidy_csv(
        datagouv_dir / "barometre_icpe_2026_rubriques_echantillon.csv",
        rub_fields,
        rub_rows,
    )

    # 5. departements_echantillon.csv (17 depts >= 6 + 1 privacy-safe AUTRES residual row).
    dept_fields = (
        "department_code",
        "department_name",
        "region_name",
        "dreal_authority",
        "sites_count",
        "sites_share_pct",
        "nc_count",
        "overdue_sites_count",
        "open_sites_count",
        "lifted_sites_count",
        "suspension_risk_sites_count",
        "seveso_sites_count",
        "ied_sites_count",
        "sampling_caveat",
    )
    dept_caveat = (
        "Recensement national exhaustif 2025-2026 des établissements Autorisation et "
        "Enregistrement sous APMD (API Géorisques, France métropolitaine hors DROM-COM)."
        if metrics.is_exhaustive_census
        else (
            "Échantillon stratifié non probabiliste (50 sites ciblés et 200 quotas régionaux à "
            "arrêt précoce dans l'ordre de pagination API) ; ne constitue pas un classement "
            "national."
        )
    )
    dept_rows: list[dict[str, object]] = [
        {
            "department_code": dept.code,
            "department_name": dept.name_fr,
            "region_name": dept.region_fr,
            "dreal_authority": dept.dreal_authority,
            "sites_count": dept.sites_count,
            "sites_share_pct": dept.sites_share_pct,
            "nc_count": dept.non_conformities_count,
            "overdue_sites_count": dept.overdue_sites_count,
            "open_sites_count": dept.open_sites_count,
            "lifted_sites_count": dept.lifted_sites_count,
            "suspension_risk_sites_count": dept.suspension_risk_sites_count,
            "seveso_sites_count": dept.seveso_sites_count,
            "ied_sites_count": dept.ied_sites_count,
            "sampling_caveat": dept_caveat,
        }
        for dept in metrics.top_departments
    ]
    dept_rows.append(
        {
            "department_code": "AUTRES",
            "department_name": (
                f"Autres départements (< {MIN_DEPARTMENT_SITES} établissements ; "
                f"{other_depts.departments_count} départements)"
            ),
            "region_name": "France métropolitaine",
            "dreal_authority": "DREAL / DRIEAT régionales",
            "sites_count": other_depts.sites_count,
            "sites_share_pct": other_depts.sites_share_pct,
            "nc_count": other_depts.non_conformities_count,
            "overdue_sites_count": other_depts.overdue_sites_count,
            "open_sites_count": other_depts.open_sites_count,
            "lifted_sites_count": other_depts.lifted_sites_count,
            "suspension_risk_sites_count": other_depts.suspension_risk_sites_count,
            "seveso_sites_count": other_depts.seveso_sites_count,
            "ied_sites_count": other_depts.ied_sites_count,
            "sampling_caveat": (
                f"Regroupement de confidentialité (seuil >= {MIN_DEPARTMENT_SITES} "
                "établissements) sur le recensement national 2025-2026."
                if metrics.is_exhaustive_census
                else (
                    f"Regroupement de confidentialité (seuil >= {MIN_DEPARTMENT_SITES} "
                    "établissements) ; échantillon stratifié non probabiliste, ne constitue pas un "
                    "classement national."
                )
            ),
        }
    )
    p_dep = _write_tidy_csv(
        datagouv_dir / "barometre_icpe_2026_departements_echantillon.csv",
        dept_fields,
        dept_rows,
    )
    return (p_ind, p_cat, p_del, p_rub, p_dep)


def export_datagouv_aggregates(
    metrics: ObservatoryMetrics,
    out_dir: Path,
    published_date: str = DEFAULT_PUBLISHED_DATE,
) -> tuple[Path, Path]:
    """Export the 5 tidy data.gouv.fr CSVs plus fixed backward-compatible combined CSV and JSON."""
    out_dir.mkdir(parents=True, exist_ok=True)
    export_datagouv_tidy_csvs(metrics, out_dir / "datagouv")

    csv_path = out_dir / "barometre_icpe_2026_agregat.csv"
    json_path = out_dir / "barometre_icpe_2026_agregat.json"
    pool_denom = f"pool_{metrics.pool_sites_scanned}"
    sites_denom = f"sites_{metrics.total_sites}"
    nc_denom = f"non_conformities_{metrics.total_non_conformities}"
    other_depts = metrics.other_departments_summary

    fieldnames = (
        "section",
        "code",
        "label",
        "sites_count",
        "share_pct",
        "share_denominator",
        "non_conformities_count",
        "overdue_sites_count",
        "suspension_risk_sites_count",
        "seveso_sites_count",
        "ied_sites_count",
        "notes",
    )

    csv_rows: list[dict[str, object]] = [
        {
            "section": "GLOBAL",
            "code": "POOL_SITES_SCANNED",
            "label": "Établissements ICPE sondés sur API Géorisques (lot régional)",
            "sites_count": metrics.pool_sites_scanned,
            "share_pct": 100.0,
            "share_denominator": pool_denom,
            "non_conformities_count": "",
            "overdue_sites_count": "",
            "suspension_risk_sites_count": "",
            "seveso_sites_count": "",
            "ied_sites_count": "",
            "notes": f"Instantané {metrics.snapshot_date} · {ETALAB_LICENSE_LABEL}",
        },
        {
            "section": "GLOBAL",
            "code": "POOL_VALID_SIRETS",
            "label": "Établissements du lot sondé avec SIRET renseigné (format à 14 chiffres)",
            "sites_count": metrics.pool_sites_with_valid_siret,
            "share_pct": metrics.pool_siret_fill_rate_pct,
            "share_denominator": pool_denom,
            "non_conformities_count": "",
            "overdue_sites_count": "",
            "suspension_risk_sites_count": "",
            "seveso_sites_count": "",
            "ied_sites_count": "",
            "notes": f"Actes et inspections du lot sondé : {metrics.pool_acts_total}",
        },
        {
            "section": "GLOBAL",
            "code": "ENRICHED_SAMPLE_ESTABLISHMENTS",
            "label": (
                (
                    "Établissements ICPE visés par un APMD 2025-2026 "
                    f"({metrics.unique_sirets} SIRET uniques, "
                    f"{metrics.missing_siret_sites} sans SIRET)"
                )
                if metrics.is_exhaustive_census
                else (
                    "Établissements ICPE de l'échantillon exploratoire "
                    f"({metrics.unique_sirets} SIRET uniques, "
                    f"{metrics.missing_siret_sites} sans SIRET)"
                )
            ),
            "sites_count": metrics.total_sites,
            "share_pct": 100.0,
            "share_denominator": sites_denom,
            "non_conformities_count": metrics.total_non_conformities,
            "overdue_sites_count": metrics.overdue_count,
            "suspension_risk_sites_count": metrics.suspension_risk_count,
            "seveso_sites_count": metrics.seveso_total_count,
            "ied_sites_count": metrics.ied_count,
            "notes": (
                f"{metrics.departments_covered} départements ; "
                f"{metrics.autorisation_count} Autorisation ; "
                f"{metrics.enregistrement_count} Enregistrement ; "
                f"En cours : {metrics.open_count} ; Levée publiée : {metrics.lifted_count} ; "
                f"Priorité nationale : {metrics.national_priority_count}"
            ),
        },
        {
            "section": "GLOBAL",
            "code": "PRIMARY_APMD_SCANNED",
            "label": (f"Arrêtés APMD principaux publiés en PDF scanné (N={metrics.total_sites})"),
            "sites_count": metrics.primary_pdf_scanned_count,
            "share_pct": metrics.primary_pdf_scanned_pct,
            "share_denominator": sites_denom,
            "non_conformities_count": "",
            "overdue_sites_count": "",
            "suspension_risk_sites_count": "",
            "seveso_sites_count": "",
            "ied_sites_count": "",
            "notes": (
                f"Moyenne N={metrics.total_sites} : {metrics.primary_pdf_mean_pages:.2f} pages ; "
                f"lot préalable N={metrics.probe_pdf_count} : {metrics.pdf_mean_pages:.2f} pages, "
                f"{metrics.pdf_mean_mb:.3f} Mo ({metrics.probe_pdf_scanned_pct:.2f} % scannés)"
            ),
        },
    ]

    for cat in metrics.categories:
        csv_rows.append(
            {
                "section": "CATEGORY",
                "code": cat.code,
                "label": cat.label_fr,
                "sites_count": cat.sites_affected_count,
                "share_pct": cat.share_pct,
                "share_denominator": nc_denom,
                "non_conformities_count": cat.count,
                "overdue_sites_count": "",
                "suspension_risk_sites_count": "",
                "seveso_sites_count": "",
                "ied_sites_count": "",
                "notes": (
                    f"Groupe : {cat.csv_motif_group} ; part sur {metrics.total_non_conformities} "
                    f"non-conformités ({cat.sites_affected_pct:.1f} % des établissements)"
                ),
            }
        )

    for motif in metrics.motifs:
        csv_rows.append(
            {
                "section": "MOTIF",
                "code": motif.key,
                "label": motif.label_fr,
                "sites_count": motif.sites_count,
                "share_pct": motif.sites_share_pct,
                "share_denominator": sites_denom,
                "non_conformities_count": motif.non_conformities_count,
                "overdue_sites_count": motif.overdue_sites_count,
                "suspension_risk_sites_count": motif.suspension_risk_sites_count,
                "seveso_sites_count": motif.seveso_sites_count,
                "ied_sites_count": motif.ied_sites_count,
                "notes": ",".join(motif.categories),
            }
        )

    for rub in metrics.top_rubriques:
        csv_rows.append(
            {
                "section": "RUBRIQUE",
                "code": rub.code,
                "label": rub.label_fr,
                "sites_count": rub.sites_count,
                "share_pct": rub.sites_share_pct,
                "share_denominator": sites_denom,
                "non_conformities_count": rub.non_conformities_count,
                "overdue_sites_count": rub.overdue_sites_count,
                "suspension_risk_sites_count": rub.suspension_risk_sites_count,
                "seveso_sites_count": rub.seveso_sites_count,
                "ied_sites_count": rub.ied_sites_count,
                "notes": rub.ministerial_order,
            }
        )

    for dept in metrics.top_departments:
        csv_rows.append(
            {
                "section": "DEPARTMENT",
                "code": dept.code,
                "label": dept.name_fr,
                "sites_count": dept.sites_count,
                "share_pct": dept.sites_share_pct,
                "share_denominator": sites_denom,
                "non_conformities_count": dept.non_conformities_count,
                "overdue_sites_count": dept.overdue_sites_count,
                "suspension_risk_sites_count": dept.suspension_risk_sites_count,
                "seveso_sites_count": dept.seveso_sites_count,
                "ied_sites_count": dept.ied_sites_count,
                "notes": (
                    f"{dept.dreal_authority} ; recensement national 2025-2026"
                    if metrics.is_exhaustive_census
                    else (
                        f"{dept.dreal_authority} ; échantillon stratifié non probabiliste "
                        "(ne constitue pas un classement national)"
                    )
                ),
            }
        )

    csv_rows.append(
        {
            "section": "DEPARTMENT",
            "code": "AUTRES",
            "label": (
                f"Autres départements (< {MIN_DEPARTMENT_SITES} établissements ; "
                f"{other_depts.departments_count} départements)"
            ),
            "sites_count": other_depts.sites_count,
            "share_pct": other_depts.sites_share_pct,
            "share_denominator": sites_denom,
            "non_conformities_count": other_depts.non_conformities_count,
            "overdue_sites_count": other_depts.overdue_sites_count,
            "suspension_risk_sites_count": other_depts.suspension_risk_sites_count,
            "seveso_sites_count": other_depts.seveso_sites_count,
            "ied_sites_count": other_depts.ied_sites_count,
            "notes": (
                f"Regroupement de confidentialité (seuil >= {MIN_DEPARTMENT_SITES} "
                "établissements) ; recensement national 2025-2026"
                if metrics.is_exhaustive_census
                else (
                    f"Regroupement de confidentialité (seuil >= {MIN_DEPARTMENT_SITES} "
                    "établissements) ; échantillon stratifié non probabiliste "
                    "(ne constitue pas un classement national)"
                )
            ),
        }
    )

    for bucket in metrics.deadline_buckets:
        if bucket.code == "UNSPECIFIED":
            bucket_note = (
                f"Part calculée sur les {metrics.total_non_conformities} non-conformités "
                "extraites (hors délais exprimés en mois : "
                f"{metrics.explicit_calendar_deadline_ncs_count} dates calendaires fixes, "
                f"dont {metrics.short_calendar_deadline_ncs_count} à 92 jours ou moins, et "
                f"{metrics.truly_unspecified_deadline_ncs_count} sans délai chiffré)"
            )
        else:
            bucket_note = (
                "Part calculée sur les non-conformités extraites (délais exprimés en mois)"
            )
        csv_rows.append(
            {
                "section": "DEADLINE_BUCKET",
                "code": bucket.code,
                "label": bucket.label_fr,
                "sites_count": "",
                "share_pct": bucket.share_pct,
                "share_denominator": nc_denom,
                "non_conformities_count": bucket.count,
                "overdue_sites_count": "",
                "suspension_risk_sites_count": "",
                "seveso_sites_count": "",
                "ied_sites_count": "",
                "notes": bucket_note,
            }
        )

    _write_tidy_csv(csv_path, fieldnames, csv_rows)

    unspecified_total_ncs = (
        metrics.explicit_calendar_deadline_ncs_count + metrics.truly_unspecified_deadline_ncs_count
    )
    month_expressed_ncs = metrics.total_non_conformities - unspecified_total_ncs
    json_payload: dict[str, Any] = {
        "dataset_title": (
            f"Baromètre national des mises en demeure ICPE (2025-2026) — "
            f"Agrégats anonymisés sur {_fmt_int(metrics.total_sites)} établissements"
            if metrics.is_exhaustive_census
            else (
                "Étude exploratoire sur les mises en demeure ICPE (2025-2026) — "
                "Agrégats anonymisés sur 250 établissements"
            )
        ),
        "snapshot_date": metrics.snapshot_date,
        "published_date": published_date,
        "act_date_range": {"min": metrics.act_date_min, "max": metrics.act_date_max},
        "license": ETALAB_LICENSE_LABEL,
        "license_url": ETALAB_LICENSE_URL,
        "source_attribution": (
            "Données publiques MTE / DREAL / BRGM (API Géorisques), DINUM "
            "(API Recherche d'entreprises) et INSEE (Base Sirene) — "
            "Licence Ouverte / Open Licence Etalab v2.0"
        ),
        "privacy_notice": (
            "Agrégats statistiques exclusivement : zéro dénomination d'établissement, "
            "zéro SIRET, zéro donnée personnelle."
        ),
        "methodology_url": f"{SITE_BASE_URL}/fr/etudes/barometre-apmd-icpe-2026/",
        "tidy_csv_files": [
            {
                "filename": fname,
                "description_fr": desc,
                "url": f"{SITE_BASE_URL}/data/datagouv/{fname}",
            }
            for fname, desc in _datagouv_tidy_csv_specs(metrics)
        ],
        "sampling_design": (
            {
                "is_probabilistic_national_sample": True,
                "is_exhaustive_national_census": True,
                "national_ae_sites_total": metrics.national_ae_sites_total,
                "total_establishments": metrics.total_sites,
                "establishments_with_valid_siret": metrics.valid_siret_sites,
                "unique_valid_sirets": metrics.unique_sirets,
                "establishments_without_siret": metrics.missing_siret_sites,
                "shared_siret_pairs": metrics.shared_siret_pairs,
                "sampling_protocol": (
                    "Recensement national exhaustif du parc ICPE Autorisation et Enregistrement "
                    f"({metrics.national_ae_sites_total} installations en France métropolitaine, "
                    "hors DROM-COM) publié sur l'API Géorisques, avec extraction OCR complète "
                    "des arrêtés d'exécution publiés en 2025-2026 (APMD, levées, sanctions, "
                    "mesures d'urgence)."
                ),
            }
            if metrics.is_exhaustive_census
            else {
                "is_probabilistic_national_sample": False,
                "total_establishments": metrics.total_sites,
                "establishments_with_valid_siret": metrics.valid_siret_sites,
                "unique_valid_sirets": metrics.unique_sirets,
                "establishments_without_siret": metrics.missing_siret_sites,
                "shared_siret_pairs": metrics.shared_siret_pairs,
                "sampling_protocol": (
                    "Échantillon stratifié non probabiliste : 50 établissements pré-sélectionnés "
                    "par filière (17 logistique rubrique 1510, 17 déchets 2714/2716/2718/2791, "
                    "16 chimie et agroalimentaire 3410/3420/3642/2220, issus d'un lot distinct de "
                    "550 sites) complétés par 200 établissements répartis selon des quotas cibles "
                    "quasi égaux (16 à 17 par région continentale, plafonné à 6 en Corse ; 13 "
                    "régions métropolitaines, cohorte filtrée sur APMD 2025-2026, 0 Déclaration, "
                    "arrêt précoce dans l'ordre de pagination de l'API Géorisques, PDF limités à "
                    "15 Mo). Ne constitue pas un classement national."
                ),
                "geographic_bias_note": (
                    "L'arrêt précoce par quota régional concentre certaines régions sur les "
                    "premiers départements renvoyés par l'API (15 sur 15 établissements "
                    "d'Île-de-France en Seine-et-Marne, 14 en Eure-et-Loir contre 2 dans les "
                    "Bouches-du-Rhône et 2 dans le Rhône)."
                ),
            }
        ),
        "methodology": (
            {
                "snapshot_nature": (
                    "Recensement national exhaustif reconstituant les arrêtés publiés sur "
                    f"Géorisques au {metrics.snapshot_date}."
                ),
                "overdue_caveat": (
                    f"Le statut OVERDUE ({metrics.overdue_count} établissements, "
                    f"{_fmt_pct(metrics.overdue_pct)}) constate uniquement une échéance échue "
                    "sans arrêté de levée publié sur Géorisques, et non une preuve d'infraction "
                    "persistante."
                ),
                "fine_vs_sanction_note": (
                    f"{metrics.fine_or_astreinte_count} APMD prononcent directement une amende "
                    f"ou astreinte dans leur texte ; {metrics.sanctioned_count} dossiers "
                    "comportent un arrêté de sanction distinct postérieur à l'APMD."
                ),
                "deadline_buckets_note": (
                    f"Les tranches mensuelles (LE_1M à GT_12M) couvrent les "
                    f"{month_expressed_ncs} prescriptions assorties d'un délai exprimé en mois. "
                    f"La tranche UNSPECIFIED ({unspecified_total_ncs} constats) regroupe "
                    f"{metrics.explicit_calendar_deadline_ncs_count} dates calendaires fixes "
                    f"(dont {metrics.short_calendar_deadline_ncs_count} à 92 jours ou moins) et "
                    f"{metrics.truly_unspecified_deadline_ncs_count} prescriptions sans délai "
                    "chiffré."
                ),
                "ocr_scope_note": (
                    "OCR structuré sur les arrêtés de police 2025-2026 (mises en demeure, levées, "
                    "sanctions) ; rapports d'inspection DREAL indexés par date avec lien vers le "
                    "PDF officiel Géorisques."
                ),
                "privacy_threshold_note": (
                    f"Seuls les {len(metrics.top_departments)} départements comptant au moins "
                    f"{MIN_DEPARTMENT_SITES} établissements sont détaillés individuellement "
                    f"({other_depts.departments_count} départements regroupés dans AUTRES). Les "
                    "croisements rubrique x département dans ce JSON sont filtrés au seuil "
                    f">= {MIN_CROSSTAB_SITES} établissements."
                ),
            }
            if metrics.is_exhaustive_census
            else {
                "snapshot_nature": (
                    "Instantané ponctuel reconstituant l'historique documentaire publié sur "
                    f"Géorisques au {metrics.snapshot_date} (non un panel longitudinal)."
                ),
                "overdue_caveat": (
                    "Le statut OVERDUE (170 établissements, 68,0 %) constate uniquement une "
                    "échéance échue sans arrêté de levée publié sur Géorisques (délai de mise en "
                    "ligne ou clôture par simple rapport d'inspection), et non une preuve "
                    "d'infraction persistante."
                ),
                "fine_vs_sanction_note": (
                    f"{metrics.fine_or_astreinte_count} arrêtés de mise en demeure prononcent "
                    "directement une amende administrative dans leur texte (15 000 EUR, "
                    f"10 000 EUR et 6 000 EUR), tandis que {metrics.sanctioned_count} arrêté de "
                    "sanction distinct publié postérieurement à l'APMD suivi ne figure dans "
                    "l'instantané (1 arrêté de mesures d'urgence antérieur à l'APMD principal est "
                    "classé en catégorie sanction dans l'historique d'un site, à côté de 8 autres "
                    "arrêtés de mesures d'urgence classés en arrêtés complémentaires APC)."
                ),
                "deadline_buckets_note": (
                    f"Les tranches mensuelles (LE_1M à GT_12M) couvrent les "
                    f"{month_expressed_ncs} prescriptions assorties d'un délai exprimé en mois. "
                    f"La tranche UNSPECIFIED ({unspecified_total_ncs} constats) regroupe "
                    f"{metrics.explicit_calendar_deadline_ncs_count} dates calendaires fixes "
                    f"(dont {metrics.short_calendar_deadline_ncs_count} à 92 jours ou moins) et "
                    f"{metrics.truly_unspecified_deadline_ncs_count} prescriptions sans délai "
                    "chiffré."
                ),
                "ocr_scope_note": (
                    "OCR structuré sur les arrêtés de police 2025-2026 (mises en demeure, levées, "
                    "sanctions) ; rapports d'inspection DREAL indexés par date avec lien vers le "
                    "PDF officiel Géorisques."
                ),
                "admin_hub_composition_note": (
                    "La catégorie OTHER (96 non-conformités sur 62 établissements : POI, ESP, "
                    "électricité/foudre, carrières, ATEX) porte motif_group = AUTRES_TECHNIQUES "
                    "dans les exports ouverts ; le hub web "
                    "/fr/icpe/motif/regularisation-suspension/ (122 établissements, 180 "
                    "non-conformités) associe les motifs administratifs et bruit (76 "
                    "établissements, 84 non-conformités) à ces 96 prescriptions techniques "
                    "(16 établissements en commun)."
                ),
                "multi_label_and_tie_note": (
                    "Un même établissement relevant souvent de plusieurs motifs ou rubriques, "
                    "les effectifs par motif (somme 377) et par rubrique (somme 350 sur les 10 "
                    "principales) dépassent 250. Au 10e rang, les rubriques 2662 et 2663 sont ex "
                    "aequo (24 établissements et 48 non-conformités chacune) ; la rubrique 2663 "
                    "est affichée."
                ),
                "privacy_threshold_note": (
                    f"Seuls les {len(metrics.top_departments)} départements comptant au moins "
                    f"{MIN_DEPARTMENT_SITES} établissements sont détaillés individuellement "
                    f"({other_depts.departments_count} départements regroupés dans AUTRES). Les "
                    "croisements rubrique x département dans ce JSON sont filtrés au seuil "
                    f">= {MIN_CROSSTAB_SITES} établissements pour prévenir toute "
                    "ré-identification."
                ),
            }
        ),
        "global_metrics": {
            "pool_sites_scanned": metrics.pool_sites_scanned,
            "pool_sites_with_valid_siret": metrics.pool_sites_with_valid_siret,
            "pool_siret_fill_rate_pct": metrics.pool_siret_fill_rate_pct,
            "pool_acts_total": metrics.pool_acts_total,
            "total_sites": metrics.total_sites,
            "valid_siret_sites": metrics.valid_siret_sites,
            "unique_sirets": metrics.unique_sirets,
            "missing_siret_sites": metrics.missing_siret_sites,
            "shared_siret_pairs": metrics.shared_siret_pairs,
            "departments_covered": metrics.departments_covered,
            "autorisation_count": metrics.autorisation_count,
            "enregistrement_count": metrics.enregistrement_count,
            "seveso_seuil_haut_count": metrics.seveso_seuil_haut_count,
            "seveso_seuil_bas_count": metrics.seveso_seuil_bas_count,
            "seveso_total_count": metrics.seveso_total_count,
            "ied_count": metrics.ied_count,
            "national_priority_count": metrics.national_priority_count,
            "primary_pdf_scanned_count": metrics.primary_pdf_scanned_count,
            "primary_pdf_scanned_pct": metrics.primary_pdf_scanned_pct,
            "primary_pdf_mean_pages": metrics.primary_pdf_mean_pages,
            "probe_pdf_count": metrics.probe_pdf_count,
            "probe_pdf_scanned_count": metrics.probe_pdf_scanned_count,
            "probe_pdf_scanned_pct": metrics.probe_pdf_scanned_pct,
            "probe_pdf_mean_pages": metrics.pdf_mean_pages,
            "probe_pdf_mean_mb": metrics.pdf_mean_mb,
            "timeline_events_total": metrics.timeline_events_total,
            "timeline_inspections_total": metrics.timeline_inspections_total,
            "timeline_acts_total": metrics.timeline_acts_total,
            "avg_inspections_per_site": metrics.avg_inspections_per_site,
            "l2_ocr_documents_extracted": metrics.l2_ocr_documents_extracted,
            "l2_ocr_sites_covered": metrics.l2_ocr_sites_covered,
            "total_non_conformities": metrics.total_non_conformities,
            "ncs_per_site": metrics.ncs_per_site,
            "short_deadline_ncs_count": metrics.short_deadline_ncs_count,
            "short_deadline_ncs_pct": metrics.short_deadline_ncs_pct,
            "suspension_risk_count": metrics.suspension_risk_count,
            "suspension_risk_pct": metrics.suspension_risk_pct,
            "fine_or_astreinte_count": metrics.fine_or_astreinte_count,
            "enforcement_status_counts": {
                "OVERDUE": metrics.overdue_count,
                "OPEN": metrics.open_count,
                "LIFTED": metrics.lifted_count,
                "SANCTIONED": metrics.sanctioned_count,
            },
        },
        "categories": [
            {
                "code": cat.code,
                "label_fr": cat.label_fr,
                "motif_group": cat.csv_motif_group,
                "web_hub_motif_key": cat.motif_key,
                "count": cat.count,
                "share_pct": cat.share_pct,
                "sites_affected_count": cat.sites_affected_count,
                "sites_affected_pct": cat.sites_affected_pct,
            }
            for cat in metrics.categories
        ],
        "deadline_distribution": [
            {
                "code": b.code,
                "label_fr": b.label_fr,
                "count": b.count,
                "share_pct": b.share_pct,
            }
            for b in metrics.deadline_buckets
        ],
        "motifs": [
            {
                "key": m.key,
                "slug": m.slug,
                "label_fr": m.label_fr,
                "sites_count": m.sites_count,
                "sites_share_pct": m.sites_share_pct,
                "non_conformities_count": m.non_conformities_count,
                "overdue_sites_count": m.overdue_sites_count,
                "open_sites_count": m.open_sites_count,
                "lifted_sites_count": m.lifted_sites_count,
                "suspension_risk_sites_count": m.suspension_risk_sites_count,
                "seveso_sites_count": m.seveso_sites_count,
                "ied_sites_count": m.ied_sites_count,
                "categories": list(m.categories),
            }
            for m in metrics.motifs
        ],
        "top_rubriques": [
            {
                "code": r.code,
                "label_fr": r.label_fr,
                "ministerial_order": r.ministerial_order,
                "sites_count": r.sites_count,
                "sites_share_pct": r.sites_share_pct,
                "non_conformities_count": r.non_conformities_count,
                "ncs_per_site": r.ncs_per_site,
                "overdue_sites_count": r.overdue_sites_count,
                "open_sites_count": r.open_sites_count,
                "lifted_sites_count": r.lifted_sites_count,
                "suspension_risk_sites_count": r.suspension_risk_sites_count,
                "seveso_sites_count": r.seveso_sites_count,
                "ied_sites_count": r.ied_sites_count,
                "top_departments": [
                    {"department": code, "sites_count": count}
                    for code, count in r.top_departments
                    if count >= MIN_CROSSTAB_SITES
                ],
            }
            for r in metrics.top_rubriques
        ],
        "top_departments": [
            {
                "code": d.code,
                "name_fr": d.name_fr,
                "slug": d.slug,
                "region_fr": d.region_fr,
                "dreal_authority": d.dreal_authority,
                "sites_count": d.sites_count,
                "sites_share_pct": d.sites_share_pct,
                "non_conformities_count": d.non_conformities_count,
                "ncs_per_site": d.ncs_per_site,
                "overdue_sites_count": d.overdue_sites_count,
                "open_sites_count": d.open_sites_count,
                "lifted_sites_count": d.lifted_sites_count,
                "suspension_risk_sites_count": d.suspension_risk_sites_count,
                "seveso_sites_count": d.seveso_sites_count,
                "ied_sites_count": d.ied_sites_count,
                "national_priority_count": d.national_priority_count,
                "top_rubriques": [
                    {"rubrique": code, "sites_count": count}
                    for code, count in d.top_rubriques
                    if count >= MIN_CROSSTAB_SITES
                ],
            }
            for d in metrics.top_departments
        ],
        "other_departments_residual": {
            "code": "AUTRES",
            "departments_count": other_depts.departments_count,
            "sites_count": other_depts.sites_count,
            "sites_share_pct": other_depts.sites_share_pct,
            "non_conformities_count": other_depts.non_conformities_count,
            "overdue_sites_count": other_depts.overdue_sites_count,
            "open_sites_count": other_depts.open_sites_count,
            "lifted_sites_count": other_depts.lifted_sites_count,
            "suspension_risk_sites_count": other_depts.suspension_risk_sites_count,
            "seveso_sites_count": other_depts.seveso_sites_count,
            "ied_sites_count": other_depts.ied_sites_count,
            "national_priority_count": other_depts.national_priority_count,
        },
    }

    json_path.write_text(
        json.dumps(json_payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return csv_path, json_path


def sync_public_schema(schema_src: Path, sandbox_dir: Path) -> Path:
    """Copy sample/schema.json verbatim to sandbox/schemas/v1/."""
    raw_bytes = schema_src.read_bytes()
    json.loads(raw_bytes.decode("utf-8"))
    dest = sandbox_dir / "schemas" / "v1" / "industrial-regulatory-act.schema.json"
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(raw_bytes)
    return dest


def _sitemap_priority_and_freq(slug: str) -> tuple[str, str]:
    """Return (priority, changefreq) for a generated /fr/... slug."""
    if slug.startswith("fr/solutions/") or slug == "fr/etudes/barometre-apmd-icpe-2026":
        return ("0.9", "monthly")
    if slug == "fr/icpe":
        return ("0.9", "weekly")
    if slug in {"fr/api", "fr/mcp"} or slug.startswith(("fr/guides/", "fr/icpe/motif/")):
        return ("0.8", "monthly")
    return ("0.7", "monthly")


def write_sitemap_xml(entries: Sequence[SitemapEntry], out_path: Path) -> None:
    """Write a deterministic, XML-valid sitemap.xml sorted by priority and URL."""
    ordered = sorted(entries, key=lambda e: (-float(e.priority), e.loc))
    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
    ]
    for entry in ordered:
        lines.extend(
            (
                "  <url>",
                f"    <loc>{_esc_text(entry.loc)}</loc>",
                f"    <lastmod>{_esc_text(entry.lastmod)}</lastmod>",
                f"    <changefreq>{_esc_text(entry.changefreq)}</changefreq>",
                f"    <priority>{_esc_text(entry.priority)}</priority>",
                "  </url>",
            )
        )
    lines.append("</urlset>")
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_llms_txt(
    metrics: ObservatoryMetrics,
    entries: Sequence[SitemapEntry],
    out_path: Path,
) -> None:
    """Write an up-to-date llms.txt preserving all required test_sandbox_security.py markers."""
    loc_set = {entry.loc for entry in entries}
    indexed_motifs_count = sum(1 for spec in MOTIF_SPECS if spec.indexable)
    indexed_depts_count = sum(
        1
        for dept in metrics.top_departments
        if dept.sites_count >= metrics.indexable_dept_min_sites
    )
    obs_hubs_total = (
        1 + len(MOTIF_SPECS) + len(metrics.observatory_rubriques) + len(metrics.top_departments)
    )
    solution_lines = [
        (
            "Bureaux d'études SSP",
            f"{SITE_BASE_URL}/fr/solutions/bureaux-etudes-ssp/",
            "Phase 1 SSP historical ICPE liability pre-qualification by SIRET",
        ),
        (
            "Assureurs et courtiers",
            f"{SITE_BASE_URL}/fr/solutions/assureurs-courtiers/",
            "Fire-safety (APSAD / rubrique 1510) and L.171-8 suspension monitoring",
        ),
        (
            "Foncières et logistique",
            f"{SITE_BASE_URL}/fr/solutions/foncieres-logistique/",
            "Tenant-operated 1510 warehouse compliance and lifting order tracking",
        ),
        (
            "Avocats en droit de l'environnement",
            f"{SITE_BASE_URL}/fr/solutions/avocats-environnement/",
            "Page-cited L.171-7 / L.171-8 orders and longitudinal DREAL timelines",
        ),
        (
            "Éditeurs SaaS EHS et ESG",
            f"{SITE_BASE_URL}/fr/solutions/saas-ehs-esg/",
            "OEM OCR-structured ICPE data feed via REST JSON, Webhook, or MCP",
        ),
    ]
    guide_lines = [
        (
            "Arrêté de mise en demeure ICPE (L.171-7 et L.171-8)",
            f"{SITE_BASE_URL}/fr/guides/mise-en-demeure-icpe-l171-8/",
        ),
        (
            "Guide ICPE 1510 : entrepôts couverts et sécurité incendie",
            f"{SITE_BASE_URL}/fr/guides/rubrique-1510-entrepot-incendie/",
        ),
        (
            "Audit ICPE : due diligence SSP, BASIAS, BASOL et cession",
            f"{SITE_BASE_URL}/fr/guides/audit-icpe-due-diligence-ssp-ma/",
        ),
        (
            "BASIAS, BASOL, CASIAS, SIS et Base ICPE en due diligence sols",
            f"{SITE_BASE_URL}/fr/guides/basias-basol-casias-icpe/",
        ),
        (
            "Porter à connaissance ICPE (R.181-46 et R.512-46-23)",
            f"{SITE_BASE_URL}/fr/guides/porter-a-connaissance-icpe/",
        ),
        (
            "Inspection ICPE DREAL : déroulement, contradictoire et suites",
            f"{SITE_BASE_URL}/fr/guides/inspection-icpe-dreal/",
        ),
        (
            "Garanties financières ICPE (L.516-1 et Loi Industrie Verte)",
            f"{SITE_BASE_URL}/fr/guides/garanties-financieres-icpe/",
        ),
    ]

    lines: list[str] = [
        "# VIGILSITE",
        "",
        (
            '> French ICPE regulatory intelligence platform (`"Veille réglementaire ICPE"`): '
            "continuous monitoring and longitudinal regulatory dossiers (DREAL inspection reports, "
            "formal notices / APMD, lifting orders, sanctions, and authorized ICPE rubriques) "
            "indexed by SIRET across metropolitan France (excluding DROM-COM), delivered via "
            "web observatory, CSV/JSON exports, REST JSON API (OpenAPI 3.1), HMAC-SHA256 "
            "Webhooks, and a read-only MCP server."
        ),
        "",
        (
            "VigilSite transforms unstructured or scanned ICPE regulatory PDFs published on "
            "Géorisques into verifiable, geolocated per-SIRET longitudinal dossiers accessible "
            "via interactive web portal, batch CSV/JSON exports, REST JSON API (`/fr/api/`), "
            "signed Webhooks (`icpe.apmd.detected`), and MCP tools (`/fr/mcp/`). Every SIRET "
            'dossier (`"Fiche complète par SIRET"`) unifies four core pillars:'
        ),
        "",
        (
            "1. **Longitudinal counters and publication-grounded compliance status** "
            '(`"Compteurs et statut du site"`): total DREAL inspections (and 2025-2026 activity), '
            'published ICPE acts, OCR document count, and verified status (`"En cours"`, '
            '`"Échéance dépassée (sans levée publiée)"`, `"Levée publiée"`, or '
            '`"Sanction / Astreinte"`).'
        ),
        (
            '2. **Extracted formal notice grounds** (`"Motifs extraits"`): non-conformity '
            "categories, referenced articles, compliance deadlines, and suspension risk signals "
            "(Article L.171-8 of the French Environmental Code) with exact PDF page citations."
        ),
        (
            "3. **Reverse-chronological timeline and enforcement-act OCR** "
            '(`"Historique des contrôles et arrêtés"`): structured OCR on 2025-2026 enforcement '
            "orders (APMD, lifting orders, sanctions); DREAL inspection reports date-indexed "
            "with direct links to official Géorisques HTTPS PDFs."
        ),
        (
            "4. **Authorized ICPE rubriques and quantified capacities** "
            '(`"Rubriques et capacités autorisées"`): regime, Seveso tier, national priority '
            "flag, and authorized capacities."
        ),
        "",
        (
            f"## Empirical Snapshot Metrics (Snapshot: {metrics.snapshot_date}; "
            f"APMDs: {metrics.act_date_min} to {metrics.act_date_max})"
        ),
        "",
        (
            f"- **National ICPE census:** {metrics.national_ae_sites_total:,} metropolitan "
            "Autorisation and Enregistrement sites indexed from API Géorisques "
            f"({metrics.pool_siret_fill_rate_pct:.2f}% with valid 14-digit SIRET; 58,160 total "
            "catalog sites including DROM-COM). MTE national baselines: 3,821 APMD/year (2024) "
            "and 25,920 DREAL inspections (2025)."
            if metrics.is_exhaustive_census
            else (
                f"- **Upstream pool scanned:** {metrics.pool_sites_scanned:,} metropolitan ICPE "
                "sites inspected since 2025-01-01 "
                f"({metrics.pool_sites_with_valid_siret:,} populated 14-digit SIRETs = "
                f"{metrics.pool_siret_fill_rate_pct:.2f}%, format-checked; "
                f"{metrics.pool_acts_total:,} published records: 9,217 inspection reports and "
                "5,882 regulatory acts; excludes the separate 550-site sector seed pool)."
            )
        ),
        (
            "- **Exhaustive 2025-2026 APMD cohort:** "
            f"{metrics.total_sites:,} APMD-filtered ICPE establishments "
            f"({metrics.unique_sirets:,} unique SIRETs, "
            f"{metrics.shared_siret_pairs:,} shared SIRET pairs, "
            f"{metrics.missing_siret_sites:,} without SIRET; "
            f"{metrics.autorisation_count:,} Autorisation, "
            f"{metrics.enregistrement_count:,} Enregistrement; "
            f"{metrics.seveso_total_count:,} Seveso, "
            f"{metrics.ied_count:,} IED, "
            f"{metrics.national_priority_count:,} Priorité nationale) across "
            f"{metrics.departments_covered:,} metropolitan departments."
            if metrics.is_exhaustive_census
            else (
                "- **Enriched sample (non-probabilistic stratified):** "
                f"{metrics.total_sites:,} APMD-filtered ICPE establishments "
                f"({metrics.unique_sirets:,} unique SIRETs, "
                f"{metrics.shared_siret_pairs:,} shared SIRET pairs, "
                f"{metrics.missing_siret_sites:,} without SIRET; "
                f"{metrics.autorisation_count:,} Autorisation, "
                f"{metrics.enregistrement_count:,} Enregistrement, 0 Déclaration; "
                f"{metrics.seveso_total_count:,} Seveso, "
                f"{metrics.ied_count:,} IED, "
                f"{metrics.national_priority_count:,} Priorité nationale) across "
                f"{metrics.departments_covered:,} metropolitan departments. Protocol: 50 "
                "sector-seeded + 200 regional quotas (16-17 per mainland region, capped at 6 in "
                "Corsica) with early-stop API pagination and SIRET-first sorting — not a "
                "representative national sample."
            )
        ),
        (
            f"- **Scanned PDF barrier:** {metrics.primary_pdf_scanned_count:,}/"
            f"{metrics.total_sites:,} ({metrics.primary_pdf_scanned_pct:.1f}%) primary "
            f"APMD PDFs are scanned images ({metrics.primary_pdf_mean_pages:.2f} mean pages)."
            if metrics.is_exhaustive_census
            else (
                f"- **Scanned PDF barrier:** {metrics.primary_pdf_scanned_count:,}/"
                f"{metrics.total_sites:,} ({metrics.primary_pdf_scanned_pct:.1f}%) primary "
                f"APMD PDFs are scanned images ({metrics.primary_pdf_scanned_mean_pages:.2f} mean "
                f"pages on scanned vs {metrics.primary_pdf_mean_pages:.2f} across all "
                f"N={metrics.total_sites:,}; {metrics.pdf_mean_pages:.2f} mean pages and "
                f"{metrics.pdf_mean_mb:.3f} MB on the N={metrics.probe_pdf_count:,} upstream "
                "probe)."
            )
        ),
        (
            f"- **Structured findings:** {metrics.total_non_conformities:,} extracted "
            f"non-conformities ({metrics.ncs_per_site:.2f}/site; "
            f"{metrics.short_deadline_ncs_pct:.1f}% deadlines <= 3 months), "
            f"{metrics.suspension_risk_count:,}/{metrics.total_sites:,} "
            f"({metrics.suspension_risk_pct:.1f}%) citing L.171-8 II suspension risk, "
            f"{metrics.overdue_count:,} OVERDUE ({metrics.overdue_pct:.1f}%, earliest deadline "
            "passed with no lifting order published on Géorisques — not proof of ongoing "
            "violation), "
            f"{metrics.open_count:,} OPEN ({metrics.open_pct:.1f}%), "
            f"{metrics.lifted_count:,} LIFTED ({metrics.lifted_pct:.1f}%), "
            f"{metrics.sanctioned_count:,} SANCTIONED. "
            "Scope: structured OCR on 2025-2026 enforcement orders (APMD, lifting, sanctions); "
            "DREAL inspection reports date-indexed with official Géorisques PDF links."
            if metrics.is_exhaustive_census
            else (
                f"- **Structured findings:** {metrics.total_non_conformities:,} extracted "
                f"non-conformities ({metrics.ncs_per_site:.2f}/site), "
                f"{metrics.suspension_risk_count:,}/{metrics.total_sites:,} "
                f"({metrics.suspension_risk_pct:.1f}%) citing L.171-8 suspension risk, "
                f"{metrics.overdue_count:,} OVERDUE ({metrics.overdue_pct:.1f}%, earliest deadline "
                "passed with no lifting order published on Géorisques — not proof of ongoing "
                "violation; 0 post-APMD sanction orders, 3 APMDs include an in-text fine), "
                f"{metrics.open_count:,} OPEN ({metrics.open_pct:.1f}%, incl. 7 undated), "
                f"{metrics.lifted_count:,} LIFTED ({metrics.lifted_pct:.1f}%)."
            )
        ),
        "",
        "## Public Sources and Licensing",
        "",
        (
            "- **Upstream Sources:** French Ministry of Ecological Transition (MTE / DREAL) via "
            "`API Géorisques` and DINUM legal registry `recherche-entreprises.api.gouv.fr`."
        ),
        f"- **License:** {ETALAB_LICENSE_LABEL} ({ETALAB_LICENSE_URL}).",
        (
            f"- **Official data.gouv.fr presence:** Organization ({DATAGOUV_ORG_URL}), "
            f"exploratory open dataset ({DATAGOUV_DATASET_URL}), and official Réutilisation "
            f"({DATAGOUV_REUSE_URL})."
        ),
        (
            "- **Privacy (GDPR):** Focused on legal entities (SIRET / SIREN / AIOT) and physical "
            "ICPE sites; no extracted emails or phone numbers. Aggregated CSV/JSON exports and "
            "/fr/icpe/ hubs contain zero company names, zero SIRETs, and zero personal data; in "
            "the exploratory `sample_250.json`, natural-person names on the 6 sole-proprietor "
            "records (SIRENE `nature_juridique` 1000) are redacted while keeping public "
            "AIOT/SIRET identifiers and all aggregate counts unchanged. Only the official "
            "Géorisques PDF order has legal force."
        ),
        "",
        "## Interactive Portal and Open Data",
        "",
        (
            f"- [Authenticated Free Monitoring Portal (Espace gratuit jusqu'à 5 SIRET)]"
            f"({APP_CONNEXION_URL}): Self-serve B2B monitoring portal (up to 5 SIRETs, weekly "
            "Monday email alerts, CSV exports, and aggregated free CSV diagnostic; corporate "
            "email required)."
        ),
        (
            f"- [Diagnostic CSV ICPE gratuit (jusqu'à 5 000 SIRET)]"
            f"({SITE_BASE_URL}/fr/diagnostic-icpe/): Aggregated in-memory portfolio exposure "
            "diagnostic (recognized ICPE sites, SIREN headquarters fallback, active APMDs, "
            "overdue deadlines, and L.171-8 II suspension signals; zero SIRET stored)."
        ),
        (
            f"- [Pricing and Plans — Tarifs VigilSite]({SITE_BASE_URL}/fr/tarifs/): "
            "B2B tiers (Gratuit 0 EUR, Essentiel 75 EUR/mo annual / 900 EUR/yr or 90 EUR/mo "
            "monthly, Portefeuille 150 EUR/mo / 1,800 EUR/yr, Entreprise 325 EUR/mo / "
            "3,900 EUR/yr, OEM license from 9,000 EUR/yr in CSV/JSON; API/Webhooks/MCP "
            "activated on request)."
        ),
        (
            f"- [Interactive Portal and Per-SIRET Showcase (250 établissements ICPE)]"
            f'({SITE_BASE_URL}/): Interactive France map (`"Carte"` with `"Fiche complète"` '
            'and `"PDF officiel"` actions), per-SIRET search, multi-SIRET CSV export, and '
            "developer previews."
        ),
        (
            f"- [Structured Sample Dataset (250 établissements ICPE, 246 SIRET uniques)]"
            f"({SITE_BASE_URL}/data/sample_250.json): Full enriched sample JSON (includes public "
            "legal-entity names and SIRETs; no extracted emails or phones; 6 sole-proprietor "
            "natural-person names redacted — unlike the anonymized aggregates below)."
        ),
        (
            (
                f"- [Baromètre national APMD ICPE 2025-2026 "
                f"({metrics.total_sites:,} établissements)]"
                f"({SITE_BASE_URL}/fr/etudes/barometre-apmd-icpe-2026/): Exhaustive national "
                "study with inline SVG charts, census methodology, and open-data exports."
            )
            if metrics.is_exhaustive_census
            else (
                f"- [Étude exploratoire APMD ICPE 2025-2026 (250 établissements)]"
                f"({SITE_BASE_URL}/fr/etudes/barometre-apmd-icpe-2026/): Empirical study with "
                "inline SVG charts, non-probabilistic sampling methodology, and open-data exports."
            )
        ),
        (
            f"- [Open-Data Tidy CSV — Indicateurs globaux (Etalab v2.0, UTF-8 without BOM)]"
            f"({SITE_BASE_URL}/data/datagouv/barometre_icpe_2026_indicateurs_globaux.csv)"
        ),
        (
            f"- [Open-Data Tidy CSV — Catégories de non-conformités]"
            f"({SITE_BASE_URL}/data/datagouv/barometre_icpe_2026_categories_nc.csv)"
        ),
        (
            f"- [Open-Data Tidy CSV — Distribution des délais]"
            f"({SITE_BASE_URL}/data/datagouv/barometre_icpe_2026_delais_nc.csv)"
        ),
        (
            f"- [Open-Data Tidy CSV — Rubriques ICPE de l'échantillon]"
            f"({SITE_BASE_URL}/data/datagouv/barometre_icpe_2026_rubriques_echantillon.csv)"
        ),
        (
            f"- [Open-Data Tidy CSV — Départements de l'échantillon (seuil >= 6 + AUTRES)]"
            f"({SITE_BASE_URL}/data/datagouv/barometre_icpe_2026_departements_echantillon.csv)"
        ),
        (
            f"- [Combined Aggregated CSV (Etalab v2.0, UTF-8 without BOM, zero company names)]"
            f"({SITE_BASE_URL}/data/barometre_icpe_2026_agregat.csv)"
        ),
        (
            f"- [Combined Aggregated JSON (Etalab v2.0, methodology metadata, zero company names)]"
            f"({SITE_BASE_URL}/data/barometre_icpe_2026_agregat.json)"
        ),
        (
            "- [Base ICPE et Observatoire France métropolitaine ("
            f"{obs_hubs_total} aggregated hubs: 1 master hub, {len(MOTIF_SPECS)} motifs "
            f"({indexed_motifs_count} indexed), {len(metrics.observatory_rubriques)} rubriques, "
            f"{len(metrics.top_departments)} departments ({indexed_depts_count} indexed with >= "
            f"{metrics.indexable_dept_min_sites} sites))]"
            f"({SITE_BASE_URL}/fr/icpe/)"
        ),
        "",
        "## Target B2B Vertical Solutions",
        "",
    ]
    for label, url, desc in solution_lines:
        if url in loc_set:
            lines.append(f"- [{label}]({url}): {desc}.")

    lines.extend(
        (
            "",
            "## Developer API, MCP and Machine-Readable Schemas",
            "",
            (
                f"- [API REST JSON et Webhooks v1]({SITE_BASE_URL}/fr/api/): "
                "Contract overview for per-SIRET lookup, portfolio batching, and "
                "`icpe.apmd.detected` webhooks."
            ),
            (
                f"- [Serveur MCP Conformité ICPE]({SITE_BASE_URL}/fr/mcp/): "
                "OCR-structured ICPE tools for AI assistants."
            ),
            f"- [OpenAPI 3.1 Contract]({SITE_BASE_URL}/schemas/openapi.json)",
            f"- [MCP Tool Manifest]({SITE_BASE_URL}/schemas/mcp-tools.json)",
            (
                f"- [Industrial Regulatory Act JSON Schema v1]"
                f"({SITE_BASE_URL}/schemas/v1/industrial-regulatory-act.schema.json)"
            ),
            "",
            "## Reference Pillar Guides",
            "",
        )
    )
    for label, url in guide_lines:
        if url in loc_set:
            lines.append(f"- [{label}]({url})")

    lines.extend(
        (
            "",
            "## Legal and Contact",
            "",
            f"- [Tarifs et offres]({SITE_BASE_URL}/fr/tarifs/)",
            f"- [Diagnostic CSV ICPE gratuit]({SITE_BASE_URL}/fr/diagnostic-icpe/)",
            f"- [Espace gratuit (5 SIRET)]({APP_CONNEXION_URL})",
            f"- [Mentions légales]({SITE_BASE_URL}/mentions-legales)",
            f"- [Conditions générales d'utilisation]({SITE_BASE_URL}/conditions)",
            f"- [Confidentialité RGPD]({SITE_BASE_URL}/confidentialite)",
            f"- [Sources et licence Etalab v2.0]({SITE_BASE_URL}/sources)",
            f"- Contact and API/MCP scoping requests: {SITE_BASE_URL}/#audit-request-box",
        )
    )
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _load_content_pages(content_file: Path) -> list[dict[str, Any]]:
    """Load and validate a JSON content bundle containing a top-level 'pages' list."""
    if not content_file.is_file():
        raise FileNotFoundError(f"Missing required SEO content file: {content_file}")
    raw = json.loads(content_file.read_text(encoding="utf-8"))
    pages = raw.get("pages") if isinstance(raw, dict) else None
    if not isinstance(pages, list) or not pages:
        raise SeoBuildError(f"Content file {content_file} must contain a non-empty 'pages' array.")
    return [page for page in pages if isinstance(page, dict)]


def build_all(
    *,
    sandbox_dir: Path,
    content_dir: Path,
    schema_path: Path,
    dataset_path: Path,
    published_date: str = DEFAULT_PUBLISHED_DATE,
) -> BuildReport:
    """Run the full deterministic VigilSite static SEO and open-data build pipeline."""
    bundle = json.loads(dataset_path.read_text(encoding="utf-8"))
    metrics = compute_observatory_metrics(bundle)

    rendered_pages: list[tuple[PageMeta, str]] = []
    for filename in ("verticals.json", "guides.json"):
        for page_data in _load_content_pages(content_dir / filename):
            rendered_pages.append(render_content_page(page_data))

    rendered_pages.append(render_barometre_page(metrics, published_date=published_date))
    rendered_pages.extend(render_observatory_pages(metrics, published_date=published_date))

    seen_slugs: set[str] = set()
    seen_titles: set[str] = set()
    seen_descriptions: set[str] = set()
    written_html_paths: list[Path] = []
    sitemap_entries: list[SitemapEntry] = [
        SitemapEntry(f"{SITE_BASE_URL}/", published_date, "weekly", "1.0"),
        SitemapEntry(f"{SITE_BASE_URL}/fr/tarifs/", published_date, "weekly", "0.9"),
        SitemapEntry(f"{SITE_BASE_URL}/fr/diagnostic-icpe/", published_date, "weekly", "0.9"),
        SitemapEntry(f"{SITE_BASE_URL}/sources", published_date, "monthly", "0.5"),
        SitemapEntry(f"{SITE_BASE_URL}/mentions-legales", published_date, "monthly", "0.4"),
        SitemapEntry(f"{SITE_BASE_URL}/conditions", published_date, "monthly", "0.4"),
        SitemapEntry(f"{SITE_BASE_URL}/confidentialite", published_date, "monthly", "0.4"),
    ]

    for meta, html_doc in rendered_pages:
        if meta.slug == "fr/tarifs" or meta.slug.startswith("fr/tarifs/"):
            raise SeoBuildError("Refusing to overwrite hand-authored /fr/tarifs/ page.")
        if meta.slug == "fr/diagnostic-icpe" or meta.slug.startswith("fr/diagnostic-icpe/"):
            raise SeoBuildError("Refusing to overwrite hand-authored /fr/diagnostic-icpe/ page.")
        if meta.slug in seen_slugs:
            raise SeoBuildError(f"Duplicate page slug detected: {meta.slug}")
        if meta.title in seen_titles:
            raise SeoBuildError(f"Duplicate <title> detected on {meta.slug}: {meta.title!r}")
        if meta.meta_description in seen_descriptions:
            raise SeoBuildError(f"Duplicate meta description detected on {meta.slug}")
        seen_slugs.add(meta.slug)
        seen_titles.add(meta.title)
        seen_descriptions.add(meta.meta_description)

        dest_path = sandbox_dir / meta.slug / "index.html"
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        dest_path.write_text(html_doc, encoding="utf-8")
        written_html_paths.append(dest_path)

        if meta.indexable:
            priority, changefreq = _sitemap_priority_and_freq(meta.slug)
            sitemap_entries.append(
                SitemapEntry(
                    loc=meta.canonical_url,
                    lastmod=meta.published_date,
                    changefreq=changefreq,
                    priority=priority,
                )
            )

    # Prune stale department hub pages when switching dataset cohorts so zero orphans remain.
    dept_root = sandbox_dir / "fr" / "icpe" / "departement"
    if dept_root.is_dir():
        written_set = {p.resolve() for p in written_html_paths}
        for stale_dir in sorted(dept_root.iterdir()):
            stale_html = stale_dir / "index.html"
            if (
                stale_dir.is_dir()
                and stale_html.is_file()
                and stale_html.resolve() not in written_set
            ):
                stale_html.unlink()
                if not any(stale_dir.iterdir()):
                    stale_dir.rmdir()

    csv_path, json_path = export_datagouv_aggregates(
        metrics, sandbox_dir / "data", published_date=published_date
    )
    datagouv_csv_paths = tuple(sorted((sandbox_dir / "data" / "datagouv").glob("*.csv")))
    schema_copy_path = sync_public_schema(schema_path, sandbox_dir)

    sitemap_path = sandbox_dir / "sitemap.xml"
    write_sitemap_xml(sitemap_entries, sitemap_path)

    llms_path = sandbox_dir / "llms.txt"
    write_llms_txt(metrics, sitemap_entries, llms_path)

    return BuildReport(
        generated_html_paths=tuple(written_html_paths),
        sitemap_entries=tuple(sitemap_entries),
        csv_path=csv_path,
        json_path=json_path,
        schema_copy_path=schema_copy_path,
        llms_path=llms_path,
        datagouv_csv_paths=datagouv_csv_paths,
    )


def _build_arg_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser with repo-relative defaults."""
    sample_root = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(
        description="Generate VigilSite static SEO pages, Observatory hubs, and open-data exports."
    )
    parser.add_argument(
        "--sandbox-dir",
        type=Path,
        default=sample_root / "sandbox",
        help="Target Cloudflare Static Assets directory (default: sample/sandbox).",
    )
    parser.add_argument(
        "--content-dir",
        type=Path,
        default=sample_root / "seo_content",
        help="Directory holding verticals.json and guides.json.",
    )
    parser.add_argument(
        "--schema-path",
        type=Path,
        default=sample_root / "schema.json",
        help="Canonical JSON Schema source file to copy into sandbox/schemas/v1/.",
    )
    parser.add_argument(
        "--dataset-path",
        type=Path,
        default=sample_root / "sandbox" / "data" / "sample_250.json",
        help="Committed sample_250.json dataset path.",
    )
    parser.add_argument(
        "--published-date",
        default=DEFAULT_PUBLISHED_DATE,
        help="ISO YYYY-MM-DD date stamped on generated pages and sitemap.xml.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point for regenerating all VigilSite static SEO assets."""
    parser = _build_arg_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    report = build_all(
        sandbox_dir=args.sandbox_dir,
        content_dir=args.content_dir,
        schema_path=args.schema_path,
        dataset_path=args.dataset_path,
        published_date=args.published_date,
    )
    print(
        f"[build_seo_pages] Generated {len(report.generated_html_paths)} HTML pages, "
        f"{len(report.sitemap_entries)} sitemap URLs, "
        f"{report.csv_path.name}, {report.json_path.name}, "
        f"{report.schema_copy_path.name}, and {report.llms_path.name}."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
