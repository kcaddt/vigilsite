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
  7. Deterministic sitemap.xml and updated llms.txt.
"""

from __future__ import annotations

import argparse
import csv
import html
import json
import re
import sys
from collections import Counter, defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SITE_BASE_URL = "https://vigilsite.com"
DEFAULT_PUBLISHED_DATE = "2026-12-15"
MIN_DEPARTMENT_SITES = 6
MIN_CROSSTAB_SITES = 3
MAX_TITLE_LENGTH = 65
MAX_DESCRIPTION_LENGTH = 160
BAROMETRE_COVER_URL = f"{SITE_BASE_URL}/assets/barometre-apmd-2026-cover.png"

DATAGOUV_TIDY_CSV_SPECS: tuple[tuple[str, str], ...] = (
    (
        "barometre_icpe_2026_indicateurs_globaux.csv",
        "Indicateurs globaux de l'échantillon (UTF-8 sans BOM)",
    ),
    (
        "barometre_icpe_2026_categories_nc.csv",
        "Catégories de non-conformités : 544 constats et établissements touchés (UTF-8 sans BOM)",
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

# frame-ancestors is enforced strictly via Cloudflare HTTP _headers + X-Frame-Options: DENY;
# omitting it from <meta http-equiv="Content-Security-Policy"> avoids browser console errors.
SUBPAGE_CSP = (
    "default-src 'self'; "
    "script-src 'self' https://static.cloudflareinsights.com; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self' https://cloudflareinsights.com; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "form-action 'none';"
)

ETALAB_LICENSE_LABEL = "Licence Ouverte / Open Licence Etalab v2.0"
ETALAB_LICENSE_URL = "https://www.etalab.gouv.fr/licence-ouverte-open-licence/"

ALLOWED_CONTENT_SCHEMA_TYPES = frozenset({"WebPage", "Article", "TechArticle"})

# Canonical ordered top 10 rubriques (explicitly breaks the 24-site tie between 2663 and 2662).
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
            "Arrêté ministériel du 11 avril 2017 (entrepôts couverts 1510), arrêté ministériel "
            "du 4 octobre 2010 (risques accidentels), arrêté du 3 octobre 2010 (liquides "
            "inflammables), référentiels APSAD et prescriptions SDIS."
        ),
        operational_focus_fr=(
            "Les constats DREAL portent en priorité sur l'indisponibilité des poteaux incendie "
            "ou du sprinklage, l'absence d'asservissement automatique des vannes de confinement, "
            "les défauts d'étanchéité de rétention et le maintien des accès secours."
        ),
        filter_param="FIRE",
        categories=("FIRE_SAFETY_SPRINKLER", "RETENTION_CONTAINMENT"),
        related_guide_href="/fr/guides/rubrique-1510-entrepot-incendie/",
        related_guide_label="Guide rubrique 1510 et risque incendie",
        related_solution_href="/fr/solutions/assureurs-courtiers/",
        related_solution_label="Solution assureurs et courtiers IARD",
    ),
    MotifSpec(
        key="WATER_AIR",
        slug="eau-air-pfas",
        label_fr="Rejets eau, émissions air et PFAS",
        short_label_fr="Eau, air et PFAS",
        meta_topic_fr="rejets eau, émissions air et PFAS",
        title_fr="Mises en demeure eau, air et PFAS ICPE · VIGILSITE",
        h1_fr="Mises en demeure ICPE rejets eau, émissions air et PFAS",
        eyebrow_fr="OBSERVATOIRE ICPE · REJETS EAU, AIR ET PFAS",
        lead_fr=(
            "Analyse agrégée des dépassements de valeurs limites d'émission (VLE) aqueuses et "
            "atmosphériques, des défauts d'autosurveillance piézométrique et des campagnes PFAS."
        ),
        legal_context_fr=(
            "Arrêté ministériel du 2 février 1998 (prélèvements et rejets ICPE), arrêté "
            "ministériel du 20 juin 2023 (surveillance des substances PFAS dans les rejets "
            "aqueux) et arrêtés préfectoraux d'autorisation."
        ),
        operational_focus_fr=(
            "Les inspecteurs DREAL relèvent principalement l'absence d'analyses périodiques "
            "d'eaux pluviales ou souterraines, les dépassements de VLE en DCO, MES ou COV, "
            "et les retards sur les campagnes de caractérisation PFAS."
        ),
        filter_param="WATER_AIR",
        categories=("WATER_DISCHARGE_VLE", "AIR_EMISSIONS_VLE", "PFAS_HAZARDOUS_SUBSTANCES"),
        related_guide_href="/fr/guides/audit-icpe-due-diligence-ssp-ma/",
        related_guide_label="Guide audit ICPE due diligence SSP",
        related_solution_href="/fr/solutions/bureaux-etudes-ssp/",
        related_solution_label="Solution bureaux d'études SSP",
    ),
    MotifSpec(
        key="WASTE",
        slug="dechets-stockage",
        label_fr="Gestion des déchets et stockages non conformes",
        short_label_fr="Déchets et stockage",
        meta_topic_fr="déchets et stockages non conformes",
        title_fr="Mises en demeure déchets et stockage ICPE · VIGILSITE",
        h1_fr="Mises en demeure ICPE gestion des déchets et stockages",
        eyebrow_fr="OBSERVATOIRE ICPE · DÉCHETS ET STOCKAGES",
        lead_fr=(
            "Suivi agrégé des manquements relatifs à l'entreposage hors zone autorisée, aux "
            "hauteurs d'îlots, à la tenue de l'état des matières stockées et à l'évacuation des "
            "déchets industriels."
        ),
        legal_context_fr=(
            "Articles L.541-2 et R.541-43 du Code de l'environnement (traçabilité et registres "
            "déchets), arrêtés ministériels du 6 juin 2018 (rubriques 2713 et 2714) et point 1.4 "
            "de l'annexe II de l'arrêté du 11 avril 2017."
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
        related_solution_href="/fr/solutions/foncieres-logistique/",
        related_solution_label="Solution foncières et actifs logistiques",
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
            "Vue agrégée des procédures de régularisation administrative (L. 171-7), nuisances "
            "sonores et autres prescriptions techniques (POI, équipements sous pression, "
            "électricité, foudre, carrières, ATEX). Les mentions L. 171-8 sont suivies "
            "transversalement sur tous les motifs."
        ),
        legal_context_fr=(
            "Articles L. 171-7 (exploitation sans titre requis), L. 171-8 (sanctions "
            "administratives : consignation, amende, astreinte, suspension), R. 512-46-23 "
            "(modifications notables), AM du 20 novembre 2017 (ESP) et AM du 4 octobre 2010 "
            "(foudre et risques accidentels)."
        ),
        operational_focus_fr=(
            "Ce regroupement rassemble d'une part les écarts administratifs et sonores (76 "
            "établissements, 84 non-conformités) et d'autre part les prescriptions techniques "
            "diverses de la catégorie OTHER (62 établissements, 96 non-conformités : POI, ESP, "
            "installations électriques, foudre, carrières et ATEX ; 16 sites en commun)."
        ),
        filter_param="SUSPENSION",
        categories=("ADMINISTRATIVE_DECLARATION", "NOISE_NUISANCE", "OTHER"),
        related_guide_href="/fr/guides/mise-en-demeure-icpe-l171-8/",
        related_guide_label="Guide juridique mise en demeure L. 171-8",
        related_solution_href="/fr/solutions/avocats-environnement/",
        related_solution_label="Solution avocats en droit de l'environnement",
    ),
)
MOTIF_SPEC_MAP: dict[str, MotifSpec] = {spec.key: spec for spec in MOTIF_SPECS}

RUBRIQUE_SPECS: dict[str, RubriqueSpec] = {
    "1510": RubriqueSpec(
        code="1510",
        label_fr="Entrepôts couverts (stockage de matières combustibles)",
        short_label_fr="Entrepôts couverts",
        title_fr="Rubrique ICPE 1510 : entrepôts et APMD · VIGILSITE",
        ministerial_order="AM du 11 avril 2017 (prescriptions générales entrepôts couverts)",
        regulatory_overview_fr=(
            "La rubrique 1510 encadre les entrepôts couverts stockant plus de 500 tonnes de "
            "matières combustibles, avec des seuils volumétriques distinguant la Déclaration, "
            "l'Enregistrement (à partir de 50 000 m³) et l'Autorisation (à partir de 900 000 m³ "
            "depuis le décret n° 2020-1169). L'arrêté ministériel du 11 avril 2017 fixe un "
            "socle commun d'exigences constructives et organisationnelles applicable aux "
            "cellules de stockage."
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
            "1510 constitue un signal direct de dérive technique du locataire exploitant ou de "
            "modification notable non déclarée au titre de l'article R.512-46-23."
        ),
        faq_regulatory_q=(
            "Quels seuils volumétriques distinguent Déclaration, Enregistrement et Autorisation "
            "en rubrique 1510 ?"
        ),
        faq_regulatory_a=(
            "Au-delà de 500 tonnes de matières combustibles stockées, l'entrepôt relève de la "
            "Déclaration entre 5 000 et 50 000 m³, de l'Enregistrement entre 50 000 et "
            "900 000 m³ et de l'Autorisation à partir de 900 000 m³ depuis le décret "
            "n° 2020-1169. L'arrêté ministériel du 11 avril 2017 encadre ces régimes."
        ),
        faq_operational_q=(
            "Pourquoi l'état des matières stockées déclenche-t-il autant d'arrêtés en 1510 ?"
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
        ministerial_order="AM du 4 octobre 2010 (risques accidentels) et AM du 23 décembre 1998",
        regulatory_overview_fr=(
            "La rubrique 4510 couvre l'emploi et le stockage de substances et mélanges classés "
            "dangereux pour le milieu aquatique de catégorie aiguë 1 ou chronique 1, dès 20 "
            "tonnes en Déclaration et 100 tonnes en Autorisation. Elle figure fréquemment dans "
            "le périmètre des établissements classés Seveso seuil bas ou seuil haut en raison "
            "de son potentiel de pollution accidentelle des eaux de surface et des nappes."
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
            "de la Déclaration entre 20 et 100 tonnes, de l'Autorisation (Seveso seuil bas) à "
            "partir de 100 tonnes et du statut Seveso seuil haut dès 200 tonnes, sous "
            "surveillance renforcée au titre de l'arrêté du 4 octobre 2010."
        ),
        faq_operational_q=(
            "Comment une mise en demeure 4510 impacte-t-elle un diagnostic Phase 1 SSP ?"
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
        ministerial_order="AM du 14 décembre 2013 (prévention du risque légionellose)",
        regulatory_overview_fr=(
            "La rubrique 2921 régit les tours aéroréfrigérantes (TAR) par dispersion d'eau "
            "dans un flux d'air, soumises à Déclaration ou à Enregistrement selon la puissance "
            "thermique évacuée (seuil de 3 000 kW). L'arrêté ministériel du 14 décembre 2013 "
            "impose une gestion sanitaire continue visant à prévenir toute prolifération de "
            "Legionella pneumophila dans les circuits de refroidissement."
        ),
        inspection_points_fr=(
            "Les arrêtés de mise en demeure sanctionnent le plus souvent l'absence d'analyse "
            "méthodique des risques (AMR) actualisée, les retards dans les prélèvements "
            "mensuels ou bimensuels, le défaut de contrôle par organisme agréé ou l'absence de "
            "transmission du bilan annuel d'exploitation sur l'application GIDAF."
        ),
        buyer_exposure_fr=(
            "En cas de dépassement du seuil sanitaire de 100 000 UFC/L, l'arrêt immédiat de "
            "la dispersion d'eau s'impose et peut bloquer une ligne industrielle entière ; le "
            "suivi des APMD 2921 protège assureurs perte d'exploitation et directions HSE."
        ),
        faq_regulatory_q=(
            "Que prévoit l'arrêté du 14 décembre 2013 pour les tours aéroréfrigérantes 2921 ?"
        ),
        faq_regulatory_a=(
            "Il impose une analyse méthodique des risques (AMR), un suivi analytique périodique "
            "de Legionella pneumophila, des vérifications par organisme agréé et la déclaration "
            "du bilan annuel sur GIDAF, avec arrêt de la dispersion dès 100 000 UFC/L."
        ),
        faq_operational_q=(
            "Quels risques d'arrêt d'exploitation révèle une mise en demeure sur la rubrique 2921 ?"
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
        short_label_fr="Charge d'accumulateurs",
        title_fr="Rubrique ICPE 2925 : charge d'accumulateurs · VIGILSITE",
        ministerial_order="AM du 29 mai 2000 (ateliers de charge d'accumulateurs)",
        regulatory_overview_fr=(
            "La rubrique 2925 s'applique aux ateliers de charge d'accumulateurs électriques "
            "dépassant 50 kW de puissance maximale utilisable (dégageant de l'hydrogène en "
            "2925-1 ou sans dégagement d'hydrogène au-delà de 600 kW en 2925-2). Très présente "
            "en annexe des plateformes logistiques 1510 et des usines agroalimentaires, elle "
            "est soumise au régime de la Déclaration."
        ),
        inspection_points_fr=(
            "L'inspection vérifie l'asservissement de l'extraction mécanique d'hydrogène à la "
            "mise sous tension des chargeurs, la résistance au feu des parois séparatives, "
            "l'absence de stockage combustible dans le local de charge, les vérifications "
            "électriques annuelles (Q18) et l'accessibilité des coupures d'urgence."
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
            "L'alinéa 2925-1 vise les ateliers de charge dégageant de l'hydrogène dès 50 kW "
            "(soumis à l'arrêté du 29 mai 2000), tandis que le 2925-2 couvre les batteries sans "
            "dégagement d'hydrogène au-delà de 600 kW de puissance maximale utilisable."
        ),
        faq_operational_q=(
            "Pourquoi les ateliers de charge 2925 apparaissent-ils si souvent dans les APMD "
            "logistiques ?"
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
        ministerial_order="AM du 26 novembre 2012 (enregistrement) et AM du 30 juin 1997",
        regulatory_overview_fr=(
            "La rubrique 2515 encadre les installations de broyage, concassage, criblage et "
            "mélange de pierres, cailloux, minerais et déchets non dangereux inertes, classées "
            "en Déclaration entre 40 et 200 kW et en Enregistrement au-delà de 200 kW. Elle "
            "concerne les carrières, plateformes de recyclage BTP et centrales à matériaux."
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
            "Une installation de broyage, concassage ou criblage de produits minéraux ou inertes "
            "relève de la Déclaration entre 40 et 200 kW et bascule en Enregistrement (arrêté "
            "ministériel du 26 novembre 2012) dès que la puissance installée dépasse 200 kW."
        ),
        faq_operational_q=(
            "Quels manquements déclenchent le plus souvent une régularisation L.171-7 en 2515 ?"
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
        ministerial_order="AM du 23 août 2005 (stockage de gaz inflammables liquéfiés)",
        regulatory_overview_fr=(
            "La rubrique 4718 vise les stockages en réservoirs manufacturés de gaz inflammables "
            "liquéfiés (GPL, propane, butane), classés en Déclaration à partir de 6 tonnes et "
            "en Autorisation à partir de 50 tonnes (seuil Seveso seuil bas). Elle concerne "
            "aussi bien les dépôts énergétiques que les silos céréaliers et sites industriels "
            "équipés de séchoirs au propane."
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
            "Un dépôt de gaz inflammables liquéfiés (GPL, propane, butane) relève de la "
            "Déclaration entre 6 et 50 tonnes (arrêté du 23 août 2005), puis bascule en "
            "Autorisation et statut Seveso seuil bas à partir de 50 tonnes (seuil haut à 200 t)."
        ),
        faq_operational_q=(
            "Quels contrôles prioritaires vise la DREAL sur les citernes classées 4718 ?"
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
        ministerial_order="AM du 6 juin 2018 (installations de transit de déchets 2713)",
        regulatory_overview_fr=(
            "La rubrique 2713 encadre les chantiers de transit, regroupement, tri ou "
            "préparation de métaux et déchets de métaux non dangereux (Déclaration de 100 à "
            "1 000 m², Enregistrement à partir de 1 000 m²). Elle est régie par les arrêtés "
            "ministériels du 6 juin 2018 qui ont harmonisé les prescriptions des filières de "
            "tri-transit de déchets."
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
            "Comment l'arrêté du 6 juin 2018 encadre-t-il les chantiers de métaux 2713 ?"
        ),
        faq_regulatory_a=(
            "Les arrêtés ministériels du 6 juin 2018 imposent l'imperméabilisation des zones "
            "susceptibles de recevoir des métaux souillés, le traitement des eaux pluviales par "
            "débourbeur-séparateur d'hydrocarbures et la tenue du registre chronologique déchets."
        ),
        faq_operational_q=(
            "Pourquoi la rubrique 2713 présente-t-elle un taux notable de mentions L.171-8 ?"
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
            "bois (Déclaration de 100 à 1 000 m³, Enregistrement au-delà de 1 000 m³). Les "
            "arrêtés ministériels du 6 juin 2018 encadrent la maîtrise du risque incendie et "
            "le confinement des eaux d'extinction sur ces plateformes à fort potentiel calorifique."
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
            "(Déclaration de 100 à 1 000 m³, Enregistrement au-delà de 1 000 m³)."
        ),
        faq_operational_q=(
            "Quelles mesures incendie pèsent le plus dans les mises en demeure 2714 ?"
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
        ministerial_order="AM du 3 octobre 2010 et AM du 1er juin 2015 (liquides inflammables)",
        regulatory_overview_fr=(
            "La rubrique 4331 encadre les liquides inflammables de catégorie 2 ou 3 hors "
            "rubrique 4330 (Déclaration à partir de 50 tonnes, Enregistrement à partir de "
            "100 tonnes, Autorisation à partir de 1 000 tonnes). Elle concerne les dépôts "
            "chimiques, sites de formulation, peintures, solvants et entrepôts multi-produits."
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
            "Les liquides inflammables de catégorie 2 ou 3 sont régis notamment par l'arrêté "
            "ministériel du 3 octobre 2010 (stockages en réservoirs aériens en Autorisation) "
            "et l'arrêté du 1er juin 2015 pour le régime de l'Enregistrement (100 à 1 000 t)."
        ),
        faq_operational_q=(
            "Pourquoi les travaux de mise en conformité 4331 demandent-ils souvent des délais "
            "longs ?"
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
        ministerial_order="AM du 15 avril 2010 (stockage de polymères et pneumatiques)",
        regulatory_overview_fr=(
            "La rubrique 2663 régit les stockages de pneumatiques et produits dont au moins "
            "50 % de la masse totale unitaire est composée de polymères (plastiques, "
            "caoutchoucs, résines, mousses alvéolaires). Elle accompagne très souvent les "
            "entrepôts logistiques 1510, les plasturgistes et les grossistes automobiles."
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
            "de polymères (alvéolaires en 2663-1 dès 200 m³, autres états en 2663-2 dès "
            "1 000 m³), encadrés par l'arrêté ministériel du 15 avril 2010."
        ),
        faq_operational_q=(
            "Quelles précautions de stockage vérifie l'inspection DREAL en rubrique 2663 ?"
        ),
        filter_param="FIRE",
        related_motif_slug="incendie-apsad-retention",
        related_guide_href="/fr/guides/rubrique-1510-entrepot-incendie/",
        related_guide_label="Guide entrepôts 1510 et stockages combustibles",
        related_solution_href="/fr/solutions/foncieres-logistique/",
        related_solution_label="Solution foncières et actifs logistiques",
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
    "2260": "Broyage, concassage, criblage de substances végétales",
    "2510": "Exploitation de carrières",
    "2516": "Station de transit de produits minéraux pulvérulents non ensachés",
    "2517": "Station de transit de produits minéraux ou inertes",
    "2518": "Installation de production de béton prêt à l'emploi",
    "2520": "Fabrication de ciments, chaux et plâtres",
    "2521": "Centrale d'enrobage au bitume de matériaux routiers",
    "2552": "Fonderie de métaux et alliages non ferreux",
    "2560": "Travail mécanique des métaux et alliages",
    "2561": "Production industrielle par trempe, recuit ou revenu",
    "2563": "Nettoyage-dégraissage de surface par procédés aqueux",
    "2564": "Nettoyage-dégraissage de surfaces par solvants organiques",
    "2565": "Revêtement métallique ou traitement de surfaces électrolytique ou chimique",
    "2566": "Nettoyage ou décapage des métaux par traitement thermique",
    "2567": "Galvanisation, étamage ou revêtement métallique par immersion",
    "2575": "Emploi de matières abrasives",
    "2660": "Fabrication industrielle ou régénération de polymères",
    "2661": "Transformation de polymères (plastiques, caoutchouc, élastomères)",
    "2662": "Stockage de polymères",
    "2710": "Installations de collecte de déchets apportés par le producteur initial",
    "2711": "Transit, regroupement ou tri de déchets d'équipements électriques (DEEE)",
    "2712": "Entreposage et dépollution de véhicules hors d'usage (VHU)",
    "2716": "Transit de déchets non dangereux non inertes",
    "2718": "Transit, regroupement ou tri de déchets dangereux",
    "2770": "Traitement thermique de déchets dangereux",
    "2771": "Traitement thermique de déchets non dangereux",
    "2781": "Installations de méthanisation de déchets non dangereux",
    "2790": "Installation de traitement de déchets dangereux",
    "2791": "Installation de traitement de déchets non dangereux",
    "2795": "Lavage de fûts, conteneurs et citernes de transport",
    "2910": "Installations de combustion (chaudières, moteurs, turbines)",
    "2915": "Procédés de chauffage par fluides caloporteurs",
    "2940": "Application, cuisson et séchage de vernis, peinture ou colle",
    "3110": "Combustion de combustibles (directive IED)",
    "3410": "Fabrication industrielle de produits chimiques organiques (IED)",
    "3520": "Élimination ou valorisation de déchets (incinération IED)",
    "3532": "Valorisation de déchets non dangereux (directive IED)",
    "3642": "Traitement et transformation alimentaire (directive IED)",
    "4001": "Installations présentant un grand nombre de substances",
    "4110": "Substances de toxicité aiguë catégorie 1",
    "4120": "Substances et mélanges de toxicité aiguë catégorie 2",
    "4130": "Substances de toxicité aiguë catégorie 3 (inhalation)",
    "4140": "Substances de toxicité aiguë catégorie 3 (voie orale)",
    "4150": "Substances de toxicité spécifique pour certains organes cibles (STOT)",
    "4320": "Aérosols extrêmement inflammables ou inflammables",
    "4330": "Liquides inflammables de catégorie 1",
    "4422": "Peroxydes organiques type E ou F",
    "4440": "Solides comburants catégorie 1, 2 ou 3",
    "4441": "Liquides comburants catégorie 1, 2 ou 3",
    "4511": "Substances dangereuses pour l'environnement aquatique (chronique 2)",
    "4702": "Engrais solides simples et composés à base de nitrate",
    "4734": "Produits pétroliers spécifiques et carburants de substitution",
    "4735": "Ammoniac",
}

# Verified French locative/genitive grammar for all 17 top departments (+ common French rules).
_DEPT_GRAMMAR_OVERRIDES: dict[str, tuple[str, str]] = {
    "06": ("dans les Alpes-Maritimes", "des Alpes-Maritimes"),
    "11": ("dans l'Aude", "de l'Aude"),
    "18": ("dans le Cher", "du Cher"),
    "21": ("en Côte-d'Or", "de la Côte-d'Or"),
    "28": ("en Eure-et-Loir", "d'Eure-et-Loir"),
    "29": ("dans le Finistère", "du Finistère"),
    "31": ("en Haute-Garonne", "de la Haute-Garonne"),
    "33": ("en Gironde", "de la Gironde"),
    "38": ("en Isère", "de l'Isère"),
    "56": ("dans le Morbihan", "du Morbihan"),
    "59": ("dans le Nord", "du Nord"),
    "60": ("dans l'Oise", "de l'Oise"),
    "62": ("dans le Pas-de-Calais", "du Pas-de-Calais"),
    "76": ("en Seine-Maritime", "de la Seine-Maritime"),
    "77": ("en Seine-et-Marne", "de la Seine-et-Marne"),
    "80": ("dans la Somme", "de la Somme"),
    "83": ("dans le Var", "du Var"),
}

# Bespoke territorial editorial profiles and FAQs (strictly sectoral, zero named companies).
_DEPT_EDITORIAL_PROFILES: dict[str, DeptEditorialProfile] = {
    "77": DeptEditorialProfile(
        industrial_profile_fr=(
            "Premier département francilien par sa superficie, la Seine-et-Marne conjugue grands "
            "pôles de stockage céréalier en silos (rubrique 2160), plateformes logistiques et "
            "filières de traitement de véhicules hors d'usage ou de métaux (2712, 2713). Cette "
            "densité périurbaine conduit la DRIEAT Île-de-France à exercer un suivi rapproché "
            "sur la rétention, la défense incendie et les stockages de substances dangereuses."
        ),
        enforcement_reading_fr=(
            "L'intensité de contrôle ressort nettement : la moyenne locale atteint près de six "
            "inspections archivées par établissement, avec des arrêtés combinant souvent "
            "plusieurs griefs techniques et des échéances majoritairement fixées à trois mois "
            "ou moins."
        ),
        faq_q1="Pourquoi les silos 2160 et les chantiers VHU 2712 dominent-ils en Seine-et-Marne ?",
        faq_a1=(
            "La géographie agricole et périurbaine du 77 concentre d'importants ouvrages de "
            "stockage céréalier et des plateformes de recyclage automobile aux portes du Grand "
            "Paris, deux activités ciblées par les campagnes prioritaires de la DRIEAT "
            "Île-de-France."
        ),
        faq_q2=(
            "Quel niveau de vigilance impose le taux de dossiers sans levée publiée dans le 77 ?"
        ),
        faq_a2=(
            "Quatre établissements suivis sur cinq présentent une échéance dépassée sans arrêté "
            "de levée publié sur Géorisques, et un tiers des dossiers citent l'article L.171-8. "
            "Une vérification directe des pièces préfectorales s'impose avant toute transaction "
            "immobilière ou souscription."
        ),
    ),
    "28": DeptEditorialProfile(
        industrial_profile_fr=(
            "Territoire marqué par l'agro-industrie de la Beauce et la logistique de l'axe "
            "parisien, l'Eure-et-Loir concentre des silos céréaliers (2160), des installations "
            "de broyage végétal (2260) et des stockages d'engrais ou de substances aquatiques "
            "(4510, 4702, 4718). Les contrôles de la DREAL Centre-Val de Loire portent "
            "fréquemment sur la maîtrise des risques accidentels et la conformité documentaire."
        ),
        enforcement_reading_fr=(
            "L'échantillon eurélien se distingue par une absence totale de mention explicite de "
            "suspension L.171-8 et par des délais de mise en conformité plus étalés que la "
            "moyenne nationale, alors que la totalité des arrêtés principaux sont publiés sous "
            "forme de PDF scannés."
        ),
        faq_q1="Quelles filières expliquent le volume d'arrêtés suivis en Eure-et-Loir ?",
        faq_a1=(
            "Le maillage coopératif et agro-industriel du 28 génère une forte concentration de "
            "silos (2160), de dépôts d'engrais (4702), de gaz liquéfiés pour le séchage (4718) "
            "et de substances dangereuses pour le milieu aquatique (4510)."
        ),
        faq_q2="Pourquoi les arrêtés d'Eure-et-Loir échappent-ils à une recherche plein texte ?",
        faq_a2=(
            "Les quatorze arrêtés préfectoraux principaux recensés en Eure-et-Loir dans "
            "l'échantillon sont tous des documents scannés sans couche texte native : leur "
            "dépouillement par mot-clé exige une lecture OCR structurée."
        ),
    ),
    "76": DeptEditorialProfile(
        industrial_profile_fr=(
            "L'axe industriel et portuaire de la vallée de la Seine fait de la Seine-Maritime "
            "un bassin majeur de stockage de liquides inflammables (4331), d'entrepôts couverts "
            "(1510) et de sites classés Seveso. La DREAL Normandie y priorise l'étanchéité des "
            "rétentions déportées, les réserves d'émulseurs et la conformité des réseaux incendie."
        ),
        enforcement_reading_fr=(
            "L'exposition aux risques majeurs se traduit par un historique soutenu d'inspections "
            "par établissement et un tiers de dossiers mentionnant un risque de suspension "
            "L.171-8, alors que la moitié des prescriptions accordent un horizon supérieur à "
            "trois mois pour des travaux d'ingénierie lourds."
        ),
        faq_q1="Quel rôle joue le tissu Seveso dans les mises en demeure en Seine-Maritime ?",
        faq_a1=(
            "Entre le Havre, Port-Jérôme et l'agglomération rouennaise, la densité de dépôts "
            "classés 4331, 4320 et 1510 soumet les exploitants à des inspections DREAL "
            "Normandie fréquentes sur les cuvettes de rétention, l'ATEX et les moyens mousse."
        ),
        faq_q2="Pourquoi les échéances dépassent-elles souvent trois mois dans le 76 ?",
        faq_a2=(
            "Les reprises d'étanchéité de rétentions enterrées, la mise en conformité de "
            "réseaux incendie ou les études de dangers sur sites chimiques requièrent des "
            "chantiers techniques que la préfecture échelonne fréquemment sur six à douze mois."
        ),
    ),
    "62": DeptEditorialProfile(
        industrial_profile_fr=(
            "Carrefour logistique et manufacturier des Hauts-de-France, le Pas-de-Calais associe "
            "entrepôts 1510, stockages de polymères et pneumatiques (2663) et activités "
            "agroalimentaires ou de transformation. Les prescriptions suivies par la DREAL "
            "Hauts-de-France ciblent particulièrement la défense incendie et la rapidité de "
            "régularisation des constats d'inspection."
        ),
        enforcement_reading_fr=(
            "Dans l'échantillon analysé, la totalité des dossiers du Pas-de-Calais présentent "
            "une échéance dépassée sans levée publiée sur Géorisques, avec quatre prescriptions "
            "sur cinq fixées à trois mois ou moins et 100 % de PDF scannés."
        ),
        faq_q1="Comment interpréter les 100 % d'échéances dépassées sans levée dans le 62 ?",
        faq_a1=(
            "Ce chiffre constate qu'aucun arrêté de levée n'a été publié sur Géorisques pour "
            "les neuf établissements suivis à la date de l'instantané. Il reflète autant le "
            "délai de récolement DREAL que l'écart de mise en ligne des levées préfectorales."
        ),
        faq_q2="Quels actifs sont les plus exposés aux délais courts dans le Pas-de-Calais ?",
        faq_a2=(
            "Les plateformes logistiques 1510 et stockages combustibles 2663 subissent des "
            "délais brefs (un à trois mois) lorsqu'une inspection relève un défaut de plan de "
            "défense incendie, d'état des stocks ou de maintenance des organes coupe-feu."
        ),
    ),
    "80": DeptEditorialProfile(
        industrial_profile_fr=(
            "Dans la Somme, le tissu industriel combine plateformes logistiques (1510), tours "
            "aéroréfrigérantes (2921), unités agroalimentaires et installations de méthanisation "
            "(2781). Ce profil génère un historique dense d'inspections DREAL centrées sur la "
            "prévention incendie, la maîtrise sanitaire légionelle et la gestion des effluents."
        ),
        enforcement_reading_fr=(
            "Avec plus de sept inspections archivées en moyenne par site mais seulement un tiers "
            "de dossiers en échéance dépassée sans levée, la Somme montre un suivi administratif "
            "actif où les levées ou dossiers récents en cours pèsent davantage que la moyenne."
        ),
        faq_q1="Pourquoi le nombre moyen d'inspections DREAL est-il aussi élevé dans la Somme ?",
        faq_a1=(
            "La présence conjointe d'entrepôts 1510, d'installations de refroidissement 2921 "
            "et de sites agro-industriels ou de méthanisation entraîne des visites de contrôle "
            "récurrentes de la DREAL Hauts-de-France sur la durée."
        ),
        faq_q2="Quel suivi prioriser sur un portefeuille d'actifs industriels dans le 80 ?",
        faq_a2=(
            "Malgré une part plus faible d'échéances dépassées, un tiers des arrêtés citent "
            "l'article L.171-8 et près des trois quarts des prescriptions courent sur trois "
            "mois au plus, ce qui impose une veille réactive dès publication."
        ),
    ),
    "29": DeptEditorialProfile(
        industrial_profile_fr=(
            "Le Finistère associe filières de tri-transit de déchets (2712, 2713, 2714, 2716), "
            "entrepôts logistiques et industries agroalimentaires. Les arrêtés suivis par la "
            "DREAL Bretagne accordent une place importante à la maîtrise des stockages en plein "
            "air, à l'imperméabilisation des dalles et aux mentions de suspension L.171-8."
        ),
        enforcement_reading_fr=(
            "Fait marquant de l'échantillon breton, deux tiers des dossiers finistériens "
            "comportent une mention explicite de risque de suspension L.171-8 — presque le "
            "triple de la fréquence nationale — malgré une part modérée d'échéances dépassées."
        ),
        faq_q1=(
            "Pourquoi la mention de suspension L.171-8 est-elle si fréquente dans le Finistère ?"
        ),
        faq_a1=(
            "La prépondérance des installations de transit et de dépollution de déchets "
            "(rubriques 2712 à 2716) conduit la préfecture du Finistère à rappeler explicitement "
            "le risque de suspension ou de fermeture administrative en cas de non-respect."
        ),
        faq_q2="Quels points de contrôle dominent les inspections DREAL Bretagne dans le 29 ?",
        faq_a2=(
            "Les constats ciblent l'étanchéité des surfaces de stockage de déchets, le "
            "dimensionnement des îlots combustibles, la défense extérieure contre l'incendie "
            "et la gestion des eaux pluviales potentiellement chargées."
        ),
    ),
    "11": DeptEditorialProfile(
        industrial_profile_fr=(
            "L'Aude se distingue par une forte représentation des installations minérales : "
            "broyage-concassage (2515), transit de matériaux inertes (2517) et carrières (2510). "
            "Les mises en demeure de la DREAL Occitanie portent prioritairement sur la "
            "régularisation administrative des périmètres exploités, les poussières et le bruit."
        ),
        enforcement_reading_fr=(
            "L'échantillon audois cumule une part élevée d'échéances dépassées sans levée "
            "publiée, une proportion importante de délais courts (plus de huit prescriptions "
            "sur dix à trois mois au plus) et une forte exposition aux procédures L.171-7."
        ),
        faq_q1=(
            "Pourquoi les rubriques minérales 2515 et 2517 concentrent-elles les APMD dans l'Aude ?"
        ),
        faq_a1=(
            "Les carrières, centrales mobiles de concassage et plateformes de matériaux BTP "
            "font l'objet de contrôles réguliers de la DREAL Occitanie sur la régularité des "
            "titres d'enregistrement, les retombées de poussières et les limites d'emprise."
        ),
        faq_q2="Quel risque opérationnel représente la brièveté des délais fixés dans le 11 ?",
        faq_a2=(
            "Lorsque plus de 84 % des prescriptions imposent une mise en conformité sous trois "
            "mois, le dépôt tardif d'un dossier de régularisation expose rapidement l'exploitant "
            "à une astreinte journalière ou à une suspension d'activité."
        ),
    ),
    "06": DeptEditorialProfile(
        industrial_profile_fr=(
            "Les Alpes-Maritimes concentrent un pôle spécialisé en chimie fine, arômes et "
            "parfumerie, caractérisé par la présence simultanée de substances dangereuses pour "
            "le milieu aquatique (4510), de liquides inflammables (4331), de postes de "
            "chargement (1434) et de tours aéroréfrigérantes (2921). La DREAL Provence-Alpes-Côte "
            "d'Azur y mène un suivi fréquent sur la sécurité des procédés et les rejets."
        ),
        enforcement_reading_fr=(
            "Le tissu chimie-arômes explique une densité élevée de contrôles (plus de sept "
            "inspections archivées par établissement) et une forte part de sites Seveso, tout "
            "en conservant un taux de mention de suspension inférieur à la moyenne nationale."
        ),
        faq_q1="Quelles rubriques caractérisent les dossiers ICPE dans les Alpes-Maritimes ?",
        faq_a1=(
            "Le bassin industriel des Alpes-Maritimes associe fréquemment les rubriques 1434 "
            "(chargement de liquides inflammables), 4510 (danger aquatique), 4331 (liquides "
            "inflammables) et 2921 (refroidissement évaporatif) sur des sites souvent anciens."
        ),
        faq_q2="Pourquoi un audit SSP dans le 06 exige-t-il l'historique complet des inspections ?",
        faq_a2=(
            "Avec 7,6 inspections DREAL archivées par site en moyenne et 100 % d'arrêtés "
            "principaux scannés, seule l'analyse longitudinale des rapports permet de repérer "
            "les anomalies récurrentes sur les rétentions, les solvants et les rejets aqueux."
        ),
    ),
    "31": DeptEditorialProfile(
        industrial_profile_fr=(
            "Pôle aéronautique, logistique et de valorisation des déchets, la Haute-Garonne "
            "rassemble des entrepôts 1510, des stockages de polymères (2663) et des centres "
            "de tri-traitement soumis à la directive IED (2713, 2714, 3532). La DREAL Occitanie "
            "y contrôle de près la tenue de l'état des stocks et les plans de défense incendie."
        ),
        enforcement_reading_fr=(
            "Chaque arrêté suivi en Haute-Garonne regroupe en moyenne plus de trois "
            "non-conformités distinctes — nettement au-dessus du ratio national — avec des "
            "prescriptions majoritairement assorties d'échéances inférieures ou égales à trois "
            "mois."
        ),
        faq_q1="Pourquoi les arrêtés de Haute-Garonne cumulent-ils plus de trois griefs par site ?",
        faq_a1=(
            "Les inspections réalisées sur les entrepôts logistiques et centres de tri du 31 "
            "regroupent fréquemment plusieurs volets dans un même arrêté préfectoral : état "
            "des matières stockées, plan de défense incendie, exercices SDIS et confinement."
        ),
        faq_q2="Quels acteurs surveillent en priorité les ICPE de Haute-Garonne ?",
        faq_a2=(
            "Les gestionnaires d'actifs logistiques autour de l'axe toulousain, les assureurs "
            "dommages et les bureaux d'études SSP suivent ce territoire pour anticiper les "
            "travaux imposés sur les cellules combustibles et plateformes IED."
        ),
    ),
    "59": DeptEditorialProfile(
        industrial_profile_fr=(
            "Bassin industriel historique dense, le Nord réunit sites agroalimentaires IED "
            "(3642), entrepôts de papier-bois-combustibles (1510, 1530, 1532) et installations "
            "utilisant de l'ammoniac (4735). La DREAL Hauts-de-France y surveille étroitement "
            "la remise en état des dispositifs incendie et l'asservissement des confinements."
        ),
        enforcement_reading_fr=(
            "Plus de quatre établissements suivis sur cinq présentent une échéance dépassée "
            "sans levée publiée et plus de 80 % des prescriptions courent sur trois mois ou "
            "moins, sur un parc marqué par des installations de grande capacité."
        ),
        faq_q1="Quels risques techniques dominent les contrôles DREAL dans le Nord (59) ?",
        faq_a1=(
            "Sur les entrepôts combustibles (1510, 1530, 1532) et les sites agro-industriels "
            "réfrigérés à l'ammoniac (3642, 4735), les arrêtés portent d'abord sur la fiabilité "
            "du sprinklage, des RIA, des portes coupe-feu et des vannes de confinement."
        ),
        faq_q2="Que faut-il vérifier sur un site classé IED dans le département du Nord ?",
        faq_a2=(
            "Outre la levée effective des mises en demeure, l'audit d'un site IED (rubrique "
            "3642 ou 3110) impose de vérifier l'existence du rapport de base (art. R.515-59) "
            "et le suivi des meilleures techniques disponibles."
        ),
    ),
    "60": DeptEditorialProfile(
        industrial_profile_fr=(
            "Située au nord du bassin parisien, l'Oise regroupe des plateformes de matériaux "
            "et déchets (2515, 2714) ainsi que des établissements chimiques stockant des "
            "substances toxiques ou inflammables (4110, 4511, 4734). L'intensité des contrôles "
            "de la DREAL Hauts-de-France reflète la part notable de sites Seveso et prioritaires."
        ),
        enforcement_reading_fr=(
            "L'Oise enregistre l'une des moyennes d'inspections archivées les plus élevées de "
            "l'échantillon (7,7 par site) ainsi qu'une densité supérieure à la moyenne en "
            "non-conformités par arrêté, avec quatre délais sur cinq fixés à trois mois au plus."
        ),
        faq_q1="Pourquoi l'Oise cumule-t-elle un volume aussi important d'inspections DREAL ?",
        faq_a1=(
            "La présence de sites chimiques soumis aux rubriques 4110, 4511 et 4734 aux côtés "
            "d'installations de transit de déchets 2714 place une part significative du parc "
            "en priorité nationale de contrôle."
        ),
        faq_q2="Quel intérêt présente le suivi longitudinal par SIRET dans le 60 ?",
        faq_a2=(
            "Dans un département où chaque dossier compte près de huit rapports d'inspection "
            "et 100 % d'APMD principaux scannés, la chronologie des constats permet de "
            "distinguer un écart ponctuel d'une non-conformité récurrente."
        ),
    ),
    "38": DeptEditorialProfile(
        industrial_profile_fr=(
            "Couloir industriel majeur de la région lyonnaise et grenobloise, l'Isère mêle "
            "chimie, stockage de liquides inflammables (4331), substances aquatiques (4510), "
            "ateliers de charge (2925) et dépôts combustibles (1532). La DREAL "
            "Auvergne-Rhône-Alpes y suit des échéances techniques souvent calibrées sur des "
            "travaux de mise à niveau lourds."
        ),
        enforcement_reading_fr=(
            "Les dossiers isérois affichent une structure singulière : peu de non-conformités "
            "par arrêté, aucune mention de suspension L.171-8 dans l'échantillon et seulement "
            "un quart de délais courts, traduisant des prescriptions ciblées sur des chantiers "
            "pluriannuels ou semestriels."
        ),
        faq_q1="Quelles installations caractérisent l'échantillon suivi en Isère (38) ?",
        faq_a1=(
            "Le tissu chimie-industrie du 38 combine fréquemment les rubriques 4510 (danger "
            "aquatique), 4331 (liquides inflammables), 2925 (charge d'accumulateurs) et 1532 "
            "(stockage de bois), avec une part élevée d'établissements en Autorisation."
        ),
        faq_q2=(
            "Pourquoi les délais courts sont-ils moins fréquents en Isère qu'au niveau national ?"
        ),
        faq_a2=(
            "Un quart seulement des prescriptions iséroises courent sur trois mois ou moins "
            "(contre 61,2 % en France), les arrêtés ciblant souvent des aménagements techniques "
            "de confinement ou de mise en conformité industrielle à horizon six à douze mois."
        ),
    ),
    "18": DeptEditorialProfile(
        industrial_profile_fr=(
            "Le Cher présente un tissu diversifié de métallurgie et traitement thermique "
            "(2560, 2561, 2575), de stockages de gaz et solides inflammables (4718, 1450) et "
            "d'installations soumises à des prescriptions techniques multiples. Les arrêtés "
            "suivis par la DREAL Centre-Val de Loire cumulent en moyenne plus de trois "
            "non-conformités par établissement."
        ),
        enforcement_reading_fr=(
            "Avec 3,33 non-conformités par site et 80 % de prescriptions assorties d'un délai "
            "court, le Cher ressort comme le département au nombre moyen de griefs par arrêté "
            "le plus élevé de l'échantillon, sans mention de suspension L.171-8 toutefois."
        ),
        faq_q1=(
            "Pourquoi les arrêtés du Cher (18) recensent-ils autant de non-conformités par site ?"
        ),
        faq_a1=(
            "Les ateliers de travail mécanique et thermique des métaux (2560, 2561, 2575) et "
            "dépôts inflammables (1450, 4718) font l'objet de contrôles multi-thématiques "
            "regroupant sécurité électrique, rétentions, rejets et conformité administrative."
        ),
        faq_q2="Les arrêtés publiés dans le Cher sont-ils tous des PDF scannés ?",
        faq_a2=(
            "Non : un tiers des arrêtés principaux suivis dans le 18 comportent une couche "
            "texte exploitable, mais les deux tiers restent scannés et nécessitent une chaîne "
            "OCR pour extraire l'ensemble des articles et délais."
        ),
    ),
    "21": DeptEditorialProfile(
        industrial_profile_fr=(
            "En Côte-d'Or, les dossiers observés reflètent l'activité extractive et minérale "
            "(carrières 2510, broyage 2515, transit 2517) aux côtés d'ateliers industriels "
            "utilisant solvants ou fluides caloporteurs (1978, 2915). La DREAL "
            "Bourgogne-Franche-Comté y fixe fréquemment des échéances calendaires précises ou "
            "supérieures à trois mois pour les mises en conformité structurelles."
        ),
        enforcement_reading_fr=(
            "Particularité notable de l'échantillon côte-d'orien : aucune non-conformité ne "
            "fixe de délai exprimé à trois mois ou moins, les arrêtés privilégiant des dates "
            "butoirs calendaires fixes ou des échéances à moyen terme, tandis qu'un tiers des "
            "dossiers citent le risque de suspension L.171-8."
        ),
        faq_q1="Quelles activités concentrent les arrêtés suivis en Côte-d'Or (21) ?",
        faq_a1=(
            "Les carrières et installations minérales (rubriques 2510, 2515, 2517) côtoient "
            "des ateliers industriels à solvants organiques (1978) et fluides caloporteurs "
            "(2915), exposés aux contrôles de la DREAL Bourgogne-Franche-Comté."
        ),
        faq_q2="Comment lire les échéances dans les arrêtés préfectoraux de Côte-d'Or ?",
        faq_a2=(
            "Contrairement à d'autres préfectures recourant à des délais glissants d'un à trois "
            "mois à compter de la notification, les arrêtés du 21 recourent fréquemment à des "
            "dates calendaires fixes ou à des horizons de quatre à douze mois."
        ),
    ),
    "56": DeptEditorialProfile(
        industrial_profile_fr=(
            "Le Morbihan associe agroalimentaire réfrigéré à l'ammoniac (4735, 2921), dépôts "
            "de papier-bois (1530, 1532) et chantiers VHU (2712). Fait notable sur le plan "
            "documentaire, les arrêtés préfectoraux du département publiés dans l'échantillon "
            "disposent tous d'une couche texte native, contrastant avec la majorité nationale."
        ),
        enforcement_reading_fr=(
            "L'échantillon morbihannais affiche un profil unique : 0 % de PDF APMD scannés "
            "(contre 90,4 % en France), une proportion contenue de délais courts et un taux "
            "de mention L.171-8 inférieur à la référence nationale."
        ),
        faq_q1="Pourquoi le Morbihan fait-il exception sur le taux de PDF scannés ?",
        faq_a1=(
            "Les six arrêtés principaux du 56 présents dans l'échantillon sont publiés par la "
            "préfecture avec une couche texte numérique native (0 % de scan), ce qui contraste "
            "fortement avec la moyenne nationale de 90,4 %."
        ),
        faq_q2="Quels risques industriels prédominent dans les contrôles DREAL du Morbihan ?",
        faq_a2=(
            "La forte présence de l'industrie agroalimentaire explique l'importance des "
            "installations à l'ammoniac (4735), des tours aéroréfrigérantes (2921) et des "
            "dépôts d'emballages combustibles (1530, 1532)."
        ),
    ),
    "33": DeptEditorialProfile(
        industrial_profile_fr=(
            "En Gironde, les dossiers suivis combinent plateformes de broyage et transit de "
            "matériaux minéraux (2515, 2517), travail ou traitement des métaux (2563, 2713) et "
            "stockages de polymères (2663). La DREAL Nouvelle-Aquitaine y privilégie des délais "
            "courts de mise en conformité sur la gestion des stockages et les rejets."
        ),
        enforcement_reading_fr=(
            "Malgré un nombre moyen d'inspections archivées modéré par site, un tiers des "
            "arrêtés girondins mentionnent un risque de suspension L.171-8 et sept prescriptions "
            "sur dix fixent un délai de trois mois ou moins."
        ),
        faq_q1="Quelles rubriques ressortent dans les mises en demeure en Gironde (33) ?",
        faq_a1=(
            "L'échantillon met en avant les installations minérales (2515, 2517), les activités "
            "métalliques et de dégraissage (2713, 2563) et les stockages de polymères (2663), "
            "avec une vigilance accrue sur les poussières, les eaux pluviales et l'incendie."
        ),
        faq_q2="Pourquoi le suivi des délais est-il critique pour un exploitant en Gironde ?",
        faq_a2=(
            "Avec 70 % de prescriptions fixées à trois mois ou moins et un tiers d'arrêtés "
            "mentionnant l'article L.171-8, tout retard dans la production des justificatifs "
            "expose l'établissement à une phase de sanction administrative."
        ),
    ),
    "83": DeptEditorialProfile(
        industrial_profile_fr=(
            "Dans le Var, l'échantillon fait ressortir un profil singulier dominé par les caves "
            "et installations vinicoles (rubrique 2251) aux côtés d'unités de traitement de "
            "déchets (2716, 2770, 2771, 3520). Les contrôles de la DREAL Provence-Alpes-Côte "
            "d'Azur s'accompagnent d'un recours marqué aux mentions de risque L.171-8."
        ),
        enforcement_reading_fr=(
            "Deux tiers des établissements suivis dans le Var affichent une mention explicite "
            "de suspension L.171-8 et plus de quatre sur cinq présentent une échéance dépassée "
            "sans levée publiée, alors que les délais accordés dépassent le plus souvent trois "
            "mois (travaux sur effluents vinicoles ou équipements de traitement)."
        ),
        faq_q1="Pourquoi la rubrique 2251 (préparation de vins) pèse-t-elle autant dans le Var ?",
        faq_a1=(
            "Les caves coopératives et domaines vinicoles de grande capacité relèvent de la "
            "rubrique 2251 ; la DREAL PACA y contrôle notamment la collecte et l'épuration "
            "des effluents vinicoles saisonniers et l'étanchéité des cuves et rétentions."
        ),
        faq_q2="Comment expliquer l'écart entre taux élevé de L.171-8 et délais longs dans le 83 ?",
        faq_a2=(
            "Les mises à niveau de stations d'effluents ou d'unités de traitement thermique de "
            "déchets demandent des chantiers de six à douze mois, mais la préfecture assortit "
            "fréquemment l'arrêté d'une menace explicite de suspension en cas d'inexécution."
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
class FaqItem:
    """Single visible FAQ item paired 1:1 with FAQPage JSON-LD."""

    question: str
    answer: str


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
    top_departments: tuple[DepartmentMetrics, ...]
    other_departments_summary: OtherDepartmentsSummary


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


def _rubrique_label(code: str) -> str:
    """Return an authoritative French label for an ICPE rubrique code."""
    if code in RUBRIQUE_SPECS:
        return RUBRIQUE_SPECS[code].short_label_fr
    if code in EXTRA_RUBRIQUE_LABELS:
        return EXTRA_RUBRIQUE_LABELS[code]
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
    generated_at = str(bundle.get("generated_at") or DEFAULT_PUBLISHED_DATE)
    snapshot_date = (
        generated_at[:10] if _ISO_DATE_RE.match(generated_at[:10]) else DEFAULT_PUBLISHED_DATE
    )
    source_attribution = str(
        bundle.get("source_attribution")
        or "Données publiques MTE / DREAL — API Géorisques (Licence Ouverte Etalab v2.0)"
    )

    total_sites = len(records)
    act_dates = sorted(str(r["act_date"]) for r in records if r.get("act_date"))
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
    suspension_risk_count = 0
    fine_count = 0
    explicit_calendar_deadline_ncs = 0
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
            primary_pages_values.append(int(rec["source_pdf_pages"]))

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
                if nc.get("compliance_deadline_date"):
                    explicit_calendar_deadline_ncs += 1
                else:
                    truly_unspecified_deadline_ncs += 1
        for cat in rec_cats:
            global_cat_sites[cat] += 1

        for code in _record_rubrique_codes(rec):
            rub_records[code].append(rec)

    valid_siret_sites = sum(siret_counts.values())
    unique_sirets = len(siret_counts)
    missing_siret_sites = total_sites - valid_siret_sites
    shared_siret_pairs = sum(1 for count in siret_counts.values() if count > 1)

    total_ncs = sum(global_cats.values())
    categories_all = _build_category_stats(global_cats, total_ncs, global_cat_sites, total_sites)
    deadline_buckets = _compute_deadline_buckets(records)
    short_all, _scanned_check, avg_insp_all = _slice_short_deadlines_and_inspections(records)
    primary_mean_pages = (
        round(sum(primary_pages_values) / len(primary_pages_values), 2)
        if primary_pages_values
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
                top_rubriques=tuple(sorted(m_rubs.items(), key=lambda kv: (-kv[1], kv[0]))[:8]),
                top_departments=tuple(sorted(m_depts.items(), key=lambda kv: (-kv[1], kv[0]))[:8]),
            )
        )

    # Build metrics for the 10 canonical top rubriques.
    top_rubriques: list[RubriqueMetrics] = []
    for code in TOP_RUBRIQUE_CODES:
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
        top_rubriques.append(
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
    overdue_count = statuses.get("OVERDUE", 0)
    open_count = statuses.get("OPEN", 0)
    lifted_count = statuses.get("LIFTED", 0)
    sanctioned_count = statuses.get("SANCTIONED", 0)

    return ObservatoryMetrics(
        snapshot_date=snapshot_date,
        source_attribution=source_attribution,
        act_date_min=act_date_min,
        act_date_max=act_date_max,
        pool_sites_scanned=int(probe.get("pool_sites_scanned") or total_sites),
        pool_sites_with_valid_siret=int(probe.get("sites_with_valid_siret") or total_sites),
        pool_siret_fill_rate_pct=float(probe.get("siret_fill_rate_pct") or 100.0),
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
        timeline_events_total=int(probe.get("timeline_events_total") or 0),
        timeline_inspections_total=int(probe.get("timeline_inspections_total") or 0),
        timeline_acts_total=int(probe.get("timeline_acts_total") or 0),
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
        top_departments=tuple(top_departments),
        other_departments_summary=other_departments_summary,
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
        (
            "Mention risque suspension L. 171-8",
            metrics.suspension_risk_count,
            f"{_fmt_int(metrics.suspension_risk_count)} ({_fmt_pct(metrics.suspension_risk_pct)})",
            "bar-svg-fill",
        ),
    ]
    status_svg = render_svg_bar_chart(
        title=(
            f"Statut des échéances publiées et mention L. 171-8 "
            f"({_fmt_int(metrics.total_sites)} établissements)"
        ),
        aria_label=(
            "Graphique à barres horizontales des statuts d'échéance publiés "
            "(échéance dépassée, en cours, levée publiée) et de la mention L. 171-8"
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
    return render_svg_bar_chart(
        title=title,
        aria_label=f"Répartition des non-conformités : {title}",
        rows=rows,
    )


def _organization_node() -> dict[str, Any]:
    """Return the shared Schema.org Organization node for VIGILSITE."""
    return {
        "@type": "Organization",
        "@id": f"{SITE_BASE_URL}/#organization",
        "name": "VIGILSITE",
        "url": f"{SITE_BASE_URL}/",
        "logo": f"{SITE_BASE_URL}/favicon.svg",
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
) -> str:
    """Render a responsive institutional data table wrapped in .table-wrap."""
    head_cells = "".join(f"<th>{_esc_text(header)}</th>" for header in headers)
    body_rows: list[str] = []
    for row in rows:
        if raw_html_cells:
            cells = "".join(f"<td>{cell}</td>" for cell in row)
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
        f'              <a class="btn-primary" href="{_esc_attr(cta.primary_href)}">'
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
    """Return a concise French comparative qualifier relative to the national baseline."""
    diff = value - baseline
    if diff >= tolerance:
        return "nettement supérieure à la moyenne nationale"
    if diff <= -tolerance:
        return "en retrait par rapport à la moyenne nationale"
    return "proche de la moyenne nationale"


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
    <meta name="robots" content="index, follow, max-image-preview:large" />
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
  </head>
  <body class="seo-page">
    <header class="topbar">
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
        <a class="topbar-contact-link" href="/#sandbox">Accéder à la démo →</a>
      </div>
    </header>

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
            <a href="/fr/etudes/barometre-apmd-icpe-2026/">Étude 2026</a>
            <span class="footer-sep" aria-hidden="true">·</span>
            <a href="/fr/guides/mise-en-demeure-icpe-l171-8/">Guide L. 171-8</a>
            <span class="footer-sep" aria-hidden="true">·</span>
            <a href="/fr/solutions/bureaux-etudes-ssp/">Solutions SSP</a>
            <span class="footer-sep" aria-hidden="true">·</span>
            <a href="/fr/solutions/assureurs-courtiers/">Assureurs</a>
            <span class="footer-sep" aria-hidden="true">·</span>
            <a href="/fr/api/">API</a>
            <span class="footer-sep" aria-hidden="true">·</span>
            <a href="/fr/mcp/">MCP</a>
            <span class="footer-sep" aria-hidden="true">·</span>
            <a href="/confidentialite.html">Confidentialité</a>
            <span class="footer-sep" aria-hidden="true">·</span>
            <a href="/sources.html">Sources et licence</a>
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
            parts.append(f"          <p>{_esc_text(text)}</p>")

    bullets = [str(b).strip() for b in (section.get("bullets") or []) if str(b).strip()]
    if bullets:
        items = "\n".join(f"            <li>{_esc_text(bullet)}</li>" for bullet in bullets)
        parts.append(f'          <ul class="prose-list">\n{items}\n          </ul>')

    callout = section.get("callout")
    if isinstance(callout, str) and callout.strip():
        parts.append(
            f'          <aside class="callout-rail"><p>{_esc_text(callout.strip())}</p></aside>'
        )
    elif isinstance(callout, dict):
        c_title = str(callout.get("title") or "").strip()
        c_text = str(callout.get("text") or callout.get("body") or "").strip()
        if c_text:
            prefix = f"<strong>{_esc_text(c_title)} :</strong> " if c_title else ""
            parts.append(
                f'          <aside class="callout-rail"><p>{prefix}{_esc_text(c_text)}</p></aside>'
            )

    table = section.get("table")
    if isinstance(table, dict):
        headers = [str(h) for h in (table.get("headers") or [])]
        rows = [[str(cell) for cell in row] for row in (table.get("rows") or [])]
        if headers and rows:
            parts.append(_render_table(headers, rows))

    code_block = section.get("code_block")
    if isinstance(code_block, dict):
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
    cta = CtaBlock(
        eyebrow=str(cta_raw.get("eyebrow") or "ACCÈS PILOTE").strip(),
        heading=str(cta_raw.get("heading") or "").strip(),
        copy=str(cta_raw.get("copy") or "").strip(),
        primary_label=str(cta_raw.get("primary_label") or "").strip(),
        primary_href=str(cta_raw.get("primary_href") or "").strip(),
        secondary_label=(
            str(cta_raw["secondary_label"]).strip() if cta_raw.get("secondary_label") else None
        ),
        secondary_href=(
            str(cta_raw["secondary_href"]).strip() if cta_raw.get("secondary_href") else None
        ),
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


def render_barometre_page(
    metrics: ObservatoryMetrics,
    published_date: str = DEFAULT_PUBLISHED_DATE,
) -> tuple[PageMeta, str]:
    """Generate the flagship exploratory open-data study /fr/etudes/barometre-apmd-icpe-2026/."""
    slug = "fr/etudes/barometre-apmd-icpe-2026"
    canonical_url = f"{SITE_BASE_URL}/{slug}/"
    title = "Étude APMD ICPE (250 établissements, 2025-2026) · VIGILSITE"
    meta_description = (
        f"Étude exploratoire sur {_fmt_int(metrics.total_sites)} établissements ICPE "
        f"({_fmt_int(metrics.unique_sirets)} SIRET uniques) : "
        f"{_fmt_pct(metrics.primary_pdf_scanned_pct)} de PDF scannés, "
        f"{_fmt_int(metrics.total_non_conformities)} non-conformités et "
        f"{_fmt_pct(metrics.suspension_risk_pct)} de risque L. 171-8."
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
    unspecified_total_ncs = (
        metrics.explicit_calendar_deadline_ncs_count + metrics.truly_unspecified_deadline_ncs_count
    )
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
            f"Mentions de suspension L. 171-8 "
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
                "Établissements comportant un SIRET valide (14 chiffres)",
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
                f"traités par OCR ({_fmt_int(metrics.l2_ocr_sites_covered)} des "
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
            "Risque L. 171-8",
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
            "Risque L. 171-8",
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
                "Non. L'échantillon suit un protocole stratifié non probabiliste combinant "
                "50 établissements pré-sélectionnés par filière (entrepôts 1510, déchets, chimie) "
                "et 200 établissements retenus par quotas régionaux égaux avec arrêt précoce dans "
                "l'ordre de pagination de l'API Géorisques. Les chiffres décrivent cette cohorte "
                "exploratoire et ne forment pas un classement national."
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
            label="Guide juridique mise en demeure L. 171-8",
            href="/fr/guides/mise-en-demeure-icpe-l171-8/",
            description="Procédure contradictoire, astreintes, suspension et arrêtés de levée.",
        ),
        RelatedLink(
            label="Guide technique API Géorisques et OCR PDF",
            href="/fr/guides/api-georisques-pdf-scannes-ocr/",
            description="Limites de l'API publique, PDF scannés et qualité des tables ToUnicode.",
        ),
    )

    cta = CtaBlock(
        eyebrow="EXPLORATION ET RÉUTILISATION",
        heading="Explorer l'échantillon ou tester un périmètre d'établissements",
        copy=(
            "Consultez les 250 établissements de l'étude sur la carte interactive (avec liens "
            "directs vers les arrêtés PDF sur Géorisques), ou signalez un besoin d'extraction "
            "sur une liste de SIRET."
        ),
        primary_label="Explorer la carte (250 établissements)",
        primary_href="/?tab=map#sandbox",
        secondary_label="Tester sur une liste de SIRET",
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
                        f"ICPE ({_fmt_int(metrics.unique_sirets)} SIRET uniques, "
                        f"{_fmt_int(metrics.missing_siret_sites)} sans SIRET renseigné) issus "
                        f"d'un sondage de {_fmt_int(metrics.pool_sites_scanned)} sites sur l'API "
                        f"Géorisques (instantané du {snapshot_fr}, arrêtés du {date_min_fr} au "
                        f"{date_max_fr}). L'étude mesure la part d'arrêtés PDF scannés, classe "
                        f"{_fmt_int(metrics.total_non_conformities)} non-conformités et recense "
                        "les échéances sans arrêté de levée publié, sur un échantillon stratifié "
                        "non probabiliste."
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
                "L'article R. 171-1 du Code de l'environnement prévoit la publication des arrêtés "
                "de mise en demeure sur le site internet des services de l'État dans le "
                "département pendant au moins deux mois. Leur diffusion ouverte sur Géorisques "
                "révèle toutefois un écart important entre mise en ligne et réutilisation "
                "automatisée. Sur "
                f"{_fmt_int(metrics.total_sites)} arrêtés préfectoraux analysés, "
                f"{_fmt_int(metrics.primary_pdf_scanned_count)} "
                f"({_fmt_pct(metrics.primary_pdf_scanned_pct)}) sont des PDF scannés image "
                f"d'une longueur moyenne de {_fmt_dec(metrics.primary_pdf_mean_pages, 2)} pages "
                f"({_fmt_dec(metrics.pdf_mean_pages, 2)} pages et "
                f"{_fmt_dec(metrics.pdf_mean_mb, 3)} Mo sur un sondage volumétrique préalable de "
                f"{_fmt_int(metrics.probe_pdf_count)} PDF)."
                "</p>\n"
                f"{pool_table}\n"
                '          <aside class="callout-rail"><p>'
                "Parmi les documents natifs contrôlés en complément des 250 APMD principaux, "
                "21 sur 308 rapports d'inspection DREAL natifs, soit 6,8 % (21 sur 311 documents "
                "PDF natifs en incluant 3 arrêtés de levée), présentaient une table de polices "
                "ToUnicode corrompue empêchant une extraction directe par pdftotext. Cette mesure "
                "a été réalisée directement sur les PDF téléchargés depuis Géorisques. Voir le "
                '<a href="/fr/guides/api-georisques-pdf-scannes-ocr/">guide technique API '
                "Géorisques et OCR PDF</a> pour le détail des vérifications."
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
                "17,6 %, concernant 62 établissements), couvre des écarts techniques hors grille "
                "incendie/eau/déchets : plans d'opération interne (POI) et sécurité des procédés "
                "(22), équipements sous pression ESP et tuyauteries (16), installations "
                "électriques et protection foudre (16), carrières et stabilité géotechnique (12), "
                "suivis environnementaux spécifiques (10), zones ATEX (6), toitures et génie "
                "civil (6), tours aéroréfrigérantes (4) et obligations d'exploitation diverses "
                "(4). Dans les fichiers CSV ouverts, cette catégorie est isolée sous le groupe "
                "AUTRES_TECHNIQUES ; sur le site, la vue agrégée "
                '<a href="/fr/icpe/motif/regularisation-suspension/">Régularisation et autres '
                "prescriptions</a> (122 établissements, 180 constats) l'associe aux motifs "
                "administratifs et bruit (76 établissements, 84 constats ; 16 sites en commun)."
                "</p>\n"
                f"{cat_svg}\n"
                "        </section>\n\n"
                '        <section class="seo-section">\n'
                '          <h2 class="seo-section-heading">'
                "3. Suivi des échéances publiées, délais et mentions L. 171-8</h2>\n"
                "          <p>"
                f"À la date de l'instantané ({snapshot_fr}), "
                f"{_fmt_int(metrics.overdue_count)} des {_fmt_int(metrics.total_sites)} dossiers "
                f"({_fmt_pct(metrics.overdue_pct)}) affichent une échéance dépassée sans arrêté "
                f"de levée publié sur Géorisques, contre "
                f"{fr_count(metrics.open_count, 'dossier en cours', 'dossiers en cours')} "
                f"({_fmt_pct(metrics.open_pct)}) et "
                f"{fr_count(metrics.lifted_count, 'levée publiée', 'levées publiées')} "
                f"({_fmt_pct(metrics.lifted_pct)}). Cet écart reflète uniquement l'absence "
                "d'arrêté de levée publié sur Géorisques (délai de mise en ligne ou clôture "
                "constatée dans un simple rapport d'inspection), et non une preuve d'infraction "
                "persistante."
                "</p>\n"
                "          <p>"
                f"Par ailleurs, {fr_count(metrics.suspension_risk_count, 'arrêté', 'arrêtés')} "
                f"({_fmt_pct(metrics.suspension_risk_pct)}) mentionnent un risque de suspension "
                "au titre de l'article L. 171-8. Trois arrêtés de mise en demeure "
                "prononcent directement une amende administrative dans leur propre texte "
                "(15 000 EUR, 10 000 EUR et 6 000 EUR), "
                f"tandis que {_fmt_int(metrics.sanctioned_count)} arrêté de sanction distinct "
                "publié postérieurement à l'APMD suivi ne figure dans l'instantané (un arrêté "
                "de mesures d'urgence antérieur à l'APMD principal apparaît toutefois dans "
                "l'historique d'un site)."
                "</p>\n"
                f"{status_svg}\n"
                '          <p class="muted-note">'
                "Lecture : les trois premiers statuts sont mutuellement exclusifs et totalisent "
                f"100 % des {_fmt_int(metrics.total_sites)} établissements "
                f"({_fmt_int(metrics.overdue_count)} + {_fmt_int(metrics.open_count)} + "
                f"{_fmt_int(metrics.lifted_count)}). La quatrième barre (mention L. 171-8 : "
                f"{_fmt_int(metrics.suspension_risk_count)}, soit "
                f"{_fmt_pct(metrics.suspension_risk_pct)}) est un attribut transversal qui se "
                "superpose à ces statuts."
                "</p>\n"
                '          <h3 class="seo-subsection-heading">'
                "Distribution des délais prescrits par l'arrêté</h3>\n"
                f"{deadline_table}\n"
                '          <p class="muted-note">'
                "Note méthodologique : les cinq tranches mensuelles portent exclusivement sur "
                f"les {_fmt_int(month_expressed_ncs)} prescriptions assorties d'un délai exprimé "
                f"en mois (dont {_fmt_int(metrics.short_deadline_ncs_count)}, soit "
                f"{_fmt_pct(metrics.short_deadline_ncs_pct)} des "
                f"{_fmt_int(metrics.total_non_conformities)} non-conformités, à 3 mois ou moins). "
                "La ligne « Date calendaire fixe ou non précisé » "
                f"({_fmt_int(unspecified_total_ncs)} constats) regroupe "
                f"{_fmt_int(metrics.explicit_calendar_deadline_ncs_count)} dates calendaires "
                f"explicites et {_fmt_int(metrics.truly_unspecified_deadline_ncs_count)} "
                "prescriptions sans délai chiffré."
                "</p>\n"
                "        </section>\n\n"
                '        <section class="seo-section">\n'
                '          <h2 class="seo-section-heading">'
                "4. Composition de l'échantillon par rubrique ICPE et par département</h2>\n"
                "          <p>"
                "Les tableaux ci-dessous décrivent uniquement la composition de l'échantillon "
                f"de {_fmt_int(metrics.total_sites)} établissements (50 sites pré-sélectionnés "
                "par filière, notamment entrepôts 1510, déchets et chimie, complétés par 200 "
                "sites retenus par quotas régionaux égaux dans l'ordre de pagination de l'API "
                "Géorisques, avec arrêt précoce). Ils ne constituent pas un classement national "
                "des secteurs ou départements les plus contrôlés."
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
                "(50 sites ciblés par filière et 200 sites à quotas régionaux égaux, PDF "
                "limités à 15 Mo) reconstitue l'historique documentaire publié à cette date : "
                "il s'agit d'une étude exploratoire ponctuelle, non d'un panel probabiliste. "
                "L'extraction OCR étant automatisée et indicative, les agrégats publiés "
                "ci-dessous sont vérifiables à partir des tables ouvertes, sans nom "
                "d'entreprise, sans SIRET et sans donnée personnelle."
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
                '            <li><a href="/sources.html">'
                "Consulter le détail des sources officielles et de la licence Etalab v2.0"
                "</a></li>\n"
                "          </ul>\n"
                '          <aside class="callout-rail"><p>'
                "Clause de non-opposabilité : VIGILSITE est un service privé indépendant, non "
                "affilié à l'État français. Ces agrégats constituent un repère exploratoire : "
                "pour toute analyse juridique, assurantielle ou foncière, seul l'arrêté PDF "
                "officiel publié sur Géorisques (art. R. 171-1) fait foi."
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
                f"{snapshot_fr}) : lisibilité des PDF, 544 non-conformités, délais et composition "
                "par rubrique et département (zéro nom d'entreprise, zéro SIRET, zéro donnée "
                "personnelle)."
            ),
            "inLanguage": "fr-FR",
            "spatialCoverage": "France métropolitaine",
            "isAccessibleForFree": True,
            "license": ETALAB_LICENSE_URL,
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
    title = "Observatoire des mises en demeure ICPE · VIGILSITE"
    meta_description = (
        f"Observatoire agrégé de {_fmt_int(metrics.total_sites)} établissements ICPE sur "
        f"{_fmt_int(metrics.departments_covered)} départements : analyse par motif, rubrique "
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
        KpiItem(_fmt_pct(metrics.overdue_pct), "Échéances dépassées sans levée"),
    )

    motif_cards = "\n".join(
        f'          <a class="hub-card" href="/fr/icpe/motif/{_esc_attr(m.slug)}/">\n'
        f'            <span class="hub-card-eyebrow">MOTIF · {_esc_text(m.short_label_fr.upper())}'
        "</span>\n"
        f'            <span class="hub-card-title">{_esc_text(m.label_fr)}</span>\n'
        f'            <span class="hub-card-meta">'
        f"{fr_count(m.sites_count, 'établissement', 'établissements')} · "
        f"{fr_count(m.non_conformities_count, 'non-conformité', 'non-conformités')} · "
        f"{fr_count(m.suspension_risk_sites_count, 'risque L. 171-8', 'risques L. 171-8')}</span>\n"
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
        f"{_fmt_int(r.overdue_sites_count)} sans levée</span>\n"
        "          </a>"
        for r in metrics.top_rubriques
    )

    dept_cards = "\n".join(
        f'          <a class="hub-card" href="/fr/icpe/departement/{_esc_attr(d.slug)}/">\n'
        f'            <span class="hub-card-eyebrow">DÉPARTEMENT {_esc_text(d.code)} · '
        f"{_esc_text(d.dreal_authority)}</span>\n"
        f'            <span class="hub-card-title">{_esc_text(d.name_fr)}</span>\n'
        f'            <span class="hub-card-meta">'
        f"{fr_count(d.sites_count, 'établissement', 'établissements')} · "
        f"{fr_count(d.non_conformities_count, 'non-conformité', 'non-conformités')} · "
        f"{fr_count(d.suspension_risk_sites_count, 'risque L. 171-8', 'risques L. 171-8')}</span>\n"
        "          </a>"
        for d in metrics.top_departments
    )

    guide_cards = "\n".join(
        (
            '          <a class="hub-card" href="/fr/etudes/barometre-apmd-icpe-2026/">\n'
            '            <span class="hub-card-eyebrow">ÉTUDE EMPIRIQUE</span>\n'
            '            <span class="hub-card-title">Baromètre APMD ICPE 2025-2026</span>\n'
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
            "Rubrique 1510 : entrepôts et incendie</span>\n"
            '            <span class="hub-card-meta">AM 11/04/2017, sprinklage, rétention et SDIS'
            "</span>\n"
            "          </a>",
            '          <a class="hub-card" href="/fr/guides/api-georisques-pdf-scannes-ocr/">\n'
            '            <span class="hub-card-eyebrow">GUIDE TECHNIQUE</span>\n'
            '            <span class="hub-card-title">API Géorisques et PDF scannés OCR</span>\n'
            '            <span class="hub-card-meta">Architecture d\'ingestion, CMap et fiabilité'
            "</span>\n"
            "          </a>",
            '          <a class="hub-card" href="/fr/guides/audit-icpe-due-diligence-ssp-ma/">\n'
            '            <span class="hub-card-eyebrow">GUIDE DUE DILIGENCE</span>\n'
            '            <span class="hub-card-title">Audit passif ICPE Phase 1 SSP et cession'
            "</span>\n"
            '            <span class="hub-card-meta">Croisement SIRET, inspections DREAL et CAPEX'
            "</span>\n"
            "          </a>",
        )
    )

    faqs = (
        FaqItem(
            question="Que recense l'Observatoire ICPE VigilSite ?",
            answer=(
                f"L'observatoire agrège les statistiques issues de {_fmt_int(metrics.total_sites)} "
                "dossiers d'arrêtés préfectoraux de mise en demeure (APMD) extraits de Géorisques "
                f"sur {_fmt_int(metrics.departments_covered)} départements, ventilés par motif "
                "de risque, rubrique ICPE et territoire."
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
            question="Comment sont sélectionnés les 17 départements disposant d'une page dédiée ?",
            answer=(
                f"Seuls les départements comptant au moins {MIN_DEPARTMENT_SITES} établissements "
                "suivis dans l'échantillon bénéficient d'une vue territoriale dédiée afin de "
                "garantir la pertinence des agrégats et d'éviter les profils statistiques trop "
                "étroits."
            ),
        ),
        FaqItem(
            question="Peut-on surveiller un portefeuille de SIRET sur toute la France ?",
            answer=(
                "Oui. Le périmètre de veille couvre l'ensemble des DREAL et la DRIEAT en France "
                "métropolitaine via API Géorisques, avec livraison par export CSV, API REST JSON, "
                "Webhook ou contrat MCP."
            ),
        ),
    )

    cta = CtaBlock(
        eyebrow="VEILLE PAR PORTEFEUILLE SIRET",
        heading="Passer des agrégats nationaux au suivi de vos sites",
        copy=(
            "Transmettez un échantillon de SIRET (actifs industriels, entrepôts 1510 ou cibles "
            "d'audit) pour tester la détection des arrêtés et le suivi des échéances."
        ),
        primary_label="Tester sur votre liste de SIRET",
        primary_href="/?from=observatoire#audit-request-box",
        secondary_label="Explorer la carte (250 établissements)",
        secondary_href="/#sandbox",
    )

    body_html = "\n\n".join(
        (
            _render_breadcrumbs(breadcrumbs),
            _render_top_band(
                _render_hero(
                    eyebrow="OBSERVATOIRE ICPE · DONNÉES AGRÉGÉES",
                    h1="Observatoire des arrêtés de mise en demeure ICPE en France",
                    lead=(
                        "Indicateurs consolidés et anonymisés issus de "
                        f"{_fmt_int(metrics.total_sites)} établissements ICPE suivis "
                        f"({_fmt_int(metrics.unique_sirets)} SIRET uniques, "
                        f"{_fmt_int(metrics.total_non_conformities)} "
                        "non-conformités extraites) : explorez les tendances par motif de risque, "
                        "rubrique réglementaire et département DREAL."
                    ),
                    published_date=published_date,
                    meta_extra=f"Instantané du {snapshot_fr} · Zéro nom d'entreprise",
                ),
                _render_kpi_strip(kpis),
            ),
            (
                '      <section class="seo-section" aria-labelledby="motifs-heading">\n'
                '        <h2 id="motifs-heading" class="seo-section-heading">'
                "Explorer par motif de non-conformité</h2>\n"
                '        <div class="hub-card-grid">\n'
                f"{motif_cards}\n"
                "        </div>\n"
                "      </section>"
            ),
            (
                '      <section class="seo-section" aria-labelledby="rubriques-heading">\n'
                '        <h2 id="rubriques-heading" class="seo-section-heading">'
                "Principales rubriques ICPE observées</h2>\n"
                '        <div class="hub-card-grid">\n'
                f"{rubrique_cards}\n"
                "        </div>\n"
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
                "      </section>"
            ),
            (
                '      <section class="seo-section" aria-labelledby="guides-heading">\n'
                '        <h2 id="guides-heading" class="seo-section-heading">'
                "Baromètre et guides de référence</h2>\n"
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
            "name": "Observatoire agrégé des mises en demeure ICPE France",
            "description": meta_description,
            "inLanguage": "fr-FR",
            "spatialCoverage": "France",
            "isAccessibleForFree": True,
            "license": ETALAB_LICENSE_URL,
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
        f"{fr_count(motif.suspension_risk_sites_count, 'risque L. 171-8', 'risques L. 171-8')}."
    )
    breadcrumbs = (
        BreadcrumbItem("Accueil", "/"),
        BreadcrumbItem("Observatoire ICPE", "/fr/icpe/"),
        BreadcrumbItem(spec.short_label_fr, None),
    )

    kpis = (
        KpiItem(
            _fmt_int(motif.sites_count),
            f"Établissements concernés ({_fmt_pct(motif.sites_share_pct)} de l'échantillon)",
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
                "Échéance dépassée sans levée",
                "Échéances dépassées sans levée",
            ),
        ),
        KpiItem(
            _fmt_int(motif.suspension_risk_sites_count),
            _fr_label(
                motif.suspension_risk_sites_count,
                "Établissement citant un risque L. 171-8",
                "Établissements citant un risque L. 171-8",
            ),
        ),
    )

    chart_html = _render_category_slice_svg(
        title=f"Sous-catégories observées : {spec.short_label_fr}",
        categories=motif.category_breakdown,
    )

    rub_rows: list[tuple[str, str, str]] = []
    for code, count in motif.top_rubriques[:6]:
        if code in RUBRIQUE_SPECS:
            code_cell = (
                f'<a href="/fr/icpe/rubrique/{_esc_attr(code)}/">Rubrique {_esc_text(code)}</a>'
            )
        else:
            code_cell = f"Rubrique {_esc_text(code)}"
        rub_rows.append((code_cell, _esc_text(_rubrique_label(code)), _esc_text(_fmt_int(count))))
    rub_table = _render_table(
        headers=("Rubrique ICPE", "Intitulé nomenclature", "Établissements concernés"),
        rows=rub_rows,
        raw_html_cells=True,
    )

    dept_rows: list[tuple[str, str, str]] = []
    for code, count in motif.top_departments[:6]:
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

    admin_extra = ""
    if motif.key == "ADMIN":
        admin_extra = (
            "          <p>"
            f"À l'échelle des {_fmt_int(metrics.total_sites)} établissements de l'échantillon "
            f"global, {fr_count(metrics.suspension_risk_count, 'arrêté', 'arrêtés')} "
            f"({_fmt_pct(metrics.suspension_risk_pct)}) mentionnent explicitement un risque de "
            "suspension d'activité en application de l'article L. 171-8 (attribut transversal à "
            "tous les motifs), dont "
            f"{_fmt_int(motif.suspension_risk_sites_count)} sur ce périmètre."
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
            label="Étude exploratoire APMD ICPE 2025-2026",
            href="/fr/etudes/barometre-apmd-icpe-2026/",
            description="Méthodologie complète et téléchargements CSV / JSON agrégés.",
        ),
    )

    cta = CtaBlock(
        eyebrow="ALERTES PAR MOTIF DE RISQUE",
        heading=f"Détecter les arrêtés « {spec.short_label_fr} » sur vos SIRET",
        copy=(
            "Recevez uniquement les mises en demeure pertinentes pour votre politique de "
            "souscription, de gestion d'actifs ou de due diligence."
        ),
        primary_label="Configurer un test pilote",
        primary_href=f"/?from=obs-motif-{motif.key.lower()}#audit-request-box",
        secondary_label="Filtrer les 250 établissements sur ce motif",
        secondary_href=f"/?filter={spec.filter_param}#sandbox",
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

    body_html = "\n\n".join(
        (
            _render_breadcrumbs(breadcrumbs),
            _render_top_band(
                _render_hero(
                    eyebrow=spec.eyebrow_fr,
                    h1=spec.h1_fr,
                    lead=spec.lead_fr,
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
                f"          <p>{_esc_text(spec.operational_focus_fr)}</p>\n"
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
                f"Parmi les {motif_sites_txt} par ce motif, on dénombre {motif_seveso_txt}, "
                f"{motif_ied_txt}, {motif_ov_txt}, {motif_open_txt} et {motif_lift_txt}."
                "</p>\n"
                f"{rub_table}\n"
                "        </section>\n\n"
                '        <section class="seo-section">\n'
                '          <h2 class="seo-section-heading">'
                "3. Principaux départements observés (comptages agrégés)</h2>\n"
                f"{dept_table}\n"
                "        </section>\n"
                "      </article>"
            ),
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
    meta_description = (
        f"Rubrique ICPE {rubrique.code} ({spec.short_label_fr.lower()}) : "
        f"{fr_count(rubrique.sites_count, 'établissement', 'établissements')}, "
        f"{fr_count(rubrique.non_conformities_count, 'non-conformité', 'non-conformités')}, "
        f"{_fmt_int(rubrique.overdue_sites_count)} sans levée. Géorisques."
    )
    breadcrumbs = (
        BreadcrumbItem("Accueil", "/"),
        BreadcrumbItem("Observatoire ICPE", "/fr/icpe/"),
        BreadcrumbItem(f"Rubrique {rubrique.code}", None),
    )

    kpis = (
        KpiItem(
            _fmt_int(rubrique.sites_count),
            f"Établissements distincts ({_fmt_pct(rubrique.sites_share_pct)} de l'échantillon)",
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
        title=f"Motifs de non-conformité observés sur la rubrique {rubrique.code}",
        categories=rubrique.category_breakdown,
    )

    benchmark_table = _render_table(
        headers=(
            "Indicateur comparatif",
            f"Rubrique {rubrique.code}",
            "Échantillon national (250)",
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
                "Part de délais de mise en conformité ≤ 3 mois",
                _fmt_pct(rubrique.short_deadline_ncs_pct),
                _fmt_pct(metrics.short_deadline_ncs_pct),
            ),
            (
                "Part de PDF APMD principaux scannés",
                _fmt_pct(rubrique.scanned_sites_pct),
                _fmt_pct(metrics.primary_pdf_scanned_pct),
            ),
            (
                "Inspections DREAL archivées par site (moyenne)",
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
    dominant_cat = (
        rubrique.category_breakdown[0].label_fr.lower()
        if rubrique.category_breakdown
        else "prescriptions techniques"
    )
    top_dept_label = ""
    if rubrique.top_departments:
        first_code, first_count = rubrique.top_departments[0]
        first_spec = _department_spec(first_code)
        top_dept_label = (
            f" Le département le plus représenté dans l'échantillon pour cette rubrique est "
            f"{first_spec.name_fr} ({first_code}), avec "
            f"{fr_count(first_count, 'établissement suivi', 'établissements suivis')}."
        )

    comparative_prose = (
        f"Comparée au référentiel national ({_fmt_pct(metrics.overdue_pct)} d'échéances "
        f"dépassées sans levée et {_fmt_pct(metrics.suspension_risk_pct)} de mentions L.171-8), "
        f"la rubrique {rubrique.code} présente une part de dossiers sans levée publiée "
        f"{overdue_cmp} ({_fmt_pct(rubrique.overdue_pct)}) et une exposition au risque de "
        f"suspension {susp_cmp} ({_fmt_pct(rubrique.suspension_risk_pct)}). En moyenne, chaque "
        f"site cumule {_fmt_dec(rubrique.ncs_per_site, 2)} non-conformités et "
        f"{_fmt_dec(rubrique.avg_inspections_per_site, 1)} inspections DREAL archivées, avec "
        f"{_fmt_pct(rubrique.short_deadline_ncs_pct)} de prescriptions imposant un délai de "
        f"3 mois ou moins.{top_dept_label}"
    )

    rub_ov_short = fr_count(
        rubrique.overdue_sites_count,
        "échéance dépassée sans levée",
        "échéances dépassées sans levée",
    )
    rub_susp_txt = fr_count(
        rubrique.suspension_risk_sites_count, "mention L.171-8", "mentions L.171-8"
    )
    rub_sites_txt = fr_count(rubrique.sites_count, "établissement classé", "établissements classés")
    rub_ov_full = fr_count(
        rubrique.overdue_sites_count,
        "échéance dépassée sans levée publiée",
        "échéances dépassées sans levée publiée",
    )
    rub_open_txt = fr_count(rubrique.open_sites_count, "dossier en cours", "dossiers en cours")
    rub_lift_txt = fr_count(rubrique.lifted_sites_count, "levée publiée", "levées publiées")
    rub_ied_txt = fr_count(rubrique.ied_sites_count, "installation IED", "installations IED")

    faqs = (
        FaqItem(question=spec.faq_regulatory_q, answer=spec.faq_regulatory_a),
        FaqItem(
            question=spec.faq_operational_q,
            answer=(
                f"Sur les {_fmt_int(rubrique.sites_count)} établissements classés rubrique "
                f"{rubrique.code} ({_fmt_int(rubrique.non_conformities_count)} non-conformités), "
                f"le premier motif extrait concerne « {dominant_cat} », avec "
                f"{_fmt_pct(rubrique.short_deadline_ncs_pct)} de délais ≤ 3 mois, "
                f"{rub_ov_short} et {rub_susp_txt}. "
                "Seul l'arrêté PDF officiel publié sur Géorisques fait foi."
            ),
        ),
    )

    # Dynamic related links: bespoke guide + matching risk motif + matching vertical solution.
    dominant_motif_spec = MOTIF_SPEC_MAP[rubrique.dominant_motif_key]
    related_links = (
        RelatedLink(
            label=spec.related_guide_label,
            href=spec.related_guide_href,
            description="Analyse réglementaire et points de vérification opérationnels.",
        ),
        RelatedLink(
            label=f"Motif : {dominant_motif_spec.short_label_fr}",
            href=f"/fr/icpe/motif/{dominant_motif_spec.slug}/",
            description="Agrégats nationaux sur la famille de non-conformités dominante.",
        ),
        RelatedLink(
            label=spec.related_solution_label,
            href=spec.related_solution_href,
            description="Intégrer la veille sur cette filière dans vos processus métier.",
        ),
    )

    cta = CtaBlock(
        eyebrow=f"SURVEILLANCE RUBRIQUE {rubrique.code}",
        heading=f"Suivre vos établissements classés rubrique {rubrique.code}",
        copy=(
            "Identifiez les arrêtés de mise en demeure, prescriptions techniques et délais "
            "applicables à vos sites sans dépouillement manuel des PDF scannés."
        ),
        primary_label=f"Tester sur vos SIRET {rubrique.code}",
        primary_href=f"/?from=obs-rubrique-{rubrique.code}#audit-request-box",
        secondary_label="Explorer les exemples associés",
        secondary_href=f"/?filter={rubrique.filter_param}#sandbox",
    )

    body_html = "\n\n".join(
        (
            _render_breadcrumbs(breadcrumbs),
            _render_top_band(
                _render_hero(
                    eyebrow=f"OBSERVATOIRE ICPE · RUBRIQUE {rubrique.code}",
                    h1=f"Rubrique ICPE {rubrique.code} : {spec.label_fr}",
                    lead=(
                        "Synthèse agrégée des arrêtés de mise en demeure portant sur "
                        f"{rub_sites_txt} sous la rubrique {rubrique.code} "
                        f"({_fmt_int(rubrique.autorisation_count)} Autorisation, "
                        f"{_fmt_int(rubrique.enregistrement_count)} Enregistrement, "
                        f"{fr_count(rubrique.seveso_sites_count, 'site Seveso', 'sites Seveso')})."
                    ),
                    published_date=published_date,
                    meta_extra=f"Agrégats anonymisés · Instantané du {snapshot_fr}",
                ),
                _render_kpi_strip(kpis),
            ),
            (
                '      <article class="prose-article">\n'
                '        <section class="seo-section">\n'
                '          <h2 class="seo-section-heading">'
                "1. Cadre réglementaire et points de vigilance DREAL</h2>\n"
                f"          <p>{_esc_text(spec.regulatory_overview_fr)}</p>\n"
                f"          <p>{_esc_text(spec.inspection_points_fr)}</p>\n"
                f"          <p>{_esc_text(spec.buyer_exposure_fr)}</p>\n"
                '          <aside class="callout-rail"><p>'
                f"Texte ministériel de référence : {_esc_text(spec.ministerial_order)}. "
                "Synthèse statistique à titre indicatif : seul l'arrêté PDF officiel fait foi."
                "</p></aside>\n"
                "        </section>\n\n"
                '        <section class="seo-section">\n'
                '          <h2 class="seo-section-heading">'
                "2. Analyse comparative et répartition des non-conformités</h2>\n"
                f"          <p>{_esc_text(comparative_prose)}</p>\n"
                "          <p>"
                f"Sur le plan des statuts publiés, on relève {rub_ov_full}, {rub_open_txt} et "
                f"{rub_lift_txt}, parmi {rub_ied_txt} et "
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

    meta_description = (
        f"Observatoire ICPE {dept.name_fr} ({dept.code}) — {dept.dreal_authority} : "
        f"{fr_count(dept.sites_count, 'établissement', 'établissements')}, "
        f"{fr_count(dept.non_conformities_count, 'non-conformité', 'non-conformités')}, "
        f"{_fmt_int(dept.overdue_sites_count)} sans levée publiée."
    )
    if len(meta_description) > MAX_DESCRIPTION_LENGTH:
        meta_description = (
            f"ICPE {dept.name_fr} ({dept.code}) : "
            f"{fr_count(dept.sites_count, 'établissement', 'établissements')}, "
            f"{fr_count(dept.non_conformities_count, 'non-conformité', 'non-conformités')} et "
            f"{_fmt_int(dept.overdue_sites_count)} sans levée publiée. Géorisques."
        )

    breadcrumbs = (
        BreadcrumbItem("Accueil", "/"),
        BreadcrumbItem("Observatoire ICPE", "/fr/icpe/"),
        BreadcrumbItem(f"{dept.name_fr} ({dept.code})", None),
    )

    kpis = (
        KpiItem(
            _fmt_int(dept.sites_count),
            f"Établissements suivis ({_fmt_pct(dept.sites_share_pct)} de l'échantillon)",
        ),
        KpiItem(
            _fmt_int(dept.non_conformities_count),
            f"Non-conformités ({_fmt_dec(dept.ncs_per_site, 2)} par site)",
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
        title=(f"Typologie des non-conformités ICPE {dept.in_fr} ({dept.code})"),
        categories=dept.category_breakdown,
    )

    benchmark_table = _render_table(
        headers=("Indicateur comparatif", f"{dept.name_fr} ({dept.code})", "Échantillon national"),
        rows=(
            (
                "Non-conformités par établissement",
                _fmt_dec(dept.ncs_per_site, 2),
                _fmt_dec(metrics.ncs_per_site, 2),
            ),
            (
                "Part d'échéances dépassées sans levée publiée",
                _fmt_pct(dept.overdue_pct),
                _fmt_pct(metrics.overdue_pct),
            ),
            (
                "Part citant un risque de suspension L.171-8",
                _fmt_pct(dept.suspension_risk_pct),
                _fmt_pct(metrics.suspension_risk_pct),
            ),
            (
                "Part de délais de mise en conformité ≤ 3 mois",
                _fmt_pct(dept.short_deadline_ncs_pct),
                _fmt_pct(metrics.short_deadline_ncs_pct),
            ),
            (
                "Part de PDF APMD principaux scannés",
                _fmt_pct(dept.scanned_sites_pct),
                _fmt_pct(metrics.primary_pdf_scanned_pct),
            ),
            (
                "Inspections DREAL archivées par site (moyenne)",
                _fmt_dec(dept.avg_inspections_per_site, 1),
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
        rub_rows.append((code_cell, _esc_text(_rubrique_label(code)), _esc_text(_fmt_int(count))))
    rub_table = _render_table(
        headers=("Rubrique ICPE", "Activité classée", "Établissements observés"),
        rows=rub_rows,
        raw_html_cells=True,
    )

    dominant_cat = (
        dept.category_breakdown[0].label_fr.lower()
        if dept.category_breakdown
        else "prescriptions techniques"
    )
    dominant_rub = dept.top_rubriques[0][0] if dept.top_rubriques else "1510"
    dominant_rub_label = _rubrique_label(dominant_rub).lower()
    authority_phrase = (
        dept.dreal_authority
        if dept.region_fr in dept.dreal_authority
        else f"{dept.dreal_authority} ({dept.region_fr})"
    )
    editorial_profile = _DEPT_EDITORIAL_PROFILES.get(dept.code)
    context_note = (
        editorial_profile.industrial_profile_fr
        if editorial_profile is not None
        else (
            f"Le tissu industriel suivi {dept.in_fr} ({dept.code}) est marqué par la rubrique "
            f"{dominant_rub} ({dominant_rub_label}) sous l'inspection de la {authority_phrase}."
        )
    )
    enforcement_reading = (
        editorial_profile.enforcement_reading_fr
        if editorial_profile is not None
        else (
            f"Les dossiers suivis {dept.in_fr} cumulent {_fmt_dec(dept.ncs_per_site, 2)} "
            f"non-conformités par site et {_fmt_pct(dept.short_deadline_ncs_pct)} de délais "
            "de mise en conformité fixés à trois mois ou moins."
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
        dept.national_priority_count, "site à priorité nationale", "sites à priorité nationale"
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

    territorial_profile = (
        f"L'échantillon {dept.of_fr} ({dept.code}) regroupe {dept_auto_txt} et {dept_enreg_txt} "
        f"contrôlés par la {authority_phrase}, incluant {dept_seveso_txt}, {dept_ied_txt} et "
        f"{dept_prio_txt}. Le premier motif relevé porte sur « {dominant_cat} » et la rubrique "
        f"{dominant_rub} ({dominant_rub_label}) arrive en tête."
    )

    overdue_cmp = _compare_to_baseline(dept.overdue_pct, metrics.overdue_pct)
    susp_cmp = _compare_to_baseline(dept.suspension_risk_pct, metrics.suspension_risk_pct)
    comparative_prose = (
        f"{enforcement_reading} Face au référentiel national ({_fmt_pct(metrics.overdue_pct)} "
        f"sans levée, {_fmt_pct(metrics.suspension_risk_pct)} de mentions L.171-8, "
        f"{_fmt_dec(metrics.ncs_per_site, 2)} griefs/site), le département {dept.of_fr} "
        f"présente une part d'échéances dépassées {overdue_cmp} ({_fmt_pct(dept.overdue_pct)}) "
        f"et une fréquence L.171-8 {susp_cmp} ({_fmt_pct(dept.suspension_risk_pct)}), avec "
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
                    "publiés par la préfecture (art. R.171-1) puis diffusés sur Géorisques."
                ),
            ),
            FaqItem(
                question=f"Quels délais dominent les arrêtés {dept.in_fr} ({dept.code}) ?",
                answer=(
                    f"Sur {_fmt_int(dept.non_conformities_count)} non-conformités extraites, "
                    f"{_fmt_pct(dept.short_deadline_ncs_pct)} fixent un délai de 3 mois ou moins."
                ),
            ),
        )

    # Dynamic related links: top linked rubrique (if top 10) + dominant motif + matching vertical.
    dominant_motif_spec = MOTIF_SPEC_MAP[dept.dominant_motif_key]
    linked_rub_code = next((c for c, _ in dept.top_rubriques if c in RUBRIQUE_SPECS), None)
    dynamic_links: list[RelatedLink] = []
    if linked_rub_code is not None:
        rspec = RUBRIQUE_SPECS[linked_rub_code]
        dynamic_links.append(
            RelatedLink(
                label=f"Rubrique ICPE {linked_rub_code} : {rspec.short_label_fr}",
                href=f"/fr/icpe/rubrique/{linked_rub_code}/",
                description="Analyse nationale de la principale rubrique suivie sur ce territoire.",
            )
        )
    else:
        dynamic_links.append(
            RelatedLink(
                label="Baromètre APMD ICPE 2025-2026",
                href="/fr/etudes/barometre-apmd-icpe-2026/",
                description="Statistiques nationales et fichiers open data CSV / JSON.",
            )
        )
    dynamic_links.append(
        RelatedLink(
            label=f"Motif dominant : {dominant_motif_spec.short_label_fr}",
            href=f"/fr/icpe/motif/{dominant_motif_spec.slug}/",
            description="Vue agrégée nationale sur la catégorie de risque prioritaire.",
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
        eyebrow=f"VEILLE TERRITORIALE · DÉPARTEMENT {dept.code}",
        heading=f"Surveiller vos SIRET ICPE {dept.in_fr} ({dept.code})",
        copy=(
            f"Recevez les nouveaux arrêtés publiés par la {dept.dreal_authority} et suivez "
            "l'évolution des échéances et levées sur vos établissements."
        ),
        primary_label=f"Tester sur vos SIRET ({dept.code})",
        primary_href=f"/?from=obs-dept-{dept.code}#audit-request-box",
        secondary_label=f"Filtrer le département {dept.code} sur la carte",
        secondary_href=f"/?q={dept.code}#sandbox",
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
                f"{dept_lift_txt}. Aucune dénomination d'établissement n'est publiée sur cette "
                "page agrégée."
                "</p></aside>\n"
                "        </section>\n\n"
                '        <section class="seo-section">\n'
                '          <h2 class="seo-section-heading">'
                "2. Positionnement comparatif et répartition des non-conformités</h2>\n"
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
    )
    return meta, render_page_shell(meta, body_html, cta_html=_render_cta(cta))


def render_observatory_pages(
    metrics: ObservatoryMetrics,
    published_date: str = DEFAULT_PUBLISHED_DATE,
) -> list[tuple[PageMeta, str]]:
    """Render all 32 strictly aggregated Observatory hubs under /fr/icpe/."""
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
    for rubrique in metrics.top_rubriques:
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
    indicateurs_rows: list[dict[str, object]] = [
        {
            "metric_code": "POOL_SITES_SCANNED",
            "label_fr": "Établissements sondés sur API Géorisques (lot régional)",
            "value": metrics.pool_sites_scanned,
            "unit": "etablissements",
            "denominator_label": "lot_sonde_regional_13_regions",
            "snapshot_date": snap,
            "scope_note": (
                "13 régions métropolitaines, arrêt précoce par quota "
                "(hors lot d'amorçage sectoriel de 550 sites)"
            ),
        },
        {
            "metric_code": "POOL_VALID_SIRET_SITES",
            "label_fr": "Établissements du lot sondé comportant un SIRET valide (14 chiffres)",
            "value": metrics.pool_sites_with_valid_siret,
            "unit": "etablissements",
            "denominator_label": f"lot_sonde_{metrics.pool_sites_scanned}",
            "snapshot_date": snap,
            "scope_note": "Mesure sur le lot régional amont sondé via API Géorisques v1",
        },
        {
            "metric_code": "POOL_VALID_SIRET_PCT",
            "label_fr": "Part d'établissements du lot sondé comportant un SIRET valide",
            "value": metrics.pool_siret_fill_rate_pct,
            "unit": "pourcent",
            "denominator_label": f"lot_sonde_{metrics.pool_sites_scanned}",
            "snapshot_date": snap,
            "scope_note": "Part calculée sur les établissements du lot régional amont",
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
            "label_fr": "Établissements ICPE de l'échantillon exploratoire",
            "value": metrics.total_sites,
            "unit": "etablissements",
            "denominator_label": "echantillon_exploratoire",
            "snapshot_date": snap,
            "scope_note": (
                "Échantillon stratifié non probabiliste : 50 sites ciblés par filière "
                "et 200 quotas régionaux égaux à arrêt précoce"
            ),
        },
        {
            "metric_code": "SAMPLE_VALID_SIRET_SITES",
            "label_fr": "Établissements de l'échantillon comportant un SIRET valide",
            "value": metrics.valid_siret_sites,
            "unit": "etablissements",
            "denominator_label": f"echantillon_{metrics.total_sites}",
            "snapshot_date": snap,
            "scope_note": "Établissements disposant d'un SIRET valide à 14 chiffres",
        },
        {
            "metric_code": "SAMPLE_UNIQUE_SIRETS",
            "label_fr": "Numéros SIRET uniques dans l'échantillon",
            "value": metrics.unique_sirets,
            "unit": "siret_uniques",
            "denominator_label": f"echantillon_{metrics.total_sites}",
            "snapshot_date": snap,
            "scope_note": (
                f"{metrics.shared_siret_pairs} paires d'établissements distincts partagent "
                "un même numéro SIRET"
            ),
        },
        {
            "metric_code": "SAMPLE_MISSING_SIRET_SITES",
            "label_fr": "Établissements de l'échantillon sans SIRET renseigné",
            "value": metrics.missing_siret_sites,
            "unit": "etablissements",
            "denominator_label": f"echantillon_{metrics.total_sites}",
            "snapshot_date": snap,
            "scope_note": "Établissements identifiés par code AIOT sans SIRET sur Géorisques",
        },
        {
            "metric_code": "DEPARTMENTS_COVERED",
            "label_fr": "Départements métropolitains représentés dans l'échantillon",
            "value": metrics.departments_covered,
            "unit": "departements",
            "denominator_label": f"echantillon_{metrics.total_sites}",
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
            "denominator_label": f"echantillon_{metrics.total_sites}",
            "snapshot_date": snap,
            "scope_note": "Régime administratif principal dans Géorisques",
        },
        {
            "metric_code": "REGIME_ENREGISTREMENT_SITES",
            "label_fr": "Établissements soumis au régime d'Enregistrement ICPE",
            "value": metrics.enregistrement_count,
            "unit": "etablissements",
            "denominator_label": f"echantillon_{metrics.total_sites}",
            "snapshot_date": snap,
            "scope_note": "Régime administratif principal dans Géorisques",
        },
        {
            "metric_code": "SEVESO_TOTAL_SITES",
            "label_fr": "Établissements classés Seveso (Seuil Haut et Seuil Bas)",
            "value": metrics.seveso_total_count,
            "unit": "etablissements",
            "denominator_label": f"echantillon_{metrics.total_sites}",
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
            "denominator_label": f"echantillon_{metrics.total_sites}",
            "snapshot_date": snap,
            "scope_note": "Sous-ensemble des sites Seveso de l'échantillon",
        },
        {
            "metric_code": "SEVESO_SEUIL_BAS_SITES",
            "label_fr": "Établissements classés Seveso Seuil Bas",
            "value": metrics.seveso_seuil_bas_count,
            "unit": "etablissements",
            "denominator_label": f"echantillon_{metrics.total_sites}",
            "snapshot_date": snap,
            "scope_note": "Sous-ensemble des sites Seveso de l'échantillon",
        },
        {
            "metric_code": "IED_SITES",
            "label_fr": "Établissements relevant de la directive européenne IED",
            "value": metrics.ied_count,
            "unit": "etablissements",
            "denominator_label": f"echantillon_{metrics.total_sites}",
            "snapshot_date": snap,
            "scope_note": "Indicateur IED issu des métadonnées Géorisques",
        },
        {
            "metric_code": "NATIONAL_PRIORITY_SITES",
            "label_fr": "Établissements classés Priorité nationale",
            "value": metrics.national_priority_count,
            "unit": "etablissements",
            "denominator_label": f"echantillon_{metrics.total_sites}",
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
            "scope_note": "Calculé sur les 250 arrêtés de mise en demeure principaux",
        },
        {
            "metric_code": "PRIMARY_APMD_MEAN_PAGES",
            "label_fr": "Nombre moyen de pages par APMD principal",
            "value": metrics.primary_pdf_mean_pages,
            "unit": "pages",
            "denominator_label": f"apmd_{metrics.total_sites}",
            "snapshot_date": snap,
            "scope_note": "Médiane 4,0 pages ; étendue 2 à 10 pages sur les 250 APMD",
        },
        {
            "metric_code": "PROBE_PDF_COUNT",
            "label_fr": "PDF mesurés lors du sondage volumétrique préalable",
            "value": metrics.probe_pdf_count,
            "unit": "arretes_pdf",
            "denominator_label": f"sondage_pdf_{metrics.probe_pdf_count}",
            "snapshot_date": snap,
            "scope_note": "Lot préalable avant sélection finale des 250 APMD retenus",
        },
        {
            "metric_code": "PROBE_PDF_MEAN_PAGES",
            "label_fr": "Nombre moyen de pages sur le sondage volumétrique préalable",
            "value": metrics.pdf_mean_pages,
            "unit": "pages",
            "denominator_label": f"sondage_pdf_{metrics.probe_pdf_count}",
            "snapshot_date": snap,
            "scope_note": "Médiane 4,0 pages sur le lot préalable de 262 PDF",
        },
        {
            "metric_code": "PROBE_PDF_MEAN_MB",
            "label_fr": "Poids moyen des PDF sur le sondage volumétrique préalable",
            "value": metrics.pdf_mean_mb,
            "unit": "megaoctets",
            "denominator_label": f"sondage_pdf_{metrics.probe_pdf_count}",
            "snapshot_date": snap,
            "scope_note": "Médiane 0,87 Mo sur le lot préalable de 262 PDF (plafond 15 Mo)",
        },
        {
            "metric_code": "TIMELINE_EVENTS_TOTAL",
            "label_fr": "Événements documentaires reconstitués sur les 250 établissements",
            "value": metrics.timeline_events_total,
            "unit": "evenements",
            "denominator_label": f"echantillon_{metrics.total_sites}",
            "snapshot_date": snap,
            "scope_note": "Historique public cumulé (inspections DREAL et actes administratifs)",
        },
        {
            "metric_code": "TIMELINE_INSPECTIONS_TOTAL",
            "label_fr": "Rapports d'inspection DREAL recensés dans l'historique",
            "value": metrics.timeline_inspections_total,
            "unit": "inspections",
            "denominator_label": f"echantillon_{metrics.total_sites}",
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
            "denominator_label": f"echantillon_{metrics.total_sites}",
            "snapshot_date": snap,
            "scope_note": "APC, APMD, autorisations, arrêtés de levée et sanctions publiés",
        },
        {
            "metric_code": "COMPLEMENTARY_OCR_DOCS",
            "label_fr": "Documents complémentaires traités par extraction OCR",
            "value": metrics.l2_ocr_documents_extracted,
            "unit": "documents_pdf",
            "denominator_label": f"echantillon_{metrics.total_sites}",
            "snapshot_date": snap,
            "scope_note": "Rapports d'inspection récents, arrêtés de levée et sanction",
        },
        {
            "metric_code": "COMPLEMENTARY_OCR_SITES",
            "label_fr": "Établissements couverts par au moins un document complémentaire OCR",
            "value": metrics.l2_ocr_sites_covered,
            "unit": "etablissements",
            "denominator_label": f"echantillon_{metrics.total_sites}",
            "snapshot_date": snap,
            "scope_note": f"{metrics.l2_ocr_sites_covered} des {metrics.total_sites} sites",
        },
        {
            "metric_code": "NON_CONFORMITIES_TOTAL",
            "label_fr": "Total des non-conformités distinctes extraites",
            "value": metrics.total_non_conformities,
            "unit": "non_conformites",
            "denominator_label": f"echantillon_{metrics.total_sites}",
            "snapshot_date": snap,
            "scope_note": "Extraits structurés issus des 250 APMD principaux",
        },
        {
            "metric_code": "NON_CONFORMITIES_PER_SITE",
            "label_fr": "Nombre moyen de non-conformités par établissement",
            "value": metrics.ncs_per_site,
            "unit": "non_conformites_par_site",
            "denominator_label": f"echantillon_{metrics.total_sites}",
            "snapshot_date": snap,
            "scope_note": "Médiane 2,0 ; étendue 1 à 8 non-conformités par APMD",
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
            "scope_note": "Calculé sur l'ensemble des 544 non-conformités extraites",
        },
        {
            "metric_code": "STATUS_OVERDUE_SITES",
            "label_fr": "Dossiers à échéance dépassée sans arrêté de levée publié",
            "value": metrics.overdue_count,
            "unit": "etablissements",
            "denominator_label": f"echantillon_{metrics.total_sites}",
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
            "denominator_label": f"echantillon_{metrics.total_sites}",
            "snapshot_date": snap,
            "scope_note": "Statut exclusif (OVERDUE + OPEN + LIFTED = 100 %)",
        },
        {
            "metric_code": "STATUS_OPEN_SITES",
            "label_fr": "Dossiers en cours (échéance non échue, sans levée publiée)",
            "value": metrics.open_count,
            "unit": "etablissements",
            "denominator_label": f"echantillon_{metrics.total_sites}",
            "snapshot_date": snap,
            "scope_note": "Statut exclusif observé à la date de l'instantané",
        },
        {
            "metric_code": "STATUS_OPEN_PCT",
            "label_fr": "Part de dossiers en cours (échéance non échue)",
            "value": metrics.open_pct,
            "unit": "pourcent",
            "denominator_label": f"echantillon_{metrics.total_sites}",
            "snapshot_date": snap,
            "scope_note": "Statut exclusif (OVERDUE + OPEN + LIFTED = 100 %)",
        },
        {
            "metric_code": "STATUS_LIFTED_SITES",
            "label_fr": "Dossiers disposant d'un arrêté de levée publié sur Géorisques",
            "value": metrics.lifted_count,
            "unit": "etablissements",
            "denominator_label": f"echantillon_{metrics.total_sites}",
            "snapshot_date": snap,
            "scope_note": "Statut exclusif observé à la date de l'instantané",
        },
        {
            "metric_code": "STATUS_LIFTED_PCT",
            "label_fr": "Part de dossiers disposant d'un arrêté de levée publié",
            "value": metrics.lifted_pct,
            "unit": "pourcent",
            "denominator_label": f"echantillon_{metrics.total_sites}",
            "snapshot_date": snap,
            "scope_note": "Statut exclusif (OVERDUE + OPEN + LIFTED = 100 %)",
        },
        {
            "metric_code": "STATUS_POST_APMD_SANCTIONED_SITES",
            "label_fr": "Arrêtés de sanction distincts publiés postérieurement à l'APMD suivi",
            "value": metrics.sanctioned_count,
            "unit": "etablissements",
            "denominator_label": f"echantillon_{metrics.total_sites}",
            "snapshot_date": snap,
            "scope_note": (
                "0 arrêté de sanction distinct postérieur à l'APMD suivi (1 arrêté de mesures "
                "d'urgence antérieur à l'APMD figure dans l'historique d'un site)"
            ),
        },
        {
            "metric_code": "APMD_TEXT_FINE_OR_ASTREINTE_SITES",
            "label_fr": "APMD prononçant directement une amende administrative dans leur texte",
            "value": metrics.fine_or_astreinte_count,
            "unit": "etablissements",
            "denominator_label": f"echantillon_{metrics.total_sites}",
            "snapshot_date": snap,
            "scope_note": (
                "Amendes prononcées dans le texte même de l'APMD (15 000 EUR, 10 000 EUR et "
                "6 000 EUR), distinctes des arrêtés de sanction postérieurs"
            ),
        },
        {
            "metric_code": "SUSPENSION_RISK_L171_8_SITES",
            "label_fr": "Arrêtés mentionnant un risque de suspension au titre de L. 171-8",
            "value": metrics.suspension_risk_count,
            "unit": "etablissements",
            "denominator_label": f"echantillon_{metrics.total_sites}",
            "snapshot_date": snap,
            "scope_note": "Attribut transversal non exclusif des statuts d'échéance",
        },
        {
            "metric_code": "SUSPENSION_RISK_L171_8_PCT",
            "label_fr": "Part d'arrêtés mentionnant un risque de suspension L. 171-8",
            "value": metrics.suspension_risk_pct,
            "unit": "pourcent",
            "denominator_label": f"echantillon_{metrics.total_sites}",
            "snapshot_date": snap,
            "scope_note": "Attribut transversal calculé sur 250 établissements",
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
        "Effectifs non additifs (multi-rubriques) sur échantillon stratifié non probabiliste "
        "(50 sites ciblés 1510/déchets/chimie et 200 quotas régionaux) ; ne constitue pas un "
        "classement national."
    )
    rub_rows: list[dict[str, object]] = []
    for rub in metrics.top_rubriques:
        note = base_rub_note
        if rub.code == "2663":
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
        "Échantillon stratifié non probabiliste (50 sites ciblés et 200 quotas régionaux à arrêt "
        "précoce dans l'ordre de pagination API) ; ne constitue pas un classement national."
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
                "établissements) ; échantillon stratifié non probabiliste, ne constitue pas un "
                "classement national."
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
            "label": "Établissements du lot sondé avec SIRET valide (14 chiffres)",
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
                "Établissements ICPE de l'échantillon exploratoire "
                f"({metrics.unique_sirets} SIRET uniques, "
                f"{metrics.missing_siret_sites} sans SIRET)"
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
            "label": "Arrêtés APMD principaux publiés en PDF scanné (N=250)",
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
                "notes": dept.dreal_authority,
            }
        )

    for bucket in metrics.deadline_buckets:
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
                "notes": (
                    "Part calculée sur les non-conformités extraites (délais exprimés en mois)"
                ),
            }
        )

    _write_tidy_csv(csv_path, fieldnames, csv_rows)

    unspecified_total_ncs = (
        metrics.explicit_calendar_deadline_ncs_count + metrics.truly_unspecified_deadline_ncs_count
    )
    month_expressed_ncs = metrics.total_non_conformities - unspecified_total_ncs
    json_payload: dict[str, Any] = {
        "dataset_title": (
            "Étude exploratoire sur les mises en demeure ICPE (2025-2026) — "
            "Agrégats anonymisés sur 250 établissements"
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
            for fname, desc in DATAGOUV_TIDY_CSV_SPECS
        ],
        "sampling_design": {
            "is_probabilistic_national_sample": False,
            "total_establishments": metrics.total_sites,
            "establishments_with_valid_siret": metrics.valid_siret_sites,
            "unique_valid_sirets": metrics.unique_sirets,
            "establishments_without_siret": metrics.missing_siret_sites,
            "shared_siret_pairs": metrics.shared_siret_pairs,
            "sampling_protocol": (
                "Échantillon stratifié non probabiliste : 50 établissements pré-sélectionnés "
                "par filière (17 logistique rubrique 1510, 17 déchets 2714/2716/2718/2791, "
                "16 chimie et agroalimentaire 3410/3420/3642/2220) complétés par 200 "
                "établissements répartis selon des quotas régionaux égaux (13 régions "
                "métropolitaines, arrêt précoce dans l'ordre de pagination de l'API Géorisques, "
                "PDF limités à 15 Mo). Ne constitue pas un classement national."
            ),
            "geographic_bias_note": (
                "L'arrêt précoce par quota régional concentre certaines régions sur les premiers "
                "départements renvoyés par l'API (15 sur 15 établissements d'Île-de-France en "
                "Seine-et-Marne, 14 en Eure-et-Loir contre 2 dans les Bouches-du-Rhône et 2 dans "
                "le Rhône)."
            ),
        },
        "methodology": {
            "snapshot_nature": (
                "Instantané ponctuel reconstituant l'historique documentaire publié sur "
                f"Géorisques au {metrics.snapshot_date} (non un panel longitudinal)."
            ),
            "overdue_caveat": (
                "Le statut OVERDUE (170 établissements, 68,0 %) constate uniquement une échéance "
                "échue sans arrêté de levée publié sur Géorisques (délai de mise en ligne ou "
                "clôture par simple rapport d'inspection), et non une preuve d'infraction "
                "persistante."
            ),
            "fine_vs_sanction_note": (
                f"{metrics.fine_or_astreinte_count} arrêtés de mise en demeure prononcent "
                "directement une amende administrative dans leur texte (15 000 EUR, 10 000 EUR "
                f"et 6 000 EUR), tandis que {metrics.sanctioned_count} arrêté de sanction "
                "distinct publié postérieurement à l'APMD suivi ne figure dans l'instantané "
                "(un arrêté de mesures d'urgence antérieur à l'APMD principal figure dans "
                "l'historique d'un site)."
            ),
            "deadline_buckets_note": (
                f"Les tranches mensuelles (LE_1M à GT_12M) couvrent les {month_expressed_ncs} "
                "prescriptions assorties d'un délai exprimé en mois. La tranche UNSPECIFIED "
                f"({unspecified_total_ncs} constats) regroupe "
                f"{metrics.explicit_calendar_deadline_ncs_count} dates calendaires fixes et "
                f"{metrics.truly_unspecified_deadline_ncs_count} prescriptions sans délai chiffré."
            ),
            "c_map_provenance_note": (
                "En complément des 250 APMD principaux, 21 sur 308 rapports d'inspection DREAL "
                "natifs (6,8 % ; 21 sur 311 documents PDF natifs incluant 3 arrêtés de levée) "
                "comportaient une table de polices ToUnicode corrompue, mesurée directement sur "
                "les PDF téléchargés depuis Géorisques."
            ),
            "admin_hub_composition_note": (
                "La catégorie OTHER (96 non-conformités sur 62 établissements : POI, ESP, "
                "électricité/foudre, carrières, ATEX) porte motif_group = AUTRES_TECHNIQUES dans "
                "les exports ouverts ; le hub web /fr/icpe/motif/regularisation-suspension/ "
                "(122 établissements, 180 non-conformités) associe les motifs administratifs et "
                "bruit (76 établissements, 84 non-conformités) à ces 96 prescriptions techniques "
                "(16 établissements en commun)."
            ),
            "multi_label_and_tie_note": (
                "Un même établissement relevant souvent de plusieurs motifs ou rubriques, les "
                "effectifs par motif (somme 377) et par rubrique (somme 350 sur les 10 "
                "principales) dépassent 250. Au 10e rang, les rubriques 2662 et 2663 sont ex "
                "aequo (24 établissements et 48 non-conformités chacune) ; la rubrique 2663 est "
                "affichée."
            ),
            "privacy_threshold_note": (
                f"Seuls les {len(metrics.top_departments)} départements comptant au moins "
                f"{MIN_DEPARTMENT_SITES} établissements sont détaillés individuellement "
                f"({other_depts.departments_count} départements regroupés dans AUTRES). Les "
                "croisements rubrique x département dans ce JSON sont filtrés au seuil "
                f">= {MIN_CROSSTAB_SITES} établissements pour prévenir toute ré-identification."
            ),
        },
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
            "Rubrique 1510 : entrepôts couverts et sécurité incendie",
            f"{SITE_BASE_URL}/fr/guides/rubrique-1510-entrepot-incendie/",
        ),
        (
            "API Géorisques, PDF scannés et pipeline OCR",
            f"{SITE_BASE_URL}/fr/guides/api-georisques-pdf-scannes-ocr/",
        ),
        (
            "Audit passif ICPE en due diligence SSP et cession",
            f"{SITE_BASE_URL}/fr/guides/audit-icpe-due-diligence-ssp-ma/",
        ),
    ]

    lines: list[str] = [
        "# VIGILSITE",
        "",
        (
            '> French ICPE regulatory intelligence platform (`"Veille réglementaire ICPE"`): '
            "continuous monitoring and longitudinal regulatory dossiers (DREAL inspection reports, "
            "formal notices / APMD, lifting orders, sanctions, and authorized ICPE rubriques) "
            "indexed by SIRET across France."
        ),
        "",
        (
            "VigilSite transforms unstructured or scanned ICPE regulatory PDFs published on "
            "Géorisques into verifiable, geolocated per-SIRET longitudinal dossiers. Every SIRET "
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
            "3. **Reverse-chronological timeline and Level 2 OCR summaries** "
            '(`"Historique des contrôles et arrêtés"`): DREAL inspections, formal notices, '
            "lifting orders, and sanctions linked directly to official Géorisques HTTPS PDFs."
        ),
        (
            "4. **Authorized ICPE rubriques and quantified capacities** "
            '(`"Rubriques et capacités autorisées"`): regime, Seveso tier, national priority '
            "flag, and authorized capacities."
        ),
        "",
        "## Empirical Snapshot Metrics (Verified from sample_250.json)",
        "",
        (
            f"- **Upstream pool scanned:** {_fmt_int(metrics.pool_sites_scanned)} ICPE sites "
            f"({_fmt_int(metrics.pool_sites_with_valid_siret)} valid 14-digit SIRETs = "
            f"{metrics.pool_siret_fill_rate_pct:.2f}%, {_fmt_int(metrics.pool_acts_total)} acts)."
        ),
        (
            f"- **Enriched sample (non-probabilistic stratified):** "
            f"{_fmt_int(metrics.total_sites)} ICPE establishments "
            f"({_fmt_int(metrics.unique_sirets)} unique valid SIRETs, "
            f"{_fmt_int(metrics.missing_siret_sites)} without SIRET) across "
            f"{_fmt_int(metrics.departments_covered)} departments "
            f"({_fmt_int(metrics.autorisation_count)} Autorisation, "
            f"{_fmt_int(metrics.enregistrement_count)} Enregistrement, "
            f"{_fmt_int(metrics.seveso_total_count)} Seveso, "
            f"{_fmt_int(metrics.ied_count)} IED, "
            f"{_fmt_int(metrics.national_priority_count)} Priorité nationale; "
            "50 sector-seeded + 200 equal regional quotas)."
        ),
        (
            f"- **Scanned PDF barrier:** {_fmt_int(metrics.primary_pdf_scanned_count)}/"
            f"{_fmt_int(metrics.total_sites)} ({metrics.primary_pdf_scanned_pct:.1f}%) primary "
            f"APMD PDFs are scanned images ({metrics.primary_pdf_mean_pages:.2f} mean pages on "
            f"N={metrics.total_sites}; {metrics.pdf_mean_pages:.2f} mean pages and "
            f"{metrics.pdf_mean_mb:.3f} MB on the N={metrics.probe_pdf_count} upstream probe)."
        ),
        (
            f"- **Structured findings:** {_fmt_int(metrics.total_non_conformities)} extracted "
            f"non-conformities ({metrics.ncs_per_site:.2f}/site), "
            f"{_fmt_int(metrics.suspension_risk_count)}/{_fmt_int(metrics.total_sites)} "
            f"({metrics.suspension_risk_pct:.1f}%) citing L.171-8 suspension risk, "
            f"{_fmt_int(metrics.overdue_count)} OVERDUE ({metrics.overdue_pct:.1f}%), "
            f"{_fmt_int(metrics.open_count)} OPEN ({metrics.open_pct:.1f}%), "
            f"{_fmt_int(metrics.lifted_count)} LIFTED ({metrics.lifted_pct:.1f}%)."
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
            "- **Privacy (GDPR):** Strictly legal entities (SIRET / SIREN / AIOT) and physical "
            "ICPE sites; zero personal data (0 PII). Only the official Géorisques PDF order has "
            "legal force."
        ),
        "",
        "## Interactive Portal and Open Data",
        "",
        (
            f"- [Interactive Portal and Per-SIRET Showcase (250 établissements ICPE)]"
            f'({SITE_BASE_URL}/): Interactive France map (`"Carte"` with `"Fiche complète"` '
            'and `"PDF officiel"` actions), per-SIRET search, multi-SIRET CSV export, and '
            "developer previews."
        ),
        (
            f"- [Structured Sample Dataset (250 établissements ICPE, 246 SIRET uniques)]"
            f"({SITE_BASE_URL}/data/sample_250.json): Full enriched sample JSON."
        ),
        (
            f"- [Étude exploratoire APMD ICPE 2025-2026 (250 établissements)]"
            f"({SITE_BASE_URL}/fr/etudes/barometre-apmd-icpe-2026/): Empirical study with inline "
            "SVG charts, non-probabilistic sampling methodology, and open-data exports."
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
            f"- [Observatoire ICPE France (32 aggregated hubs: 4 motifs, 10 rubriques, "
            f"{len(metrics.top_departments)} departments)]({SITE_BASE_URL}/fr/icpe/)"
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
                f"- [API REST JSON et Webhooks v1 (Pilot Preview)]({SITE_BASE_URL}/fr/api/): "
                "Contract overview for per-SIRET lookup, portfolio batching, and "
                "`icpe.apmd.detected` webhooks."
            ),
            (
                f"- [Serveur MCP Conformité ICPE (Pilot Preview)]({SITE_BASE_URL}/fr/mcp/): "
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
            f"- [Sources et licence Etalab v2.0]({SITE_BASE_URL}/sources.html)",
            f"- [Confidentialité RGPD]({SITE_BASE_URL}/confidentialite.html)",
            f"- Pilot contact form: {SITE_BASE_URL}/#audit-request-box",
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
        SitemapEntry(f"{SITE_BASE_URL}/sources.html", published_date, "monthly", "0.5"),
        SitemapEntry(f"{SITE_BASE_URL}/confidentialite.html", published_date, "monthly", "0.4"),
    ]

    for meta, html_doc in rendered_pages:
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

        priority, changefreq = _sitemap_priority_and_freq(meta.slug)
        sitemap_entries.append(
            SitemapEntry(
                loc=meta.canonical_url,
                lastmod=meta.published_date,
                changefreq=changefreq,
                priority=priority,
            )
        )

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
