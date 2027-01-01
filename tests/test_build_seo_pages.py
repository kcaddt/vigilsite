"""Unit and integration tests for the VigilSite static SEO page generator."""

from __future__ import annotations

import csv
import io
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import build_seo_pages as bsp
import pytest

REPO_SAMPLE_DIR = Path("sample")
REAL_SANDBOX_DIR = REPO_SAMPLE_DIR / "sandbox"
REAL_DATASET_PATH = REAL_SANDBOX_DIR / "data" / "sample_250.json"
REAL_SCHEMA_PATH = REPO_SAMPLE_DIR / "schema.json"

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SOURCE_PARAM_RE = re.compile(r"^[a-z0-9_-]{1,48}$")
_TRACK1_SOLUTION_SLUGS = frozenset(
    {
        "fr/solutions/bureaux-etudes-ssp",
        "fr/solutions/assureurs-courtiers",
        "fr/solutions/foncieres-logistique",
        "fr/solutions/avocats-environnement",
    }
)
_TRACK2_OEM_SLUGS = frozenset(
    {
        "fr/solutions/saas-ehs-esg",
        "fr/api",
        "fr/mcp",
    }
)

_EXPECTED_VERTICAL_SLUGS = (
    "fr/solutions/bureaux-etudes-ssp",
    "fr/solutions/assureurs-courtiers",
    "fr/solutions/foncieres-logistique",
    "fr/solutions/avocats-environnement",
    "fr/solutions/saas-ehs-esg",
    "fr/api",
    "fr/mcp",
)
_EXPECTED_GUIDE_SLUGS = (
    "fr/guides/mise-en-demeure-icpe-l171-8",
    "fr/guides/rubrique-1510-entrepot-incendie",
    "fr/guides/audit-icpe-due-diligence-ssp-ma",
    "fr/guides/basias-basol-casias-icpe",
    "fr/guides/porter-a-connaissance-icpe",
    "fr/guides/inspection-icpe-dreal",
    "fr/guides/garanties-financieres-icpe",
)
_EXPECTED_MOTIF_SLUGS = (
    "fr/icpe/motif/incendie-apsad-retention",
    "fr/icpe/motif/eau-air-pfas",
    "fr/icpe/motif/dechets-stockage",
    "fr/icpe/motif/regularisation-suspension",
)
_EXPECTED_INDEXED_MOTIF_SLUGS = frozenset(
    {
        "fr/icpe/motif/incendie-apsad-retention",
        "fr/icpe/motif/eau-air-pfas",
        "fr/icpe/motif/dechets-stockage",
    }
)
_EXPECTED_NOINDEX_SLUGS = frozenset(
    {
        "fr/icpe/motif/regularisation-suspension",
        "fr/icpe/departement/18-cher",
        "fr/icpe/departement/21-cote-d-or",
        "fr/icpe/departement/31-haute-garonne",
        "fr/icpe/departement/33-gironde",
        "fr/icpe/departement/38-isere",
        "fr/icpe/departement/56-morbihan",
        "fr/icpe/departement/59-nord",
        "fr/icpe/departement/60-oise",
        "fr/icpe/departement/83-var",
    }
)
_EXPECTED_RUBRIQUE_CODES = (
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
_EXPECTED_OBSERVATORY_RUBRIQUE_CODES = (
    *_EXPECTED_RUBRIQUE_CODES,
    "2910",
    "1185",
    "4734",
    "2710",
    "1530",
    "2781",
)
_EXPECTED_DEPT_SLUGS = (
    "77-seine-et-marne",
    "28-eure-et-loir",
    "76-seine-maritime",
    "62-pas-de-calais",
    "80-somme",
    "29-finistere",
    "11-aude",
    "06-alpes-maritimes",
    "31-haute-garonne",
    "59-nord",
    "60-oise",
    "38-isere",
    "18-cher",
    "21-cote-d-or",
    "56-morbihan",
    "33-gironde",
    "83-var",
)


def _make_mock_page(
    slug: str,
    schema_type: str,
    title: str,
    breadcrumb_label: str,
    parent_label: str,
    parent_href: str,
    from_slug: str,
    *,
    include_code: bool = False,
    include_links: bool = False,
    include_optional_nulls: bool = False,
) -> dict[str, Any]:
    """Build a schema-valid mock page payload for verticals.json or guides.json."""
    section_one: dict[str, Any] = {
        "heading": f"Enjeux opérationnels pour {breadcrumb_label}",
        "paragraphs": [
            (
                "Les arrêtés préfectoraux publiés sur Géorisques sont majoritairement scannés "
                "(90,4 % sur l'échantillon de 250 établissements). Seul l'arrêté PDF officiel "
                "fait foi."
            ),
        ],
        "bullets": [
            "Extraction structurée par SIRET des motifs, délais et articles cités.",
            "Réutilisation encadrée sous Licence Ouverte Etalab v2.0.",
        ],
        "callout": "Synthèse automatisée à titre indicatif : seul l'arrêté PDF officiel fait foi.",
        "table": {
            "headers": ["Indicateur", "Valeur observée"],
            "rows": [
                ["SIRET suivis", "250"],
                ["PDF APMD scannés", "90,4 %"],
            ],
        },
    }
    if include_code:
        section_one["code_block"] = {
            "label": "Python",
            "code": (
                "def is_scanned(chars_per_page: int) -> bool:\n    return chars_per_page < 100\n"
            ),
        }
    if include_links:
        section_one["links"] = [
            {"label": "Contrat OpenAPI v1", "href": "/schemas/openapi.json"},
            {
                "label": "Schéma JSON Industrial Regulatory Act",
                "href": "/schemas/v1/industrial-regulatory-act.schema.json",
            },
        ]

    section_two: dict[str, Any] = {
        "heading": f"Intégration dans vos flux {breadcrumb_label}",
        "paragraphs": [
            "Chaque dossier consolide l'historique des inspections DREAL et les arrêtés publiés."
        ],
    }
    if include_optional_nulls:
        section_two["bullets"] = None
        section_two["callout"] = None
        section_two["table"] = None
        section_two["code_block"] = None
        section_two["links"] = None

    return {
        "slug": slug,
        "schema_type": schema_type,
        "eyebrow": f"DOSSIER · {breadcrumb_label.upper()}",
        "title": title,
        "meta_description": (
            f"Veille ICPE et arrêtés de mise en demeure par SIRET : {breadcrumb_label.lower()} "
            "sur données publiques Géorisques Etalab v2.0."
        ),
        "h1": f"Veille ICPE structurée : {breadcrumb_label}",
        "lead": (
            f"Analyse et suivi des arrêtés préfectoraux ICPE par SIRET dédiés à : "
            f"{breadcrumb_label}."
        ),
        "breadcrumb_parent": {"label": parent_label, "href": parent_href},
        "breadcrumb_label": breadcrumb_label,
        "published_date": "2026-12-15",
        "kpis": [
            {"value": "250", "label": "SIRET ICPE suivis"},
            {"value": "90,4 %", "label": "PDF APMD scannés"},
            {"value": "544", "label": "Non-conformités extraites"},
        ],
        "sections": [section_one, section_two],
        "faqs": [
            {
                "question": f"Quelles sources alimentent le dossier {breadcrumb_label} ?",
                "answer": (
                    "Les données proviennent de l'API Géorisques (MTE / DREAL) et de l'API "
                    "Recherche d'entreprises (DINUM) sous Licence Ouverte Etalab v2.0."
                ),
            },
            {
                "question": f"L'extraction {breadcrumb_label} a-t-elle valeur juridique ?",
                "answer": (
                    "Non. Les fiches structurées accélèrent la veille, mais seul l'arrêté PDF "
                    "officiel publié sur Géorisques fait foi."
                ),
            },
        ],
        "related_links": [
            {
                "label": "Observatoire ICPE France",
                "href": "/fr/icpe/",
                "description": "Vue agrégée par motif, rubrique et département.",
            },
            {
                "label": "Étude APMD ICPE 2025-2026",
                "href": "/fr/etudes/barometre-apmd-icpe-2026/",
                "description": "Étude exploratoire sur 250 établissements et 544 non-conformités.",
            },
        ],
        "cta": {
            "eyebrow": "ACCÈS PILOTE",
            "heading": f"Tester VigilSite pour {breadcrumb_label}",
            "copy": "Évaluez le suivi automatisé sur un lot représentatif de SIRET industriels.",
            "primary_label": "Demander un test pilote",
            "primary_href": f"/?from={from_slug}#audit-request-box",
            "secondary_label": "Explorer les 250 établissements",
            "secondary_href": "/#sandbox",
        },
    }


@pytest.fixture()
def real_bundle() -> dict[str, Any]:
    """Load the real committed sample_250.json dataset."""
    loaded: dict[str, Any] = json.loads(REAL_DATASET_PATH.read_text(encoding="utf-8"))
    return loaded


@pytest.fixture()
def mock_workspace(tmp_path: Path) -> dict[str, Path]:
    """Create an isolated sandbox + mock seo_content workspace in tmp_path."""
    sandbox_dir = tmp_path / "sandbox"
    content_dir = tmp_path / "seo_content"
    (sandbox_dir / "data").mkdir(parents=True)
    (sandbox_dir / "schemas").mkdir(parents=True)
    content_dir.mkdir(parents=True)

    # Seed minimal existing root assets so internal-link validation checks real targets.
    (sandbox_dir / "index.html").write_text("<!DOCTYPE html><html></html>", encoding="utf-8")
    (sandbox_dir / "mentions-legales.html").write_text(
        "<!DOCTYPE html><html></html>", encoding="utf-8"
    )
    (sandbox_dir / "conditions.html").write_text("<!DOCTYPE html><html></html>", encoding="utf-8")
    (sandbox_dir / "confidentialite.html").write_text(
        "<!DOCTYPE html><html></html>", encoding="utf-8"
    )
    (sandbox_dir / "sources.html").write_text("<!DOCTYPE html><html></html>", encoding="utf-8")
    (sandbox_dir / "fr" / "tarifs").mkdir(parents=True, exist_ok=True)
    (sandbox_dir / "fr" / "tarifs" / "index.html").write_text(
        "<!DOCTYPE html><html><head><title>Tarifs</title></head>"
        "<body><h1>Tarifs</h1></body></html>",
        encoding="utf-8",
    )
    (sandbox_dir / "fr" / "diagnostic-icpe").mkdir(parents=True, exist_ok=True)
    (sandbox_dir / "fr" / "diagnostic-icpe" / "index.html").write_text(
        "<!DOCTYPE html><html><head><title>Diagnostic ICPE</title></head>"
        "<body><h1>Diagnostic ICPE</h1></body></html>",
        encoding="utf-8",
    )
    (sandbox_dir / "styles.css").write_text("body {}", encoding="utf-8")
    (sandbox_dir / "favicon.svg").write_text("<svg></svg>", encoding="utf-8")
    (sandbox_dir / "schemas" / "openapi.json").write_text('{"openapi":"3.1.0"}', encoding="utf-8")
    (sandbox_dir / "schemas" / "mcp-tools.json").write_text('{"tools":[]}', encoding="utf-8")
    dataset_copy = sandbox_dir / "data" / "sample_250.json"
    dataset_copy.write_bytes(REAL_DATASET_PATH.read_bytes())

    verticals_pages = [
        _make_mock_page(
            "fr/solutions/bureaux-etudes-ssp",
            "WebPage",
            "Audit passif ICPE par SIRET bureaux SSP · VIGILSITE",
            "Bureaux d'études SSP",
            "Solutions",
            "/#use-cases",
            "solutions-ssp",
            include_optional_nulls=True,
        ),
        _make_mock_page(
            "fr/solutions/assureurs-courtiers",
            "WebPage",
            "Veille mise en demeure incendie ICPE · VIGILSITE",
            "Assureurs et courtiers",
            "Solutions",
            "/#use-cases",
            "solutions-assureurs",
        ),
        _make_mock_page(
            "fr/solutions/foncieres-logistique",
            "WebPage",
            "Veille ICPE entrepôts 1510 foncières · VIGILSITE",
            "Foncières et logistique",
            "Solutions",
            "/#use-cases",
            "solutions-foncieres",
        ),
        _make_mock_page(
            "fr/solutions/avocats-environnement",
            "WebPage",
            "Veille arrêtés ICPE avocats environnement · VIGILSITE",
            "Avocats en droit de l'environnement",
            "Solutions",
            "/#use-cases",
            "solutions-avocats",
        ),
        _make_mock_page(
            "fr/solutions/saas-ehs-esg",
            "WebPage",
            "Flux données ICPE pour SaaS EHS et ESG · VIGILSITE",
            "Éditeurs SaaS EHS et ESG",
            "Solutions",
            "/#use-cases",
            "solutions-saas",
        ),
        _make_mock_page(
            "fr/api",
            "TechArticle",
            "API Géorisques ICPE structurée v1 · VIGILSITE",
            "API REST et Webhooks",
            "Développeurs",
            "/fr/api/",
            "api",
            include_code=True,
            include_links=True,
        ),
        _make_mock_page(
            "fr/mcp",
            "TechArticle",
            "Serveur MCP conformité ICPE France · VIGILSITE",
            "Serveur MCP ICPE",
            "Développeurs",
            "/fr/api/",
            "mcp",
            include_code=True,
        ),
    ]
    guides_pages = [
        _make_mock_page(
            "fr/guides/mise-en-demeure-icpe-l171-8",
            "Article",
            "Mise en demeure ICPE L.171-8 : guide complet · VIGILSITE",
            "Mise en demeure ICPE L.171-8",
            "Observatoire ICPE",
            "/fr/icpe/",
            "guide-l171-8",
        ),
        _make_mock_page(
            "fr/guides/rubrique-1510-entrepot-incendie",
            "Article",
            "Rubrique 1510 entrepôt et incendie · VIGILSITE",
            "Rubrique 1510 et incendie",
            "Observatoire ICPE",
            "/fr/icpe/",
            "guide-1510",
        ),
        _make_mock_page(
            "fr/guides/audit-icpe-due-diligence-ssp-ma",
            "Article",
            "Audit ICPE : due diligence, BASIAS, BASOL · VIGILSITE",
            "Audit ICPE due diligence SSP",
            "Observatoire ICPE",
            "/fr/icpe/",
            "guide-due-diligence",
        ),
        _make_mock_page(
            "fr/guides/basias-basol-casias-icpe",
            "Article",
            "BASIAS, BASOL, CASIAS et ICPE : due diligence · VIGILSITE",
            "BASIAS, BASOL, CASIAS et ICPE",
            "Observatoire ICPE",
            "/fr/icpe/",
            "guide-due-diligence",
        ),
        _make_mock_page(
            "fr/guides/porter-a-connaissance-icpe",
            "Article",
            "Porter à connaissance ICPE : procédure DREAL · VIGILSITE",
            "Porter à connaissance ICPE",
            "Observatoire ICPE",
            "/fr/icpe/",
            "guide-l171-8",
        ),
        _make_mock_page(
            "fr/guides/inspection-icpe-dreal",
            "Article",
            "Inspection ICPE DREAL : déroulement et suites · VIGILSITE",
            "Inspection ICPE DREAL",
            "Observatoire ICPE",
            "/fr/icpe/",
            "guide-l171-8",
        ),
        _make_mock_page(
            "fr/guides/garanties-financieres-icpe",
            "Article",
            "Garanties financières ICPE : Industrie Verte · VIGILSITE",
            "Garanties financières ICPE",
            "Observatoire ICPE",
            "/fr/icpe/",
            "guide-due-diligence",
        ),
    ]

    (content_dir / "verticals.json").write_text(
        json.dumps({"pages": verticals_pages}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    (content_dir / "guides.json").write_text(
        json.dumps({"pages": guides_pages}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    return {
        "sandbox_dir": sandbox_dir,
        "content_dir": content_dir,
        "schema_path": REAL_SCHEMA_PATH,
        "dataset_path": dataset_copy,
    }


def test_compute_observatory_metrics_matches_sample_250_ground_truth(
    real_bundle: dict[str, Any],
) -> None:
    """Computed metrics match every verified empirical figure in sample_250.json with zero leaks."""
    metrics = bsp.compute_observatory_metrics(real_bundle)

    assert metrics.snapshot_date == "2026-12-28"
    assert metrics.pool_sites_scanned == 2700
    assert metrics.pool_sites_with_valid_siret == 2603
    assert metrics.pool_siret_fill_rate_pct == 96.41
    assert metrics.total_sites == 250
    assert metrics.valid_siret_sites == 248
    assert metrics.unique_sirets == 246
    assert metrics.missing_siret_sites == 2
    assert metrics.shared_siret_pairs == 2
    assert metrics.explicit_calendar_deadline_ncs_count == 17
    assert metrics.truly_unspecified_deadline_ncs_count == 15
    assert metrics.departments_covered == 66
    assert metrics.autorisation_count == 149
    assert metrics.enregistrement_count == 101
    assert metrics.seveso_seuil_haut_count == 15
    assert metrics.seveso_seuil_bas_count == 15
    assert metrics.seveso_total_count == 30
    assert metrics.ied_count == 62
    assert metrics.national_priority_count == 94
    assert metrics.primary_pdf_scanned_count == 226
    assert metrics.primary_pdf_scanned_pct == 90.4
    assert metrics.primary_pdf_mean_pages == 4.0
    assert metrics.probe_pdf_count == 262
    assert metrics.pdf_mean_pages == 4.02
    assert metrics.pdf_mean_mb == 0.966
    assert metrics.ncs_per_site == 2.62
    assert metrics.short_deadline_ncs_count == 447
    assert metrics.short_deadline_ncs_pct == 68.1
    assert metrics.timeline_events_total == 3136
    assert metrics.timeline_inspections_total == 1202
    assert metrics.timeline_acts_total == 1934
    assert metrics.l2_ocr_documents_extracted == 426
    assert metrics.l2_ocr_sites_covered == 248
    assert metrics.total_non_conformities == 656
    assert metrics.suspension_risk_count == 13
    assert metrics.suspension_risk_pct == 5.2
    assert metrics.overdue_count == 186
    assert metrics.open_count == 49
    assert metrics.lifted_count == 15
    assert metrics.sanctioned_count == 0

    expected_cat_stats = {
        "FIRE_SAFETY_SPRINKLER": ("FIRE", 189, 28.8, 99, 39.6),
        "OTHER": ("AUTRES_TECHNIQUES", 128, 19.5, 69, 27.6),
        "ADMINISTRATIVE_DECLARATION": ("ADMIN", 76, 11.6, 61, 24.4),
        "RETENTION_CONTAINMENT": ("FIRE", 68, 10.4, 50, 20.0),
        "WASTE_MANAGEMENT": ("WASTE", 66, 10.1, 48, 19.2),
        "WATER_DISCHARGE_VLE": ("WATER_AIR", 54, 8.2, 39, 15.6),
        "AIR_EMISSIONS_VLE": ("WATER_AIR", 37, 5.6, 24, 9.6),
        "UNLABELED_OR_ILLEGAL_STORAGE": ("WASTE", 22, 3.4, 20, 8.0),
        "NOISE_NUISANCE": ("ADMIN", 9, 1.4, 8, 3.2),
        "PFAS_HAZARDOUS_SUBSTANCES": ("WATER_AIR", 7, 1.1, 6, 2.4),
    }
    actual_cat_stats = {
        item.code: (
            item.csv_motif_group,
            item.count,
            item.share_pct,
            item.sites_affected_count,
            item.sites_affected_pct,
        )
        for item in metrics.categories
    }
    assert actual_cat_stats == expected_cat_stats
    other_cat = next(item for item in metrics.categories if item.code == "OTHER")
    assert other_cat.label_fr == (
        "Autres prescriptions techniques (POI, ESP, électricité/foudre, carrières, ATEX)"
    )
    assert other_cat.chart_label_fr == "Autres prescr. techniques"

    motif_by_key = {m.key: m for m in metrics.motifs}
    assert set(motif_by_key) == {"FIRE", "WATER_AIR", "WASTE", "ADMIN"}
    assert (motif_by_key["FIRE"].sites_count, motif_by_key["FIRE"].non_conformities_count) == (
        127,
        257,
    )
    assert (
        motif_by_key["WATER_AIR"].sites_count,
        motif_by_key["WATER_AIR"].non_conformities_count,
    ) == (66, 98)
    assert (motif_by_key["WASTE"].sites_count, motif_by_key["WASTE"].non_conformities_count) == (
        60,
        88,
    )
    assert (motif_by_key["ADMIN"].sites_count, motif_by_key["ADMIN"].non_conformities_count) == (
        124,
        213,
    )

    assert tuple(r.code for r in metrics.top_rubriques) == _EXPECTED_RUBRIQUE_CODES
    assert (
        tuple(r.code for r in metrics.observatory_rubriques) == _EXPECTED_OBSERVATORY_RUBRIQUE_CODES
    )
    assert metrics.top_rubriques[0].sites_count == 47
    assert tuple(d.slug for d in metrics.top_departments) == _EXPECTED_DEPT_SLUGS
    assert len(metrics.top_departments) == 17
    assert metrics.top_departments[0].code == "77"
    assert metrics.top_departments[0].dreal_authority == "DRIEAT Île-de-France"

    other_depts = metrics.other_departments_summary
    assert other_depts.departments_count == 49
    assert other_depts.sites_count == 114
    assert other_depts.sites_share_pct == 45.6
    assert other_depts.non_conformities_count == 303
    assert other_depts.overdue_sites_count == 85
    assert other_depts.open_sites_count == 19
    assert other_depts.lifted_sites_count == 10
    assert other_depts.suspension_risk_sites_count == 6
    assert other_depts.seveso_sites_count == 9
    assert other_depts.ied_sites_count == 24

    # Metrics DTO itself must never hold any establishment_name or SIRET.
    serialized_metrics = repr(metrics).lower()
    for rec in real_bundle["records"]:
        assert str(rec["siret"]) not in serialized_metrics
        assert str(rec["establishment_name"]).lower() not in serialized_metrics


def test_sanitize_csv_cell_neutralizes_formula_prefixes() -> None:
    """CSV formula prefixes are neutralized while plain values pass cleanly."""
    assert bsp.sanitize_csv_cell("=SUM(A1:A2)") == "'=SUM(A1:A2)"
    assert bsp.sanitize_csv_cell("+cmd|' /C calc'!A0") == "'+cmd|' /C calc'!A0"
    assert bsp.sanitize_csv_cell("-2+3") == "'-2+3"
    assert bsp.sanitize_csv_cell("@SUM(1,2)") == "'@SUM(1,2)"
    assert bsp.sanitize_csv_cell("  =HYPERLINK()") == "'  =HYPERLINK()"
    assert bsp.sanitize_csv_cell("\t=1+1") == "'\t=1+1"
    assert bsp.sanitize_csv_cell("Rubrique 1510") == "Rubrique 1510"
    assert bsp.sanitize_csv_cell(250) == "250"
    assert bsp.sanitize_csv_cell(None) == ""


@pytest.mark.parametrize(
    "bad_snippet",
    [
        "<p>Due diligence M&A</p>",
        "<p>Due diligence M&amp;A</p>",
        "<p>Texte&nbsp;insécable</p>",
        "<p>l&#x27;arrêté</p>",
        '<div style="color:red">alerte</div>',
        '<button onclick="alert(1)">ok</button>',
        "<meta content=\"script-src 'unsafe-inline'\">",
        "<meta content=\"script-src 'unsafe-eval'\">",
        "<p>Contact : test@example.com</p>",
        "<p>Auteur : Lucien Varacca</p>",
    ],
)
def test_validate_rendered_html_rejects_security_and_ampersand_violations(
    bad_snippet: str,
) -> None:
    """validate_rendered_html raises ValueError on &, &amp;, style=, on*=, unsafe-*, and PII."""
    with pytest.raises(ValueError):
        bsp.validate_rendered_html(bad_snippet, context="unit-test")


def test_validate_rendered_html_allows_escaped_angle_brackets_in_code() -> None:
    """Escaped angle brackets (&lt; / &gt;) inside code snippets pass while &amp; fails."""
    safe_html = '<pre class="code-block"><code>if count &lt; 100 and x &gt; 0: pass</code></pre>'
    bsp.validate_rendered_html(safe_html, context="safe-code")


def test_render_content_page_rejects_ampersands_and_oversized_meta() -> None:
    """Content renderer raises ValueError on raw &, title > 65 chars, or description > 160 chars."""
    bad_amp = _make_mock_page(
        "fr/solutions/test",
        "WebPage",
        "Solution M&A · VIGILSITE",
        "Test",
        "Solutions",
        "/#use-cases",
        "test",
    )
    with pytest.raises(ValueError):
        bsp.render_content_page(bad_amp)

    bad_title = _make_mock_page(
        "fr/solutions/test",
        "WebPage",
        "Titre beaucoup trop long dépassant largement la limite de soixante-cinq caractères",
        "Test",
        "Solutions",
        "/#use-cases",
        "test",
    )
    with pytest.raises(ValueError):
        bsp.render_content_page(bad_title)

    bad_desc = _make_mock_page(
        "fr/solutions/test",
        "WebPage",
        "Titre court · VIGILSITE",
        "Test",
        "Solutions",
        "/#use-cases",
        "test",
    )
    bad_desc["meta_description"] = "A" * 161
    with pytest.raises(ValueError):
        bsp.render_content_page(bad_desc)


def test_esc_inline_code_escapes_html_before_wrapping_backticks() -> None:
    """Inline backtick helper escapes HTML entities before inserting <code> tags."""
    rendered = bsp._esc_inline_code(
        "Route `GET /v1/sites/{siret}` et `<script>alert(1)</script>` en toute sécurité"
    )
    assert rendered == (
        "Route <code>GET /v1/sites/{siret}</code> et "
        "<code>&lt;script&gt;alert(1)&lt;/script&gt;</code> en toute sécurité"
    )
    assert bsp._esc_inline_code("Un seul `backtick reste littéral") == (
        "Un seul `backtick reste littéral"
    )
    assert bsp._esc_inline_code("Multi\n`ligne`") == "Multi\n<code>ligne</code>"
    assert bsp._esc_inline_code("Pas de `saut\nde ligne`") == "Pas de `saut\nde ligne`"


def test_render_content_page_supports_inline_code_and_multiple_code_blocks() -> None:
    """Content sections render inline <code> spans and multiple code_blocks cards safely."""
    page = _make_mock_page(
        "fr/api",
        "TechArticle",
        "API ICPE REST et Webhooks · VIGILSITE",
        "API REST",
        "Développeurs",
        "/fr/api/",
        "api",
    )
    page["sections"][0]["paragraphs"] = [
        "Appelez `GET /v1/sites/{siret}` avec l'en-tête `Authorization`."
    ]
    page["sections"][0]["bullets"] = ["Signature `X-VigilSite-Signature` au format `sha256=<hex>`."]
    page["sections"][0]["callout"] = "Testez avec `/data/sample_250.json`."
    page["sections"][0]["table"] = {
        "headers": ["Endpoint", "Rôle"],
        "rows": [["`GET /v1/sites/{siret}`", "Retourne `data` et `meta`."]],
    }
    page["sections"][0]["code_blocks"] = [
        {"label": "cURL · Requête", "code": 'curl "https://api.vigilsite.com/v1/sites/123"'},
        {"label": "JSON · Réponse 200 OK", "code": '{"data": {"site_id": "0001"}}'},
    ]

    _, html = bsp.render_content_page(page)
    assert "<code>GET /v1/sites/{siret}</code>" in html
    assert "<code>Authorization</code>" in html
    assert "<code>X-VigilSite-Signature</code>" in html
    assert "<code>sha256=&lt;hex&gt;</code>" in html
    assert "<code>/data/sample_250.json</code>" in html
    assert "<td><code>GET /v1/sites/{siret}</code></td>" in html
    assert html.count('class="code-card"') == 2
    assert "<span>cURL · Requête</span>" in html
    assert "<span>JSON · Réponse 200 OK</span>" in html

    # <title>, <meta>, and JSON-LD must never contain <code> tags or raw backticks.
    head_match = re.search(r"<head>(.*?)</head>", html, flags=re.DOTALL)
    assert head_match is not None
    assert "<code>" not in head_match.group(1)
    assert "`" not in head_match.group(1)


def test_barometre_svg_charts_are_csp_safe_and_accessible(real_bundle: dict[str, Any]) -> None:
    """Baromètre SVG bar charts use CSS classes only (zero style=), valid roles, exact values."""
    metrics = bsp.compute_observatory_metrics(real_bundle)
    cat_svg, status_svg = bsp.render_barometre_svg_charts(metrics)

    for svg_html in (cat_svg, status_svg):
        assert 'class="bar-chart-card"' in svg_html
        assert 'class="bar-chart-svg"' in svg_html
        assert 'role="img"' in svg_html
        assert "aria-label=" in svg_html
        assert "bar-svg-track" in svg_html
        assert "bar-svg-label" in svg_html
        assert "bar-svg-val" in svg_html
        assert "style=" not in svg_html.lower()
        assert "&" not in svg_html

    assert "bar-svg-fill-fire" in cat_svg
    assert "189" in cat_svg
    assert "68" in cat_svg
    assert "bar-svg-fill-ok" in status_svg
    assert "186" in status_svg
    assert "49" in status_svg
    assert "15" in status_svg


_EXPECTED_DATAGOUV_CSVS: tuple[str, ...] = (
    "barometre_icpe_2026_indicateurs_globaux.csv",
    "barometre_icpe_2026_categories_nc.csv",
    "barometre_icpe_2026_delais_nc.csv",
    "barometre_icpe_2026_rubriques_echantillon.csv",
    "barometre_icpe_2026_departements_echantillon.csv",
)
_FORBIDDEN_ENTITY_MISCOUNT_RE = re.compile(
    r"\b(?:250|248)\s+(?:monitored\s+)?sirets?\b", flags=re.IGNORECASE
)
_SNAKE_CASE_ASCII_RE = re.compile(r"^[a-z][a-z0-9_]*$")
_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _assert_valid_datagouv_tidy_csvs(
    datagouv_dir: Path,
    real_bundle: dict[str, Any],
    agg_json: dict[str, Any] | None = None,
) -> None:
    """Validate all 5 normalized single-grain tidy CSVs for data.gouv.fr Tabular Explorer."""
    assert datagouv_dir.is_dir(), f"Missing datagouv CSV directory: {datagouv_dir}"
    actual_files = sorted(p.name for p in datagouv_dir.glob("*.csv"))
    assert tuple(actual_files) == tuple(sorted(_EXPECTED_DATAGOUV_CSVS))
    is_national = bool(
        agg_json and agg_json.get("sampling_design", {}).get("is_exhaustive_national_census")
    )

    forbidden_sirets = [str(r["siret"]) for r in real_bundle["records"] if r.get("siret")]
    forbidden_names = [
        str(r["establishment_name"]).strip().lower()
        for r in real_bundle["records"]
        if r.get("establishment_name")
    ]

    parsed_tables: dict[str, tuple[list[str], list[dict[str, str]]]] = {}
    for filename in _EXPECTED_DATAGOUV_CSVS:
        path = datagouv_dir / filename
        raw = path.read_bytes()
        assert not raw.startswith(b"\xef\xbb\xbf"), f"Forbidden UTF-8 BOM in {filename}"
        assert b"\r" not in raw, f"Forbidden CR/CRLF line ending in {filename}"
        text = raw.decode("utf-8")
        assert _EMAIL_RE.findall(text) == [], f"Email leak in {filename}"
        assert "varacca" not in text.lower(), f"Personal name leak in {filename}"
        assert not _FORBIDDEN_ENTITY_MISCOUNT_RE.search(text), (
            f"250/248 SIRET wording in {filename}"
        )
        assert "probe_summary" not in text and "enrich_history.py" not in text
        text_lower = text.lower()
        for siret in forbidden_sirets:
            assert siret not in text, f"SIRET leak {siret} in {filename}"
        for name in forbidden_names:
            assert name not in text_lower, f"Company name leak {name!r} in {filename}"

        lines = text.splitlines()
        assert all(line.strip() for line in lines), f"Blank line found in {filename}"
        reader = csv.reader(io.StringIO(text), delimiter=",")
        header = next(reader)
        assert len(header) == len(set(header)), f"Duplicate headers in {filename}"
        for col in header:
            assert _SNAKE_CASE_ASCII_RE.match(col), (
                f"Non-snake_case ASCII header {col!r} in {filename}"
            )
            assert len(col.encode("utf-8")) <= 63, f"Header > 63 bytes: {col!r}"
        rows_list = list(reader)
        assert len(rows_list) >= 1, f"Empty table: {filename}"
        for row_idx, raw_row in enumerate(rows_list, start=2):
            assert len(raw_row) == len(header), f"Inconsistent column count at {filename}:{row_idx}"
        dict_rows = [dict(zip(header, raw_row, strict=True)) for raw_row in rows_list]
        parsed_tables[filename] = (header, dict_rows)

    # 1. indicateurs_globaux.csv: strictly numeric 'value' column + ISO snapshot_date.
    ind_headers, ind_rows = parsed_tables["barometre_icpe_2026_indicateurs_globaux.csv"]
    assert ind_headers == [
        "metric_code",
        "label_fr",
        "value",
        "unit",
        "denominator_label",
        "snapshot_date",
        "scope_note",
    ]
    ind_by_code = {row["metric_code"]: row for row in ind_rows}
    for ind_row in ind_rows:
        float(ind_row["value"])  # Must parse cleanly as numeric float/int (zero dates/strings).
        assert _ISO_DATE_RE.match(ind_row["snapshot_date"]), f"Bad snapshot_date: {ind_row}"
    if is_national:
        assert (
            "Moyenne de 4,0 inspections/site"
            in ind_by_code["TIMELINE_INSPECTIONS_TOTAL"]["scope_note"]
        )
        assert int(float(ind_by_code["POOL_SITES_SCANNED"]["value"])) == 56886
        assert int(float(ind_by_code["SAMPLE_ESTABLISHMENTS"]["value"])) == 3544
        assert int(float(ind_by_code["SAMPLE_VALID_SIRET_SITES"]["value"])) == 3460
        assert int(float(ind_by_code["SAMPLE_UNIQUE_SIRETS"]["value"])) == 3370
        assert int(float(ind_by_code["SAMPLE_MISSING_SIRET_SITES"]["value"])) == 84
        assert int(float(ind_by_code["NON_CONFORMITIES_TOTAL"]["value"])) == 9416
        assert int(float(ind_by_code["STATUS_OVERDUE_SITES"]["value"])) == 2438
        assert int(float(ind_by_code["STATUS_OPEN_SITES"]["value"])) == 460
        assert int(float(ind_by_code["STATUS_LIFTED_SITES"]["value"])) == 378
        assert int(float(ind_by_code["STATUS_POST_APMD_SANCTIONED_SITES"]["value"])) == 268
        assert int(float(ind_by_code["APMD_TEXT_FINE_OR_ASTREINTE_SITES"]["value"])) == 59
        assert int(float(ind_by_code["SUSPENSION_RISK_L171_8_SITES"]["value"])) == 187
    else:
        assert (
            "Moyenne de 4,8 inspections/site"
            in ind_by_code["TIMELINE_INSPECTIONS_TOTAL"]["scope_note"]
        )
        assert int(float(ind_by_code["SAMPLE_ESTABLISHMENTS"]["value"])) == 250
        assert int(float(ind_by_code["SAMPLE_VALID_SIRET_SITES"]["value"])) == 248
        assert int(float(ind_by_code["SAMPLE_UNIQUE_SIRETS"]["value"])) == 246
        assert int(float(ind_by_code["SAMPLE_MISSING_SIRET_SITES"]["value"])) == 2
        assert int(float(ind_by_code["NON_CONFORMITIES_TOTAL"]["value"])) == 656
        assert int(float(ind_by_code["STATUS_OVERDUE_SITES"]["value"])) == 186
        assert int(float(ind_by_code["STATUS_OPEN_SITES"]["value"])) == 49
        assert int(float(ind_by_code["STATUS_LIFTED_SITES"]["value"])) == 15
        assert int(float(ind_by_code["STATUS_POST_APMD_SANCTIONED_SITES"]["value"])) == 0
        assert int(float(ind_by_code["APMD_TEXT_FINE_OR_ASTREINTE_SITES"]["value"])) == 3
        assert int(float(ind_by_code["SUSPENSION_RISK_L171_8_SITES"]["value"])) == 13

    # 2. categories_nc.csv: exact 10 rows reconciling to total NCs, OTHER -> AUTRES_TECHNIQUES.
    cat_headers, cat_rows = parsed_tables["barometre_icpe_2026_categories_nc.csv"]
    assert cat_headers == [
        "category_code",
        "label_fr",
        "motif_group",
        "nc_count",
        "nc_share_pct",
        "sites_affected_count",
        "sites_affected_pct",
    ]
    assert len(cat_rows) == 10
    cat_by_code = {r["category_code"]: r for r in cat_rows}
    assert cat_by_code["OTHER"]["motif_group"] == "AUTRES_TECHNIQUES"
    if is_national:
        assert sum(int(r["nc_count"]) for r in cat_rows) == 9416
        assert cat_by_code["FIRE_SAFETY_SPRINKLER"]["nc_count"] == "2442"
        assert cat_by_code["FIRE_SAFETY_SPRINKLER"]["sites_affected_count"] == "1332"
        assert cat_by_code["OTHER"]["nc_count"] == "1429"
    else:
        assert sum(int(r["nc_count"]) for r in cat_rows) == 656
        assert cat_by_code["OTHER"]["nc_count"] == "128"
        assert cat_by_code["OTHER"]["sites_affected_count"] == "69"
        assert float(cat_by_code["OTHER"]["sites_affected_pct"]) == 27.6
        assert cat_by_code["FIRE_SAFETY_SPRINKLER"]["sites_affected_count"] == "99"

    # 3. delais_nc.csv: exact 6 rows reconciling to total NCs.
    del_headers, del_rows = parsed_tables["barometre_icpe_2026_delais_nc.csv"]
    assert del_headers == ["deadline_bucket", "label_fr", "nc_count", "nc_share_pct"]
    assert len(del_rows) == 6
    assert sum(int(r["nc_count"]) for r in del_rows) == (9416 if is_national else 656)

    # 4. rubriques_echantillon.csv: exact 10 rows with multi_label_note.
    rub_headers, rub_rows = parsed_tables["barometre_icpe_2026_rubriques_echantillon.csv"]
    assert rub_headers == [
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
    ]
    assert len(rub_rows) == 10
    if is_national:
        assert rub_rows[0]["rubrique_code"] == "2925"
        assert rub_rows[0]["sites_count"] == "611"
        assert rub_rows[1]["rubrique_code"] == "1510"
        assert rub_rows[1]["sites_count"] == "554"
    else:
        assert rub_rows[0]["rubrique_code"] == "1510"
        assert rub_rows[0]["sites_count"] == "47"

    # 5. departements_echantillon.csv: depts >= 6 + 1 privacy-safe AUTRES residual row.
    dep_headers, dep_rows = parsed_tables["barometre_icpe_2026_departements_echantillon.csv"]
    assert dep_headers == [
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
    ]
    dep_codes = [r["department_code"] for r in dep_rows]
    assert "06" in dep_codes, "Leading zero lost on department_code '06'"
    assert dep_rows[-1]["department_code"] == "AUTRES"
    for dep_row in dep_rows[:-1]:
        assert int(dep_row["sites_count"]) >= 6
    pct_sum = round(sum(float(r["sites_share_pct"]) for r in dep_rows), 1)
    if is_national:
        # 89 independently 1-decimal-rounded percentages naturally carry <= 0.5 pt rounding drift.
        assert abs(pct_sum - 100.0) <= 0.5, f"Unexpected department share sum: {pct_sum}"
        assert len(dep_rows) == 89  # 88 departments >= 6 + 1 AUTRES row
        assert int(dep_rows[-1]["sites_count"]) == 28
        assert sum(int(r["sites_count"]) for r in dep_rows) == 3544
        assert sum(int(r["nc_count"]) for r in dep_rows) == 9416
        assert sum(int(r["overdue_sites_count"]) for r in dep_rows) == 2438
        assert sum(int(r["open_sites_count"]) for r in dep_rows) == 460
        assert sum(int(r["lifted_sites_count"]) for r in dep_rows) == 378
        assert sum(int(r["suspension_risk_sites_count"]) for r in dep_rows) == 187
        assert sum(int(r["seveso_sites_count"]) for r in dep_rows) == 297
        assert sum(int(r["ied_sites_count"]) for r in dep_rows) == 774
    else:
        assert pct_sum == 100.0
        assert len(dep_rows) == 18
        assert int(dep_rows[-1]["sites_count"]) == 114
        assert sum(int(r["sites_count"]) for r in dep_rows) == 250
        assert sum(int(r["nc_count"]) for r in dep_rows) == 656
        assert sum(int(r["overdue_sites_count"]) for r in dep_rows) == 186
        assert sum(int(r["open_sites_count"]) for r in dep_rows) == 49
        assert sum(int(r["lifted_sites_count"]) for r in dep_rows) == 15
        assert sum(int(r["suspension_risk_sites_count"]) for r in dep_rows) == 13
        assert sum(int(r["seveso_sites_count"]) for r in dep_rows) == 30
        assert sum(int(r["ied_sites_count"]) for r in dep_rows) == 62


def _resolve_internal_href(sandbox_dir: Path, href: str) -> Path:
    """Map a root-relative internal href (ignoring query/fragment) to its file under sandbox_dir."""
    clean = href.split("#", 1)[0].split("?", 1)[0]
    assert clean.startswith("/"), f"Expected root-relative link, got {href!r}"
    rel = clean.lstrip("/")
    if not rel:
        return sandbox_dir / "index.html"
    candidate = sandbox_dir / rel
    if clean.endswith("/") or candidate.is_dir():
        return candidate / "index.html"
    if not candidate.is_file() and not candidate.suffix:
        html_fallback = candidate.with_suffix(".html")
        if html_fallback.is_file():
            return html_fallback
    return candidate


def test_build_all_generates_53_pages_and_enforces_all_seo_and_security_invariants(
    mock_workspace: dict[str, Path],
    real_bundle: dict[str, Any],
) -> None:
    """End-to-end build in tmp_path produces 53 valid HTML pages, exports, schema, sitemap, llms."""
    sandbox_dir = mock_workspace["sandbox_dir"]
    tarifs_path = sandbox_dir / "fr" / "tarifs" / "index.html"
    tarifs_before = tarifs_path.read_bytes()
    report = bsp.build_all(
        sandbox_dir=sandbox_dir,
        content_dir=mock_workspace["content_dir"],
        schema_path=mock_workspace["schema_path"],
        dataset_path=mock_workspace["dataset_path"],
        published_date="2026-12-15",
    )

    assert len(report.generated_html_paths) == 53
    # build_all must NEVER delete or overwrite hand-authored /fr/tarifs/index.html.
    assert tarifs_path.is_file()
    assert tarifs_path.read_bytes() == tarifs_before

    # Verify exact URL paths generated.
    expected_slugs: set[str] = set()
    expected_slugs.update(_EXPECTED_VERTICAL_SLUGS)
    expected_slugs.update(_EXPECTED_GUIDE_SLUGS)
    expected_slugs.add("fr/etudes/barometre-apmd-icpe-2026")
    expected_slugs.add("fr/icpe")
    expected_slugs.update(_EXPECTED_MOTIF_SLUGS)
    expected_slugs.update(
        f"fr/icpe/rubrique/{code}" for code in _EXPECTED_OBSERVATORY_RUBRIQUE_CODES
    )
    expected_slugs.update(f"fr/icpe/departement/{slug}" for slug in _EXPECTED_DEPT_SLUGS)
    assert len(expected_slugs) == 53

    actual_slugs = {
        path.parent.relative_to(sandbox_dir).as_posix() for path in report.generated_html_paths
    }
    assert actual_slugs == expected_slugs

    seen_titles: set[str] = set()
    seen_descriptions: set[str] = set()

    for html_path in report.generated_html_paths:
        assert html_path.is_file()
        html = html_path.read_text(encoding="utf-8")
        rel_slug = html_path.parent.relative_to(sandbox_dir).as_posix()
        expected_canonical = f"https://vigilsite.com/{rel_slug}/"

        # Security & CSP invariants (frame-ancestors enforced via HTTP _headers, not <meta>).
        assert bsp.SUBPAGE_CSP in html
        assert "frame-ancestors" not in html
        assert "unsafe-inline" not in html
        assert "unsafe-eval" not in html
        assert not re.search(r"\sstyle\s*=", html, flags=re.IGNORECASE)
        assert not re.search(r"\son[a-z]+\s*=", html, flags=re.IGNORECASE)
        remote_scripts = re.findall(
            r'<script[^>]+src="(https?://[^"]+)"', html, flags=re.IGNORECASE
        )
        assert remote_scripts == ["https://cloud.umami.is/script.js"]
        assert 'data-website-id="04e5e74c-c86b-47b5-b70d-4ce83862ff82"' in html
        assert 'data-domains="vigilsite.com"' in html
        assert 'data-do-not-track="true"' in html
        assert 'data-umami-event="cta_platform_seo"' in html
        assert not re.search(
            r'<link[^>]+rel="stylesheet"[^>]+href="https?://', html, flags=re.IGNORECASE
        )
        assert "&amp;" not in html.lower()
        assert not re.search(r"&(?!(?:lt|gt|quot);)", html)
        assert _EMAIL_RE.findall(html) == []
        assert "varacca" not in html.lower()

        # Root-relative assets and chrome aligned with styles.css.
        assert 'href="/styles.css"' in html
        assert 'href="/favicon.svg"' in html
        assert 'href="/fr/tarifs/"' in html
        assert 'href="/fr/icpe/"' in html
        assert ">Intégration<" in html
        assert 'href="https://app.vigilsite.com/connexion?source=seo_nav"' not in html
        assert 'href="https://app.vigilsite.com/connexion?source=seo_nav_cta"' in html
        assert ">Accéder à la plateforme<" in html
        assert ">Connexion<" not in html
        assert 'href="/mentions-legales"' in html
        assert 'href="/conditions"' in html
        assert 'href="/confidentialite"' in html
        assert 'href="/sources"' in html
        assert 'class="footer-directory"' in html
        assert '<span aria-current="page">' in html
        assert 'class="seo-cta-band"' in html

        # Technical SEO metadata.
        assert html.count("<h1") == 1
        assert f'<link rel="canonical" href="{expected_canonical}" />' in html
        assert f'<link rel="alternate" hreflang="fr" href="{expected_canonical}" />' in html
        assert f'<link rel="alternate" hreflang="x-default" href="{expected_canonical}" />' in html

        title_match = re.search(r"<title>([^<]+)</title>", html)
        assert title_match is not None
        title_text = title_match.group(1)
        assert len(title_text) <= 65, (
            f"Title too long ({len(title_text)}) on {rel_slug}: {title_text}"
        )
        assert title_text not in seen_titles, f"Duplicate title: {title_text}"
        seen_titles.add(title_text)

        desc_match = re.search(r'<meta\s+name="description"\s+content="([^"]+)"\s*/?>', html)
        assert desc_match is not None
        desc_text = desc_match.group(1)
        assert len(desc_text) <= 160, f"Meta description too long ({len(desc_text)}) on {rel_slug}"
        assert desc_text not in seen_descriptions, f"Duplicate description on {rel_slug}"
        seen_descriptions.add(desc_text)

        # Valid JSON-LD structured data + visible FAQPage parity.
        ld_match = re.search(
            r'<script type="application/ld\+json">(.*?)</script>', html, flags=re.DOTALL
        )
        assert ld_match is not None, f"Missing JSON-LD on {rel_slug}"
        ld_obj = json.loads(ld_match.group(1))
        graph = ld_obj["@graph"]
        types = {node.get("@type") for node in graph}
        assert "BreadcrumbList" in types

        faq_nodes = [node for node in graph if node.get("@type") == "FAQPage"]
        if faq_nodes:
            visible_summaries = re.findall(
                r'<details class="faq-item">\s*<summary class="faq-summary">(.*?)</summary>',
                html,
                flags=re.DOTALL,
            )
            ld_questions = [item["name"] for item in faq_nodes[0]["mainEntity"]]
            assert len(ld_questions) >= 2
            assert visible_summaries == ld_questions, f"FAQPage mismatch on {rel_slug}"

        # Every internal link must resolve to an existing file in sandbox_dir.
        for href in re.findall(r'href="(/[^"]*)"', html):
            target = _resolve_internal_href(sandbox_dir, href)
            assert target.is_file(), f"Broken internal link {href!r} on {rel_slug} -> {target}"

    # Generator-authored data pages (Baromètre + 32 Observatory hubs) have literally ZERO '&'.
    barometre_path = sandbox_dir / "fr" / "etudes" / "barometre-apmd-icpe-2026" / "index.html"
    barometre_html = barometre_path.read_text(encoding="utf-8")
    assert "&" not in barometre_html
    assert barometre_html.count('class="bar-chart-svg"') == 2
    assert (
        '<meta property="og:image" '
        'content="https://vigilsite.com/assets/barometre-apmd-2026-cover.png" />' in barometre_html
    )
    assert (
        '<meta name="twitter:image" '
        'content="https://vigilsite.com/assets/barometre-apmd-2026-cover.png" />' in barometre_html
    )
    assert not _FORBIDDEN_ENTITY_MISCOUNT_RE.search(barometre_html)
    for leaked in (
        "probe_summary",
        "enrich_history.py",
        "OCR Niveau 2",
        "Niveau 2",
        "pool amont",
        "Trois arrêtés de mise en demeure (3)",
        "ToUnicode",
        "21 sur 308",
        "6,8 %",
    ):
        assert leaked not in barometre_html, f"Leaked internal identifier {leaked!r} in Baromètre"
    for expected_disclosure in (
        "246 SIRET uniques",
        "non probabiliste",
        "50",
        "200",
        "Seine-et-Marne",
        "Eure-et-Loir",
        "ne constituent pas un classement national",
        "Autres prescriptions techniques",
        "0 arrêté de sanction distinct",
        "indexés par date avec lien vers le PDF officiel Géorisques",
        "L.171-8",
        "R.171-1",
        "https://app.vigilsite.com/connexion?source=barometre",
    ):
        assert expected_disclosure in barometre_html, (
            f"Missing Baromètre disclosure/editorial check: {expected_disclosure!r}"
        )
    assert "/data/barometre_icpe_2026_agregat.csv" in barometre_html
    assert "/data/barometre_icpe_2026_agregat.json" in barometre_html
    for csv_name in _EXPECTED_DATAGOUV_CSVS:
        assert f"/data/datagouv/{csv_name}" in barometre_html
    baro_ld_match = re.search(
        r'<script type="application/ld\+json">(.*?)</script>', barometre_html, flags=re.DOTALL
    )
    assert baro_ld_match is not None
    baro_ld = json.loads(baro_ld_match.group(1))
    baro_types = {node.get("@type") for node in baro_ld["@graph"]}
    assert {"Article", "Dataset", "BreadcrumbList", "FAQPage"}.issubset(baro_types)
    baro_faq_node = next(n for n in baro_ld["@graph"] if n.get("@type") == "FAQPage")
    assert len(baro_faq_node["mainEntity"]) == 5
    assert any(
        "représentatif" in item["name"].lower()
        and item["acceptedAnswer"]["text"].startswith("Non.")
        for item in baro_faq_node["mainEntity"]
    )
    baro_dataset_node = next(n for n in baro_ld["@graph"] if n.get("@type") == "Dataset")
    assert baro_dataset_node["sameAs"] == (
        "https://www.data.gouv.fr/datasets/"
        "mises-en-demeure-icpe-2025-2026-agregats-exploratoires-sur-250-etablissements"
    )
    assert baro_dataset_node["isBasedOn"] == (
        "https://www.data.gouv.fr/datasets/"
        "installations-classees-pour-la-protection-de-lenvironnement-icpe-"
        "france-metropolitaine-et-drom-3"
    )
    assert (
        'href="https://www.data.gouv.fr/datasets/'
        'mises-en-demeure-icpe-2025-2026-agregats-exploratoires-sur-250-etablissements"'
        in barometre_html
    )
    assert (
        'href="https://www.data.gouv.fr/reuses/'
        'mises-en-demeure-icpe-2025-2026-pdf-georisques-et-motifs-sur-250-etablissements"'
        in barometre_html
    )
    dist_urls = {d["contentUrl"] for d in baro_dataset_node["distribution"]}
    for csv_name in _EXPECTED_DATAGOUV_CSVS:
        assert f"https://vigilsite.com/data/datagouv/{csv_name}" in dist_urls

    obs_master_html = (sandbox_dir / "fr" / "icpe" / "index.html").read_text(encoding="utf-8")
    assert "&" not in obs_master_html
    assert (
        '<meta property="og:image" content="https://vigilsite.com/assets/og-image.png" />'
        in obs_master_html
    )
    for slug in _EXPECTED_MOTIF_SLUGS:
        assert f'href="/{slug}/"' in obs_master_html
    for code in _EXPECTED_OBSERVATORY_RUBRIQUE_CODES:
        assert f'href="/fr/icpe/rubrique/{code}/"' in obs_master_html
    for slug in _EXPECTED_DEPT_SLUGS:
        assert f'href="/fr/icpe/departement/{slug}/"' in obs_master_html
    for guide_slug in _EXPECTED_GUIDE_SLUGS:
        assert f'href="/{guide_slug}/"' in obs_master_html
    assert 'href="/fr/etudes/barometre-apmd-icpe-2026/"' in obs_master_html

    # Strict ZERO establishment_name, ZERO siret, and ZERO '250/248 SIRET' leaks across
    # all 32 /fr/icpe/ hubs, Baromètre, aggregated CSV + JSON, and all 5 tidy datagouv CSVs.
    datagouv_dir = sandbox_dir / "data" / "datagouv"
    _assert_valid_datagouv_tidy_csvs(datagouv_dir, real_bundle)
    datagouv_csv_files = sorted(datagouv_dir.glob("*.csv"))
    assert len(datagouv_csv_files) == 5
    zero_leak_files = (
        sorted((sandbox_dir / "fr" / "icpe").rglob("*.html"))
        + [
            barometre_path,
            report.csv_path,
            report.json_path,
        ]
        + datagouv_csv_files
    )
    assert len(zero_leak_files) == 46  # 38 hubs + 1 barometre + legacy csv/json + 5 tidy CSVs

    forbidden_sirets = [str(r["siret"]) for r in real_bundle["records"] if r.get("siret")]
    forbidden_names = [
        str(r["establishment_name"]).strip().lower()
        for r in real_bundle["records"]
        if r.get("establishment_name")
    ]
    for file_path in zero_leak_files:
        text = file_path.read_text(encoding="utf-8")
        if file_path.suffix == ".html":
            assert "&" not in text, f"Unexpected '&' in generator-authored page {file_path}"
        assert not _FORBIDDEN_ENTITY_MISCOUNT_RE.search(text), (
            f"Forbidden 250/248 SIRET wording in {file_path}"
        )
        text_lower = text.lower()
        for siret in forbidden_sirets:
            assert siret not in text, f"SIRET leak {siret} in {file_path}"
        for name in forbidden_names:
            assert name not in text_lower, f"Establishment name leak {name!r} in {file_path}"

    # Verify fixed legacy aggregated CSV (UTF-8 without BOM, LF, share_pct + share_denominator).
    csv_raw = report.csv_path.read_bytes()
    assert not csv_raw.startswith(b"\xef\xbb\xbf")
    assert b"\r" not in csv_raw
    csv_reader = csv.DictReader(io.StringIO(csv_raw.decode("utf-8")))
    assert csv_reader.fieldnames is not None
    assert "sites_share_pct" not in csv_reader.fieldnames
    assert "share_pct" in csv_reader.fieldnames
    assert "share_denominator" in csv_reader.fieldnames
    csv_rows = list(csv_reader)
    sections = {row["section"] for row in csv_rows}
    assert sections == {"GLOBAL", "CATEGORY", "MOTIF", "RUBRIQUE", "DEPARTMENT", "DEADLINE_BUCKET"}
    global_map = {row["code"]: row for row in csv_rows if row["section"] == "GLOBAL"}
    assert "NON_CONFORMITIES_TOTAL" not in global_map
    assert global_map["ENRICHED_SAMPLE_ESTABLISHMENTS"]["sites_count"] == "250"
    assert global_map["ENRICHED_SAMPLE_ESTABLISHMENTS"]["non_conformities_count"] == "656"
    for row in csv_rows:
        if row["section"] in {"CATEGORY", "DEADLINE_BUCKET"}:
            assert row["share_denominator"] == "non_conformities_656"
    dept_csv_rows = [row for row in csv_rows if row["section"] == "DEPARTMENT"]
    assert any(row["code"] == "AUTRES" and row["sites_count"] == "114" for row in dept_csv_rows)
    assert sum(int(row["sites_count"]) for row in dept_csv_rows) == 250
    assert sum(int(row["non_conformities_count"]) for row in dept_csv_rows) == 656
    unspec_row = next(
        row
        for row in csv_rows
        if row["section"] == "DEADLINE_BUCKET" and row["code"] == "UNSPECIFIED"
    )
    assert "hors délais exprimés en mois" in unspec_row["notes"]
    assert "(délais exprimés en mois)" not in unspec_row["notes"]

    # Verify aggregated JSON metadata, sampling design, and privacy filtering.
    agg_json = json.loads(report.json_path.read_text(encoding="utf-8"))
    assert "Etalab" in agg_json["license"]
    for attribution_org in ("MTE", "DREAL", "BRGM", "DINUM", "INSEE", "Etalab v2.0"):
        assert attribution_org in agg_json["source_attribution"], (
            f"Missing {attribution_org!r} in agregat.json source_attribution"
        )
    assert "0 PII" not in agg_json["privacy_notice"]
    assert agg_json["global_metrics"]["total_sites"] == 250
    assert agg_json["global_metrics"]["valid_siret_sites"] == 248
    assert agg_json["global_metrics"]["unique_sirets"] == 246
    assert agg_json["global_metrics"]["missing_siret_sites"] == 2
    assert agg_json["global_metrics"]["total_non_conformities"] == 656
    methodology = agg_json["methodology"]
    sampling = agg_json["sampling_design"]
    assert sampling["total_establishments"] == 250
    assert sampling["unique_valid_sirets"] == 246
    assert sampling["establishments_without_siret"] == 2
    assert sampling["shared_siret_pairs"] == 2
    assert "fine_vs_sanction_note" in methodology
    assert "deadline_buckets_note" in methodology
    assert "ocr_scope_note" in methodology
    assert "c_map_provenance_note" not in methodology
    assert "ToUnicode" not in json.dumps(agg_json, ensure_ascii=False)
    assert "21 sur 308" not in json.dumps(agg_json, ensure_ascii=False)
    assert len(agg_json["categories"]) == 10
    assert len(agg_json["motifs"]) == 4
    assert len(agg_json["top_rubriques"]) == 10
    assert len(agg_json["top_departments"]) == 17
    for rub_entry in agg_json["top_rubriques"]:
        for dep_cell in rub_entry["top_departments"]:
            assert dep_cell["sites_count"] >= 3, (
                f"Privacy leak: cross-tab cell <= 2 in rubrique {rub_entry['code']}: {dep_cell}"
            )
    for dep_entry in agg_json["top_departments"]:
        for rub_cell in dep_entry["top_rubriques"]:
            assert rub_cell["sites_count"] >= 3, (
                f"Privacy leak: cross-tab cell <= 2 in dept {dep_entry['code']}: {rub_cell}"
            )

    # Verify schema.json synced byte-for-byte.
    assert report.schema_copy_path == (
        sandbox_dir / "schemas" / "v1" / "industrial-regulatory-act.schema.json"
    )
    assert report.schema_copy_path.read_bytes() == REAL_SCHEMA_PATH.read_bytes()

    # Verify deterministic sitemap.xml with exact 50 indexable URLs (10 thin hubs noindexed).
    sitemap_path = sandbox_dir / "sitemap.xml"
    root = ET.fromstring(sitemap_path.read_text(encoding="utf-8"))
    ns = {"sm": "http://www.sitemaps.org/schemas/sitemap/0.9"}
    locs = [elem.text for elem in root.findall("sm:url/sm:loc", ns)]
    assert len(locs) == 50
    assert len(set(locs)) == 50
    assert "https://vigilsite.com/" in locs
    assert "https://vigilsite.com/fr/diagnostic-icpe/" in locs
    assert "https://vigilsite.com/fr/tarifs/" in locs
    assert "https://vigilsite.com/mentions-legales" in locs
    assert "https://vigilsite.com/conditions" in locs
    assert "https://vigilsite.com/confidentialite" in locs
    assert "https://vigilsite.com/sources" in locs
    for slug in expected_slugs:
        url = f"https://vigilsite.com/{slug}/"
        if slug in _EXPECTED_NOINDEX_SLUGS:
            assert url not in locs, f"Noindex slug leaked into sitemap.xml: {slug}"
        else:
            assert url in locs, f"Indexable slug missing from sitemap.xml: {slug}"

    # Verify llms.txt preserves all test_sandbox_security.py markers and indexes new routes.
    llms_text = report.llms_path.read_text(encoding="utf-8")
    for required in (
        "VIGILSITE",
        "https://vigilsite.com/",
        "sample_250.json",
        "Etalab",
        "Fiche complète",
        "https://vigilsite.com/fr/etudes/barometre-apmd-icpe-2026/",
        "https://vigilsite.com/fr/icpe/",
        "https://vigilsite.com/fr/api/",
        "https://vigilsite.com/fr/mcp/",
        "https://vigilsite.com/schemas/openapi.json",
        "https://vigilsite.com/schemas/mcp-tools.json",
        "https://vigilsite.com/schemas/v1/industrial-regulatory-act.schema.json",
        "https://vigilsite.com/data/barometre_icpe_2026_agregat.csv",
        "https://vigilsite.com/fr/tarifs/",
        "https://app.vigilsite.com/connexion",
        "https://vigilsite.com/mentions-legales",
        "https://vigilsite.com/conditions",
        "https://vigilsite.com/sources",
        "https://vigilsite.com/confidentialite",
        "4 motifs (3 indexed)",
        "16 rubriques",
        "17 departments (8 indexed with >= 8 sites)",
    ):
        assert required in llms_text, f"Missing marker {required!r} in llms.txt"
    assert "Level 2 OCR" not in llms_text
    assert "/sources.html" not in llms_text
    assert "/confidentialite.html" not in llms_text
    assert "Ouvrir la fiche complète (historique & rubriques)" not in llms_text
    assert not _FORBIDDEN_ENTITY_MISCOUNT_RE.search(llms_text)
    assert _EMAIL_RE.findall(llms_text) == []
    assert "varacca" not in llms_text.lower()
    opening_llms = "\n".join(llms_text.splitlines()[:10])
    for token in ("API", "OpenAPI 3.1", "Webhook", "MCP"):
        assert token in opening_llms, f"Missing {token!r} in generated llms.txt opening block"
    assert "parquet" not in llms_text.lower()

    org_node = bsp._organization_node()
    assert org_node["alternateName"] == ["VigilSite", "vigilsite.com"]
    assert "https://www.linkedin.com/company/vigilsite" in org_node["sameAs"]
    assert "https://www.data.gouv.fr/organizations/vigilsite" in org_node["sameAs"]
    assert "https://www.data.gouv.fr/organizations/vigilsite" in llms_text
    assert (
        "https://www.data.gouv.fr/datasets/"
        "mises-en-demeure-icpe-2025-2026-agregats-exploratoires-sur-250-etablissements" in llms_text
    )
    assert (
        "https://www.data.gouv.fr/reuses/"
        "mises-en-demeure-icpe-2025-2026-pdf-georisques-et-motifs-sur-250-etablissements"
        in llms_text
    )


def test_french_date_and_pluralization_helpers() -> None:
    """French date formatting and singular/plural helpers enforce idiomatic agreement."""
    assert bsp.format_french_date("2026-12-15") == "15 décembre 2026"
    assert bsp.format_french_date("2026-12-11") == "11 décembre 2026"
    assert bsp.format_french_date("2025-01-21") == "21 janvier 2025"
    assert bsp.format_french_date("2026-01-01") == "1er janvier 2026"

    assert bsp.fr_count(0, "risque L.171-8", "risques L.171-8") == "0 risque L.171-8"
    assert bsp.fr_count(1, "risque L.171-8", "risques L.171-8") == "1 risque L.171-8"
    assert bsp.fr_count(2, "risque L.171-8", "risques L.171-8") == "2 risques L.171-8"
    assert bsp.fr_count(0, "levée publiée", "levées publiées") == "0 levée publiée"
    assert bsp.fr_count(1, "levée publiée", "levées publiées") == "1 levée publiée"
    assert bsp.fr_count(3, "levée publiée", "levées publiées") == "3 levées publiées"


def test_observatory_hubs_enforce_french_grammar_legal_accuracy_and_depth(
    real_bundle: dict[str, Any],
    tmp_path: Path,
) -> None:
    """Generated Baromètre and 32 Observatory hubs pass legal, French grammar, and depth gates."""
    metrics = bsp.compute_observatory_metrics(real_bundle)
    baro_meta, baro_html = bsp.render_barometre_page(metrics, published_date="2026-12-15")
    obs_pages = bsp.render_observatory_pages(metrics, published_date="2026-12-15")
    csv_path, json_path = bsp.export_datagouv_aggregates(metrics, tmp_path, "2026-12-15")

    all_generated = [(baro_meta, baro_html)] + obs_pages
    page_by_slug = {meta.slug: html for meta, html in all_generated}

    # Legal accuracy checks: R.171-1 on Baromètre, zero abrogated AM 14/10/2010 on 2714/exports.
    assert "site internet des services de l'État dans le département" in baro_html
    assert "4,00 pages" in baro_html
    assert "262 PDF" in baro_html
    assert "14 octobre 2010" not in csv_path.read_text(encoding="utf-8")
    assert "14 octobre 2010" not in json_path.read_text(encoding="utf-8")
    rub_2714_html = page_by_slug["fr/icpe/rubrique/2714"]
    assert "14 octobre 2010" not in rub_2714_html
    assert "6 juin 2018" in rub_2714_html
    assert "/fr/guides/rubrique-1510-entrepot-incendie/" not in rub_2714_html

    # Uppercase PFAS in motif hub metadata and prose.
    pfas_html = page_by_slug["fr/icpe/motif/eau-air-pfas"]
    assert "eau, air et PFAS" in pfas_html
    assert "eau, air et pfas" not in pfas_html

    # Locative French prepositions on departments that failed naive 'en {dept}'.
    expected_locatives = {
        "fr/icpe/departement/59-nord": "dans le Nord",
        "fr/icpe/departement/62-pas-de-calais": "dans le Pas-de-Calais",
        "fr/icpe/departement/29-finistere": "dans le Finistère",
        "fr/icpe/departement/18-cher": "dans le Cher",
        "fr/icpe/departement/56-morbihan": "dans le Morbihan",
        "fr/icpe/departement/83-var": "dans le Var",
        "fr/icpe/departement/80-somme": "dans la Somme",
        "fr/icpe/departement/11-aude": "dans l'Aude",
        "fr/icpe/departement/60-oise": "dans l'Oise",
        "fr/icpe/departement/06-alpes-maritimes": "dans les Alpes-Maritimes",
        "fr/icpe/departement/77-seine-et-marne": "en Seine-et-Marne",
    }
    for slug, expected_phrase in expected_locatives.items():
        assert expected_phrase in page_by_slug[slug], f"Missing {expected_phrase!r} on {slug}"

    # Global grammar, CSP meta, visible French dates, and zero fallback nomenclature checks.
    bad_grammar_patterns = (
        r"\ben (Nord|Pas-de-Calais|Finistère|Cher|Var|Morbihan|Somme|Oise|Aude|Alpes-Maritimes)\b",
        r"\b[01] (risques|levées|dossiers|sites|installations|échéances|arrêtés|établissements|"
        r"non-conformités)\b",
        r"<td>Rubrique ICPE \d{4}</td>",
        r"Mis à jour le \d{4}-\d{2}-\d{2}",
        r"Instantané du \d{4}-\d{2}-\d{2}",
        r"DRIEAT Île-de-France \(région Île-de-France\)",
        r"\bworkflows\b",
    )
    for meta, html in all_generated:
        assert "frame-ancestors" not in html, f"frame-ancestors in <meta> on {meta.slug}"
        assert "Mis à jour le 15 décembre 2026" in html
        for pattern in bad_grammar_patterns:
            assert not re.search(pattern, html), f"Pattern {pattern!r} matched on {meta.slug}"

    # Anti-thin-content depth (>= 480 <main> words), >= 2 visible FAQs + FAQPage JSON-LD,
    # and pairwise 4-gram Jaccard < 0.30 across all 17 department hubs and 10 rubrique hubs.
    def _main_words(html_doc: str) -> list[str]:
        m = re.search(r"<main>(.*?)</main>", html_doc, flags=re.DOTALL)
        assert m is not None
        stripped = re.sub(r"<[^>]+>", " ", m.group(1))
        return re.findall(r"[A-Za-zÀ-ÿ0-9]+", stripped.lower())

    def _jaccard4(w1: list[str], w2: list[str]) -> float:
        s1 = {tuple(w1[i : i + 4]) for i in range(len(w1) - 3)}
        s2 = {tuple(w2[i : i + 4]) for i in range(len(w2) - 3)}
        return len(s1 & s2) / len(s1 | s2) if (s1 | s2) else 0.0

    dept_word_lists: dict[str, list[str]] = {}
    rub_word_lists: dict[str, list[str]] = {}
    for meta, html in obs_pages:
        if meta.slug.startswith("fr/icpe/motif/"):
            ld_match = re.search(
                r'<script type="application/ld\+json">(.*?)</script>', html, flags=re.DOTALL
            )
            assert ld_match is not None
            ld_graph = json.loads(ld_match.group(1))["@graph"]
            faq_nodes = [node for node in ld_graph if node.get("@type") == "FAQPage"]
            if meta.slug in _EXPECTED_INDEXED_MOTIF_SLUGS:
                assert f'<meta name="robots" content="{bsp.INDEX_ROBOTS}" />' in html
                assert len(_main_words(html)) >= 700, f"Thin indexed motif hub: {meta.slug}"
                assert len(faq_nodes) == 1, f"Missing FAQPage JSON-LD on {meta.slug}"
                ld_questions = [item["name"] for item in faq_nodes[0]["mainEntity"]]
                visible_questions = re.findall(
                    r'<details class="faq-item">\s*<summary class="faq-summary">(.*?)</summary>',
                    html,
                    flags=re.DOTALL,
                )
                assert len(ld_questions) == 3
                assert visible_questions == ld_questions
            else:
                assert f'<meta name="robots" content="{bsp.NOINDEX_ROBOTS}" />' in html
                assert faq_nodes == []
                assert 'href="/fr/guides/mise-en-demeure-icpe-l171-8/"' in html
            continue
        if not meta.slug.startswith(("fr/icpe/departement/", "fr/icpe/rubrique/")):
            continue
        words = _main_words(html)
        assert len(words) >= 480, f"Thin hub ({len(words)} words) on {meta.slug}"
        ld_match = re.search(
            r'<script type="application/ld\+json">(.*?)</script>', html, flags=re.DOTALL
        )
        assert ld_match is not None
        ld_graph = json.loads(ld_match.group(1))["@graph"]
        faq_nodes = [node for node in ld_graph if node.get("@type") == "FAQPage"]
        assert len(faq_nodes) == 1, f"Missing FAQPage JSON-LD on {meta.slug}"
        ld_questions = [item["name"] for item in faq_nodes[0]["mainEntity"]]
        visible_questions = re.findall(
            r'<details class="faq-item">\s*<summary class="faq-summary">(.*?)</summary>',
            html,
            flags=re.DOTALL,
        )
        assert len(ld_questions) >= 2
        assert visible_questions == ld_questions
        if meta.slug.startswith("fr/icpe/departement/"):
            dept_word_lists[meta.slug] = words
        else:
            rub_word_lists[meta.slug] = words

    for group_name, group_map in (("departement", dept_word_lists), ("rubrique", rub_word_lists)):
        slugs = list(group_map)
        for i in range(len(slugs)):
            for j in range(i + 1, len(slugs)):
                sim = _jaccard4(group_map[slugs[i]], group_map[slugs[j]])
                assert sim < 0.30, (
                    f"High 4-gram Jaccard ({sim:.3f}) between {group_name} hubs "
                    f"{slugs[i]} and {slugs[j]}"
                )


def test_cli_main_is_deterministic_across_runs(mock_workspace: dict[str, Path]) -> None:
    """Running the CLI twice produces byte-identical HTML, sitemap.xml, CSV, JSON, and llms.txt."""
    argv = [
        "--sandbox-dir",
        str(mock_workspace["sandbox_dir"]),
        "--content-dir",
        str(mock_workspace["content_dir"]),
        "--schema-path",
        str(mock_workspace["schema_path"]),
        "--dataset-path",
        str(mock_workspace["dataset_path"]),
        "--published-date",
        "2026-12-15",
    ]
    assert bsp.main(argv) == 0

    def _snapshot(root: Path) -> dict[str, bytes]:
        return {
            p.relative_to(root).as_posix(): p.read_bytes()
            for p in sorted(root.rglob("*"))
            if p.is_file()
        }

    first = _snapshot(mock_workspace["sandbox_dir"])
    assert bsp.main(argv) == 0
    second = _snapshot(mock_workspace["sandbox_dir"])
    assert first == second


def _resolve_page_internal_href(sandbox_dir: Path, page_path: Path, href: str) -> Path | None:
    """Resolve an internal link href from page_path to its target file, or None if external."""
    if href.startswith(("http://", "https://", "mailto:", "tel:", "#")):
        return None
    clean = href.split("#", 1)[0].split("?", 1)[0]
    if not clean:
        return page_path
    if clean.startswith("/"):
        return _resolve_internal_href(sandbox_dir, clean)
    candidate = (page_path.parent / clean).resolve()
    sandbox_root = sandbox_dir.resolve()
    assert candidate.is_relative_to(sandbox_root), f"Link escapes sandbox: {href!r}"
    if clean.endswith("/") or candidate.is_dir():
        return candidate / "index.html"
    if not candidate.is_file() and not candidate.suffix:
        html_fallback = candidate.with_suffix(".html")
        if html_fallback.is_file():
            return html_fallback
    return candidate


def _sitemap_loc_to_file(sandbox_dir: Path, loc: str) -> Path:
    """Map an absolute https://vigilsite.com/... sitemap URL to its expected file on disk."""
    prefix = f"{bsp.SITE_BASE_URL}"
    assert loc.startswith(prefix), f"Unexpected sitemap origin: {loc}"
    rel_url = loc[len(prefix) :]
    return _resolve_internal_href(sandbox_dir, rel_url)


def test_live_sandbox_generated_assets_pass_all_seo_and_security_invariants(
    real_bundle: dict[str, Any],
) -> None:
    """Verify the real committed sample/sandbox/ build meets every SEO, link, and leak gate."""
    sandbox_dir = REAL_SANDBOX_DIR
    all_deployed_files = [p for p in sandbox_dir.rglob("*") if p.is_file()]
    assert len(all_deployed_files) < 200, (
        f"Expected < 200 deployed files in sandbox, found {len(all_deployed_files)}"
    )

    json_path = sandbox_dir / "data" / "barometre_icpe_2026_agregat.json"
    assert json_path.is_file()
    live_agg_json = json.loads(json_path.read_text(encoding="utf-8"))
    assert live_agg_json["sampling_design"]["is_exhaustive_national_census"] is True
    assert live_agg_json["sampling_design"]["national_ae_sites_total"] == 56886
    assert live_agg_json["sampling_design"]["total_establishments"] == 3544

    all_html_files = sorted(sandbox_dir.rglob("*.html"))
    generated_fr_html = [
        p
        for p in sorted((sandbox_dir / "fr").rglob("*.html"))
        if p.relative_to(sandbox_dir).as_posix()
        not in {"fr/tarifs/index.html", "fr/diagnostic-icpe/index.html"}
    ]
    assert len(generated_fr_html) == 124
    assert not (sandbox_dir / "fr" / "guides" / "api-georisques-pdf-scannes-ocr").exists()

    redirects_text = (sandbox_dir / "_redirects").read_text(encoding="utf-8")
    assert (
        "/fr/guides/api-georisques-pdf-scannes-ocr /fr/solutions/saas-ehs-esg/ 301"
        in redirects_text
    )
    assert (
        "/fr/guides/api-georisques-pdf-scannes-ocr/ /fr/solutions/saas-ehs-esg/ 301"
        in redirects_text
    )

    # 1. Exact 97-URL sitemap parity against indexable HTML pages (SEO-1: >=25 depts indexed).
    expected_noindex_slugs: set[str] = {"fr/icpe/motif/regularisation-suspension"}
    for dept in live_agg_json["top_departments"]:
        if int(dept["sites_count"]) < bsp.NATIONAL_INDEXABLE_DEPARTMENT_SITES:
            spec = bsp._department_spec(str(dept["code"]))
            expected_noindex_slugs.add(f"fr/icpe/departement/{spec.slug}")
    assert len(expected_noindex_slugs) == 33  # 1 motif + 32 departments with 6..24 sites

    sitemap_root = ET.fromstring((sandbox_dir / "sitemap.xml").read_text(encoding="utf-8"))
    ns = {"sm": "http://www.sitemaps.org/schemas/sitemap/0.9"}
    sitemap_locs = [elem.text for elem in sitemap_root.findall("sm:url/sm:loc", ns) if elem.text]
    assert len(sitemap_locs) == 98
    assert len(set(sitemap_locs)) == 98
    assert "https://vigilsite.com/fr/tarifs/" in sitemap_locs
    assert "https://vigilsite.com/fr/diagnostic-icpe/" in sitemap_locs
    assert "https://vigilsite.com/mentions-legales" in sitemap_locs
    assert "https://vigilsite.com/conditions" in sitemap_locs

    sitemap_files = {_sitemap_loc_to_file(sandbox_dir, loc).resolve() for loc in sitemap_locs}
    for target_file in sitemap_files:
        assert target_file.is_file(), f"Sitemap URL missing on disk: {target_file}"
    noindex_files = {
        (sandbox_dir / slug / "index.html").resolve() for slug in expected_noindex_slugs
    }
    expected_indexed_files = {
        p.resolve() for p in all_html_files if p.name != "404.html"
    } - noindex_files
    assert len(noindex_files) == 33
    assert sitemap_files == expected_indexed_files

    # 2. Global HTML hygiene, zero broken internal links, JSON-LD, and FAQPage parity.
    seen_titles: set[str] = set()
    seen_descriptions: set[str] = set()
    generated_fr_rel_paths = {p.relative_to(sandbox_dir).as_posix() for p in generated_fr_html}
    for html_path in all_html_files:
        html = html_path.read_text(encoding="utf-8")
        rel_path = html_path.relative_to(sandbox_dir).as_posix()

        assert "&amp;" not in html.lower(), f"Forbidden '&amp;' in {rel_path}"
        found_emails = _EMAIL_RE.findall(html)
        if rel_path in {"index.html", "fr/tarifs/index.html"}:
            # Storefront contact/quote forms contain only fictional @entreprise.fr placeholders.
            assert all(email.endswith("@entreprise.fr") for email in found_emails), (
                f"Unexpected email leak in {rel_path}: {found_emails}"
            )
        else:
            assert found_emails == [], f"Email leak in {rel_path}: {found_emails}"
        assert "varacca" not in html.lower(), f"Personal name leak in {rel_path}"
        assert not re.search(r"\sstyle\s*=", html, flags=re.IGNORECASE), (
            f"Inline style= in {rel_path}"
        )
        assert not re.search(r"\son[a-z]+\s*=", html, flags=re.IGNORECASE), (
            f"Inline event handler in {rel_path}"
        )
        assert "unsafe-inline" not in html
        assert "unsafe-eval" not in html
        assert html.count("<h1") == 1, f"Expected single <h1> in {rel_path}"

        for href in re.findall(r'<a\b[^>]*\bhref="([^"]+)"', html):
            resolved = _resolve_page_internal_href(sandbox_dir, html_path, href)
            if resolved is not None:
                assert resolved.is_file(), (
                    f"Broken internal link {href!r} in {rel_path} -> {resolved}"
                )

        if html_path.name == "404.html":
            continue

        title_match = re.search(r"<title>([^<]+)</title>", html)
        assert title_match is not None
        title_text = title_match.group(1)
        assert title_text not in seen_titles, f"Duplicate <title> in {rel_path}: {title_text}"
        seen_titles.add(title_text)

        desc_match = re.search(r'<meta\s+name="description"\s+content="([^"]+)"', html)
        assert desc_match is not None
        desc_text = desc_match.group(1)
        assert desc_text not in seen_descriptions, f"Duplicate meta description in {rel_path}"
        seen_descriptions.add(desc_text)

        if rel_path in generated_fr_rel_paths:
            assert "Niveau 2" not in html, f"Leaked internal label 'Niveau 2' in {rel_path}"
            assert "ToUnicode" not in html, f"Forbidden ToUnicode inspection claim in {rel_path}"
            assert "21/308" not in html and "21 sur 308" not in html, (
                f"Forbidden 21/308 inspection OCR claim in {rel_path}"
            )
            assert "dans le pool initial" not in html, (
                f"Anglicism 'dans le pool initial' in {rel_path}"
            )
            assert 'href="/fr/tarifs/"' in html, f"Missing /fr/tarifs/ link in {rel_path}"
            assert 'href="/mentions-legales"' in html, f"Missing /mentions-legales in {rel_path}"
            assert 'href="/conditions"' in html, f"Missing /conditions in {rel_path}"
            assert ">Intégration<" in html, f"Missing Intégration nav link in {rel_path}"
            assert 'href="https://app.vigilsite.com/connexion?source=seo_nav"' not in html
            assert 'href="https://app.vigilsite.com/connexion?source=seo_nav_cta"' in html
            assert ">Accéder à la plateforme<" in html
            assert len(title_text) <= 65, f"Title > 65 chars ({len(title_text)}) in {rel_path}"
            assert len(desc_text) <= 160, f"Desc > 160 chars ({len(desc_text)}) in {rel_path}"
            assert not re.search(r"&(?!(?:lt|gt|quot);)", html), f"Forbidden raw '&' in {rel_path}"
            assert not re.search(r"\b[LR]\.\s+\d", html), (
                f"Spaced code article (Decision 3A) in {rel_path}"
            )
            assert "siret valide" not in html.lower(), f"Forbidden 'SIRET valide' in {rel_path}"
            if rel_path.startswith("fr/icpe/rubrique/"):
                assert not re.search(r"parmi \d+ installations? IED", html), (
                    f"Impossible 'parmi N IED' wording in {rel_path}"
                )
            if rel_path == "fr/icpe/motif/regularisation-suspension/index.html":
                assert "filter=SUSPENSION" not in html
                assert "https://app.vigilsite.com/connexion?source=obs-motif-admin" in html
                assert "/?from=obs-motif-admin#audit-request-box" in html
            if rel_path == "fr/icpe/rubrique/2921/index.html":
                for match in re.finditer(r"bimensuel", html, flags=re.IGNORECASE):
                    window = html[max(0, match.start() - 120) : match.end() + 120]
                    assert "100 000" in window, f"Unqualified 'bimensuel' in {rel_path}"
            expected_slug = html_path.parent.relative_to(sandbox_dir).as_posix()
            expected_canonical = f"{bsp.SITE_BASE_URL}/{expected_slug}/"
            assert f'<link rel="canonical" href="{expected_canonical}" />' in html
            expected_robots = (
                bsp.NOINDEX_ROBOTS if expected_slug in expected_noindex_slugs else bsp.INDEX_ROBOTS
            )
            assert f'<meta name="robots" content="{expected_robots}" />' in html, (
                f"Wrong robots directive on {rel_path}: expected {expected_robots!r}"
            )

            # Track 1 vs Track 2 CTA routing contract inside .seo-cta-band.
            cta_match = re.search(
                r'<section class="seo-cta-band".*?</section>', html, flags=re.DOTALL
            )
            assert cta_match is not None, f"Missing .seo-cta-band in {rel_path}"
            cta_html = cta_match.group(0)
            primary_match = re.search(r'<a class="btn-primary" href="([^"]+)"', cta_html)
            assert primary_match is not None, f"Missing primary CTA link in {rel_path}"
            primary_href = primary_match.group(1)
            if expected_slug in _TRACK2_OEM_SLUGS:
                assert primary_href == "/fr/tarifs/#oem" or primary_href.startswith("/?from="), (
                    f"Track 2 OEM primary CTA mismatch on {rel_path}: {primary_href!r}"
                )
            else:
                prefix = "https://app.vigilsite.com/connexion?source="
                assert primary_href.startswith(prefix), (
                    f"Track 1 primary CTA must route to app connexion on {rel_path}: "
                    f"{primary_href!r}"
                )
                src_param = primary_href[len(prefix) :]
                assert _SOURCE_PARAM_RE.match(src_param), (
                    f"Invalid ?source= param {src_param!r} on {rel_path}"
                )

        ld_match = re.search(
            r'<script type="application/ld\+json">(.*?)</script>', html, flags=re.DOTALL
        )
        if rel_path in generated_fr_rel_paths or rel_path == "index.html":
            assert ld_match is not None, f"Missing JSON-LD in {rel_path}"
            ld_obj = json.loads(ld_match.group(1))
            graph = ld_obj["@graph"]
            faq_nodes = [node for node in graph if node.get("@type") == "FAQPage"]
            if faq_nodes:
                visible_summaries = re.findall(
                    r'<details class="faq-item">\s*<summary class="faq-summary">(.*?)</summary>',
                    html,
                    flags=re.DOTALL,
                )
                ld_questions = [item["name"] for item in faq_nodes[0]["mainEntity"]]
                assert len(ld_questions) >= 2
                assert visible_summaries == ld_questions, f"FAQPage mismatch in {rel_path}"

    # 3. Zero establishment_name, SIRET, or '250/248 SIRET' leaks across hubs, Baromètre, exports.
    csv_path = sandbox_dir / "data" / "barometre_icpe_2026_agregat.csv"
    datagouv_dir = sandbox_dir / "data" / "datagouv"
    barometre_path = sandbox_dir / "fr" / "etudes" / "barometre-apmd-icpe-2026" / "index.html"
    obs_hubs = sorted((sandbox_dir / "fr" / "icpe").rglob("*.html"))
    assert len(obs_hubs) == 109  # 1 master + 4 motifs + 16 rubriques + 88 departments (>= 6)
    assert csv_path.is_file()
    for attribution_org in ("MTE", "DREAL", "BRGM", "DINUM", "INSEE", "Etalab v2.0"):
        assert attribution_org in live_agg_json["source_attribution"], (
            f"Missing {attribution_org!r} in live agregat.json source_attribution"
        )
    _assert_valid_datagouv_tidy_csvs(datagouv_dir, real_bundle, agg_json=live_agg_json)

    forbidden_sirets = [str(r["siret"]) for r in real_bundle["records"] if r.get("siret")]
    forbidden_names = [
        str(r["establishment_name"]).strip().lower()
        for r in real_bundle["records"]
        if r.get("establishment_name")
    ]
    for artifact_path in obs_hubs + [barometre_path, csv_path, json_path]:
        text = artifact_path.read_text(encoding="utf-8")
        assert not _FORBIDDEN_ENTITY_MISCOUNT_RE.search(text), (
            f"Forbidden 250/248 SIRET wording in {artifact_path}"
        )
        text_lower = text.lower()
        for siret in forbidden_sirets:
            assert siret not in text, f"SIRET leak {siret} in {artifact_path}"
        for name in forbidden_names:
            assert name not in text_lower, f"Company name leak {name!r} in {artifact_path}"

    # 3b. Content sources (guides.json, verticals.json, sources.html, mcp-tools.json).
    for content_file in (
        REPO_SAMPLE_DIR / "seo_content" / "guides.json",
        REPO_SAMPLE_DIR / "seo_content" / "verticals.json",
        sandbox_dir / "sources.html",
        sandbox_dir / "schemas" / "mcp-tools.json",
    ):
        content_text = content_file.read_text(encoding="utf-8")
        assert not _FORBIDDEN_ENTITY_MISCOUNT_RE.search(content_text), (
            f"Forbidden 250/248 SIRET wording in {content_file}"
        )
        assert "21 sur 311 rapports d'inspection" not in content_text
        assert "21/311) des rapports d'inspection" not in content_text
        assert "311 rapports d'inspection DREAL natifs" not in content_text

    # 3c. Developer & SaaS pages enforce natural CTO/dev copy and zero internal leaks.
    saas_html = (sandbox_dir / "fr" / "solutions" / "saas-ehs-esg" / "index.html").read_text(
        encoding="utf-8"
    )
    api_html = (sandbox_dir / "fr" / "api" / "index.html").read_text(encoding="utf-8")
    mcp_html = (sandbox_dir / "fr" / "mcp" / "index.html").read_text(encoding="utf-8")

    for page_name, page_html in (
        ("fr/solutions/saas-ehs-esg", saas_html),
        ("fr/api", api_html),
        ("fr/mcp", mcp_html),
    ):
        assert 'class="seo-kpi-strip"' not in page_html, (
            f"Unexpected header KPI strip on {page_name}"
        )
        assert 'class="seo-top-band"' not in page_html, (
            f"Unexpected 2-column top-band wrapper without KPIs on {page_name}"
        )
        for forbidden_phrase in (
            "JSON v1 normalisé",
            "police ToUnicode brisée",
            "table ToUnicode",
            "dans l'enveloppe meta",
            "à la racine",
            "aligné 1:1",
            "secours OCR multimodal",
            "enveloppes allégées",
            "vues aplaties",
            "Surface fonctionnelle",
            "enrich_history.py",
            "Niveau 2",
            "workflows",
        ):
            assert forbidden_phrase not in page_html, (
                f"Forbidden clunky/internal phrasing {forbidden_phrase!r} on {page_name}"
            )

    assert "<code>GET /v1/sites/{siret}</code>" in api_html
    assert "<code>X-VigilSite-Delivery-Id</code>" in api_html
    assert "sha256=" in api_html
    assert "libre-service" in api_html
    assert api_html.count('class="code-card"') >= 3

    assert "<code>lookup_icpe_by_siret</code>" in mcp_html
    assert '"example_call"' not in mcp_html
    assert "libre-service" in mcp_html
    assert mcp_html.count('class="code-card"') >= 2

    openapi_text = (sandbox_dir / "schemas" / "openapi.json").read_text(encoding="utf-8")
    assert "Zéro donnée personnelle" not in openapi_text
    assert "aligné 1:1" not in openapi_text

    mcp_manifest_text = (sandbox_dir / "schemas" / "mcp-tools.json").read_text(encoding="utf-8")
    assert "enrich_history.py" not in mcp_manifest_text
    assert "Niveau 2" not in mcp_manifest_text
    assert "ToUnicode" not in mcp_manifest_text
    assert "21/308" not in mcp_manifest_text
    assert "corrupted_tounicode" not in mcp_manifest_text
    assert "l2_ocr_documents_extracted" not in mcp_manifest_text
    assert "426" not in mcp_manifest_text
    assert "96.41" not in mcp_manifest_text
    assert "656" not in mcp_manifest_text
    assert "90.4" not in mcp_manifest_text
    assert "24.0" not in mcp_manifest_text
    mcp_manifest = json.loads(mcp_manifest_text)
    mcp_bench = mcp_manifest["differentiation_vs_raw_georisques_wrappers"]["empirical_benchmarks"]
    assert mcp_bench["national_ae_sites_metropolitan"] == 56886
    assert mcp_bench["siret_fill_rate_pct"] == 92.86
    assert mcp_bench["apmd_establishments_2025_2026"] == 3544
    assert mcp_bench["structured_non_conformities_extracted"] == 9416
    assert mcp_bench["scanned_apmd_pdf_pct"] == 90.8
    assert mcp_bench["short_deadlines_le_3m_pct"] == 64.3
    assert mcp_bench["overdue_without_published_lifting_pct"] == 68.8
    assert mcp_bench["suspension_risk_l171_8_pct"] == 5.3
    assert "https://app.vigilsite.com/connexion" in mcp_manifest["server"]["availability"]
    assert "https://vigilsite.com/fr/tarifs/" in mcp_manifest["server"]["availability"]
    assert "https://vigilsite.com/#audit-request-box" in mcp_manifest["server"]["availability"]

    # 4. Schema byte-parity and live llms.txt checks.
    schema_copy = sandbox_dir / "schemas" / "v1" / "industrial-regulatory-act.schema.json"
    assert schema_copy.read_bytes() == REAL_SCHEMA_PATH.read_bytes()
    llms_text = (sandbox_dir / "llms.txt").read_text(encoding="utf-8")
    assert not _FORBIDDEN_ENTITY_MISCOUNT_RE.search(llms_text)
    assert "Level 2 OCR" not in llms_text
    assert "ToUnicode" not in llms_text
    assert "21/308" not in llms_text
    assert "jusqu'à 500 SIRET" not in llms_text
    assert "jusqu'à 5 000 SIRET" in llms_text
    assert "125 EUR/mo" not in llms_text
    assert "1,500 EUR/yr" not in llms_text
    assert "Essentiel 75 EUR/mo annual / 900 EUR/yr" in llms_text
    for marker in (
        "VIGILSITE",
        "https://vigilsite.com/",
        "https://app.vigilsite.com/connexion",
        "https://vigilsite.com/fr/tarifs/",
        "https://vigilsite.com/mentions-legales",
        "https://vigilsite.com/conditions",
        "sample_250.json",
        "Etalab",
        "Fiche complète",
        "56,886",
        "92.86%",
        "3,544",
        "9,416",
        "90.8%",
        "64.3%",
        "68.8%",
        "5.3%",
        "https://vigilsite.com/fr/etudes/barometre-apmd-icpe-2026/",
        "https://vigilsite.com/fr/icpe/",
        "https://vigilsite.com/data/datagouv/barometre_icpe_2026_indicateurs_globaux.csv",
    ):
        assert marker in llms_text

    # 5. Wave 1.5 empirical SEO retargeting, legal anchors, and zero-em-dash gates.
    obs_html = (sandbox_dir / "fr" / "icpe" / "index.html").read_text(encoding="utf-8")
    assert "<title>Base ICPE : liste, carte et mises en demeure · VIGILSITE</title>" in obs_html

    audit_html = (
        sandbox_dir / "fr" / "guides" / "audit-icpe-due-diligence-ssp-ma" / "index.html"
    ).read_text(encoding="utf-8")
    assert "<title>Audit ICPE : due diligence, BASIAS, BASOL · VIGILSITE</title>" in audit_html
    assert "CASIAS" in audit_html

    guide_1510_html = (
        sandbox_dir / "fr" / "guides" / "rubrique-1510-entrepot-incendie" / "index.html"
    ).read_text(encoding="utf-8")
    assert (
        "<title>Guide ICPE 1510 : entrepôt, incendie et APMD · VIGILSITE</title>" in guide_1510_html
    )

    hub_1510_html = (sandbox_dir / "fr" / "icpe" / "rubrique" / "1510" / "index.html").read_text(
        encoding="utf-8"
    )
    assert "<title>ICPE 1510 : sites en mise en demeure DREAL · VIGILSITE</title>" in hub_1510_html

    hub_2925_html = (sandbox_dir / "fr" / "icpe" / "rubrique" / "2925" / "index.html").read_text(
        encoding="utf-8"
    )
    assert (
        "<title>ICPE 2925 : batteries lithium, charge et APMD · VIGILSITE</title>" in hub_2925_html
    )

    wave15_anchor_checks: tuple[tuple[str, tuple[str, ...]], ...] = (
        ("fr/guides/basias-basol-casias-icpe", ("CASIAS", "BASOL", "L.125-6", "InfoSols")),
        ("fr/guides/porter-a-connaissance-icpe", ("R.181-46", "R.512-46-23", "substantielle")),
        ("fr/guides/inspection-icpe-dreal", ("L.171-6", "L.514-5", "25 920", "14 189")),
        (
            "fr/guides/garanties-financieres-icpe",
            ("L.516-1", "R.516-1", "2023-973", "2024-742"),
        ),
        ("fr/icpe/rubrique/2910", ("2910-A-1", "3110", "50 MW", "3 août 2018")),
        ("fr/icpe/rubrique/1185", ("1185-2-a", "300 kg", "4 août 2014", "4802")),
        ("fr/icpe/rubrique/4734", ("2 500", "25 000", "Seveso")),
        ("fr/icpe/rubrique/2710", ("2710-1", "2710-2", "26 mars 2012", "27 mars 2012")),
        ("fr/icpe/rubrique/1530", ("20 000", "1 000", "2020-1169")),
        ("fr/icpe/rubrique/2781", ("2781-1", "2781-2", "100", "12 août 2010")),
    )
    for rel_slug, anchors in wave15_anchor_checks:
        page_html = (sandbox_dir / rel_slug / "index.html").read_text(encoding="utf-8")
        main_match = re.search(r"<main>(.*?)</main>", page_html, flags=re.DOTALL)
        assert main_match is not None, f"Missing <main> in {rel_slug}"
        assert "\u2014" not in main_match.group(1), (
            f"Em-dash leaked in Wave 1.5 main content of {rel_slug}"
        )
        for anchor in anchors:
            assert anchor in page_html, f"Missing verified anchor {anchor!r} in {rel_slug}"


def test_all_96_metropolitan_departments_have_idiomatic_french_grammar() -> None:
    """Every metropolitan department uses idiomatic French prepositions without raw fallbacks."""
    assert len(bsp.DEPARTMENT_SPECS) == 96
    for code, spec in bsp.DEPARTMENT_SPECS.items():
        assert "dans le département (" not in spec.in_fr, f"Fallback grammar on {code}"
        assert not spec.in_fr.startswith("en Nord"), f"Bad locative on {code}"
        article = bsp._dept_with_article(spec)
        assert not article.startswith("le département "), f"Fallback article on {code}"


def test_build_all_exhaustive_national_census_enforces_seo1_and_zero_250_leaks(
    mock_workspace: dict[str, Path],
) -> None:
    """Exhaustive census enforces SEO-1 (>=25 indexed), dynamic rubriques, zero 250 leaks."""
    records: list[dict[str, Any]] = []
    # 30 sites in Nord (59) -> index, follow (>= 25)
    # 26 sites in Rhône (69) -> index, follow (>= 25)
    # 12 sites in Bouches-du-Rhône (13) -> rendered, noindex, follow (6..24)
    # 3 sites in Lozère (48) -> grouped under AUTRES (< 6)
    dept_plan = (("59", 30), ("69", 26), ("13", 12), ("48", 3))
    seq = 1
    for dept_code, count in dept_plan:
        for i in range(count):
            rubs = ["2714", "1510"] if i % 2 == 0 else ["2714", "9999"]
            status_code = "OVERDUE" if i % 3 == 0 else ("LIFTED" if i % 3 == 1 else "OPEN")
            records.append(
                {
                    "siret": f"900000000{seq:05d}",
                    "act_date": "2026-04-15" if i % 2 == 0 else "2025-11-10",
                    "source_pdf_is_scanned": i % 10 != 0,
                    "source_pdf_pages": 4,
                    "location": {"department": dept_code},
                    "classification": {
                        "regime": "AUTORISATION" if i % 2 == 0 else "ENREGISTREMENT",
                        "seveso_status": "SEUIL_HAUT" if i == 0 else "NON_SEVESO",
                        "is_ied": i % 4 == 0,
                        "rubriques": rubs,
                    },
                    "site_profile": {"is_national_priority": i % 5 == 0},
                    "site_stats": {"inspections_total": 4, "acts_total": 6},
                    "financial_exposure": {
                        "suspension_risk": i % 10 == 0,
                        "has_fine_or_astreinte": i == 0,
                    },
                    "enforcement_status": {"code": status_code},
                    "non_conformities": [
                        {
                            "category": "FIRE_SAFETY_SPRINKLER"
                            if i % 2 == 0
                            else "WASTE_MANAGEMENT",
                            "compliance_deadline_months": 3 if i % 4 != 0 else None,
                            "compliance_deadline_date": "2026-06-30" if i % 4 == 0 else None,
                        },
                        {
                            "category": "WATER_DISCHARGE_VLE"
                            if i % 3 == 0
                            else "ADMINISTRATIVE_DECLARATION",
                            "compliance_deadline_months": 2,
                            "compliance_deadline_date": None,
                        },
                    ],
                }
            )
            seq += 1

    census_bundle = {
        "is_exhaustive_census": True,
        "generated_at": "2026-12-28T20:00:00Z",
        "source_attribution": "Données publiques MTE / DREAL — API Géorisques (Etalab v2.0)",
        "probe_summary": {
            "national_ae_sites_total": 58196,
            "pool_sites_scanned": 58196,
            "sites_with_valid_siret": 56100,
            "siret_fill_rate_pct": 96.4,
        },
        "records": records,
    }
    census_path = mock_workspace["sandbox_dir"] / "data" / "census_national.json"
    census_path.write_text(json.dumps(census_bundle), encoding="utf-8")

    # Pre-create a stale department page to verify pruning removes orphan directories cleanly.
    stale_dept_dir = (
        mock_workspace["sandbox_dir"] / "fr" / "icpe" / "departement" / "77-seine-et-marne"
    )
    stale_dept_dir.mkdir(parents=True, exist_ok=True)
    (stale_dept_dir / "index.html").write_text("<html>stale</html>", encoding="utf-8")

    report = bsp.build_all(
        sandbox_dir=mock_workspace["sandbox_dir"],
        content_dir=mock_workspace["content_dir"],
        schema_path=mock_workspace["schema_path"],
        dataset_path=census_path,
        published_date="2026-12-28",
    )

    sandbox_dir = mock_workspace["sandbox_dir"]
    assert not stale_dept_dir.exists(), "Stale department directory should be pruned"

    # SEO-1 tiered indexation verification.
    nord_html = (sandbox_dir / "fr" / "icpe" / "departement" / "59-nord" / "index.html").read_text(
        encoding="utf-8"
    )
    rhone_html = (
        sandbox_dir / "fr" / "icpe" / "departement" / "69-rhone" / "index.html"
    ).read_text(encoding="utf-8")
    bdr_html = (
        sandbox_dir / "fr" / "icpe" / "departement" / "13-bouches-du-rhone" / "index.html"
    ).read_text(encoding="utf-8")
    assert f'<meta name="robots" content="{bsp.INDEX_ROBOTS}" />' in nord_html
    assert f'<meta name="robots" content="{bsp.INDEX_ROBOTS}" />' in rhone_html
    assert f'<meta name="robots" content="{bsp.NOINDEX_ROBOTS}" />' in bdr_html
    assert not (sandbox_dir / "fr" / "icpe" / "departement" / "48-lozere").exists()

    sitemap_text = (sandbox_dir / "sitemap.xml").read_text(encoding="utf-8")
    assert "https://vigilsite.com/fr/icpe/departement/59-nord/" in sitemap_text
    assert "https://vigilsite.com/fr/icpe/departement/69-rhone/" in sitemap_text
    assert "https://vigilsite.com/fr/icpe/departement/13-bouches-du-rhone/" not in sitemap_text

    # Zero stale N=250 exploratory prose leaks in generated census pages & exports.
    baro_html = (
        sandbox_dir / "fr" / "etudes" / "barometre-apmd-icpe-2026" / "index.html"
    ).read_text(encoding="utf-8")
    obs_html = (sandbox_dir / "fr" / "icpe" / "index.html").read_text(encoding="utf-8")
    fire_html = (
        sandbox_dir / "fr" / "icpe" / "motif" / "incendie-apsad-retention" / "index.html"
    ).read_text(encoding="utf-8")
    rub2714_html = (sandbox_dir / "fr" / "icpe" / "rubrique" / "2714" / "index.html").read_text(
        encoding="utf-8"
    )
    agg_json = json.loads(report.json_path.read_text(encoding="utf-8"))

    for label, text in (
        ("barometre", baro_html),
        ("observatory", obs_html),
        ("motif_fire", fire_html),
        ("rubrique_2714", rub2714_html),
        ("dept_nord", nord_html),
        ("dept_rhone", rhone_html),
        ("agregat_json", json.dumps(agg_json, ensure_ascii=False)),
    ):
        assert "&" not in text or label == "agregat_json"
        for forbidden in ("250", "non probabiliste", "arrêt précoce", "échantillon exploratoire"):
            assert forbidden not in text.lower(), f"Leaked {forbidden!r} in {label}"
        for rec in records:
            assert rec["siret"] not in text, f"SIRET leak in {label}"

    assert "58 196" in baro_html
    assert "Baromètre national des mises en demeure ICPE (2025-2026)" in baro_html
    assert agg_json["sampling_design"]["is_exhaustive_national_census"] is True
    assert agg_json["sampling_design"]["national_ae_sites_total"] == 58196
    # Dynamic Top 10 rubriques ranks 2714 (71 sites) ahead of 1510 (36 sites).
    assert agg_json["top_rubriques"][0]["code"] == "2714"
    assert agg_json["top_rubriques"][1]["code"] == "1510"
    assert "dans le Rhône" in rhone_html
    assert "dans les Bouches-du-Rhône" in bdr_html
    llms_text = report.llms_path.read_text(encoding="utf-8")
    assert "2 indexed with >= 25 sites" in llms_text
    assert "58,196 metropolitan Autorisation and Enregistrement sites" in llms_text


def test_build_seo_pages_protects_fr_tarifs_and_purges_inspection_ocr_claims(
    mock_workspace: dict[str, Path],
) -> None:
    """Generator guards /fr/tarifs/, routes guide CTAs to app, and purges ToUnicode claims."""
    guide_page = _make_mock_page(
        "fr/guides/inspection-icpe-dreal",
        "Article",
        "Inspection ICPE DREAL : guide · VIGILSITE",
        "Inspection ICPE DREAL",
        "Observatoire ICPE",
        "/fr/icpe/",
        "guide-l171-8",
    )
    _, guide_html = bsp.render_content_page(guide_page)
    assert 'href="https://app.vigilsite.com/connexion?source=guide-inspection-icpe-dreal"' in (
        guide_html
    )
    assert 'href="/?from=guide-l171-8#audit-request-box"' in guide_html

    tarifs_conflict_dir = mock_workspace["content_dir"]
    verticals_path = tarifs_conflict_dir / "verticals.json"
    verticals_data = json.loads(verticals_path.read_text(encoding="utf-8"))
    verticals_data["pages"].append(
        _make_mock_page(
            "fr/tarifs",
            "WebPage",
            "Tarifs conflit · VIGILSITE",
            "Tarifs",
            "Accueil",
            "/",
            "tarifs",
        )
    )
    verticals_path.write_text(json.dumps(verticals_data, ensure_ascii=False), encoding="utf-8")
    with pytest.raises(bsp.SeoBuildError, match="fr/tarifs"):
        bsp.build_all(
            sandbox_dir=mock_workspace["sandbox_dir"],
            content_dir=tarifs_conflict_dir,
            schema_path=mock_workspace["schema_path"],
            dataset_path=mock_workspace["dataset_path"],
            published_date="2026-12-28",
        )

    generator_source = (REPO_SAMPLE_DIR / "build_seo_pages.py").read_text(encoding="utf-8")
    assert "ToUnicode" not in generator_source
    assert "21 sur 308" not in generator_source
    assert "21/308" not in generator_source
    assert "Level 2 OCR" not in generator_source
    for slug in _TRACK1_SOLUTION_SLUGS:
        assert f'"{slug}"' in (REPO_SAMPLE_DIR / "seo_content" / "verticals.json").read_text(
            encoding="utf-8"
        )
