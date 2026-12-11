"""Unit tests for the VigilSite Level 1 + Level 2 longitudinal enrichment pipeline."""

from __future__ import annotations

import json
import subprocess
from datetime import date
from pathlib import Path
from typing import Any
from unittest.mock import patch

import enrich_history as eh
import extract_sample as es
import probe_and_fetch as pf
import pytest

SCHEMA_PATH = Path("niches/01-vigilsite-icpe/sample/schema.json")


def _make_base_record(
    site_id: str = "0003802000",
    act_type: str = "APMD_FORMAL_NOTICE",
    act_date: str = "2026-03-10",
    source_pdf_url: str = "https://www.georisques.gouv.fr/webappReport/ws/installations/document/primary_apmd",
    non_conformities: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build a valid minimal VigilSite v1 record for unit tests."""
    return {
        "country_code": "FR",
        "regime_framework": "FR_ICPE",
        "site_id": site_id,
        "siret": "89058387500020",
        "siren": "890583875",
        "parent_group_name": None,
        "establishment_name": "ACME INDUSTRIE",
        "location": {
            "address": "10 rue de l'Usine",
            "postal_code": "59630",
            "municipality": "Bourbourg",
            "insee_code": "59094",
            "department": "59",
            "latitude": 50.937905,
            "longitude": 2.205957,
        },
        "classification": {
            "regime": "AUTORISATION",
            "seveso_status": "NON_SEVESO",
            "is_ied": True,
            "rubriques": ["1510", "2921"],
        },
        "act_type": act_type,
        "act_date": act_date,
        "non_conformities": (
            non_conformities
            if non_conformities is not None
            else [
                {
                    "category": "FIRE_SAFETY_SPRINKLER",
                    "severity": "MAJOR",
                    "summary": "Sprinkler network fault.",
                    "compliance_deadline_date": None,
                    "compliance_deadline_months": 6,
                    "referenced_article": "Article 1",
                    "source_pdf_page": 2,
                }
            ]
        ),
        "financial_exposure": {
            "has_fine_or_astreinte": False,
            "administrative_fine_eur": None,
            "daily_astreinte_eur": None,
            "suspension_risk": True,
        },
        "source_pdf_url": source_pdf_url,
        "source_pdf_pages": 4,
        "source_pdf_is_scanned": True,
        "georisques_date_maj": "2026-12-04",
        "verbatim_excerpt": "La societe ACME INDUSTRIE est mise en demeure.",
        "extracted_at": "2026-12-10T10:05:21Z",
    }


def test_schema_json_defines_optional_level1_and_level2_properties() -> None:
    """schema.json exposes the 5 optional longitudinal properties without breaking required keys."""
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    required = set(schema["required"])
    props = schema["properties"]

    for new_prop in (
        "site_profile",
        "rubriques_detailed",
        "site_stats",
        "enforcement_status",
        "timeline",
    ):
        assert new_prop in props
        assert new_prop not in required

    assert props["enforcement_status"]["properties"]["code"]["enum"] == [
        "OPEN",
        "OVERDUE",
        "LIFTED",
        "SANCTIONED",
    ]
    timeline_props = props["timeline"]["items"]["properties"]
    assert set(timeline_props["ocr_status"]["enum"]) == {
        "PRIMARY_APMD",
        "EXTRACTED",
        "NOT_SELECTED",
        "SKIPPED_OVERSIZED",
        "FAILED",
    }
    ocr_props = timeline_props["ocr_summary"]["properties"]
    assert set(ocr_props["inspector_followup"]["enum"]) == {
        "PROPOSED_APMD",
        "ADMIN_FOLLOWUP",
        "COMPLIANT",
        "UNKNOWN",
    }


def test_parse_site_profile_extracts_fields_and_redacts_pii() -> None:
    """site_profile extracts native Georisques metadata and strips incidental PII."""
    site: dict[str, Any] = {
        "etatActivite": "En exploitation avec titre",
        "prioriteNationale": True,
        "serviceAIOT": "DREAL HdF - contact@dreal.gouv.fr",
        "codeNaf": "20.14Z",
    }
    profile = eh.parse_site_profile(site)
    assert profile["activity_status"] == "En exploitation avec titre"
    assert profile["is_national_priority"] is True
    assert "contact@dreal.gouv.fr" not in str(profile["dreal_service"])
    assert "[REDACTED_EMAIL]" in str(profile["dreal_service"])
    assert profile["naf_code"] == "20.14Z"

    empty_profile = eh.parse_site_profile(None)
    assert empty_profile == {
        "activity_status": None,
        "is_national_priority": False,
        "dreal_service": None,
        "naf_code": None,
    }


def test_parse_rubriques_detailed_parses_quantities_deduplicates_and_sorts() -> None:
    """parse_rubriques_detailed handles decimals, nulls, PII, duplicates, and regime sorting."""
    site: dict[str, Any] = {
        "rubriques": [
            {
                "numeroRubrique": "1530",
                "alinea": "2",
                "nature": "Papiers, cartons (contact 06 12 34 56 78)",
                "regimeAutoriseAlinea": "Déclaration avec contrôle",
                "quantiteTotale": "19 800,5",
                "unite": "m3",
                "dateMotif": "03/08/2020",
            },
            {
                "numeroRubrique": "1630",
                "alinea": "1",
                "nature": "Soude ou potasse caustique",
                "regimeAutoriseAlinea": "Autorisation",
                "quantiteTotale": "930.000",
                "unite": "t",
                "dateMotif": "24/05/2017",
            },
            # Exact duplicate with older/missing status_date should be deduplicated
            {
                "numeroRubrique": "1630",
                "alinea": "1",
                "nature": "",
                "regimeAutoriseAlinea": "Autorisation",
                "quantiteTotale": 930.0,
                "unite": "t",
                "dateMotif": None,
            },
            {
                "numeroRubrique": "2921",
                "alinea": "1.a",
                "nature": "Refroidissement évaporatif",
                "regimeAutoriseAlinea": "Enregistrement",
                "quantiteTotale": "not-a-number",
                "unite": "kW",
                "dateMotif": "2021-01-15",
            },
            # Missing numeroRubrique must be skipped
            {
                "numeroRubrique": "",
                "nature": "Invalid row",
            },
        ]
    }
    parsed = eh.parse_rubriques_detailed(site)
    assert len(parsed) == 3
    # Sorted with AUTORISATION first, then ENREGISTREMENT, then DECLARATION
    assert [row["code"] for row in parsed] == ["1630", "2921", "1530"]
    assert parsed[0] == {
        "code": "1630",
        "alinea": "1",
        "nature": "Soude ou potasse caustique",
        "regime": "AUTORISATION",
        "quantity": 930.0,
        "unit": "t",
        "status_date": "2017-05-24",
    }
    assert parsed[1]["quantity"] is None
    assert parsed[1]["regime"] == "ENREGISTREMENT"
    assert parsed[1]["status_date"] == "2021-01-15"
    assert parsed[2]["quantity"] == 19800.5
    assert parsed[2]["regime"] == "DECLARATION"
    assert "06 12 34 56 78" not in str(parsed[2]["nature"])
    assert "[REDACTED_PHONE]" in str(parsed[2]["nature"])


def test_build_level1_timeline_validates_urls_deduplicates_and_marks_primary() -> None:
    """Timeline rejects non-Georisques URLs, keeps inspections typed safely, and flags primary."""
    primary_url = "https://www.georisques.gouv.fr/webappReport/ws/installations/document/apmd_1"
    rec = _make_base_record(act_date="2026-03-10", source_pdf_url=primary_url)
    site: dict[str, Any] = {
        "inspections": [
            {
                "dateInspection": "2026-06-25",
                "fichierInspection": {
                    "identifiantFichier": "insp_1",
                    # Filename mentions MED/levee — MUST stay INSPECTION_REPORT!
                    "nomFichier": "2026_06_25_rapport_suivi_levee_MED.pdf",
                    "typeFichier": "Rapport d'inspection publiable",
                    "dateFichier": None,
                    "urlFichier": "https://www.georisques.gouv.fr/webappReport/ws/installations/inspection/insp_1",
                },
            },
            {
                "dateInspection": "2026-05-01",
                "fichierInspection": {
                    "identifiantFichier": "evil_insp",
                    "nomFichier": "evil.pdf",
                    "typeFichier": "Rapport d'inspection publiable",
                    "urlFichier": "https://evil.example.com/malicious.pdf",
                },
            },
        ],
        "documentsHorsInspection": [
            {
                "identifiantFichier": "apmd_1",
                "nomFichier": "2026_03_10_APMD.pdf",
                "typeFichier": "AP mise en demeure",
                "dateFichier": "2026-03-10",
                "urlFichier": primary_url,
            },
            # Duplicate of primary URL
            {
                "identifiantFichier": "apmd_1_dup",
                "nomFichier": "2026_03_10_APMD.pdf",
                "typeFichier": "AP mise en demeure",
                "dateFichier": "2026-03-10",
                "urlFichier": primary_url,
            },
            {
                "identifiantFichier": "http_doc",
                "nomFichier": "insecure.pdf",
                "typeFichier": "AP prescriptions complémentaires",
                "dateFichier": "2024-02-01",
                "urlFichier": "http://www.georisques.gouv.fr/insecure.pdf",
            },
            {
                "identifiantFichier": "cons_1",
                "nomFichier": "2025_08_14_AP_mesures_conservatoires.pdf",
                "typeFichier": "AP mesures conservatoires (jean@dreal.gouv.fr)",
                "dateFichier": "2025-08-14",
                "urlFichier": "https://www.georisques.gouv.fr/webappReport/ws/installations/document/cons_1",
            },
        ],
    }

    timeline = eh.build_level1_timeline(rec, site)
    urls = [item["source_pdf_url"] for item in timeline]
    assert len(timeline) == 3
    assert "https://evil.example.com/malicious.pdf" not in urls
    assert "http://www.georisques.gouv.fr/insecure.pdf" not in urls
    # Reverse chronological order
    assert [item["date"] for item in timeline] == ["2026-06-25", "2026-03-10", "2025-08-14"]
    # Inspection filename with "levee_MED" stays INSPECTION_REPORT
    assert timeline[0]["act_type"] == "INSPECTION_REPORT"
    assert timeline[0]["title"] == "Rapport d'inspection DREAL"
    assert timeline[0]["ocr_status"] == "NOT_SELECTED"
    # Primary APMD flagged cleanly with existing page/scan metadata
    assert timeline[1]["ocr_status"] == "PRIMARY_APMD"
    assert timeline[1]["source_pdf_pages"] == 4
    assert timeline[1]["source_pdf_is_scanned"] is True
    # Non-inspection prefectural order fallback is NOT misclassified as INSPECTION_REPORT
    assert timeline[2]["act_type"] == "APC_COMPLEMENTARY_ORDER"
    assert "jean@dreal.gouv.fr" not in timeline[2]["title"]
    assert "[REDACTED_EMAIL]" in timeline[2]["title"]


def test_select_l2_documents_respects_caps_types_and_excludes_primary() -> None:
    """Option L2-A selects all post-2024/post-APMD liftings & sanctions + top N inspections."""
    primary_url = "https://www.georisques.gouv.fr/webappReport/ws/installations/document/primary"
    rec = _make_base_record(act_date="2025-06-01", source_pdf_url=primary_url)

    timeline: list[dict[str, Any]] = [
        {
            "date": "2026-09-01",
            "act_type": "LIFTING_ORDER",
            "title": "Arrêté de levée",
            "source_pdf_url": "https://www.georisques.gouv.fr/webappReport/ws/installations/document/lift_1",
            "ocr_status": "NOT_SELECTED",
        },
        {
            "date": "2026-08-01",
            "act_type": "INSPECTION_REPORT",
            "title": "Rapport d'inspection DREAL",
            "source_pdf_url": "https://www.georisques.gouv.fr/webappReport/ws/installations/inspection/i_newest",
            "ocr_status": "NOT_SELECTED",
        },
        {
            "date": "2026-04-15",
            "act_type": "SANCTION_FINE_OR_SUSPENSION",
            "title": "Arrêté de sanction",
            "source_pdf_url": "https://www.georisques.gouv.fr/webappReport/ws/installations/document/sanc_1",
            "ocr_status": "NOT_SELECTED",
        },
        {
            "date": "2025-11-20",
            "act_type": "INSPECTION_REPORT",
            "title": "Rapport d'inspection DREAL",
            "source_pdf_url": "https://www.georisques.gouv.fr/webappReport/ws/installations/inspection/i_second",
            "ocr_status": "NOT_SELECTED",
        },
        {
            "date": "2025-06-01",
            "act_type": "APMD_FORMAL_NOTICE",
            "title": "Arrêté de mise en demeure",
            "source_pdf_url": primary_url,
            "ocr_status": "PRIMARY_APMD",
        },
        {
            "date": "2025-02-10",
            "act_type": "INSPECTION_REPORT",
            "title": "Rapport d'inspection DREAL",
            "source_pdf_url": "https://www.georisques.gouv.fr/webappReport/ws/installations/inspection/i_third_capped",
            "ocr_status": "NOT_SELECTED",
        },
        {
            "date": "2025-01-15",
            "act_type": "APC_COMPLEMENTARY_ORDER",
            "title": "AP prescriptions complémentaires",
            "source_pdf_url": "https://www.georisques.gouv.fr/webappReport/ws/installations/document/apc_1",
            "ocr_status": "NOT_SELECTED",
        },
        {
            "date": "2024-10-01",
            "act_type": "INSPECTION_REPORT",
            "title": "Rapport d'inspection DREAL",
            "source_pdf_url": "https://www.georisques.gouv.fr/webappReport/ws/installations/inspection/i_old_2024",
            "ocr_status": "NOT_SELECTED",
        },
        {
            "date": "2024-03-01",
            "act_type": "LIFTING_ORDER",
            "title": "Arrêté de levée",
            "source_pdf_url": "https://www.georisques.gouv.fr/webappReport/ws/installations/document/lift_old_2024",
            "ocr_status": "NOT_SELECTED",
        },
    ]

    selected = eh.select_l2_documents(rec, timeline, max_inspections_per_site=2)
    selected_urls = [item["source_pdf_url"] for item in selected]

    assert primary_url not in selected_urls
    assert (
        "https://www.georisques.gouv.fr/webappReport/ws/installations/document/lift_1"
        in selected_urls
    )
    assert (
        "https://www.georisques.gouv.fr/webappReport/ws/installations/document/sanc_1"
        in selected_urls
    )
    assert (
        "https://www.georisques.gouv.fr/webappReport/ws/installations/inspection/i_newest"
        in selected_urls
    )
    assert (
        "https://www.georisques.gouv.fr/webappReport/ws/installations/inspection/i_second"
        in selected_urls
    )
    # Third 2025 inspection is capped out; pre-2025 docs & APC excluded
    assert (
        "https://www.georisques.gouv.fr/webappReport/ws/installations/inspection/i_third_capped"
        not in selected_urls
    )
    assert (
        "https://www.georisques.gouv.fr/webappReport/ws/installations/inspection/i_old_2024"
        not in selected_urls
    )
    assert (
        "https://www.georisques.gouv.fr/webappReport/ws/installations/document/lift_old_2024"
        not in selected_urls
    )
    assert (
        "https://www.georisques.gouv.fr/webappReport/ws/installations/document/apc_1"
        not in selected_urls
    )
    assert len(selected_urls) == 4


def test_select_l2_documents_includes_late_2024_lifting_after_2024_apmd() -> None:
    """Liftings/sanctions dated >= rec['act_date'] are included even if pre-2025."""
    rec = _make_base_record(act_date="2024-08-15")
    timeline: list[dict[str, Any]] = [
        {
            "date": "2024-11-20",
            "act_type": "LIFTING_ORDER",
            "title": "Arrêté de levée",
            "source_pdf_url": "https://www.georisques.gouv.fr/webappReport/ws/installations/document/lift_2024",
            "ocr_status": "NOT_SELECTED",
        },
    ]
    selected = eh.select_l2_documents(rec, timeline, max_inspections_per_site=2)
    assert len(selected) == 1
    assert selected[0]["source_pdf_url"].endswith("/lift_2024")


def test_compute_enforcement_status_all_four_states_and_precedence() -> None:
    """Lifecycle resolver enforces SANCTIONED > LIFTED > OVERDUE > OPEN and date semantics."""
    ref = date(2026, 12, 11)
    primary_url = "https://www.georisques.gouv.fr/webappReport/ws/installations/document/apmd"
    sanc_url = "https://www.georisques.gouv.fr/webappReport/ws/installations/document/sanc"
    lift_url = "https://www.georisques.gouv.fr/webappReport/ws/installations/document/lift"

    # 1. OPEN: deadline in the future (2026-10-01 + 6 months = 2027-04-01 > 2026-12-11)
    rec_open = _make_base_record(act_date="2026-10-01", source_pdf_url=primary_url)
    st_open = eh.compute_enforcement_status(rec_open, [], reference_date=ref)
    assert st_open["code"] == "OPEN"
    assert st_open["label_fr"] == "En cours (sans levée publiée)"
    assert st_open["earliest_deadline_date"] == "2027-04-01"
    assert st_open["evidence_pdf_url"] == primary_url

    # 2. OVERDUE: explicit deadline before reference_date, ignoring older pre-APMD lifting
    rec_overdue = _make_base_record(
        act_date="2026-03-01",
        source_pdf_url=primary_url,
        non_conformities=[
            {
                "category": "FIRE_SAFETY_SPRINKLER",
                "severity": "MAJOR",
                "summary": "Fix fire pump",
                "compliance_deadline_date": "2026-06-01",
                "compliance_deadline_months": 3,
                "referenced_article": "Art. 1",
                "source_pdf_page": 2,
            }
        ],
    )
    old_lifting_timeline = [
        {
            "date": "2026-01-15",
            "act_type": "LIFTING_ORDER",
            "title": "Arrêté de levée",
            "source_pdf_url": lift_url,
            "ocr_status": "EXTRACTED",
        }
    ]
    st_overdue = eh.compute_enforcement_status(
        rec_overdue, old_lifting_timeline, reference_date=ref
    )
    assert st_overdue["code"] == "OVERDUE"
    assert st_overdue["label_fr"] == "Échéance dépassée (sans levée publiée)"
    assert st_overdue["earliest_deadline_date"] == "2026-06-01"
    assert st_overdue["lifted_date"] is None

    # 3. LIFTED: lifting order published after APMD date
    lifted_timeline = [
        {
            "date": "2026-09-12",
            "act_type": "LIFTING_ORDER",
            "title": "Arrêté de levée",
            "source_pdf_url": lift_url,
            "ocr_status": "EXTRACTED",
            "ocr_summary": {
                "summary": "Levée de la mise en demeure du 01/03/2026.",
                "major_non_conformities_count": 0,
                "minor_observations_count": 0,
                "inspector_followup": "COMPLIANT",
                "themes": ["Incendie"],
                "lifted_apmd_date": "2026-03-01",
                "sanction_amount_eur": None,
                "daily_astreinte_eur": None,
                "source_pdf_page": 1,
            },
        }
    ]
    st_lifted = eh.compute_enforcement_status(rec_overdue, lifted_timeline, reference_date=ref)
    assert st_lifted["code"] == "LIFTED"
    assert st_lifted["label_fr"] == "Levée publiée le 2026-09-12"
    assert st_lifted["lifted_date"] == "2026-09-12"
    assert st_lifted["evidence_pdf_url"] == lift_url

    # 4. SANCTIONED overrides LIFTED when sanction is on or after lifting (or no subsequent lifting)
    sanction_after_timeline: list[dict[str, Any]] = [
        {
            "date": "2026-10-05",
            "act_type": "SANCTION_FINE_OR_SUSPENSION",
            "title": "Arrêté de sanction",
            "source_pdf_url": sanc_url,
            "ocr_status": "EXTRACTED",
        },
        *lifted_timeline,
    ]
    st_sanctioned = eh.compute_enforcement_status(
        rec_overdue, sanction_after_timeline, reference_date=ref
    )
    assert st_sanctioned["code"] == "SANCTIONED"
    assert st_sanctioned["label_fr"] == "Sanction / Astreinte"
    assert st_sanctioned["sanction_date"] == "2026-10-05"
    assert st_sanctioned["evidence_pdf_url"] == sanc_url

    # 5. Subsequent lifting strictly AFTER a sanction resolves to LIFTED
    lifted_after_sanction = [
        {
            "date": "2026-11-20",
            "act_type": "LIFTING_ORDER",
            "title": "Arrêté de levée",
            "source_pdf_url": lift_url,
            "ocr_status": "EXTRACTED",
        },
        {
            "date": "2026-07-01",
            "act_type": "SANCTION_FINE_OR_SUSPENSION",
            "title": "Arrêté de sanction",
            "source_pdf_url": sanc_url,
            "ocr_status": "EXTRACTED",
        },
    ]
    st_relifted = eh.compute_enforcement_status(
        rec_overdue, lifted_after_sanction, reference_date=ref
    )
    assert st_relifted["code"] == "LIFTED"
    assert st_relifted["lifted_date"] == "2026-11-20"
    assert st_relifted["sanction_date"] == "2026-07-01"

    # 6. Lifting order published after rec_date that explicitly lifted a much older APMD is ignored
    unrelated_lifting = [
        {
            "date": "2026-05-20",
            "act_type": "LIFTING_ORDER",
            "title": "Arrêté de levée",
            "source_pdf_url": lift_url,
            "ocr_status": "EXTRACTED",
            "ocr_summary": {
                "summary": "Levée de la mise en demeure du 18/06/2023.",
                "major_non_conformities_count": None,
                "minor_observations_count": None,
                "inspector_followup": "COMPLIANT",
                "themes": [],
                "lifted_apmd_date": "2023-06-18",
                "sanction_amount_eur": None,
                "daily_astreinte_eur": None,
                "source_pdf_page": 1,
            },
        }
    ]
    st_unrelated = eh.compute_enforcement_status(rec_overdue, unrelated_lifting, reference_date=ref)
    assert st_unrelated["code"] == "OVERDUE"
    assert st_unrelated["lifted_date"] is None


def test_build_l2_gemini_payload_native_vs_scanned_and_thinking_budget() -> None:
    """Native PDFs send annotated text only; scanned PDFs attach inline base64 PDF."""
    item = {
        "date": "2026-06-25",
        "act_type": "INSPECTION_REPORT",
        "title": "Rapport d'inspection DREAL",
        "source_pdf_url": "https://www.georisques.gouv.fr/webappReport/ws/installations/inspection/i1",
    }
    native_text = (
        "Rapport d'inspection des installations classees pour la protection de l'environnement "
        "etablissement ACME controle incendie.\f"
        "Page 2 constats notables et non-conformites majeures relevees lors de la visite DREAL."
    )
    native_payload = eh.build_l2_gemini_payload(
        establishment_name="ACME",
        site_id="0001",
        timeline_item=item,
        is_scanned=False,
        page_count=5,
        pdf_text=native_text,
        pdf_bytes=b"%PDF-1.7\nunused",
        thinking_budget=256,
    )
    parts_native = native_payload["contents"][0]["parts"]
    assert all("inlineData" not in part for part in parts_native)
    assert any("=== PAGE 2 ===" in part.get("text", "") for part in parts_native)
    assert native_payload["generationConfig"]["thinkingConfig"] == {"thinkingBudget": 256}

    scanned_payload = eh.build_l2_gemini_payload(
        establishment_name="ACME",
        site_id="0001",
        timeline_item=item,
        is_scanned=True,
        page_count=5,
        pdf_text="",
        pdf_bytes=b"%PDF-1.7\nscanned bytes",
        thinking_budget=256,
    )
    parts_scanned = scanned_payload["contents"][0]["parts"]
    assert any(
        part.get("inlineData", {}).get("mimeType") == "application/pdf" for part in parts_scanned
    )


def test_sanitize_l2_ocr_summary_redacts_pii_caps_lengths_and_validates_enums() -> None:
    """OCR sanitizer strips emails/phones, truncates summary <= 240 chars, and caps themes <= 3."""
    raw = {
        "summary": (
            "Inspection menée par alice.martin@dreal.gouv.fr (06 11 22 33 44). " + ("x" * 260)
        ),
        "major_non_conformities_count": 2,
        "minor_observations_count": 4,
        "inspector_followup": "BOGUS_VALUE",
        "themes": [
            "Incendie bob@example.fr",
            "Eau / Piézomètres",
            "Déchets",
            "Extra theme dropped",
        ],
        "lifted_apmd_date": "15/03/2026",
        "sanction_amount_eur": 15000,
        "daily_astreinte_eur": 250.5,
        "source_pdf_page": 3,
    }
    cleaned = eh.sanitize_l2_ocr_summary(raw)
    assert len(cleaned["summary"]) <= 240
    assert "alice.martin@dreal.gouv.fr" not in cleaned["summary"]
    assert "06 11 22 33 44" not in cleaned["summary"]
    assert cleaned["major_non_conformities_count"] == 2
    assert cleaned["minor_observations_count"] == 4
    assert cleaned["inspector_followup"] == "UNKNOWN"
    assert len(cleaned["themes"]) == 3
    assert "bob@example.fr" not in cleaned["themes"][0]
    assert cleaned["lifted_apmd_date"] == "2026-03-15"
    assert cleaned["sanction_amount_eur"] == 15000.0
    assert cleaned["daily_astreinte_eur"] == 250.5
    assert cleaned["source_pdf_page"] == 3


def test_compute_site_stats_aggregates_counts_dates_and_latest_ocr() -> None:
    """site_stats tallies inspections, non-inspection acts, OCR count, and latest major NC."""
    timeline: list[dict[str, Any]] = [
        {
            "date": "2026-06-25",
            "act_type": "INSPECTION_REPORT",
            "title": "Rapport d'inspection DREAL",
            "source_pdf_url": "https://www.georisques.gouv.fr/webappReport/ws/installations/inspection/i2",
            "ocr_status": "EXTRACTED",
            "ocr_summary": {
                "summary": "Deux NC majeures.",
                "major_non_conformities_count": 2,
                "minor_observations_count": 1,
                "inspector_followup": "PROPOSED_APMD",
                "themes": ["Incendie"],
                "lifted_apmd_date": None,
                "sanction_amount_eur": None,
                "daily_astreinte_eur": None,
                "source_pdf_page": 2,
            },
        },
        {
            "date": "2025-11-10",
            "act_type": "APMD_FORMAL_NOTICE",
            "title": "Arrêté de mise en demeure",
            "source_pdf_url": "https://www.georisques.gouv.fr/webappReport/ws/installations/document/a1",
            "ocr_status": "PRIMARY_APMD",
        },
        {
            "date": "2025-04-01",
            "act_type": "INSPECTION_REPORT",
            "title": "Rapport d'inspection DREAL",
            "source_pdf_url": "https://www.georisques.gouv.fr/webappReport/ws/installations/inspection/i1",
            "ocr_status": "NOT_SELECTED",
        },
        {
            "date": "2022-05-12",
            "act_type": "APC_COMPLEMENTARY_ORDER",
            "title": "AP prescriptions complémentaires",
            "source_pdf_url": "https://www.georisques.gouv.fr/webappReport/ws/installations/document/apc1",
            "ocr_status": "NOT_SELECTED",
        },
        {
            "date": "2019-02-03",
            "act_type": "INSPECTION_REPORT",
            "title": "Rapport d'inspection DREAL",
            "source_pdf_url": "https://www.georisques.gouv.fr/webappReport/ws/installations/inspection/i0",
            "ocr_status": "NOT_SELECTED",
        },
    ]
    stats = eh.compute_site_stats(timeline)
    assert stats == {
        "inspections_total": 3,
        "inspections_2025_2026": 2,
        "acts_total": 2,
        "apmd_total": 1,
        "lifting_total": 0,
        "sanction_total": 0,
        "apc_total": 1,
        "last_inspection_date": "2026-06-25",
        "first_record_date": "2019-02-03",
        "ocr_documents_count": 2,
        "latest_inspection_major_nc": 2,
    }


def test_fetch_site_history_by_aiot_caches_and_reuses_disk_response(tmp_path: Path) -> None:
    """fetch_site_history_by_aiot caches raw API payload on disk so reruns skip network calls."""
    payload = {"data": [{"codeAIOT": "0003802000", "raisonSociale": "CL DUNKERQUE"}]}
    cache_dir = tmp_path / "history_raw"

    with (
        patch("enrich_history._http_get_json", return_value=payload) as mock_get,
        patch("enrich_history.time.sleep"),
    ):
        first = eh.fetch_site_history_by_aiot("0003802000", cache_dir=cache_dir, delay_seconds=0.0)
        second = eh.fetch_site_history_by_aiot("0003802000", cache_dir=cache_dir, delay_seconds=0.0)

    assert mock_get.call_count == 1
    assert first is not None and first["codeAIOT"] == "0003802000"
    assert second == first
    assert (cache_dir / "0003802000.json").is_file()


def test_enrich_bundle_end_to_end_skips_oversized_and_resumes_from_cache(tmp_path: Path) -> None:
    """Full enrichment handles oversized PDFs, writes usage + cache, and reruns with 0 API calls."""
    primary_url = "https://www.georisques.gouv.fr/webappReport/ws/installations/document/apmd_01"
    insp_ok_url = "https://www.georisques.gouv.fr/webappReport/ws/installations/inspection/insp_ok"
    insp_big_url = (
        "https://www.georisques.gouv.fr/webappReport/ws/installations/inspection/insp_big"
    )

    input_bundle = tmp_path / "in_bundle.json"
    output_bundle = tmp_path / "out_bundle.json"
    data_dir = tmp_path / "data"

    rec = _make_base_record(site_id="0003802000", act_date="2026-03-10", source_pdf_url=primary_url)
    input_bundle.write_text(
        json.dumps(
            {
                "generated_at": "2026-12-11T08:46:25Z",
                "source_attribution": "Données publiques MTE / DREAL — API Géorisques",
                "probe_summary": {"pool_sites_scanned": 2700},
                "records": [rec],
            }
        ),
        encoding="utf-8",
    )

    georisques_payload = {
        "data": [
            {
                "codeAIOT": "0003802000",
                "etatActivite": "En exploitation avec titre",
                "prioriteNationale": True,
                "serviceAIOT": "DREAL HdF",
                "codeNaf": "46",
                "rubriques": [
                    {
                        "numeroRubrique": "1510",
                        "alinea": "2",
                        "nature": "Entrepôts couverts",
                        "regimeAutoriseAlinea": "Autorisation",
                        "quantiteTotale": "25077.000",
                        "unite": "m2",
                        "dateMotif": "01/02/2020",
                    }
                ],
                "inspections": [
                    {
                        "dateInspection": "2026-07-10",
                        "fichierInspection": {
                            "identifiantFichier": "insp_ok",
                            "nomFichier": "rapport_ok.pdf",
                            "typeFichier": "Rapport d'inspection publiable",
                            "urlFichier": insp_ok_url,
                        },
                    },
                    {
                        "dateInspection": "2026-02-15",
                        "fichierInspection": {
                            "identifiantFichier": "insp_big",
                            "nomFichier": "rapport_huge.pdf",
                            "typeFichier": "Rapport d'inspection publiable",
                            "urlFichier": insp_big_url,
                        },
                    },
                ],
                "documentsHorsInspection": [
                    {
                        "identifiantFichier": "apmd_01",
                        "nomFichier": "2026_03_10_APMD.pdf",
                        "typeFichier": "AP mise en demeure",
                        "dateFichier": "2026-03-10",
                        "urlFichier": primary_url,
                    }
                ],
            }
        ]
    }

    ok_pdf = data_dir / "pdfs_l2" / "ok.pdf"
    big_pdf = data_dir / "pdfs_l2" / "big.pdf"

    def fake_download(url: str, dest_dir: Path, safe_stem: str, overwrite: bool = False) -> Path:
        dest_dir.mkdir(parents=True, exist_ok=True)
        target = ok_pdf if url == insp_ok_url else big_pdf
        target.write_bytes(b"%PDF-1.7\ncontent")
        return target

    def fake_inspect(pdf_path: Path) -> pf.PdfMetrics:
        if pdf_path == big_pdf:
            return pf.PdfMetrics(
                file_path=str(pdf_path),
                size_bytes=500_000,
                page_count=55,  # > 40 pages => SKIPPED_OVERSIZED
                extracted_chars=50_000,
                chars_per_page=909.0,
                is_scanned=False,
                pii_email_hits=0,
                pii_phone_hits=0,
            )
        return pf.PdfMetrics(
            file_path=str(pdf_path),
            size_bytes=200_000,
            page_count=8,
            extracted_chars=8_000,
            chars_per_page=1000.0,
            is_scanned=False,
            pii_email_hits=0,
            pii_phone_hits=0,
        )

    fake_gemini = (
        {
            "summary": "Contrôle des dispositifs incendie (contact@dreal.gouv.fr).",
            "major_non_conformities_count": 2,
            "minor_observations_count": 1,
            "inspector_followup": "PROPOSED_APMD",
            "themes": ["Incendie / APSAD", "Rétention"],
            "lifted_apmd_date": None,
            "sanction_amount_eur": None,
            "daily_astreinte_eur": None,
            "source_pdf_page": 2,
        },
        {"promptTokenCount": 1800, "candidatesTokenCount": 140, "thoughtsTokenCount": 80},
    )

    pdftotext_proc = subprocess.CompletedProcess(
        args=["/usr/bin/pdftotext"],
        returncode=0,
        stdout=(
            "Rapport d'inspection des installations classees pour la protection de l'environnement "
            "visite de controle DREAL sur le site industriel.\f"
            "Non-conformites majeures relevees sur le reseau incendie et les retentions."
        ),
        stderr="",
    )

    with (
        patch("enrich_history._http_get_json", return_value=georisques_payload),
        patch("enrich_history.download_pdf", side_effect=fake_download),
        patch("enrich_history.inspect_pdf", side_effect=fake_inspect),
        patch("extract_sample.subprocess.run", return_value=pdftotext_proc),
        patch("enrich_history.load_api_key", return_value="fake-key"),
        patch("enrich_history.call_gemini_api_with_usage", return_value=fake_gemini) as mock_gemini,
        patch("enrich_history.time.sleep"),
    ):
        eh.enrich_bundle(
            input_bundle=input_bundle,
            output_bundle=output_bundle,
            data_dir=data_dir,
            max_inspections_per_site=2,
            max_workers=2,
            thinking_budget=256,
            delay_seconds=0.0,
            reference_date=date(2026, 12, 11),
        )

    assert mock_gemini.call_count == 1
    out = json.loads(output_bundle.read_text(encoding="utf-8"))
    assert len(out["records"]) == 1
    enriched = out["records"][0]
    assert es.validate_record(enriched) == []
    assert eh.validate_enriched_record(enriched) == []
    assert enriched["site_stats"]["inspections_total"] == 2
    assert enriched["site_stats"]["ocr_documents_count"] == 2
    assert enriched["site_stats"]["latest_inspection_major_nc"] == 2
    assert enriched["enforcement_status"]["code"] == "OVERDUE"

    by_url = {item["source_pdf_url"]: item for item in enriched["timeline"]}
    assert by_url[primary_url]["ocr_status"] == "PRIMARY_APMD"
    assert by_url[insp_ok_url]["ocr_status"] == "EXTRACTED"
    assert "contact@dreal.gouv.fr" not in by_url[insp_ok_url]["ocr_summary"]["summary"]
    assert by_url[insp_big_url]["ocr_status"] == "SKIPPED_OVERSIZED"

    usage = json.loads((data_dir / "l2_extraction_usage.json").read_text(encoding="utf-8"))
    assert usage["live_api_calls"] == 1
    assert usage["skipped_oversized_count"] == 1
    assert usage["prompt_tokens_total"] == 1800

    # Second run MUST reuse both history_raw cache and l2_ocr_cache with 0 live HTTP/Gemini calls!
    with (
        patch("enrich_history._http_get_json") as mock_geo_rerun,
        patch("enrich_history.download_pdf") as mock_dl_rerun,
        patch("enrich_history.call_gemini_api_with_usage") as mock_gemini_rerun,
    ):
        eh.enrich_bundle(
            input_bundle=input_bundle,
            output_bundle=output_bundle,
            data_dir=data_dir,
            max_inspections_per_site=2,
            max_workers=2,
            thinking_budget=256,
            delay_seconds=0.0,
            reference_date=date(2026, 12, 11),
        )

    mock_geo_rerun.assert_not_called()
    mock_dl_rerun.assert_not_called()
    mock_gemini_rerun.assert_not_called()


def test_validate_enriched_record_catches_bad_status_urls_and_pii() -> None:
    """validate_enriched_record rejects invalid statuses, untrusted URLs, and leaked emails."""
    rec = _make_base_record()
    rec["site_profile"] = {
        "activity_status": "En exploitation",
        "is_national_priority": False,
        "dreal_service": "DREAL",
        "naf_code": "46",
    }
    rec["rubriques_detailed"] = []
    rec["site_stats"] = {
        "inspections_total": 0,
        "inspections_2025_2026": 0,
        "acts_total": 1,
        "apmd_total": 1,
        "lifting_total": 0,
        "sanction_total": 0,
        "apc_total": 0,
        "last_inspection_date": None,
        "first_record_date": "2026-03-10",
        "ocr_documents_count": 1,
        "latest_inspection_major_nc": None,
    }
    rec["enforcement_status"] = {
        "code": "INVALID_STATE",
        "label_fr": "Bad",
        "earliest_deadline_date": None,
        "lifted_date": None,
        "sanction_date": None,
        "evidence_pdf_url": "https://evil.example.com/x.pdf",
    }
    rec["timeline"] = [
        {
            "date": "2026-03-10",
            "act_type": "APMD_FORMAL_NOTICE",
            "title": "Leak bob@example.fr",
            "source_pdf_url": "https://evil.example.com/y.pdf",
            "ocr_status": "PRIMARY_APMD",
        }
    ]
    errors = eh.validate_enriched_record(rec)
    assert len(errors) >= 4


def test_skip_l2_runs_without_api_key_and_preserves_l1_data(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """--skip-l2 completes Level 1 enrichment with zero Gemini API key or OCR calls."""
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    primary_url = "https://www.georisques.gouv.fr/webappReport/ws/installations/document/apmd_01"
    insp_url = "https://www.georisques.gouv.fr/webappReport/ws/installations/inspection/insp_01"

    input_bundle = tmp_path / "in.json"
    output_bundle = tmp_path / "out.json"
    data_dir = tmp_path / "data"
    input_bundle.write_text(
        json.dumps({"records": [_make_base_record(source_pdf_url=primary_url)]}),
        encoding="utf-8",
    )
    geo_payload = {
        "data": [
            {
                "codeAIOT": "0003802000",
                "etatActivite": "En exploitation avec titre",
                "prioriteNationale": False,
                "serviceAIOT": "DREAL",
                "codeNaf": "46",
                "rubriques": [],
                "inspections": [
                    {
                        "dateInspection": "2026-06-01",
                        "fichierInspection": {
                            "identifiantFichier": "insp_01",
                            "nomFichier": "rapport.pdf",
                            "typeFichier": "Rapport d'inspection publiable",
                            "urlFichier": insp_url,
                        },
                    }
                ],
                "documentsHorsInspection": [],
            }
        ]
    }
    with (
        patch("enrich_history._http_get_json", return_value=geo_payload),
        patch("enrich_history.call_gemini_api_with_usage") as mock_gemini,
        patch("enrich_history.time.sleep"),
    ):
        summary = eh.enrich_bundle(
            input_bundle=input_bundle,
            output_bundle=output_bundle,
            data_dir=data_dir,
            skip_l2=True,
            delay_seconds=0.0,
            reference_date=date(2026, 12, 11),
        )

    mock_gemini.assert_not_called()
    assert summary["skip_l2"] is True
    assert summary["live_api_calls"] == 0
    out = json.loads(output_bundle.read_text(encoding="utf-8"))
    rec = out["records"][0]
    assert eh.validate_enriched_record(rec) == []
    assert rec["site_stats"]["inspections_total"] == 1
    assert rec["site_stats"]["ocr_documents_count"] == 1


def test_oversized_pdf_by_bytes_and_download_cap_are_skipped(tmp_path: Path) -> None:
    """PDFs exceeding 15 MB or download size guard return SKIPPED_OVERSIZED cleanly."""
    item = {
        "date": "2026-05-01",
        "act_type": "INSPECTION_REPORT",
        "title": "Rapport d'inspection DREAL",
        "source_pdf_url": "https://www.georisques.gouv.fr/webappReport/ws/installations/inspection/heavy",
    }
    heavy_pdf = tmp_path / "heavy.pdf"
    heavy_pdf.write_bytes(b"%PDF-1.7\nbody")
    heavy_metrics = pf.PdfMetrics(
        file_path=str(heavy_pdf),
        size_bytes=16 * 1024 * 1024,
        page_count=12,
        extracted_chars=5000,
        chars_per_page=416.0,
        is_scanned=False,
        pii_email_hits=0,
        pii_phone_hits=0,
    )
    assert eh.is_oversized_pdf(heavy_metrics) is True

    with (
        patch("enrich_history.download_pdf", return_value=heavy_pdf),
        patch("enrich_history.inspect_pdf", return_value=heavy_metrics),
        patch("enrich_history.call_gemini_api_with_usage") as mock_gemini,
    ):
        entry, usage = eh._process_l2_candidate(
            site_id="0001",
            establishment_name="ACME",
            timeline_item=item,
            pdfs_l2_dir=tmp_path,
            api_key="fake",
            model="gemini-3.5-flash",
            endpoint="vertex-express",
            thinking_budget=256,
        )
    assert entry["ocr_status"] == "SKIPPED_OVERSIZED"
    assert entry["source_pdf_pages"] == 12
    assert usage is None
    mock_gemini.assert_not_called()

    with patch(
        "enrich_history.download_pdf",
        side_effect=pf.PdfInspectionError("PDF exceeded 26214400 bytes limit."),
    ):
        entry2, usage2 = eh._process_l2_candidate(
            site_id="0001",
            establishment_name="ACME",
            timeline_item=item,
            pdfs_l2_dir=tmp_path,
            api_key="fake",
            model="gemini-3.5-flash",
            endpoint="vertex-express",
            thinking_budget=256,
        )
    assert entry2["ocr_status"] == "SKIPPED_OVERSIZED"
    assert usage2 is None


def test_compute_enforcement_status_primary_sanction_and_fractional_deadlines() -> None:
    """Primary sanctions resolve to SANCTIONED; fractional/month-end deadlines compute cleanly."""
    sanc_rec = _make_base_record(
        act_type="SANCTION_FINE_OR_SUSPENSION",
        act_date="2026-04-01",
    )
    status = eh.compute_enforcement_status(sanc_rec, [], reference_date="2026-12-11")
    assert status["code"] == "SANCTIONED"
    assert status["sanction_date"] == "2026-04-01"

    # Month-end clamping (2026-01-31 + 1 month => 2026-02-28) and fractional months (0.5 => +15d)
    frac_rec = _make_base_record(
        act_date="2026-01-31",
        non_conformities=[
            {
                "category": "FIRE_SAFETY_SPRINKLER",
                "severity": "MAJOR",
                "summary": "Immediate check",
                "compliance_deadline_date": None,
                "compliance_deadline_months": 0.5,
                "referenced_article": "Art. 1",
                "source_pdf_page": 1,
            },
            {
                "category": "OTHER",
                "severity": "MINOR",
                "summary": "Monthly check",
                "compliance_deadline_date": None,
                "compliance_deadline_months": 1,
                "referenced_article": "Art. 2",
                "source_pdf_page": 1,
            },
        ],
    )
    frac_status = eh.compute_enforcement_status(frac_rec, [], reference_date=date(2026, 2, 10))
    assert frac_status["earliest_deadline_date"] == "2026-02-15"
    assert frac_status["code"] == "OPEN"


def test_l2_batch_writes_periodic_cache_checkpoints(tmp_path: Path) -> None:
    """_run_l2_batch persists l2_ocr_cache.json at every CACHE_CHECKPOINT_INTERVAL and at end."""
    cache_path = tmp_path / "l2_ocr_cache.json"
    pending = {
        f"https://www.georisques.gouv.fr/webappReport/ws/installations/inspection/i{i}": (
            "0001",
            "ACME",
            {
                "act_type": "INSPECTION_REPORT",
                "source_pdf_url": f"https://www.georisques.gouv.fr/webappReport/ws/installations/inspection/i{i}",
            },
        )
        for i in range(3)
    }
    fake_result = (
        {
            "ocr_status": "EXTRACTED",
            "source_pdf_pages": 4,
            "source_pdf_is_scanned": False,
            "ocr_summary": eh.sanitize_l2_ocr_summary(
                {"summary": "RAS", "inspector_followup": "COMPLIANT"}
            ),
            "usage": {
                "promptTokenCount": 100,
                "candidatesTokenCount": 20,
                "thoughtsTokenCount": 10,
            },
        },
        {
            "site_id": "0001",
            "act_type": "INSPECTION_REPORT",
            "url": "https://www.georisques.gouv.fr/doc",
            "pages": 4,
            "is_scanned": False,
            "promptTokenCount": 100,
            "candidatesTokenCount": 20,
            "thoughtsTokenCount": 10,
        },
    )
    cache: dict[str, dict[str, Any]] = {}
    with (
        patch.object(eh, "CACHE_CHECKPOINT_INTERVAL", 2),
        patch("enrich_history._process_l2_candidate", return_value=fake_result),
        patch("enrich_history._write_json_atomic", wraps=eh._write_json_atomic) as mock_write,
    ):
        usage_rows, errors, _ = eh._run_l2_batch(
            pending_tasks=pending,
            l2_cache=cache,
            l2_cache_path=cache_path,
            pdfs_l2_dir=tmp_path / "pdfs",
            api_key="fake",
            model="gemini-3.5-flash",
            endpoint="vertex-express",
            thinking_budget=256,
            max_workers=1,
        )

    assert len(usage_rows) == 3
    assert errors == []
    # 1 mid-run checkpoint at item #2 + 1 final write at completion = 2 writes
    assert mock_write.call_count == 2
    assert cache_path.is_file()


def test_parse_args_supports_all_required_cli_flags() -> None:
    """CLI argument parser exposes every locked flag with expected defaults."""
    defaults = eh._parse_args([])
    assert defaults.max_inspections_per_site == 2
    assert defaults.max_workers == 5
    assert defaults.thinking_budget == 256
    assert defaults.skip_l2 is False

    custom = eh._parse_args(
        [
            "--input-bundle",
            "in.json",
            "--output-bundle",
            "out.json",
            "--data-dir",
            "data/custom",
            "--max-inspections-per-site",
            "3",
            "--max-workers",
            "4",
            "--thinking-budget",
            "128",
            "--skip-l2",
        ]
    )
    assert custom.input_bundle == Path("in.json")
    assert custom.output_bundle == Path("out.json")
    assert custom.data_dir == Path("data/custom")
    assert custom.max_inspections_per_site == 3
    assert custom.max_workers == 4
    assert custom.thinking_budget == 128
    assert custom.skip_l2 is True
    assert defaults.max_timeline_items is None


def test_compact_record_for_export_is_lossless_and_schema_valid() -> None:
    """Lossless compaction keeps all timeline events while stripping redundant defaults/nulls."""
    primary_url = "https://www.georisques.gouv.fr/webappReport/ws/installations/document/apmd_01"
    insp_url = "https://www.georisques.gouv.fr/webappReport/ws/installations/inspection/insp_01"
    cons_url = "https://www.georisques.gouv.fr/webappReport/ws/installations/document/cons_01"

    rec = _make_base_record(source_pdf_url=primary_url)
    rec["site_profile"] = {
        "activity_status": "En exploitation",
        "is_national_priority": True,
        "dreal_service": "DREAL",
        "naf_code": "46",
    }
    rec["rubriques_detailed"] = [
        {
            "code": "1510",
            "alinea": None,
            "nature": "Entrepôts",
            "regime": "AUTORISATION",
            "quantity": 25000.0,
            "unit": "m2",
            "status_date": None,
        }
    ]
    rec["site_stats"] = {
        "inspections_total": 1,
        "inspections_2025_2026": 1,
        "acts_total": 2,
        "apmd_total": 1,
        "lifting_total": 0,
        "sanction_total": 0,
        "apc_total": 1,
        "last_inspection_date": "2026-06-01",
        "first_record_date": "2025-08-14",
        "ocr_documents_count": 2,
        "latest_inspection_major_nc": 2,
    }
    rec["enforcement_status"] = {
        "code": "OVERDUE",
        "label_fr": "Échéance dépassée (sans levée publiée)",
        "earliest_deadline_date": "2026-09-10",
        "lifted_date": None,
        "sanction_date": None,
        "evidence_pdf_url": primary_url,
    }
    rec["timeline"] = [
        {
            "date": "2026-06-01",
            "act_type": "INSPECTION_REPORT",
            "title": "Rapport d'inspection DREAL",
            "source_pdf_url": insp_url,
            "ocr_status": "EXTRACTED",
            "source_pdf_pages": 8,
            "source_pdf_is_scanned": False,
            "ocr_summary": {
                "summary": "Contrôle incendie.",
                "major_non_conformities_count": 2,
                "minor_observations_count": None,
                "inspector_followup": "PROPOSED_APMD",
                "themes": ["Incendie"],
                "lifted_apmd_date": None,
                "sanction_amount_eur": None,
                "daily_astreinte_eur": None,
                "source_pdf_page": 2,
            },
        },
        {
            "date": "2026-03-10",
            "act_type": "APMD_FORMAL_NOTICE",
            "title": "AP mise en demeure",
            "source_pdf_url": primary_url,
            "ocr_status": "PRIMARY_APMD",
            "source_pdf_pages": 4,
            "source_pdf_is_scanned": True,
        },
        {
            "date": "2025-08-14",
            "act_type": "APC_COMPLEMENTARY_ORDER",
            "title": "AP mesures conservatoires",
            "source_pdf_url": cons_url,
            "ocr_status": "NOT_SELECTED",
        },
    ]

    compacted = eh.compact_record_for_export(rec)
    assert len(compacted["timeline"]) == 3
    assert eh.validate_enriched_record(compacted) == []
    assert es.validate_record(compacted) == []

    # Null keys omitted in rubriques_detailed and ocr_summary
    assert "alinea" not in compacted["rubriques_detailed"][0]
    assert "status_date" not in compacted["rubriques_detailed"][0]
    assert compacted["rubriques_detailed"][0]["quantity"] == 25000.0

    tl_insp, tl_primary, tl_cons = compacted["timeline"]
    # Generic titles stripped; distinct specialized title preserved
    assert "title" not in tl_insp
    assert "title" not in tl_primary
    assert tl_cons["title"] == "AP mesures conservatoires"
    # Default NOT_SELECTED omitted; non-default statuses preserved
    assert tl_insp["ocr_status"] == "EXTRACTED"
    assert tl_primary["ocr_status"] == "PRIMARY_APMD"
    assert "ocr_status" not in tl_cons
    # Null keys omitted in ocr_summary
    assert "lifted_apmd_date" not in tl_insp["ocr_summary"]
    assert "sanction_amount_eur" not in tl_insp["ocr_summary"]
    assert tl_insp["ocr_summary"]["major_non_conformities_count"] == 2

    # Optional explicit max_timeline_items cap preserves PRIMARY_APMD and EXTRACTED items
    capped = eh.compact_record_for_export(rec, max_timeline_items=2)
    assert len(capped["timeline"]) == 2
    assert {item["source_pdf_url"] for item in capped["timeline"]} == {primary_url, insp_url}


def test_is_readable_native_text_rejects_broken_tounicode_cmap_soup() -> None:
    """Broken ToUnicode CMap punctuation soup and tiny text layers fail readability checks."""
    readable_fr = (
        "Direction regionale de l'environnement, de l'amenagement et du logement. "
        "Rapport d'inspection ICPE suite a la visite du site industriel le 12 janvier 2026."
    )
    broken_soup = "+ , 4 ! \" #$%&' ()*#* +,-./0123456789:;<=>?@ [\\]^_`{|}~ " * 40

    assert eh.is_readable_native_text(readable_fr) is True
    assert eh.is_readable_native_text("short text") is False
    assert eh.is_readable_native_text("") is False
    assert eh.is_readable_native_text(broken_soup) is False


def test_broken_tounicode_pdf_falls_back_to_inline_ocr(tmp_path: Path) -> None:
    """Non-scanned PDFs with garbled ToUnicode text fall back to inline PDF OCR."""
    broken_soup = "+ , 4 ! \" #$%&' ()*#* 0123456789 ;:<=>?@ [\\]^_`{|}~ A " * 45
    item = {
        "date": "2026-01-12",
        "act_type": "INSPECTION_REPORT",
        "title": "Rapport d'inspection DREAL",
        "source_pdf_url": "https://www.georisques.gouv.fr/webappReport/ws/installations/inspection/garbled",
    }

    payload = eh.build_l2_gemini_payload(
        establishment_name="ACME",
        site_id="0003013111",
        timeline_item=item,
        is_scanned=False,
        page_count=6,
        pdf_text=broken_soup,
        pdf_bytes=b"%PDF-1.7\nreal binary pdf",
        thinking_budget=256,
    )
    parts = payload["contents"][0]["parts"]
    assert any(part.get("inlineData", {}).get("mimeType") == "application/pdf" for part in parts)
    assert all("--- PDF TEXT ---" not in part.get("text", "") for part in parts)

    garbled_pdf = tmp_path / "garbled.pdf"
    garbled_pdf.write_bytes(b"%PDF-1.7\nreal binary pdf")
    native_metrics = pf.PdfMetrics(
        file_path=str(garbled_pdf),
        size_bytes=120_000,
        page_count=6,
        extracted_chars=len("".join(broken_soup.split())),
        chars_per_page=350.0,
        is_scanned=False,
        pii_email_hits=0,
        pii_phone_hits=0,
    )
    fake_gemini = (
        {
            "summary": "Contrôle des rejets aqueux et rétentions.",
            "major_non_conformities_count": 1,
            "minor_observations_count": 2,
            "inspector_followup": "PROPOSED_APMD",
            "themes": ["Eau / Rejets"],
            "lifted_apmd_date": None,
            "sanction_amount_eur": None,
            "daily_astreinte_eur": None,
            "source_pdf_page": 3,
        },
        {"promptTokenCount": 2100, "candidatesTokenCount": 120, "thoughtsTokenCount": 60},
    )
    captured_payloads: list[dict[str, Any]] = []

    def fake_call(
        payload: dict[str, Any],
        api_key: str,
        model: str = es.DEFAULT_GEMINI_MODEL,
        endpoint: str = es.DEFAULT_GEMINI_ENDPOINT,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        captured_payloads.append(payload)
        return fake_gemini

    with (
        patch("enrich_history.download_pdf", return_value=garbled_pdf),
        patch("enrich_history.inspect_pdf", return_value=native_metrics),
        patch("enrich_history._extract_native_pdf_text", return_value=broken_soup),
        patch("enrich_history.call_gemini_api_with_usage", side_effect=fake_call),
    ):
        entry, usage = eh._process_l2_candidate(
            site_id="0003013111",
            establishment_name="ACME",
            timeline_item=item,
            pdfs_l2_dir=tmp_path,
            api_key="fake",
            model="gemini-3.5-flash",
            endpoint="vertex-express",
            thinking_budget=256,
        )

    assert entry["ocr_status"] == "EXTRACTED"
    assert entry["source_pdf_is_scanned"] is True
    assert usage is not None and usage["is_scanned"] is True
    assert len(captured_payloads) == 1
    assert any(
        part.get("inlineData", {}).get("mimeType") == "application/pdf"
        for part in captured_payloads[0]["contents"][0]["parts"]
    )
