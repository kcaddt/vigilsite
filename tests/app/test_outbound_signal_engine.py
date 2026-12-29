"""Unit and integration tests for outbound models, signal engine, and zero-EUR enrichment.

Uses real ``build_catalog_from_records()`` SQLite / ``.sqlite.gz`` fixtures and
``httpx.MockTransport`` mocks so zero live network calls are ever made.
"""

from __future__ import annotations

import gzip
import json
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

import httpx
import pytest
from pydantic import ValidationError as PydanticValidationError

from vigilsite.catalog.builder import build_catalog_from_records
from vigilsite.exceptions import CatalogUnavailableError, VigilSiteError
from vigilsite.outbound.enrichment import (
    DINUM_MIN_INTERVAL_S,
    DinumCorporateProfile,
    DinumEnricher,
    audit_domain_mx_gateway,
    build_linkedin_people_search_url,
    classify_mx_hosts,
    clean_company_name_for_search,
    extract_corporate_parent,
    recommended_channel_for_mx,
    resolve_linkedin_search_url,
)
from vigilsite.outbound.models import (
    OutboundAccount,
    OutboundDraftBundle,
    OutboundLead,
    OutboundPolicyError,
    OutboundSignal,
    compute_lead_id,
    is_safe_linkedin_url,
)
from vigilsite.outbound.signal_engine import (
    SignalEngineConfig,
    detect_be_command_signal,
    detect_operator_mismatch,
    extract_outbound_signals,
    is_domain_suppressed,
    is_low_wtp_noise,
    is_readable_native_text,
    scan_native_inspection_text,
    select_diverse_top_k,
)

RUN_DATE = date(2026, 12, 29)
GEO_PREFIX = "https://www.georisques.gouv.fr/webappReport/ws/installations/document"


def _make_catalog_record(
    *,
    site_id: str,
    siret: str | None = "31481650500023",
    siren: str | None = None,
    name: str = "ACME INDUSTRIE",
    city: str = "Lyon",
    dept: str = "69",
    regime: str = "AUTORISATION",
    seveso_status: str = "NON_SEVESO",
    is_ied: bool = False,
    is_national_priority: bool = False,
    rubriques_detailed: list[dict[str, Any]] | None = None,
    rubriques_codes: list[str] | None = None,
    status_code: str = "OPEN",
    act_date: str = "2026-12-15",
    deadline_date: str | None = "2027-03-15",
    lifted_date: str | None = None,
    sanction_date: str | None = None,
    suspension_risk: bool = False,
    primary_pdf_url: str | None = None,
    non_conformities: list[dict[str, Any]] | None = None,
    timeline: list[dict[str, Any]] | None = None,
    ai_summary: str = "",
) -> dict[str, Any]:
    """Build a raw Géorisques record accepted by ``build_catalog_from_records``."""
    pdf_url = primary_pdf_url or f"{GEO_PREFIX}/doc_{site_id}"
    resolved_siren = siren if siren is not None else (siret[:9] if siret else None)
    default_timeline = [
        {
            "date": act_date,
            "act_type": (
                "SANCTION_FINE_OR_SUSPENSION"
                if status_code == "SANCTIONED"
                else "APMD_FORMAL_NOTICE"
            ),
            "title": "APMD",
            "source_pdf_url": pdf_url,
        }
    ]
    return {
        "site_id": site_id,
        "siret": siret,
        "siren": resolved_siren,
        "establishment_name": name,
        "location": {
            "address": "10 rue Industrielle",
            "postal_code": "69001",
            "municipality": city,
            "department": dept,
        },
        "classification": {
            "regime": regime,
            "seveso_status": seveso_status,
            "is_ied": is_ied,
            "rubriques": rubriques_codes or [],
        },
        "site_profile": {
            "dreal_service": "DREAL Auvergne-Rhône-Alpes",
            "activity_status": "En fonctionnement",
            "is_national_priority": is_national_priority,
        },
        "enforcement_status": {
            "code": status_code,
            "label_fr": "En cours",
            "earliest_deadline_date": deadline_date,
            "lifted_date": lifted_date,
            "sanction_date": sanction_date,
            "evidence_pdf_url": pdf_url,
        },
        "financial_exposure": {
            "suspension_risk": suspension_risk,
            "has_fine_or_astreinte": status_code == "SANCTIONED",
        },
        "act_date": act_date,
        "source_pdf_url": pdf_url,
        "ai_summary": ai_summary,
        "rubriques_detailed": rubriques_detailed or [],
        "non_conformities": non_conformities or [],
        "timeline": timeline if timeline is not None else default_timeline,
    }


def _make_signal(
    *,
    site_id: str,
    score: int,
    angle: Any,
    act_date: date = date(2026, 12, 20),
) -> OutboundSignal:
    """Create a minimal valid ``OutboundSignal`` for ranking/diversity unit tests."""
    return OutboundSignal(
        site_id=site_id,
        catalog_site_name=f"Site {site_id}",
        act_date=act_date,
        primary_pdf_url=f"{GEO_PREFIX}/{site_id}",
        score=score,
        angle=angle,
    )


# ---------------------------------------------------------------------------
# 1. Domain Models & Contract Validation
# ---------------------------------------------------------------------------


def test_models_policy_error_and_compute_lead_id() -> None:
    """OutboundPolicyError inherits VigilSiteError and compute_lead_id is deterministic."""
    err = OutboundPolicyError("Resend cold outreach blocked")
    assert isinstance(err, VigilSiteError)
    assert err.error_code == "OUTBOUND_POLICY_ERROR"

    lead_id_a = compute_lead_id("0007201587", date(2026, 12, 10))
    lead_id_b = compute_lead_id(" 0007201587 ", date(2026, 12, 10))
    lead_id_c = compute_lead_id("0007201587", date(2026, 12, 11))
    assert len(lead_id_a) == 16
    assert lead_id_a == lead_id_b
    assert lead_id_a != lead_id_c
    assert all(ch in "0123456789abcdef" for ch in lead_id_a)

    with pytest.raises(ValueError, match="site_id"):
        compute_lead_id("   ", date(2026, 12, 10))


def test_models_frozen_and_strict_georisques_url_and_domain_validation() -> None:
    """OutboundSignal, OutboundLead, and OutboundAccount enforce URL, domain, and UTC rules."""
    sig = OutboundSignal(
        site_id="0007201587",
        siret="52303597000020",
        siren="523035970",
        catalog_site_name="CARTOL INDUSTRIE",
        company_domain="  ACME.FR. ",
        act_date=date(2026, 12, 10),
        primary_pdf_url="https://georisques.gouv.fr/webappReport/doc1",
        extra_act_urls=("https://www.georisques.gouv.fr/webappReport/doc2",),
    )
    assert sig.company_domain == "acme.fr"
    frozen_attr = "score"
    with pytest.raises(PydanticValidationError):
        setattr(sig, frozen_attr, 99)

    for bad_url in (
        "http://www.georisques.gouv.fr/doc.pdf",
        "https://evil.example.com/doc.pdf",
        "https://user:pass@www.georisques.gouv.fr/doc.pdf",
        "https://www.georisques.gouv.fr/doc.pdf\r\nInjected: 1",
    ):
        with pytest.raises(PydanticValidationError):
            OutboundSignal(
                site_id="0007201587",
                catalog_site_name="CARTOL INDUSTRIE",
                act_date=date(2026, 12, 10),
                primary_pdf_url=bad_url,
            )

    naive_dt = datetime(2026, 12, 29, 8, 0, 0)
    drafts = OutboundDraftBundle(
        email_subject="Test",
        email_t1_body="Body ICPE Georisques",
        linkedin_dm_t1="En parallele de mon poste, ICPE Georisques",
        followup_r1_body="Relance",
        breakup_body="Breakup",
        mailto_url="mailto:?subject=Test&body=Body",
        linkedin_search_url="https://www.linkedin.com/search/results/people/?keywords=test",
        lint_passed=True,
    )
    lead = OutboundLead(
        lead_id=compute_lead_id("0007201587", date(2026, 12, 10)),
        period_key="2026-W53",
        signal=sig,
        drafts=drafts,
        created_at=naive_dt,
        updated_at=naive_dt,
    )
    assert lead.created_at.tzinfo == UTC

    account = OutboundAccount(
        account_id="acc_01",
        company_name="Burgeap Test",
        domain="EXAMPLE.FR.",
        archetype="SSP",
        target_role="Directeur Technique SSP",
        created_at=naive_dt,
    )
    assert account.domain == "example.fr"
    assert account.created_at.tzinfo == UTC

    with pytest.raises(PydanticValidationError):
        OutboundAccount(
            account_id="acc_02",
            company_name="Bad",
            domain="https://example.fr/path",
            archetype="SSP",
            target_role="CEO",
            created_at=naive_dt,
        )


def test_outbound_account_optional_contact_fields_validation() -> None:
    """OutboundAccount validates optional Firestore-only contact fields strictly."""
    now = datetime(2026, 12, 29, 8, 0, tzinfo=UTC)

    # Defaults to None and maps empty/space-only strings to None.
    empty_acc = OutboundAccount(
        account_id="acc_empty",
        company_name="Horizon SSP",
        domain="horizon-ssp.fr",
        archetype="SSP",
        target_role="Directeur Technique SSP",
        contact_name="   ",
        contact_email="  ",
        contact_linkedin_url=" ",
        created_at=now,
    )
    assert empty_acc.contact_name is None
    assert empty_acc.contact_email is None
    assert empty_acc.contact_linkedin_url is None

    # Valid contact fields are normalized cleanly.
    valid_acc = OutboundAccount(
        account_id="acc_valid",
        company_name="Horizon SSP",
        domain="horizon-ssp.fr",
        archetype="SSP",
        target_role="Directeur Technique SSP",
        contact_name="  Camille Laurent  ",
        contact_email="  Camille.Laurent@Horizon-SSP.FR  ",
        contact_linkedin_url="https://fr.linkedin.com/in/camille-laurent/",
        created_at=now,
    )
    assert valid_acc.contact_name == "Camille Laurent"
    assert valid_acc.contact_email == "camille.laurent@horizon-ssp.fr"
    assert valid_acc.contact_linkedin_url == "https://fr.linkedin.com/in/camille-laurent/"
    assert is_safe_linkedin_url("https://linkedin.com/in/camille") is True
    assert is_safe_linkedin_url("https://www.linkedin.com/in/camille") is True

    # Negative contact_name tests: >120 chars, '@', control chars.
    for bad_name in (
        "a" * 121,
        "camille@horizon-ssp.fr",
        "Camille\r\nLaurent",
        "Camille\tLaurent",
        "Camille\x00Laurent",
    ):
        with pytest.raises(PydanticValidationError):
            OutboundAccount(
                account_id="acc_bad_name",
                company_name="Horizon SSP",
                domain="horizon-ssp.fr",
                archetype="SSP",
                target_role="Directeur",
                contact_name=bad_name,
                created_at=now,
            )

    # Negative contact_email tests: CR/LF, whitespace, control chars, invalid syntax.
    for bad_email in (
        "alice@corp.fr\r\nBcc:evil@x.fr",
        "alice@corp.fr\n",
        "alice@corp.fr\r",
        "alice@corp.fr\x00",
        "alice @corp.fr",
        "alice\t@corp.fr",
        "not-an-email",
        "alice@nodot",
        "alice@corp.fr?bcc=evil@x.fr",
        "alice@corp.fr,bob@corp.fr",
    ):
        with pytest.raises(PydanticValidationError):
            OutboundAccount(
                account_id="acc_bad_email",
                company_name="Horizon SSP",
                domain="horizon-ssp.fr",
                archetype="SSP",
                target_role="Directeur",
                contact_email=bad_email,
                created_at=now,
            )

    # Negative contact_linkedin_url tests: javascript:, http://, non-LinkedIn, creds, whitespace.
    for bad_url in (
        "javascript:alert(1)",
        "JAVASCRIPT:alert(1)",
        "http://www.linkedin.com/in/camille",
        "https://evil.com/in/camille",
        "https://evil-linkedin.com/in/camille",
        "https://linkedin.com.evil.com/in/camille",
        "https://.linkedin.com/in/camille",
        "https://user:pass@www.linkedin.com/in/camille",
        "https://www.linkedin.com@evil.com/in/camille",
        "https://www.linkedin.com\\@evil.com/in/camille",
        "https://www.linkedin.com:8443/in/camille",
        "https://www.linkedin.com/in/camille laurent",
        "https://www.linkedin.com/in/camille\r\nX-Inject: 1",
        "https://www.linkedin.com/in/camille\x00",
        "https://www.linkedin.com/in/" + ("a" * 500),
    ):
        assert is_safe_linkedin_url(bad_url) is False
        with pytest.raises(PydanticValidationError):
            OutboundAccount(
                account_id="acc_bad_li",
                company_name="Horizon SSP",
                domain="horizon-ssp.fr",
                archetype="SSP",
                target_role="Directeur",
                contact_linkedin_url=bad_url,
                created_at=now,
            )


# ---------------------------------------------------------------------------
# 2. Read-Only SQLite / Gzip Loader, FTS5 Rubriques Fallback & Pre-Extracted OCR
# ---------------------------------------------------------------------------


def test_signal_engine_reads_gzip_catalog_ocr_and_fts_rubriques(tmp_path: Path) -> None:
    """Reads .sqlite.gz read-only, propagates pre-extracted OCR, and falls back to sites_fts."""
    records = [
        _make_catalog_record(
            site_id="0008000001",
            siret="44455566600011",
            name="ENTREPOT LOGISTIQUE NORD",
            city="Lille",
            dept="59",
            rubriques_detailed=[],
            rubriques_codes=["1510"],
            act_date="2026-12-20",
            deadline_date="2027-02-20",
            suspension_risk=True,
            ai_summary="Synthèse OCR pré-indexée contact@site.fr sur l'entrepôt 1510.",
            non_conformities=[
                {
                    "category": "FIRE_SAFETY_SPRINKLER",
                    "severity": "MAJOR",
                    "summary": "Absence de bassin de confinement 06 12 34 56 78.",
                    "compliance_deadline_date": "2027-03-01",
                },
                {
                    "category": "RETENTION_CONTAINMENT",
                    "severity": "CRITICAL",
                    "summary": "Rétention critique non étanche sur cellule 3.",
                    "compliance_deadline_date": "2027-02-20",
                },
            ],
        )
    ]
    sqlite_path = tmp_path / "catalog.sqlite"
    build_catalog_from_records(records, sqlite_path, write_gzip=True)
    gz_path = tmp_path / "catalog.sqlite.gz"
    assert gz_path.is_file()

    result = extract_outbound_signals(
        gz_path,
        config=SignalEngineConfig(run_date=RUN_DATE),
    )
    assert len(result.signals) == 1
    sig = result.signals[0]
    assert sig.site_id == "0008000001"
    assert sig.rubriques == ("1510",)
    assert sig.primary_category == "FIRE_SAFETY_SPRINKLER"
    assert sig.deadline_date == date(2027, 2, 20)
    assert sig.suspension_risk is True
    assert sig.nc_count == 2
    assert sig.top_nc_summary == "Rétention critique non étanche sur cellule 3."
    assert "[REDACTED_EMAIL]" in sig.ai_summary
    assert "contact@site.fr" not in sig.ai_summary
    assert sig.angle == "ANGLE_B_REIT_INSURANCE_1510"
    assert "LOGISTICS_1510" in sig.reasons
    assert "SUSPENSION_RISK" in sig.reasons


def test_signal_engine_rejects_bad_header_missing_file_and_gzip_bomb(tmp_path: Path) -> None:
    """Enforces SQLite magic header check, missing-file error, and gzip size cap."""
    with pytest.raises(CatalogUnavailableError):
        extract_outbound_signals(
            tmp_path / "missing.sqlite",
            config=SignalEngineConfig(run_date=RUN_DATE),
        )

    bad_sqlite = tmp_path / "bad.sqlite"
    bad_sqlite.write_bytes(b"NOT A SQLITE DATABASE FILE")
    with pytest.raises(CatalogUnavailableError, match="header"):
        extract_outbound_signals(bad_sqlite, config=SignalEngineConfig(run_date=RUN_DATE))

    bomb_gz = tmp_path / "bomb.sqlite.gz"
    with gzip.open(bomb_gz, "wb") as gz:
        gz.write(b"0" * 5000)
    with pytest.raises(CatalogUnavailableError, match="size limit"):
        extract_outbound_signals(
            bomb_gz,
            config=SignalEngineConfig(run_date=RUN_DATE, max_uncompressed_bytes=2048),
        )


# ---------------------------------------------------------------------------
# 3. 1-Slot-Per-site_id Deduplication (ECM Regression)
# ---------------------------------------------------------------------------


def test_signal_engine_collapses_same_site_multi_pdf_acts_into_one_slot(tmp_path: Path) -> None:
    """Collapses two same-day APMD PDFs on site 0006114361 (ECM) into 1 slot + extra_act_urls."""
    url_primary = f"{GEO_PREFIX}/kSc0tVtEGfyoxp9bdL2JTah37JjJaWsW"
    url_secondary = f"{GEO_PREFIX}/ICyKuXEesZ8y89H2OwSX8dxY3r1taKoX"
    records = [
        _make_catalog_record(
            site_id="0006114361",
            siret="31481650500023",
            name="EC MAYET",
            city="Saint-Priest",
            dept="69",
            seveso_status="SEUIL_BAS",
            is_ied=True,
            act_date="2026-12-08",
            primary_pdf_url=url_primary,
            timeline=[
                {
                    "date": "2026-12-08",
                    "act_type": "APMD_FORMAL_NOTICE",
                    "title": "APMD document 1",
                    "source_pdf_url": url_primary,
                },
                {
                    "date": "2026-12-08",
                    "act_type": "APMD_FORMAL_NOTICE",
                    "title": "APMD document 2",
                    "source_pdf_url": url_secondary,
                },
            ],
        )
    ]
    db = tmp_path / "ecm.sqlite"
    build_catalog_from_records(records, db)

    ecm_profile = DinumCorporateProfile(
        siren="314816505",
        nom_complet="ELECTROLYSE ET CINTRAGE A. MAYET (ECM)",
        nature_juridique="5710",
        categorie_entreprise="PME",
        nombre_etablissements_ouverts=1,
        etat_administratif="A",
        parent_company_name="DBP HOLDING",
    )
    result = extract_outbound_signals(
        db,
        config=SignalEngineConfig(run_date=RUN_DATE),
        dinum_enricher=lambda _siren: ecm_profile,
    )
    assert len(result.signals) == 1
    sig = result.signals[0]
    assert sig.site_id == "0006114361"
    assert sig.primary_pdf_url == url_primary
    assert sig.extra_act_urls == (url_secondary,)
    assert sig.operator_mismatch is False
    assert sig.parent_company_name == "DBP HOLDING"
    assert result.excluded_counts.get("COLLAPSED_SAME_SITE_ACT") == 1


def test_same_site_collapse_prefers_sanction_over_apmd(tmp_path: Path) -> None:
    """When one site has both an APMD and a SANCTION in-window, SANCTION wins primary slot."""
    url_apmd = f"{GEO_PREFIX}/apmd_one"
    url_sanction = f"{GEO_PREFIX}/sanction_two"
    records = [
        _make_catalog_record(
            site_id="0006119999",
            siret="49988877700011",
            name="USINE SANCTIONNEE SAS",
            status_code="SANCTIONED",
            act_date="2026-12-18",
            sanction_date="2026-12-22",
            primary_pdf_url=url_apmd,
            timeline=[
                {
                    "date": "2026-12-18",
                    "act_type": "APMD_FORMAL_NOTICE",
                    "title": "APMD",
                    "source_pdf_url": url_apmd,
                },
                {
                    "date": "2026-12-22",
                    "act_type": "SANCTION_FINE_OR_SUSPENSION",
                    "title": "Arrêté amende administrative",
                    "source_pdf_url": url_sanction,
                },
            ],
        )
    ]
    db = tmp_path / "sanction_collapse.sqlite"
    build_catalog_from_records(records, db)

    result = extract_outbound_signals(db, config=SignalEngineConfig(run_date=RUN_DATE))
    assert len(result.signals) == 1
    sig = result.signals[0]
    assert sig.enforcement_kind == "SANCTION"
    assert sig.primary_pdf_url == url_sanction
    assert sig.extra_act_urls == (url_apmd,)


# ---------------------------------------------------------------------------
# 4. Operator-Mismatch Guard (CARTOL INDUSTRIE vs HEULIEZ SAS)
# ---------------------------------------------------------------------------


def test_operator_mismatch_cartol_vs_heuliez_preserves_names_and_blocks_angle_a(
    tmp_path: Path,
) -> None:
    """CARTOL INDUSTRIE with closed legacy SIRET HEULIEZ SAS flags mismatch & avoids Angle A."""
    records = [
        _make_catalog_record(
            site_id="0007201587",
            siret="52303597000020",
            name="CARTOL INDUSTRIE",
            city="Cerizay",
            dept="79",
            is_ied=True,
            act_date="2026-12-10",
            deadline_date="2027-03-10",
            non_conformities=[
                {
                    "category": "PFAS_HAZARDOUS_SUBSTANCES",
                    "severity": "CRITICAL",
                    "summary": "Confinement des fosses de cataphorèse et produits REACH.",
                    "compliance_deadline_date": "2027-03-10",
                }
            ],
        ),
        # Second historical site on same legacy SIREN to prove it still cannot hijack Angle A.
        _make_catalog_record(
            site_id="0007201599",
            siret="52303597000038",
            name="LEGACY SITE OLD",
            city="Cerizay",
            dept="79",
            act_date="2026-06-01",
        ),
    ]
    db = tmp_path / "cartol.sqlite"
    build_catalog_from_records(records, db)

    heuliez_profile = DinumCorporateProfile(
        siren="523035970",
        nom_complet="HEULIEZ SAS",
        nature_juridique="5710",
        categorie_entreprise="ETI",
        nombre_etablissements_ouverts=0,
        etat_administratif="C",
        parent_company_name="HOLDING BAELEN GAILLARD",
    )
    result = extract_outbound_signals(
        db,
        config=SignalEngineConfig(run_date=RUN_DATE),
        dinum_enricher=lambda _siren: heuliez_profile,
    )
    assert len(result.signals) == 1
    sig = result.signals[0]
    assert sig.site_id == "0007201587"
    assert sig.catalog_site_name == "CARTOL INDUSTRIE"
    assert sig.dinum_legal_name == "HEULIEZ SAS"
    assert sig.operator_mismatch is True
    assert sig.open_establishments == 0
    assert sig.parent_company_name is None
    assert sig.company_size is None
    assert sig.angle == "ANGLE_C_SSP_DEMAND"
    assert "OPERATOR_MISMATCH" in sig.reasons
    assert "MULTI_SITE_SIREN_2" not in sig.reasons


def test_detect_operator_mismatch_stopwords_and_zero_open_establishments() -> None:
    """Stopwords like SAS do not fake overlap; open_establishments == 0 always flags mismatch."""
    assert detect_operator_mismatch("ALPHA SAS", "BETA SAS", 3) is True
    assert detect_operator_mismatch("ACME USINE LYON", "ACME INDUSTRIE SAS", 0) is True
    assert (
        detect_operator_mismatch("EC MAYET", "ELECTROLYSE ET CINTRAGE A. MAYET (ECM)", 1) is False
    )
    assert detect_operator_mismatch("SOLVAY TAVAUX", None, None) is False


# ---------------------------------------------------------------------------
# 5. Window, LIFTED, Emitted URLs, Low-WTP Noise, EI/Public & Workspace Suppression
# ---------------------------------------------------------------------------


def test_signal_engine_exclusions_window_lifted_noise_ei_public_and_workspace_domain(
    tmp_path: Path,
) -> None:
    """Applies all eligibility filters and workspace-domain suppression accurately."""
    emitted_url = f"{GEO_PREFIX}/already_sent"
    records = [
        # 1. Year-2200 typo blocked (act_date > run_date).
        _make_catalog_record(
            site_id="0001000001",
            siret="30000000100011",
            name="FUTURE TYPO",
            seveso_status="SEUIL_HAUT",
            act_date="2200-01-01",
        ),
        # 2. Stale (>21d old) blocked.
        _make_catalog_record(
            site_id="0001000002",
            siret="30000000200011",
            name="STALE SITE",
            seveso_status="SEUIL_HAUT",
            act_date="2026-11-01",
        ),
        # 3. LIFTED blocked.
        _make_catalog_record(
            site_id="0001000003",
            siret="30000000300011",
            name="LIFTED SITE",
            seveso_status="SEUIL_HAUT",
            status_code="LIFTED",
            act_date="2026-12-20",
            lifted_date="2026-12-22",
        ),
        # 4. Already emitted URL blocked.
        _make_catalog_record(
            site_id="0001000004",
            siret="30000000400011",
            name="EMITTED SITE",
            seveso_status="SEUIL_HAUT",
            act_date="2026-12-20",
            primary_pdf_url=emitted_url,
        ),
        # 5. Low-WTP mono-site agri (21xx) blocked.
        _make_catalog_record(
            site_id="0001000005",
            siret="30000000500011",
            name="ELEVAGE PORCIN",
            rubriques_codes=["2102"],
            act_date="2026-12-20",
        ),
        # 6. Offline public SIREN starting with '2' blocked even when DINUM returns None.
        _make_catalog_record(
            site_id="0001000006",
            siret="21750001600019",
            name="COMMUNE DE TEST",
            seveso_status="SEUIL_BAS",
            act_date="2026-12-20",
        ),
        # 7. EI 1000 blocked via DINUM.
        _make_catalog_record(
            site_id="0001000007",
            siret="30000000700011",
            name="GARAGE INDIVIDUEL",
            seveso_status="SEUIL_BAS",
            act_date="2026-12-20",
        ),
        # 8. Public 7xxx blocked via DINUM.
        _make_catalog_record(
            site_id="0001000008",
            siret="30000000800011",
            name="SYNDICAT PUBLIC",
            seveso_status="SEUIL_BAS",
            act_date="2026-12-20",
        ),
        # 9. Active workspace domain suppressed.
        _make_catalog_record(
            site_id="0001000009",
            siret="30000000900011",
            name="CLIENT PILOTE SAS",
            seveso_status="SEUIL_HAUT",
            act_date="2026-12-20",
        ),
        # 10. Clean eligible Seveso industrial site kept!
        _make_catalog_record(
            site_id="0001000010",
            siret="30000001000011",
            name="CHIMIE PROPRE SAS",
            seveso_status="SEUIL_HAUT",
            is_ied=True,
            act_date="2026-12-22",
        ),
    ]
    db = tmp_path / "filters.sqlite"
    build_catalog_from_records(records, db)

    profiles: dict[str, DinumCorporateProfile] = {
        "300000007": DinumCorporateProfile(
            siren="300000007",
            nom_complet=None,
            nature_juridique="1000",
            is_individual_enterprise=True,
        ),
        "300000008": DinumCorporateProfile(
            siren="300000008",
            nom_complet="SYNDICAT PUBLIC",
            nature_juridique="7344",
            is_public_entity=True,
        ),
        "300000009": DinumCorporateProfile(
            siren="300000009",
            nom_complet="CLIENT PILOTE SAS",
            nature_juridique="5710",
            categorie_entreprise="ETI",
            nombre_etablissements_ouverts=8,
            etat_administratif="A",
        ),
        "300000010": DinumCorporateProfile(
            siren="300000010",
            nom_complet="CHIMIE PROPRE SAS",
            nature_juridique="5710",
            categorie_entreprise="GE",
            nombre_etablissements_ouverts=12,
            etat_administratif="A",
        ),
    }

    def _resolve_domain(siren: str | None, _name: str) -> str | None:
        if siren == "300000009":
            return "fr.client-pilote.fr"
        if siren == "300000010":
            return "chimie-propre.fr"
        return None

    result = extract_outbound_signals(
        db,
        config=SignalEngineConfig(run_date=RUN_DATE),
        emitted_urls=frozenset({emitted_url}),
        suppressed_domains=frozenset({"client-pilote.fr"}),
        dinum_enricher=lambda siren: profiles.get(siren),
        domain_resolver=_resolve_domain,
    )
    assert [s.site_id for s in result.signals] == ["0001000010"]
    assert result.signals[0].angle == "ANGLE_A_MULTI_SITE_HQ"
    assert result.excluded_counts["OUTSIDE_WINDOW"] == 2
    assert result.excluded_counts["LIFTED"] == 1
    assert result.excluded_counts["ALREADY_EMITTED"] == 1
    assert result.excluded_counts["AGRI_ONLY_21XX"] == 1
    assert result.excluded_counts["EXCLUDED_PUBLIC_SIREN_FALLBACK"] == 1
    assert result.excluded_counts["EXCLUDED_EI_1000"] == 1
    assert result.excluded_counts["EXCLUDED_PUBLIC_ENTITY_7XXX"] == 1
    assert result.excluded_counts["SUPPRESSED_WORKSPACE_DOMAIN"] == 1


def test_low_wtp_noise_and_domain_suppression_edge_cases() -> None:
    """Verify quarry/VHU noise filters, severity overrides, and exact subdomain matching."""
    assert (
        is_low_wtp_noise(
            rubriques=("2510", "2515"),
            is_ied=False,
            is_seveso=False,
            priorite_nationale=False,
            enforcement_kind="APMD",
            siren_site_count=1,
        )
        == "QUARRY_ONLY_251X"
    )
    assert (
        is_low_wtp_noise(
            rubriques=("2712",),
            is_ied=False,
            is_seveso=False,
            priorite_nationale=False,
            enforcement_kind="APMD",
            siren_site_count=1,
        )
        == "VHU_ONLY_2712"
    )
    # Multi-site or SANCTION bypasses low-WTP filter.
    assert (
        is_low_wtp_noise(
            rubriques=("2510",),
            is_ied=False,
            is_seveso=False,
            priorite_nationale=False,
            enforcement_kind="APMD",
            siren_site_count=2,
        )
        is None
    )
    assert (
        is_low_wtp_noise(
            rubriques=("2102",),
            is_ied=False,
            is_seveso=False,
            priorite_nationale=False,
            enforcement_kind="SANCTION",
            siren_site_count=1,
        )
        is None
    )

    suppressed = frozenset({"www.acme.fr"})
    assert is_domain_suppressed("acme.fr", suppressed) is True
    assert is_domain_suppressed("eu.acme.fr", suppressed) is True
    assert is_domain_suppressed("not-acme.fr", suppressed) is False
    assert is_domain_suppressed(None, suppressed) is False


def test_select_diverse_top_k_enforces_per_angle_cap_and_backfills() -> None:
    """Pass 1 caps each angle at per_angle_cap=6; Pass 2 backfills up to max_items=15."""
    signals = [
        *[
            _make_signal(site_id=f"ied_{i:02d}", score=100 - i, angle="ANGLE_B_INSURANCE_LAW_IED")
            for i in range(12)
        ],
        *[
            _make_signal(site_id=f"ssp_{i:02d}", score=50 - i, angle="ANGLE_C_SSP_DEMAND")
            for i in range(4)
        ],
        *[
            _make_signal(site_id=f"hq_{i:02d}", score=45 - i, angle="ANGLE_A_MULTI_SITE_HQ")
            for i in range(3)
        ],
    ]
    selected = select_diverse_top_k(signals, max_items=15, per_angle_cap=6)
    assert len(selected) == 15
    # All 4 SSP and all 3 HQ signals are preserved before backfilling 2 extra IED slots (6 + 2 = 8).
    angles = [s.angle for s in selected]
    assert angles.count("ANGLE_C_SSP_DEMAND") == 4
    assert angles.count("ANGLE_A_MULTI_SITE_HQ") == 3
    assert angles.count("ANGLE_B_INSURANCE_LAW_IED") == 8


# ---------------------------------------------------------------------------
# 6. Pure-Python Zero-OCR Native PDF BE_COMMAND_REQUIRED Helpers
# ---------------------------------------------------------------------------


def test_native_pdf_be_command_detection_and_pii_stripping(tmp_path: Path) -> None:
    """Detects BE orders, rejects corrupted text/solvent plans, and strips PII."""
    assert is_readable_native_text("short") is False
    assert is_readable_native_text("@#$%^&*()!~1234567890" * 15) is False

    prose = (
        "Rapport d'inspection DREAL du 12 novembre 2026 concernant le site industriel. "
        "L'exploitant doit transmettre un bon de commande signe aupres d'un bureau d'etudes "
        "pour le plan de gestion de la pollution des sols (NF X 31-620). "
        "Contact inspecteur: jean.dupont@dreal.gouv.fr ou 06 12 34 56 78. "
        "Etude precedente realisee par Burgeap et ERM dans un secteur ferme."
    )
    assert is_readable_native_text(prose) is True

    det = scan_native_inspection_text(prose)
    assert det.be_command_required is True
    assert "PO_OR_QUOTE_FOR_BE" in det.matched_signals
    assert "SSP_PLAN_GESTION_OR_DIAG" in det.matched_signals
    assert det.sanitized_excerpt is not None
    assert "@" not in det.sanitized_excerpt
    assert "06 12 34 56 78" not in det.sanitized_excerpt
    assert det.private_named_consultancies == ("burgeap", "erm")

    # False-positive guard: solvent plans and lowercase "ferme" must NOT trigger.
    non_be = detect_be_command_signal(
        "L'exploitant tient a jour son plan de gestion des solvants dans un batiment ferme."
    )
    assert non_be.be_command_required is False
    assert non_be.private_named_consultancies == ()

    # Integration with extract_outbound_signals via native_text_provider.
    records = [
        _make_catalog_record(
            site_id="0009000001",
            siret="41122233300011",
            name="METAL SURFACE SAS",
            act_date="2026-12-20",
            timeline=[
                {
                    "date": "2026-12-20",
                    "act_type": "APMD_FORMAL_NOTICE",
                    "title": "APMD",
                    "source_pdf_url": f"{GEO_PREFIX}/apmd_metal",
                },
                {
                    "date": "2026-11-12",
                    "act_type": "INSPECTION_REPORT",
                    "title": "Rapport inspection",
                    "source_pdf_url": f"{GEO_PREFIX}/insp_metal",
                },
            ],
            primary_pdf_url=f"{GEO_PREFIX}/apmd_metal",
        )
    ]
    db = tmp_path / "be.sqlite"
    build_catalog_from_records(records, db)

    result = extract_outbound_signals(
        db,
        config=SignalEngineConfig(run_date=RUN_DATE, min_score=30),
        native_text_provider=lambda _sid, _insp: prose,
    )
    assert len(result.signals) == 1
    sig = result.signals[0]
    assert sig.be_command_required is True
    assert sig.be_command_excerpt is not None
    assert sig.private_named_consultancies == ("burgeap", "erm")
    assert sig.angle == "ANGLE_C_SSP_DEMAND"


# ---------------------------------------------------------------------------
# 7. DINUM Corporate Enricher (Mocked httpx, Rate Limit, 30d Cache, Parent Filter)
# ---------------------------------------------------------------------------


def test_dinum_enricher_parent_filtering_rate_limit_and_30d_cache() -> None:
    """Mocks DINUM via httpx.MockTransport; verifies parent roles, zero PII, cache & throttle."""
    call_count = 0

    def _handler(request: httpx.Request) -> httpx.Response:
        nonlocal call_count
        call_count += 1
        siren = request.url.params.get("q", "")
        if siren == "552081317":
            return httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "siren": "552081317",
                            "nom_complet": "SOLVAY OPERATIONS FRANCE contact@solvay.com",
                            "nature_juridique": "5710",
                            "categorie_entreprise": "GE",
                            "nombre_etablissements_ouverts": 14,
                            "activite_principale": "20.14Z",
                            "etat_administratif": "A",
                            "dirigeants": [
                                {
                                    "type_dirigeant": "personne physique",
                                    "qualite": "Président",
                                    "nom": "DUPONT",
                                },
                                {
                                    "type_dirigeant": "personne morale",
                                    "qualite": "Commissaire aux comptes titulaire",
                                    "denomination": "DELOITTE & ASSOCIES",
                                },
                                {
                                    "type_dirigeant": "personne morale",
                                    "qualite": "Membre du conseil de surveillance",
                                    "denomination": "FONDS SURVEILLANCE SA",
                                },
                                {
                                    "type_dirigeant": "personne morale",
                                    "qualite": "Président",
                                    "denomination": "SOLVAY HOLDING FRANCE",
                                },
                            ],
                        }
                    ]
                },
            )
        if siren == "444000111":
            return httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "siren": "444000111",
                            "nom_complet": "JEAN MARTIN EI",
                            "nature_juridique": "1000",
                            "nombre_etablissements_ouverts": 1,
                        }
                    ]
                },
            )
        return httpx.Response(500, json={"error": "upstream"})

    now = [100.0]
    sleeps: list[float] = []

    def _clock() -> float:
        return now[0]

    def _sleep(seconds: float) -> None:
        sleeps.append(seconds)
        now[0] += seconds

    cache: dict[str, dict[str, Any]] = {}
    with httpx.Client(transport=httpx.MockTransport(_handler)) as client:
        enricher = DinumEnricher(
            http_client=client,
            min_interval_s=0.10,  # Clamped up to DINUM_MIN_INTERVAL_S (<= 4.5 req/s).
            cache=cache,
            clock=_clock,
            sleeper=_sleep,
        )
        p1 = enricher.enrich_siren("552081317", as_of_date=RUN_DATE)
        assert p1 is not None
        assert p1.parent_company_name == "SOLVAY HOLDING FRANCE"
        assert p1.nom_complet is not None and "@" not in p1.nom_complet
        assert call_count == 1

        # Second call within 30d hits cache without network call or sleep.
        p1_cached = enricher.enrich_siren("552081317", as_of_date=date(2027, 1, 15))
        assert p1_cached == p1
        assert call_count == 1
        assert sleeps == []

        # Second distinct SIREN immediately triggers throttle >= DINUM_MIN_INTERVAL_S.
        p2 = enricher.enrich_siren("444000111", as_of_date=RUN_DATE)
        assert p2 is not None
        assert p2.is_individual_enterprise is True
        assert p2.nom_complet is None  # Personal EI name strictly suppressed!
        assert call_count == 2
        assert len(sleeps) == 1
        assert sleeps[0] >= DINUM_MIN_INTERVAL_S

        # Cache expiry (> 30 days) triggers fresh fetch.
        p1_expired = enricher.enrich_siren("552081317", as_of_date=date(2027, 2, 15))
        assert p1_expired is not None
        assert call_count == 3

        # Upstream 500 degrades gracefully to None.
        assert enricher.enrich_siren("999888777", as_of_date=RUN_DATE) is None
        # Malformed SIREN never hits network.
        before = call_count
        assert enricher.enrich_siren("invalid", as_of_date=RUN_DATE) is None
        assert call_count == before

    # Direct unit test of extract_corporate_parent skipping auditors/supervisory boards.
    assert (
        extract_corporate_parent(
            [
                {
                    "type_dirigeant": "personne morale",
                    "qualite": "Commissaire aux comptes",
                    "denomination": "KPMG SA",
                }
            ]
        )
        is None
    )

    # External cache_getter / cache_setter integration (repository parity).
    external_store: dict[str, dict[str, Any]] = {}
    ext_calls = 0

    def _ext_handler(_request: httpx.Request) -> httpx.Response:
        nonlocal ext_calls
        ext_calls += 1
        return httpx.Response(
            200,
            json={
                "results": [
                    {
                        "siren": "600111222",
                        "nom_complet": "ACME GROUP SAS",
                        "nature_juridique": "5710",
                        "categorie_entreprise": "ETI",
                        "nombre_etablissements_ouverts": 6,
                    }
                ]
            },
        )

    with httpx.Client(transport=httpx.MockTransport(_ext_handler)) as ext_client:
        ext_enricher = DinumEnricher(
            http_client=ext_client,
            min_interval_s=0.0,
            cache_getter=lambda s, _d, _ttl: external_store.get(s),
            cache_setter=lambda s, prof, _d: external_store.__setitem__(s, prof),
        )
        first = ext_enricher.enrich_siren("600111222", as_of_date=RUN_DATE)
        second = ext_enricher.enrich_siren("600111222", as_of_date=RUN_DATE)
        assert first is not None and second == first
        assert ext_calls == 1
        assert "600111222" in external_store


# ---------------------------------------------------------------------------
# 8. Passive Cloudflare DoH MX Gateway Audit (Mocked httpx)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("mx_answers", "expected_gateway", "expected_channel"),
    [
        (["10 mx.mailinblack.com."], "MAILINBLACK", "LINKEDIN_FIRST"),
        (
            ["10 mx.mailinblack.com.", "20 acme-fr.mail.protection.outlook.com."],
            "MAILINBLACK",
            "LINKEDIN_FIRST",
        ),
        (["10 mxa-001234.gslb.pphosted.com."], "PROOFPOINT", "LINKEDIN_FIRST"),
        (["10 eu-smtp-inbound-1.mimecast.com."], "MIMECAST", "LINKEDIN_FIRST"),
        (["1 aspmx.l.google.com.", "5 alt1.aspmx.l.google.com."], "GOOGLE", "EMAIL_OR_LINKEDIN"),
        (
            ["0 acme-com.mail.protection.outlook.com."],
            "MICROSOFT_365",
            "EMAIL_OR_LINKEDIN",
        ),
        (["10 mx1.ovh.net."], "OTHER", "EMAIL_OR_LINKEDIN"),
        (["0 ."], "UNKNOWN", "EMAIL_OR_LINKEDIN"),
    ],
)
def test_audit_domain_mx_gateway_via_mocked_doh(
    mx_answers: list[str],
    expected_gateway: Any,
    expected_channel: Any,
) -> None:
    """Classifies Cloudflare DoH MX JSON responses and routes anti-spam to LINKEDIN_FIRST."""
    seen_urls: list[str] = []

    def _doh_handler(request: httpx.Request) -> httpx.Response:
        seen_urls.append(str(request.url))
        assert request.headers.get("accept") == "application/dns-json"
        return httpx.Response(
            200,
            json={
                "Status": 0,
                "Answer": [
                    {"name": "acme.fr.", "type": 15, "TTL": 300, "data": d} for d in mx_answers
                ],
            },
        )

    with httpx.Client(transport=httpx.MockTransport(_doh_handler)) as client:
        res = audit_domain_mx_gateway("ACME.FR", http_client=client)

    assert len(seen_urls) == 1
    assert "name=acme.fr" in seen_urls[0]
    assert "type=MX" in seen_urls[0]
    assert res.mx_gateway == expected_gateway
    assert res.recommended_channel == expected_channel


def test_audit_domain_mx_gateway_rejects_invalid_domains_and_handles_errors() -> None:
    """Invalid domains never trigger HTTP calls; DNS/HTTP failures degrade safely to UNKNOWN."""
    calls = 0

    def _fail_handler(_request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(503, text="unavailable")

    with httpx.Client(transport=httpx.MockTransport(_fail_handler)) as client:
        for bad in (None, "", "not a domain", "https://acme.fr", "../etc/passwd"):
            res = audit_domain_mx_gateway(bad, http_client=client)
            assert res.mx_gateway == "UNKNOWN"
            assert res.recommended_channel == "EMAIL_OR_LINKEDIN"
        assert calls == 0

        err_res = audit_domain_mx_gateway("acme.fr", http_client=client)
        assert calls == 1
        assert err_res.mx_gateway == "UNKNOWN"

    assert classify_mx_hosts(()) == "UNKNOWN"
    assert recommended_channel_for_mx("MAILINBLACK") == "LINKEDIN_FIRST"
    assert recommended_channel_for_mx("GOOGLE") == "EMAIL_OR_LINKEDIN"


# ---------------------------------------------------------------------------
# 9. Deterministic LinkedIn People Search URL Generator
# ---------------------------------------------------------------------------


def test_build_linkedin_people_search_url_by_angle_archetype_and_explicit_role() -> None:
    """Generates clean percent-encoded LinkedIn search URLs tailored by angle/archetype."""
    url_a = build_linkedin_people_search_url('CARTOL "INDUSTRIE"\r\n', "ANGLE_A_MULTI_SITE_HQ")
    parsed_a = urlsplit(url_a)
    assert parsed_a.scheme == "https"
    assert parsed_a.netloc == "www.linkedin.com"
    assert parsed_a.path == "/search/results/people/"
    kw_a = unquote(parse_qs(parsed_a.query)["keywords"][0])
    assert "Directeur HSE" in kw_a
    assert '"CARTOL INDUSTRIE"' in kw_a
    assert "\r" not in url_a and "\n" not in url_a

    # Segment-level France queries when no curated account company is passed.
    kw_1510 = unquote(
        parse_qs(
            urlsplit(build_linkedin_people_search_url(None, "ANGLE_B_REIT_INSURANCE_1510")).query
        )["keywords"][0]
    )
    assert kw_1510 == '("Asset Manager" OR "Directeur Technique") "logistique" France'

    kw_ied = unquote(
        parse_qs(urlsplit(build_linkedin_people_search_url("", "ANGLE_B_INSURANCE_LAW_IED")).query)[
            "keywords"
        ][0]
    )
    assert (
        kw_ied == '("Risques Industriels" OR "Souscripteur IARD" OR "Avocat Environnement") France'
    )

    kw_ssp = unquote(
        parse_qs(urlsplit(build_linkedin_people_search_url(None, "ANGLE_C_SSP_DEMAND")).query)[
            "keywords"
        ][0]
    )
    assert kw_ssp == '("Directeur Technique" OR "Sites et Sols Pollués") France'

    url_reit = build_linkedin_people_search_url(
        "PROLOGIS",
        "ANGLE_B_REIT_INSURANCE_1510",
        account_archetype="REIT_LOGISTICS",
    )
    kw_reit = unquote(parse_qs(urlsplit(url_reit).query)["keywords"][0])
    assert "Asset Manager" in kw_reit and '"PROLOGIS"' in kw_reit

    url_custom = build_linkedin_people_search_url(
        "AXA XL",
        "ANGLE_B_INSURANCE_LAW_IED",
        target_role="Souscripteur Risques Environnementaux",
    )
    kw_custom = unquote(parse_qs(urlsplit(url_custom).query)["keywords"][0])
    assert '"Souscripteur Risques Environnementaux" "AXA XL" France' == kw_custom
    # Confirm JSON serialization round-trip of OutboundSignal stays clean.
    raw = json.loads(
        _make_signal(site_id="0001", score=50, angle="ANGLE_A_MULTI_SITE_HQ").model_dump_json()
    )
    assert raw["site_id"] == "0001"


@pytest.mark.parametrize(
    ("catalog_name", "dinum_name", "operator_mismatch", "expected"),
    [
        (
            "LAFARGE Granulats (V.Maguelone)",
            "LAFARGE GRANULATS (LG)",
            False,
            "LAFARGE GRANULATS",
        ),
        (
            "LAFARGE Granulats (V.Maguelone)",
            None,
            False,
            "LAFARGE Granulats",
        ),
        (
            "MAISADOUR SCA - Haut Mauco",
            "MAISADOUR SOC COOP AGRICOLE",
            False,
            "MAISADOUR",
        ),
        (
            "MAISADOUR SCA - Haut Mauco",
            None,
            False,
            "MAISADOUR",
        ),
        (
            "VERRERIE ARC 1825",
            "VERRERIE ARC 1825",
            False,
            "VERRERIE ARC 1825",
        ),
        (
            "SUEZ Alternative Fuels & Energies",
            "SUEZ ALTERNATIVE FUELS & ENERGIES (SAFE)",
            False,
            "SUEZ ALTERNATIVE FUELS & ENERGIES",
        ),
        (
            "EC MAYET",
            "ELECTROLYSE ET CINTRAGE A. MAYET (ECM)",
            False,
            "ELECTROLYSE ET CINTRAGE A. MAYET",
        ),
        (
            "SICO",
            "SOC INDUSTRIEL CONDITIONNEMENT OPTIMISE (KING-PUCK-U2-SOPROMODE) (SICO)",
            False,
            "SOC INDUSTRIEL CONDITIONNEMENT OPTIMISE",
        ),
        (
            "COOP AGRI - Usine Nord",
            "COOP AGRI SOCIETE COOPERATIVE AGRICOLE",
            False,
            "COOP AGRI",
        ),
        (
            "ACME CHIMIE SAS - Site Lyon (69)",
            None,
            False,
            "ACME CHIMIE",
        ),
        (
            "CARTOL INDUSTRIE",
            "HEULIEZ SAS",
            True,
            "CARTOL INDUSTRIE",
        ),
    ],
)
def test_clean_company_name_for_search_live_examples_and_edge_cases(
    catalog_name: str,
    dinum_name: str | None,
    operator_mismatch: bool,
    expected: str,
) -> None:
    """Strips parenthetical aliases, plant suffixes, and legal forms safely."""
    sig = OutboundSignal(
        site_id="0001234567",
        catalog_site_name=catalog_name,
        dinum_legal_name=dinum_name,
        operator_mismatch=operator_mismatch,
        act_date=date(2026, 12, 20),
        primary_pdf_url=f"{GEO_PREFIX}/0001234567",
        angle="ANGLE_A_MULTI_SITE_HQ",
    )
    assert clean_company_name_for_search(sig) == expected


def test_resolve_linkedin_search_url_segment_hq_and_matched_account_precedence() -> None:
    """Angle B/C never leak plant names; matched_account LinkedIn URL takes precedence."""
    now = datetime(2026, 12, 29, 8, 0, tzinfo=UTC)

    # Angle B 1510 without matched_account -> clean segment query, NEVER VERESCENCE.
    sig_1510 = OutboundSignal(
        site_id="0001",
        catalog_site_name="VERESCENCE",
        dinum_legal_name="VERESCENCE FRANCE",
        act_date=date(2026, 12, 20),
        primary_pdf_url=f"{GEO_PREFIX}/0001",
        angle="ANGLE_B_REIT_INSURANCE_1510",
    )
    kw_1510 = unquote(
        parse_qs(urlsplit(resolve_linkedin_search_url(sig_1510)).query)["keywords"][0]
    )
    assert "VERESCENCE" not in kw_1510
    assert '"logistique" France' in kw_1510

    # Angle B IED without matched_account -> clean segment query, NEVER EURECAT FRANCE.
    sig_ied = OutboundSignal(
        site_id="0002",
        catalog_site_name="EURECAT FRANCE",
        dinum_legal_name="EURECAT FRANCE SAS",
        act_date=date(2026, 12, 20),
        primary_pdf_url=f"{GEO_PREFIX}/0002",
        angle="ANGLE_B_INSURANCE_LAW_IED",
    )
    kw_ied = unquote(parse_qs(urlsplit(resolve_linkedin_search_url(sig_ied)).query)["keywords"][0])
    assert "EURECAT" not in kw_ied
    assert "Souscripteur IARD" in kw_ied

    # Angle C SSP without matched_account -> clean segment query, NEVER CARTOL INDUSTRIE.
    sig_ssp = OutboundSignal(
        site_id="0003",
        catalog_site_name="CARTOL INDUSTRIE",
        dinum_legal_name="HEULIEZ SAS",
        operator_mismatch=True,
        act_date=date(2026, 12, 20),
        primary_pdf_url=f"{GEO_PREFIX}/0003",
        angle="ANGLE_C_SSP_DEMAND",
    )
    kw_ssp = unquote(parse_qs(urlsplit(resolve_linkedin_search_url(sig_ssp)).query)["keywords"][0])
    assert "CARTOL" not in kw_ssp
    assert "HEULIEZ" not in kw_ssp
    assert "Sites et Sols Pollués" in kw_ssp

    # With matched_account (no direct LinkedIn URL) -> searches curated company name.
    acc_search = OutboundAccount(
        account_id="acct_ssp_1",
        company_name="HORIZON SSP",
        domain="horizon-ssp.fr",
        archetype="SSP",
        target_role="Directeur Technique SSP",
        created_at=now,
    )
    kw_matched = unquote(
        parse_qs(urlsplit(resolve_linkedin_search_url(sig_ssp, acc_search)).query)["keywords"][0]
    )
    assert '"HORIZON SSP"' in kw_matched
    assert "CARTOL" not in kw_matched

    # With matched_account having contact_linkedin_url -> returns direct profile URL!
    direct_url = "https://www.linkedin.com/in/camille-laurent-ssp/"
    acc_direct = acc_search.model_copy(update={"contact_linkedin_url": direct_url})
    assert resolve_linkedin_search_url(sig_ssp, acc_direct) == direct_url

    # Angle A uses cleaned HQ name instead of plant suffix.
    sig_hq = OutboundSignal(
        site_id="0004",
        catalog_site_name="LAFARGE Granulats (V.Maguelone)",
        dinum_legal_name="LAFARGE GRANULATS (LG)",
        act_date=date(2026, 12, 20),
        primary_pdf_url=f"{GEO_PREFIX}/0004",
        angle="ANGLE_A_MULTI_SITE_HQ",
    )
    kw_hq = unquote(parse_qs(urlsplit(resolve_linkedin_search_url(sig_hq)).query)["keywords"][0])
    assert '"LAFARGE GRANULATS"' in kw_hq
    assert "Maguelone" not in kw_hq
    assert "(LG)" not in kw_hq
