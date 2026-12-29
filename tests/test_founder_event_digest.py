"""Unit and integration tests for the Weekly Founder Event-Driven Outbound Digest."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path
from typing import Any

import pytest
from census_2026 import DigestCandidate
from founder_event_digest import (
    BeSignalResult,
    DigestConfig,
    DigestError,
    DigestItem,
    DinumCorporateProfile,
    build_siren_site_history,
    build_weekly_digest,
    detect_be_command_signal,
    detect_filename_ssp_signal,
    detect_operator_mismatch,
    enrich_corporate_siren,
    is_low_wtp_noise,
    load_candidates,
    load_candidates_from_sqlite,
    main,
    render_markdown_digest,
    scan_candidate_inspection_pdf,
    score_candidate,
    select_diverse_top_k,
    write_digest_outputs,
)
from probe_and_fetch import PdfMetrics, UpstreamApiError


def _make_candidate(
    *,
    site_id: str = "0001000001",
    siret: str | None = "54201442800149",
    siren: str | None = "542014428",
    establishment_name: str | None = "ACME INDUSTRIE SAS",
    municipality: str | None = "Lyon",
    department_code: str = "69",
    regime: str = "AUTORISATION",
    is_seveso: bool = False,
    is_ied: bool = False,
    priorite_nationale: bool = False,
    rubriques: tuple[str, ...] = ("1510",),
    enforcement_kind: str = "APMD",
    act_date: str = "2026-09-18",
    url: str = "https://www.georisques.gouv.fr/webappReport/ws/installations/document/doc1",
    nom_fichier: str = "20260918_APMD_ACME",
    site_has_later_lifting: bool = False,
    recent_inspections: tuple[tuple[str, str], ...] = (),
) -> DigestCandidate:
    """Build a deterministic DigestCandidate fixture."""
    return DigestCandidate(
        site_id=site_id,
        regime=regime,
        siret=siret,
        siren=siren,
        establishment_name=establishment_name,
        municipality=municipality,
        department_code=department_code,
        is_metropolitan=True,
        is_seveso=is_seveso,
        seveso_status="SEUIL_HAUT" if is_seveso else "NON_SEVESO",
        is_ied=is_ied,
        priorite_nationale=priorite_nationale,
        rubriques=rubriques,
        document_id="doc-1",
        nom_fichier=nom_fichier,
        type_fichier="AP mise en demeure",
        enforcement_kind=enforcement_kind,
        act_type="APMD_FORMAL_NOTICE",
        act_date=act_date,
        url=url,
        georisques_date_maj="2026-09-20",
        site_has_later_lifting=site_has_later_lifting,
        site_has_later_sanction=False,
        recent_inspections=recent_inspections,
    )


def _make_corp(
    *,
    siren: str = "542014428",
    nom_complet: str = "ACME INDUSTRIE SAS",
    nature_juridique: str = "5710",
    categorie_entreprise: str | None = "ETI",
    nombre_etablissements_ouverts: int | None = 8,
    etat_administratif: str = "A",
    parent_company_name: str | None = "ACME HOLDING SA",
    is_individual_enterprise: bool = False,
    is_public_entity: bool = False,
) -> DinumCorporateProfile:
    """Build a deterministic DinumCorporateProfile fixture."""
    return DinumCorporateProfile(
        siren=siren,
        nom_complet=nom_complet,
        nature_juridique=nature_juridique,
        categorie_entreprise=categorie_entreprise,
        nombre_etablissements_ouverts=nombre_etablissements_ouverts,
        activite_principale="20.14Z",
        etat_administratif=etat_administratif,
        parent_company_name=parent_company_name,
        is_individual_enterprise=is_individual_enterprise,
        is_public_entity=is_public_entity,
    )


def _no_be_signal() -> BeSignalResult:
    """Return a clean negative BeSignalResult fixture."""
    return BeSignalResult(
        flag_be_command_required=False,
        matched_signals=(),
        source_inspection_date=None,
        source_inspection_url=None,
        sanitized_excerpt=None,
        private_named_consultancies=(),
        pdf_status="NOT_CHECKED",
    )


class TestLoadingAndHistory:
    """Verify JSONL loading across digest sidecar and legacy manifest formats."""

    def test_load_candidates_supports_legacy_manifest_and_deduplicates(
        self, tmp_path: Path
    ) -> None:
        legacy_row = {
            "site_id": "S1",
            "regime": "AUTORISATION",
            "siret": "54201442800149",
            "siren": "542014428",
            "department_code": "69",
            "is_metropolitan": True,
            "is_seveso": False,
            "seveso_status": "NON_SEVESO",
            "is_ied": True,
            "priorite_nationale": False,
            "rubriques": ["1510"],
            "document_id": "D1",
            "nom_fichier": "apmd.pdf",
            "type_fichier": "AP mise en demeure",
            "enforcement_kind": "APMD",
            "act_type": "APMD_FORMAL_NOTICE",
            "act_date": "2026-09-15",
            "url": "https://georisques.gouv.fr/d1.pdf",
            "georisques_date_maj": "2026-09-18",
            "site_has_later_lifting": False,
            "site_has_later_sanction": False,
        }
        sidecar_row = {
            **legacy_row,
            "establishment_name": "ACME SAS",
            "municipality": "Lyon",
            "recent_inspections": [
                ["2026-08-01", "https://georisques.gouv.fr/insp1.pdf"],
            ],
        }
        p_sidecar = tmp_path / "digest_candidates.jsonl"
        p_legacy = tmp_path / "manifest.jsonl"
        p_sidecar.write_text(json.dumps(sidecar_row) + "\n", encoding="utf-8")
        p_legacy.write_text(json.dumps(legacy_row) + "\n", encoding="utf-8")

        loaded = load_candidates([p_sidecar, p_legacy])
        assert len(loaded) == 1
        assert loaded[0].establishment_name == "ACME SAS"
        assert loaded[0].municipality == "Lyon"
        assert loaded[0].recent_inspections == (
            ("2026-08-01", "https://georisques.gouv.fr/insp1.pdf"),
        )

    def test_build_siren_site_history_enforces_no_lookahead(self) -> None:
        c_past_1 = _make_candidate(site_id="S1", siren="111222333", act_date="2026-03-01", url="u1")
        c_past_2 = _make_candidate(site_id="S2", siren="111222333", act_date="2026-09-15", url="u2")
        c_future = _make_candidate(site_id="S3", siren="111222333", act_date="2026-10-05", url="u3")
        history = build_siren_site_history([c_past_1, c_past_2, c_future], date(2026, 9, 21))
        assert history["111222333"] == {"S1", "S2"}


class TestNoiseAndFilenameSignals:
    """Verify low-WTP exclusions, overrides, and SSP filename cues."""

    @pytest.mark.parametrize(
        ("rubriques", "expected"),
        [
            (("2111", "2102"), "AGRI_ONLY_21XX"),
            (("2510", "2515", "2517"), "QUARRY_ONLY_251X"),
            (("2712",), "VHU_ONLY_2712"),
            (("1510", "2515"), None),
            (("2714",), None),
        ],
    )
    def test_low_wtp_noise_excludes_mono_site_low_signal(
        self, rubriques: tuple[str, ...], expected: str | None
    ) -> None:
        cand = _make_candidate(rubriques=rubriques, regime="ENREGISTREMENT")
        assert is_low_wtp_noise(cand, siren_site_count=1) == expected

    def test_low_wtp_noise_bypassed_for_high_severity_or_multi_site(self) -> None:
        agri = _make_candidate(rubriques=("2111",), is_ied=True)
        assert is_low_wtp_noise(agri, siren_site_count=1) is None

        quarry_multi = _make_candidate(rubriques=("2510",))
        assert is_low_wtp_noise(quarry_multi, siren_site_count=2) is None

        vhu_urgence = _make_candidate(rubriques=("2712",), enforcement_kind="URGENCE")
        assert is_low_wtp_noise(vhu_urgence, siren_site_count=1) is None

    @pytest.mark.parametrize(
        ("filename", "expected"),
        [
            ("20261209-DEC-RED_ApmdDiagESout_PlanGestionPollution", True),
            ("2026_09_18_APMED_Cessation_atteinte Environnementale", True),
            ("20261117 APMD substitution émulseur PFAS", True),
            ("20260413_APMED_2026-0090_Prescrip_réhabilit", True),
            ("20260916_APMD_Dickson_Constant_Wasquehal", False),
        ],
    )
    def test_detect_filename_ssp_signal(self, filename: str, expected: bool) -> None:
        assert detect_filename_ssp_signal(filename) is expected


class TestBeCommandRegexPrecision:
    """Verify BE_COMMAND_REQUIRED true positives and audited DREAL false positives."""

    @pytest.mark.parametrize(
        ("text", "expected_signal"),
        [
            (
                "L'exploitant devra fournir un bon de commande\nauprès d'un bureau d'étude "
                "pour la régularisation du site sous 2 mois.",
                "PO_OR_QUOTE_FOR_BE",
            ),
            (
                "Faire une mesure de bruit par un bureau d'étude "
                "(un devis ou un bon de commande signé est demandé par l'inspection).",
                "PO_OR_QUOTE_FOR_BE",
            ),
            (
                "Un devis validé auprès d'un organisme habilité devra être transmis sous 30 jours.",
                "PO_OR_QUOTE_FOR_BE",
            ),
            (
                "L'exploitant transmet un diagnostic des eaux souterraines et un "
                "plan de gestion de la pollution sous 3 mois.",
                "SSP_PLAN_GESTION_OR_DIAG",
            ),
            (
                "Les attestations de mise en sécurité requises dites ATTES-SECUR "
                "certifiées NF X 31-620 n'ont pas été produites.",
                "SSP_PLAN_GESTION_OR_DIAG",
            ),
            (
                "Une tierce expertise devra être réalisée dans un délai de 3 mois.",
                "TIERCE_EXPERTISE",
            ),
        ],
    )
    def test_be_command_true_positives(self, text: str, expected_signal: str) -> None:
        hit, signals, excerpt, _ = detect_be_command_signal(text)
        assert hit is True
        assert expected_signal in signals
        assert excerpt is not None

    @pytest.mark.parametrize(
        "false_positive_text",
        [
            # Multi-column pdftotext break for VOC solvent management plan (rubrique 2940).
            "Arrêté ministériel du\nplan de gestion\n02/02/1998, article\nde solvants 28-1.",
            # Boiler OTNOC plan under AM 03/08/2018.
            "Actions nationales 2026, OTNOC : plan de gestion des conditions "
            "d'exploitation autres que normales pour les chaudières.",
            # Hardware maintenance order to a generic vendor (fire detector).
            "Mise hors service d'un détecteur de la cellule A (remise en état prévue "
            "via une commande auprès d'un prestataire).",
            # Routine periodic inspection body without any BE order.
            "Le contrôle électrique Q18 a été réalisé par APAVE le 12/04/2025. "
            "Certificats CNPP présents. Guide INERIS applicable.",
        ],
    )
    def test_be_command_rejects_audited_false_positives(self, false_positive_text: str) -> None:
        hit, signals, _, consultancies = detect_be_command_signal(false_positive_text)
        assert hit is False
        assert signals == ()
        assert consultancies == ()

    def test_private_consultancies_exclude_control_bodies_and_strip_pii(self) -> None:
        text = (
            "L'étude de sols a été confiée à TAUW et BURGEAP. "
            "Contact: jean.dupont@example.com ou 06 12 34 56 78. "
            "Contrôle périodique APAVE et DEKRA. "
            "Fournir un bon de commande auprès d'un bureau d'étude sous 2 mois."
        )
        hit, signals, excerpt, consultancies = detect_be_command_signal(text)
        assert hit is True
        assert "PO_OR_QUOTE_FOR_BE" in signals
        assert excerpt is not None
        assert "jean.dupont@example.com" not in excerpt
        assert "06 12 34 56 78" not in excerpt
        assert set(consultancies) == {"burgeap", "tauw"}


class TestZeroOcrPdfScan:
    """Verify zero-OCR inspection PDF scanning handles scanned, corrupt, and native PDFs."""

    def test_scanned_and_corrupted_cmap_pdfs_are_skipped_without_ocr(self, tmp_path: Path) -> None:
        cand = _make_candidate(
            recent_inspections=(
                ("2026-08-15", "https://www.georisques.gouv.fr/webappReport/ws/insp/1"),
            )
        )
        dummy_pdf = tmp_path / "insp.pdf"
        dummy_pdf.write_bytes(b"%PDF-1.4\n")

        scanned = scan_candidate_inspection_pdf(
            cand,
            pdf_cache_dir=tmp_path,
            run_date=date(2026, 9, 21),
            downloader=lambda *_a, **_kw: dummy_pdf,
            inspector=lambda _p: PdfMetrics(str(dummy_pdf), 1000, 4, 20, 5.0, True, 0, 0),
            text_extractor=lambda _p: "",
        )
        assert scanned.pdf_status == "SCANNED_SKIPPED"
        assert scanned.flag_be_command_required is False

        corrupt = scan_candidate_inspection_pdf(
            cand,
            pdf_cache_dir=tmp_path,
            run_date=date(2026, 9, 21),
            downloader=lambda *_a, **_kw: dummy_pdf,
            inspector=lambda _p: PdfMetrics(str(dummy_pdf), 1000, 4, 800, 200.0, False, 0, 0),
            text_extractor=lambda _p: "!@#$%^&*()_+1234567890" * 20,
        )
        assert corrupt.pdf_status == "CORRUPTED_CMAP_SKIPPED"
        assert corrupt.flag_be_command_required is False

    def test_native_readable_pdf_hit_returns_sanitized_signal(self, tmp_path: Path) -> None:
        cand = _make_candidate(
            recent_inspections=(
                ("2026-08-15", "https://www.georisques.gouv.fr/webappReport/ws/insp/2"),
            )
        )
        dummy_pdf = tmp_path / "insp2.pdf"
        dummy_pdf.write_bytes(b"%PDF-1.4\n")
        native_text = (
            "Rapport d'inspection DREAL concernant le site industriel. " * 4
            + "L'exploitant devra transmettre sous deux mois un bon de commande "
            + "auprès d'un bureau d'études pour le diagnostic des eaux souterraines "
            + "(mail inspecteur@dreal.gouv.fr)."
        )
        res = scan_candidate_inspection_pdf(
            cand,
            pdf_cache_dir=tmp_path,
            run_date=date(2026, 9, 21),
            downloader=lambda *_a, **_kw: dummy_pdf,
            inspector=lambda _p: PdfMetrics(str(dummy_pdf), 2000, 4, 500, 125.0, False, 1, 0),
            text_extractor=lambda _p: native_text,
        )
        assert res.pdf_status == "NATIVE_HIT"
        assert res.flag_be_command_required is True
        assert "PO_OR_QUOTE_FOR_BE" in res.matched_signals
        assert res.sanitized_excerpt is not None
        assert "@" not in res.sanitized_excerpt


class TestDinumCorporateEnrichment:
    """Verify corporate parent extraction and EI/public-entity detection."""

    def test_enrich_corporate_siren_extracts_parent_and_flags_ei_and_public(self) -> None:
        def fake_fetch(url: str) -> dict[str, Any]:
            if "q=542014428" in url:
                return {
                    "results": [
                        {
                            "siren": "542014428",
                            "nom_complet": "ACME FRANCE SAS",
                            "nature_juridique": "5710",
                            "categorie_entreprise": "ETI",
                            "nombre_etablissements_ouverts": 12,
                            "activite_principale": "20.14Z",
                            "etat_administratif": "A",
                            "dirigeants": [
                                {
                                    "type_dirigeant": "personne physique",
                                    "nom": "DUPONT",
                                    "qualite": "Directeur général",
                                },
                                {
                                    "type_dirigeant": "personne morale",
                                    "denomination": "KPMG AUDIT",
                                    "siren": "775726417",
                                    "qualite": "Commissaire aux comptes titulaire",
                                },
                                {
                                    "type_dirigeant": "personne morale",
                                    "denomination": "ACME GROUP HOLDING",
                                    "siren": "301234567",
                                    "qualite": "Président",
                                },
                            ],
                        }
                    ]
                }
            if "q=252703111" in url:
                return {
                    "results": [
                        {
                            "siren": "252703111",
                            "nom_complet": "SYNDICAT MIXTE SETOM",
                            "nature_juridique": "7354",
                            "etat_administratif": "A",
                        }
                    ]
                }
            return {
                "results": [
                    {
                        "siren": "399111222",
                        "nom_complet": "JEAN MARTIN (EI)",
                        "nature_juridique": "1000",
                        "etat_administratif": "A",
                    }
                ]
            }

        corp = enrich_corporate_siren("542014428", fetch_json=fake_fetch)
        assert corp is not None
        assert corp.parent_company_name == "ACME GROUP HOLDING"
        assert corp.is_individual_enterprise is False
        assert corp.is_public_entity is False
        assert corp.categorie_entreprise == "ETI"
        assert corp.nombre_etablissements_ouverts == 12

        pub = enrich_corporate_siren("252703111", fetch_json=fake_fetch)
        assert pub is not None
        assert pub.is_public_entity is True

        ei = enrich_corporate_siren("399111222", fetch_json=fake_fetch)
        assert ei is not None
        assert ei.is_individual_enterprise is True

    def test_enrich_corporate_siren_ignores_foreign_n_siren_and_handles_errors(self) -> None:
        def fake_foreign(_url: str) -> dict[str, Any]:
            return {
                "results": [
                    {
                        "siren": "542014428",
                        "nom_complet": "SUBSIDIARY SAS",
                        "nature_juridique": "5710",
                        "dirigeants": [
                            {
                                "type_dirigeant": "personne morale",
                                "denomination": "FOREIGN PARENT GMBH",
                                "siren": "N",
                                "qualite": "Président",
                            }
                        ],
                    }
                ]
            }

        prof = enrich_corporate_siren("542014428", fetch_json=fake_foreign)
        assert prof is not None
        assert prof.parent_company_name == "FOREIGN PARENT GMBH"

        def failing(_url: str) -> dict[str, Any]:
            raise UpstreamApiError("timeout")

        assert enrich_corporate_siren("542014428", fetch_json=failing) is None


class TestScoringDiversityAndEndToEnd:
    """Verify scoring rubric, diversity caps, state dedup, and Zero-PII output guards."""

    def test_score_candidate_and_angle_priority(self) -> None:
        cand = _make_candidate(
            enforcement_kind="URGENCE",
            is_seveso=True,
            is_ied=True,
            rubriques=("1510", "4110"),
            priorite_nationale=True,
        )
        be_hit = BeSignalResult(
            flag_be_command_required=True,
            matched_signals=("PO_OR_QUOTE_FOR_BE",),
            source_inspection_date="2026-09-10",
            source_inspection_url="https://georisques.gouv.fr/insp",
            sanitized_excerpt="bon de commande bureau d'etude",
            private_named_consultancies=("tauw",),
            pdf_status="NATIVE_HIT",
        )
        score, reasons, angle = score_candidate(
            cand,
            siren_site_count=3,
            corporate=_make_corp(),
            filename_ssp=False,
            be_signal=be_hit,
        )
        # 40 (URGENCE) + 35 (3+ sites) + 30 (SEVESO) + 25 (BE) + 25 (1510)
        # + 20 (IED) + 10 (PN) + 10 (CHEM) + 5 (REGIME_A) = 200
        assert score == 200
        assert angle == "ANGLE_A_MULTI_SITE_HQ"
        assert "ACT_URGENCE" in reasons
        assert "MULTI_SITE_SIREN_3PLUS" in reasons
        assert "BE_COMMAND_REQUIRED" in reasons

    def test_select_diverse_top_k_enforces_per_angle_cap_then_backfills(self) -> None:
        items: list[DigestItem] = []
        # 8 ANGLE_B_INSURANCE_LAW_IED items (scores 80..73) + 2 ANGLE_C_SSP_DEMAND (scores 50, 49)
        for idx in range(8):
            items.append(
                DigestItem(
                    rank=0,
                    score=80 - idx,
                    angle="ANGLE_B_INSURANCE_LAW_IED",
                    reasons=("IED",),
                    candidate=_make_candidate(
                        site_id=f"B{idx}", url=f"https://georisques.gouv.fr/b{idx}"
                    ),
                    siren_distinct_sites_in_history=1,
                    corporate=None,
                    be_signal=_no_be_signal(),
                    filename_ssp_signal=False,
                )
            )
        for idx in range(2):
            items.append(
                DigestItem(
                    rank=0,
                    score=50 - idx,
                    angle="ANGLE_C_SSP_DEMAND",
                    reasons=("BE_COMMAND_REQUIRED",),
                    candidate=_make_candidate(
                        site_id=f"C{idx}", url=f"https://georisques.gouv.fr/c{idx}"
                    ),
                    siren_distinct_sites_in_history=1,
                    corporate=None,
                    be_signal=_no_be_signal(),
                    filename_ssp_signal=True,
                )
            )

        selected = select_diverse_top_k(items, max_items=7, per_angle_cap=5)
        assert len(selected) == 7
        # Both rare ANGLE_C items must survive ahead of the 6th-8th ANGLE_B items.
        assert sum(1 for item in selected if item.angle == "ANGLE_C_SSP_DEMAND") == 2
        assert [item.rank for item in selected] == list(range(1, 8))

    def test_build_weekly_digest_filters_ei_public_lifted_stale_and_dedups_runs(
        self, tmp_path: Path
    ) -> None:
        c_good = _make_candidate(
            site_id="S_GOOD",
            siren="542014428",
            act_date="2026-09-18",
            is_ied=True,
            rubriques=("1510",),
            url="https://georisques.gouv.fr/good.pdf",
        )
        c_stale = _make_candidate(
            site_id="S_STALE",
            siren="542014428",
            act_date="2026-08-01",  # > 21 days old, still counts in SIREN history!
            is_ied=True,
            url="https://georisques.gouv.fr/stale.pdf",
        )
        c_lifted = _make_candidate(
            site_id="S_LIFTED",
            siren="301234567",
            act_date="2026-09-19",
            site_has_later_lifting=True,
            url="https://georisques.gouv.fr/lifted.pdf",
        )
        c_public = _make_candidate(
            site_id="S_PUB",
            siren="252703111",
            establishment_name="SETOM SYNDICAT",
            act_date="2026-09-19",
            is_ied=True,
            rubriques=("1510",),
            url="https://georisques.gouv.fr/pub.pdf",
        )
        c_ei = _make_candidate(
            site_id="S_EI",
            siren="399111222",
            establishment_name="JEAN MARTIN",
            act_date="2026-09-19",
            is_ied=True,
            rubriques=("1510",),
            url="https://georisques.gouv.fr/ei.pdf",
        )

        def fake_dinum(siren: str) -> DinumCorporateProfile | None:
            if siren == "252703111":
                return _make_corp(siren=siren, nature_juridique="7354", is_public_entity=True)
            if siren == "399111222":
                return _make_corp(
                    siren=siren,
                    nom_complet="JEAN MARTIN",
                    nature_juridique="1000",
                    is_individual_enterprise=True,
                )
            return _make_corp(siren=siren, nom_complet="ACME FRANCE SAS")

        state_path = tmp_path / "digest_state.json"
        cfg = DigestConfig(
            run_date=date(2026, 9, 21),
            window_days=21,
            min_score=35,
            max_items=15,
            enable_dinum_enrichment=True,
            enable_be_pdf_scan=False,
        )
        digest = build_weekly_digest(
            candidates=[c_good, c_stale, c_lifted, c_public, c_ei],
            state_path=state_path,
            pdf_cache_dir=tmp_path / "pdfs",
            config=cfg,
            dinum_enricher=fake_dinum,
        )

        assert len(digest.selected_items) == 1
        item = digest.selected_items[0]
        assert item.candidate.site_id == "S_GOOD"
        # c_stale counted in historical SIREN multi-site count (S_GOOD + S_STALE = 2)!
        assert item.siren_distinct_sites_in_history == 2
        assert digest.excluded_counts["LIFTED"] == 1
        assert digest.excluded_counts["EXCLUDED_PUBLIC_ENTITY_7XXX"] == 1
        assert digest.excluded_counts["EXCLUDED_EI_1000"] == 1

        # Second identical run must deduplicate S_GOOD cleanly via digest_state.json.
        digest_2 = build_weekly_digest(
            candidates=[c_good, c_stale, c_lifted, c_public, c_ei],
            state_path=state_path,
            pdf_cache_dir=tmp_path / "pdfs",
            config=cfg,
            dinum_enricher=fake_dinum,
        )
        assert len(digest_2.selected_items) == 0
        assert digest_2.excluded_counts["ALREADY_EMITTED"] == 1

        # Markdown rendering & output security guards.
        md_path, json_path = write_digest_outputs(digest, tmp_path / "out")
        md_text = md_path.read_text(encoding="utf-8")
        assert "ACME FRANCE SAS" in md_text
        assert "2026-09-18" in md_text
        assert "JEAN MARTIN" not in md_text
        assert "SETOM" not in md_text
        assert "—" not in md_text  # Ban em-dashes in outreach brief
        assert "@" not in md_text
        assert json.loads(json_path.read_text(encoding="utf-8"))["run_date"] == "2026-09-21"

    def test_seed_state_only_marks_urls_without_emitting_items(self, tmp_path: Path) -> None:
        cand = _make_candidate(is_ied=True, rubriques=("1510",), act_date="2026-09-18")
        state_path = tmp_path / "state.json"
        cfg = DigestConfig(
            run_date=date(2026, 9, 21),
            enable_dinum_enrichment=False,
            enable_be_pdf_scan=False,
            seed_state_only=True,
        )
        digest = build_weekly_digest([cand], state_path, tmp_path / "pdfs", cfg)
        assert len(digest.selected_items) == 0
        state_data = json.loads(state_path.read_text(encoding="utf-8"))
        assert cand.url in state_data["emitted_urls"]

    def test_write_digest_outputs_rejects_pii_leak(self, tmp_path: Path) -> None:
        bad_cand = _make_candidate(
            establishment_name="CONTACT_LEAK@EXAMPLE.COM SAS",
            is_ied=True,
        )
        bad_item = DigestItem(
            rank=1,
            score=60,
            angle="ANGLE_B_INSURANCE_LAW_IED",
            reasons=("IED",),
            candidate=bad_cand,
            siren_distinct_sites_in_history=1,
            corporate=None,
            be_signal=_no_be_signal(),
            filename_ssp_signal=False,
        )
        from founder_event_digest import WeeklyFounderDigest

        digest = WeeklyFounderDigest(
            run_date="2026-09-21",
            window_start="2026-08-31",
            window_days=21,
            input_total_rows=1,
            window_fresh_rows=1,
            excluded_counts={},
            selected_items=(bad_item,),
            angle_counts={"ANGLE_B_INSURANCE_LAW_IED": 1},
        )
        with pytest.raises(DigestError, match="PII"):
            write_digest_outputs(digest, tmp_path)

    def test_write_digest_outputs_allows_01000_code_aiot_and_blocks_phone_leak(
        self, tmp_path: Path
    ) -> None:
        from founder_event_digest import WeeklyFounderDigest

        # Modern 10-digit GUNenv codeAIOT starting with "01" must NOT false-positive as a phone.
        gunenv_item = DigestItem(
            rank=1,
            score=65,
            angle="ANGLE_B_REIT_INSURANCE_1510",
            reasons=("LOGISTICS_1510",),
            candidate=_make_candidate(site_id="0100002660", is_ied=True),
            siren_distinct_sites_in_history=1,
            corporate=_make_corp(),
            be_signal=_no_be_signal(),
            filename_ssp_signal=False,
        )
        ok_digest = WeeklyFounderDigest(
            run_date="2026-09-21",
            window_start="2026-08-31",
            window_days=21,
            input_total_rows=1,
            window_fresh_rows=1,
            excluded_counts={},
            selected_items=(gunenv_item,),
            angle_counts={"ANGLE_B_REIT_INSURANCE_1510": 1},
        )
        md_path, json_path = write_digest_outputs(ok_digest, tmp_path / "ok")
        assert "0100002660" in md_path.read_text(encoding="utf-8")
        assert json_path.is_file()

        phone_item = DigestItem(
            rank=1,
            score=65,
            angle="ANGLE_B_INSURANCE_LAW_IED",
            reasons=("IED",),
            candidate=_make_candidate(establishment_name="ACME 06 12 34 56 78 SAS"),
            siren_distinct_sites_in_history=1,
            corporate=None,
            be_signal=_no_be_signal(),
            filename_ssp_signal=False,
        )
        bad_digest = WeeklyFounderDigest(
            run_date="2026-09-21",
            window_start="2026-08-31",
            window_days=21,
            input_total_rows=1,
            window_fresh_rows=1,
            excluded_counts={},
            selected_items=(phone_item,),
            angle_counts={"ANGLE_B_INSURANCE_LAW_IED": 1},
        )
        with pytest.raises(DigestError, match="PII"):
            write_digest_outputs(bad_digest, tmp_path / "bad")

    def test_render_markdown_includes_private_consultancy_guard_and_cli_runs(
        self, tmp_path: Path
    ) -> None:
        cand = _make_candidate(is_ied=True, rubriques=("1510",), act_date="2026-09-18")
        in_path = tmp_path / "candidates.jsonl"
        in_path.write_text(json.dumps(cand.to_dict()) + "\n", encoding="utf-8")
        out_dir = tmp_path / "out"
        state_file = tmp_path / "state.json"

        rc = main(
            [
                "--input",
                str(in_path),
                "--state-file",
                str(state_file),
                "--out-dir",
                str(out_dir),
                "--run-date",
                "2026-09-21",
                "--no-dinum",
                "--no-be-pdf-scan",
            ]
        )
        assert rc == 0
        assert (out_dir / "digest_2026-09-21.md").is_file()
        assert (out_dir / "digest_2026-09-21.json").is_file()

        # Verify render_markdown_digest renders private consultancy warning when hit.
        item = DigestItem(
            rank=1,
            score=75,
            angle="ANGLE_C_SSP_DEMAND",
            reasons=("BE_COMMAND_REQUIRED",),
            candidate=cand,
            siren_distinct_sites_in_history=1,
            corporate=_make_corp(),
            be_signal=BeSignalResult(
                flag_be_command_required=True,
                matched_signals=("PO_OR_QUOTE_FOR_BE",),
                source_inspection_date="2026-09-10",
                source_inspection_url="https://georisques.gouv.fr/insp",
                sanitized_excerpt="bon de commande bureau d'etude",
                private_named_consultancies=("tauw",),
                pdf_status="NATIVE_HIT",
            ),
            filename_ssp_signal=False,
        )
        from founder_event_digest import WeeklyFounderDigest

        md = render_markdown_digest(
            WeeklyFounderDigest(
                run_date="2026-09-21",
                window_start="2026-08-31",
                window_days=21,
                input_total_rows=1,
                window_fresh_rows=1,
                excluded_counts={},
                selected_items=(item,),
                angle_counts={"ANGLE_C_SSP_DEMAND": 1},
            )
        )
        assert "NE PAS PUBLIER" in md
        assert "tauw" in md


class TestSqliteCatalogAdapter:
    """Verify read-only loading from compiled catalog.sqlite and catalog.sqlite.gz."""

    def test_load_candidates_from_sqlite_and_gzip_catalog(self, tmp_path: Path) -> None:
        from vigilsite.catalog.builder import build_catalog_from_records

        raw_records: list[dict[str, Any]] = [
            {
                "site_id": "0006705580",
                "siret": "71201953800123",
                "siren": "712019538",
                "establishment_name": "SAFRAN LANDING SYSTEMS",
                "location": {"municipality": "Molsheim", "department": "67"},
                "classification": {
                    "regime": "AUTORISATION",
                    "seveso_status": "NON_SEVESO",
                    "is_ied": True,
                    "rubriques": ["1510", "2560"],
                },
                "site_profile": {"is_national_priority": True},
                "act_type": "APMD_FORMAL_NOTICE",
                "act_date": "2026-12-07",
                "source_pdf_url": (
                    "https://www.georisques.gouv.fr/webappReport/ws/installations/document/apmd1"
                ),
                "georisques_date_maj": "2026-12-10",
                "enforcement_status": {"code": "OPEN", "label_fr": "En cours"},
                "non_conformities": [
                    {
                        "category": "SOIL_GROUNDWATER",
                        "severity": "MAJOR",
                        "summary": "Surveillance eaux souterraines requise.",
                    }
                ],
                "timeline": [
                    {
                        "date": "2026-12-07",
                        "act_type": "APMD_FORMAL_NOTICE",
                        "title": "APMD Molsheim",
                        "source_pdf_url": (
                            "https://www.georisques.gouv.fr/webappReport/ws/installations/document/apmd1"
                        ),
                    },
                    {
                        "date": "2026-10-15",
                        "act_type": "INSPECTION_REPORT",
                        "title": "Rapport inspection DREAL",
                        "source_pdf_url": (
                            "https://www.georisques.gouv.fr/webappReport/ws/installations/inspection/i1"
                        ),
                    },
                    {
                        "date": "2025-04-01",
                        "act_type": "INSPECTION_REPORT",
                        "title": "Rapport inspection 2025",
                        "source_pdf_url": (
                            "https://www.georisques.gouv.fr/webappReport/ws/installations/inspection/i0"
                        ),
                    },
                ],
            },
            {
                "site_id": "0006709999",
                "siret": "30123456700019",
                "siren": "301234567",
                "establishment_name": "LIFTED SITE SAS",
                "location": {"municipality": "Strasbourg", "department": "67"},
                "classification": {
                    "regime": "ENREGISTREMENT",
                    "seveso_status": "NON_SEVESO",
                    "is_ied": False,
                    "rubriques": ["2714"],
                },
                "act_type": "APMD_FORMAL_NOTICE",
                "act_date": "2026-12-01",
                "source_pdf_url": (
                    "https://www.georisques.gouv.fr/webappReport/ws/installations/document/apmd2"
                ),
                "enforcement_status": {
                    "code": "LIFTED",
                    "label_fr": "Levée publiée",
                    "lifted_date": "2026-12-12",
                },
            },
            {
                "site_id": "0006708888",
                "siret": "40123456700019",
                "siren": "401234567",
                "establishment_name": "CLEAN SITE SAS",
                "location": {"municipality": "Colmar", "department": "68"},
                "classification": {
                    "regime": "AUTORISATION",
                    "seveso_status": "NON_SEVESO",
                    "is_ied": False,
                    "rubriques": ["1510"],
                },
                "act_type": "INSPECTION_REPORT",
                "act_date": "2026-12-05",
                "enforcement_status": {"code": "NONE", "label_fr": "Aucune APMD publiée"},
            },
        ]

        sqlite_path = tmp_path / "catalog.sqlite"
        build_catalog_from_records(raw_records, sqlite_path, write_gzip=True)
        gz_path = tmp_path / "catalog.sqlite.gz"
        assert gz_path.is_file()

        direct = load_candidates_from_sqlite(sqlite_path)
        via_gz = load_candidates([gz_path])
        assert direct == via_gz
        # CLEAN SITE (status_code=NONE) is excluded; SAFRAN (OPEN) and LIFTED SITE are loaded.
        assert len(via_gz) == 2

        safran = next(c for c in via_gz if c.site_id == "0006705580")
        assert safran.establishment_name == "SAFRAN LANDING SYSTEMS"
        assert safran.municipality == "Molsheim"
        assert safran.is_ied is True
        assert safran.priorite_nationale is True
        assert safran.rubriques == ("1510", "2560")
        assert safran.site_has_later_lifting is False
        assert detect_filename_ssp_signal(safran.nom_fichier) is True
        assert safran.recent_inspections == (
            (
                "2026-10-15",
                "https://www.georisques.gouv.fr/webappReport/ws/installations/inspection/i1",
            ),
            (
                "2025-04-01",
                "https://www.georisques.gouv.fr/webappReport/ws/installations/inspection/i0",
            ),
        )

        lifted = next(c for c in via_gz if c.site_id == "0006709999")
        assert lifted.site_has_later_lifting is True

        # End-to-end CLI run directly against catalog.sqlite.gz.
        out_dir = tmp_path / "digest_out"
        rc = main(
            [
                "--input",
                str(gz_path),
                "--state-file",
                str(tmp_path / "state.json"),
                "--out-dir",
                str(out_dir),
                "--run-date",
                "2026-12-18",
                "--no-dinum",
                "--no-be-pdf-scan",
            ]
        )
        assert rc == 0
        md_text = (out_dir / "digest_2026-12-18.md").read_text(encoding="utf-8")
        assert "SAFRAN LANDING SYSTEMS" in md_text
        assert "LIFTED SITE SAS" not in md_text

    def test_load_candidates_from_sqlite_rejects_invalid_header_and_gzip_bomb(
        self, tmp_path: Path
    ) -> None:
        import gzip

        bad_sqlite = tmp_path / "not_a_db.sqlite"
        bad_sqlite.write_bytes(b"NOT_SQLITE_DATA")
        with pytest.raises(DigestError, match="SQLite"):
            load_candidates_from_sqlite(bad_sqlite)

        bomb_gz = tmp_path / "oversized.sqlite.gz"
        with gzip.open(bomb_gz, "wb") as fh:
            fh.write(b"SQLite format 3\x00" + b"\x00" * 4096)
        with pytest.raises(DigestError, match="size limit"):
            load_candidates_from_sqlite(bomb_gz, max_uncompressed_bytes=1024)


class TestProductionFixes20261229Backport:
    """Verify backported 2026-12-29 production fixes: 1-slot-per-site dedup & operator guard."""

    def test_same_site_multi_pdf_acts_collapse_to_one_slot_with_extra_act_urls(
        self, tmp_path: Path
    ) -> None:
        """ECM 0006114361 fix: 2 same-day APMD PDFs occupy strictly 1 slot + extra_act_urls."""
        c1 = _make_candidate(
            site_id="0006114361",
            siren="389123456",
            establishment_name="ECM TECHNOLOGIES",
            act_date="2026-12-08",
            is_ied=True,
            rubriques=("2560",),
            url="https://www.georisques.gouv.fr/webappReport/ws/installations/document/ecm_a",
        )
        c2 = _make_candidate(
            site_id="0006114361",
            siren="389123456",
            establishment_name="ECM TECHNOLOGIES",
            act_date="2026-12-08",
            is_ied=True,
            rubriques=("2560",),
            url="https://www.georisques.gouv.fr/webappReport/ws/installations/document/ecm_b",
        )
        state_path = tmp_path / "state.json"
        cfg = DigestConfig(
            run_date=date(2026, 12, 29),
            window_days=21,
            min_score=20,
            enable_dinum_enrichment=False,
            enable_be_pdf_scan=False,
        )
        digest = build_weekly_digest([c1, c2], state_path, tmp_path / "pdfs", cfg)

        assert len(digest.selected_items) == 1
        item = digest.selected_items[0]
        assert item.candidate.site_id == "0006114361"
        assert item.candidate.url.endswith("/ecm_a")
        assert item.extra_act_urls == (
            "https://www.georisques.gouv.fr/webappReport/ws/installations/document/ecm_b",
        )
        assert digest.excluded_counts["COLLAPSED_SAME_SITE_ACT"] == 1

        # Both primary and collapsed URLs are persisted in digest_state.json so ecm_b never leaks.
        state_urls = set(json.loads(state_path.read_text(encoding="utf-8"))["emitted_urls"])
        assert c1.url in state_urls
        assert c2.url in state_urls

        md_text = render_markdown_digest(digest)
        assert "Actes PDF complementaires (meme site)" in md_text
        assert "ecm_b" in md_text
        payload = digest.to_dict()
        assert payload["selected_items"][0]["extra_act_urls"] == [c2.url]

    def test_operator_mismatch_preserves_cartol_and_blocks_heuliez_overwrite(
        self, tmp_path: Path
    ) -> None:
        """0007201587 fix: CARTOL INDUSTRIE is never mislabeled HEULIEZ SAS or misrouted Angle A."""
        assert detect_operator_mismatch("CARTOL INDUSTRIE", "HEULIEZ SAS", 0) is True
        assert detect_operator_mismatch("CARTOL INDUSTRIE", "HEULIEZ SAS", 5) is True
        assert detect_operator_mismatch("ACME INDUSTRIE SAS", "ACME FRANCE SAS", 8) is False

        cartol = _make_candidate(
            site_id="0007201587",
            siret="30199988800015",
            siren="301999888",
            establishment_name="CARTOL INDUSTRIE",
            municipality="Cerizay",
            department_code="79",
            act_date="2026-12-10",
            is_ied=True,
            rubriques=("3260",),
            nom_fichier="20261210_APMD_CARTOL_PFAS",
            url="https://www.georisques.gouv.fr/webappReport/ws/installations/document/cartol",
        )
        # Historical second site on same legacy SIREN must not misroute CARTOL to Angle A.
        legacy_old = _make_candidate(
            site_id="0007200001",
            siret="30199988800023",
            siren="301999888",
            establishment_name="HEULIEZ ANCIEN SITE",
            act_date="2025-05-01",
            url="https://www.georisques.gouv.fr/webappReport/ws/installations/document/old",
        )

        def _fake_dinum(_siren: str) -> DinumCorporateProfile:
            return _make_corp(
                siren="301999888",
                nom_complet="HEULIEZ SAS",
                categorie_entreprise="ETI",
                nombre_etablissements_ouverts=0,
                etat_administratif="C",
                parent_company_name="OLD HOLDING SA",
            )

        cfg = DigestConfig(
            run_date=date(2026, 12, 29),
            window_days=21,
            min_score=35,
            enable_dinum_enrichment=True,
            enable_be_pdf_scan=False,
        )
        digest = build_weekly_digest(
            [cartol, legacy_old],
            tmp_path / "state.json",
            tmp_path / "pdfs",
            cfg,
            dinum_enricher=_fake_dinum,
        )

        assert len(digest.selected_items) == 1
        item = digest.selected_items[0]
        assert item.catalog_site_name == "CARTOL INDUSTRIE"
        assert item.dinum_legal_name == "HEULIEZ SAS"
        assert item.operator_mismatch is True
        assert "OPERATOR_MISMATCH" in item.reasons
        # Must NOT be misrouted to Angle A HQ via closed legacy HEULIEZ ETI/multi-site stats!
        assert item.angle == "ANGLE_C_SSP_DEMAND"

        md_text = render_markdown_digest(digest)
        assert "### #1 [Score" in md_text
        assert "CARTOL INDUSTRIE" in md_text
        # Headline must NOT be HEULIEZ SAS or carry HEULIEZ ETI/parent metadata!
        headline = next(line for line in md_text.splitlines() if line.startswith("### #1 "))
        assert "CARTOL INDUSTRIE" in headline
        assert "HEULIEZ" not in headline
        assert "OLD HOLDING" not in headline
        # Explicit mismatch callout preserves both names cleanly.
        assert "ATTENTION : ECART EXPLOITANT" in md_text
        assert "HEULIEZ SAS" in md_text

        item_json = digest.to_dict()["selected_items"][0]
        assert item_json["catalog_site_name"] == "CARTOL INDUSTRIE"
        assert item_json["dinum_legal_name"] == "HEULIEZ SAS"
        assert item_json["operator_mismatch"] is True
