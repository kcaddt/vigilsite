"""Unit and contract tests for the VigilSite one-shot OCR reliability audit suite."""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

from audit_ocr import (
    AuditConfig,
    AuditCorpus,
    AuditDocument,
    DeterministicFinding,
    FieldVerdict,
    adjudicate_disagreement,
    audit_ai_summary,
    build_human_review_workbench,
    check_pii_and_safe_harbor,
    compare_l2_extractions,
    compare_primary_extractions,
    compute_scorecard,
    compute_wilson_ci,
    render_markdown_report,
    run_layer1_deterministic,
    run_layer2_cross_model,
    score_gold_labels,
    select_stratified_sample,
)

from vigilsite.pipeline.ocr_extractor import BudgetExhaustedError, PdfInspection


def _make_primary_record(
    site_id: str = "0006501747",
    *,
    act_date: str = "2026-06-15",
    pages: int = 4,
    is_scanned: bool = False,
    suspension_risk: bool = False,
    fine_eur: float | None = None,
    deadline_date: str | None = None,
    deadline_months: int | None = 3,
    nc_page: int | None = 2,
    referenced_article: str | None = "Article 4.2 de l'arrêté du 12/03/2020",
    verbatim_excerpt: str
    | None = "La société ACME [...] est mise en demeure de respecter l'article 4.2.",
    timeline: list[dict[str, Any]] | None = None,
    status_code: str = "OVERDUE",
) -> dict[str, Any]:
    """Build a synthetic schema-compliant primary APMD record for unit tests."""
    url = f"https://www.georisques.gouv.fr/webappReport/ws/installations/document/{site_id}"
    return {
        "site_id": site_id,
        "siret": "12345678900011",
        "establishment_name": "ACME INDUSTRIE",
        "location": {"department": "69", "municipality": "Lyon"},
        "classification": {
            "regime": "AUTORISATION",
            "seveso_status": "NON_SEVESO",
            "is_ied": False,
        },
        "act_type": "APMD_FORMAL_NOTICE",
        "act_date": act_date,
        "source_pdf_url": url,
        "source_pdf_pages": pages,
        "source_pdf_is_scanned": is_scanned,
        "non_conformities": [
            {
                "category": "FIRE_SAFETY_SPRINKLER",
                "severity": "CRITICAL",
                "summary": "Mise en conformité du système d'extinction incendie sous 3 mois.",
                "compliance_deadline_date": deadline_date,
                "compliance_deadline_months": deadline_months,
                "referenced_article": referenced_article,
                "source_pdf_page": nc_page,
            }
        ],
        "financial_exposure": {
            "has_fine_or_astreinte": fine_eur is not None,
            "administrative_fine_eur": fine_eur,
            "daily_astreinte_eur": None,
            "suspension_risk": suspension_risk,
        },
        "verbatim_excerpt": verbatim_excerpt,
        "enforcement_status": {
            "code": status_code,
            "label_fr": "Échéance dépassée (sans levée publiée)",
            "earliest_deadline_date": "2026-09-15",
            "lifted_date": None,
            "sanction_date": None,
        },
        "timeline": timeline
        if timeline is not None
        else [
            {
                "date": act_date,
                "act_type": "APMD_FORMAL_NOTICE",
                "source_pdf_url": url,
                "ocr_status": "PRIMARY_APMD",
                "source_pdf_pages": pages,
                "source_pdf_is_scanned": is_scanned,
            }
        ],
    }


def _make_l2_doc(
    doc_key: str,
    site_id: str,
    *,
    act_type: str = "INSPECTION_REPORT",
    doc_date: str = "2026-05-10",
    pages: int = 8,
    is_scanned: bool = False,
    pdf_path: Path,
    ocr_summary: dict[str, Any] | None = None,
) -> AuditDocument:
    """Build a synthetic Level 2 AuditDocument for testing."""
    return AuditDocument(
        doc_key=doc_key,
        corpus="l2",
        site_id=site_id,
        establishment_name="ACME INDUSTRIE",
        act_type=act_type,
        act_date=doc_date,
        metadata_act_date=doc_date,
        source_pdf_url=f"https://www.georisques.gouv.fr/webappReport/ws/installations/inspection/{doc_key}",
        pdf_path=pdf_path,
        stored_pages=pages,
        stored_is_scanned=is_scanned,
        legacy_extraction=ocr_summary
        or {
            "summary": "Inspection portant sur la sécurité incendie avec 2 constats majeurs.",
            "major_non_conformities_count": 2,
            "minor_observations_count": 1,
            "inspector_followup": "PROPOSED_APMD",
            "themes": ["Incendie / APSAD"],
            "lifted_apmd_date": None,
            "sanction_amount_eur": None,
            "daily_astreinte_eur": None,
            "source_pdf_page": 3,
        },
        parent_record=None,
    )


def _write_dummy_pdf(path: Path) -> Path:
    """Write minimal valid PDF magic bytes to a temporary file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"%PDF-1.4\n%test\n%%EOF\n")
    return path


class TestLayer1Deterministic:
    """Tests for 100% deterministic Layer 1 invariant and ground-truth checks."""

    def test_detects_oob_page_and_broken_cmap(self, tmp_path: Path) -> None:
        pdf_path = _write_dummy_pdf(tmp_path / "p1.pdf")
        rec = _make_primary_record(pages=4, nc_page=6, is_scanned=False)
        doc = AuditDocument(
            doc_key="primary_0006501747",
            corpus="primary",
            site_id="0006501747",
            establishment_name="ACME INDUSTRIE",
            act_type="APMD_FORMAL_NOTICE",
            act_date="2026-06-15",
            metadata_act_date="2026-06-15",
            source_pdf_url=rec["source_pdf_url"],
            pdf_path=pdf_path,
            stored_pages=4,
            stored_is_scanned=False,
            legacy_extraction=rec,
            parent_record=rec,
        )
        corpus = AuditCorpus(primary_docs=[doc], l2_docs=[], ai_summaries={})
        # Simulate Poppler returning broken CMap punctuation soup on 4 pages
        broken_inspection = PdfInspection(
            size_bytes=2048,
            page_count=4,
            native_text="!@#$%^&*()_+1234567890" * 30,
            is_scanned=False,
            use_native_text=False,
        )
        findings = run_layer1_deterministic(
            corpus,
            suspension_rule="strict_explicit",
            inspector_fn=lambda _bytes: broken_inspection,
        )
        codes = {f.code for f in findings}
        assert "OOB_PDF_PAGE" in codes
        assert "BROKEN_NATIVE_CMAP" in codes

    def test_native_article_excerpt_over_redaction_and_suspension_strict(
        self, tmp_path: Path
    ) -> None:
        pdf_path = _write_dummy_pdf(tmp_path / "native.pdf")
        rec = _make_primary_record(
            pages=3,
            is_scanned=False,
            suspension_risk=True,
            fine_eur=15000.0,
            nc_page=2,
            referenced_article="Article R.999-88 inexistant",
            verbatim_excerpt=(
                "La société [nom masqué] est mise en demeure de respecter l'article 4.2."
            ),
        )
        doc = AuditDocument(
            doc_key="primary_0006501747",
            corpus="primary",
            site_id="0006501747",
            establishment_name="ACME INDUSTRIE",
            act_type="APMD_FORMAL_NOTICE",
            act_date="2026-06-15",
            metadata_act_date="2026-06-20",
            source_pdf_url=rec["source_pdf_url"],
            pdf_path=pdf_path,
            stored_pages=3,
            stored_is_scanned=False,
            legacy_extraction=rec,
            parent_record=rec,
        )
        corpus = AuditCorpus(primary_docs=[doc], l2_docs=[], ai_summaries={})
        native_text = (
            "VU le code de l'environnement et son article L. 171-8.\f"
            "Article 1er : La société ACME INDUSTRIE est mise en demeure de respecter "
            "l'article 4.2 dans un délai de 3 mois à compter de la notification.\f"
            "Article 2 : Dans le cas où les obligations ne seraient pas satisfaites, "
            "les sanctions prévues au II de l'article L. 171-8 pourront être appliquées."
        )
        clean_inspection = PdfInspection(
            size_bytes=4096,
            page_count=3,
            native_text=native_text,
            is_scanned=False,
            use_native_text=True,
        )

        strict_findings = run_layer1_deterministic(
            corpus,
            suspension_rule="strict_explicit",
            inspector_fn=lambda _bytes: clean_inspection,
        )
        strict_codes = {f.code for f in strict_findings}
        assert "UNGROUNDED_ARTICLE" in strict_codes
        assert "CORPORATE_OVER_REDACTION" in strict_codes
        assert "UNGROUNDED_NUMBER" in strict_codes
        assert "SUSPENSION_FLAG_UNSUPPORTED" in strict_codes
        assert "ACT_DATE_METADATA_LAG" in strict_codes

        statutory_findings = run_layer1_deterministic(
            corpus,
            suspension_rule="statutory_l171_8_ii",
            inspector_fn=lambda _bytes: clean_inspection,
        )
        assert "SUSPENSION_FLAG_UNSUPPORTED" not in {f.code for f in statutory_findings}

    def test_detects_deadline_anomalies_and_lifecycle_parity_drift(self, tmp_path: Path) -> None:
        pdf_path = _write_dummy_pdf(tmp_path / "parity.pdf")
        lift_url = "https://www.georisques.gouv.fr/webappReport/ws/installations/document/lift1"
        rec = _make_primary_record(
            site_id="0005400359",
            act_date="2026-12-03",
            is_scanned=True,
            deadline_date="2026-11-01",
            deadline_months=72,
            status_code="LIFTED",
            timeline=[
                {
                    "date": "2026-12-03",
                    "act_type": "APMD_FORMAL_NOTICE",
                    "source_pdf_url": "https://www.georisques.gouv.fr/webappReport/ws/installations/document/0005400359",
                    "ocr_status": "PRIMARY_APMD",
                },
                {
                    "date": "2026-12-03",
                    "act_type": "LIFTING_ORDER",
                    "source_pdf_url": lift_url,
                    "ocr_status": "EXTRACTED",
                    "ocr_summary": {
                        "summary": "Levée de la mise en demeure du 25 mars 2026.",
                        "lifted_apmd_date": "2026-03-25",
                        "inspector_followup": "COMPLIANT",
                        "themes": [],
                    },
                },
            ],
        )
        doc = AuditDocument(
            doc_key="primary_0005400359",
            corpus="primary",
            site_id="0005400359",
            establishment_name="ACME INDUSTRIE",
            act_type="APMD_FORMAL_NOTICE",
            act_date="2026-12-03",
            metadata_act_date="2026-10-01",
            source_pdf_url=rec["source_pdf_url"],
            pdf_path=pdf_path,
            stored_pages=4,
            stored_is_scanned=True,
            legacy_extraction=rec,
            parent_record=rec,
        )
        corpus = AuditCorpus(primary_docs=[doc], l2_docs=[], ai_summaries={})
        scanned_insp = PdfInspection(
            size_bytes=5000,
            page_count=4,
            native_text="",
            is_scanned=True,
            use_native_text=False,
        )
        findings = run_layer1_deterministic(
            corpus,
            suspension_rule="strict_explicit",
            inspector_fn=lambda _bytes: scanned_insp,
        )
        codes = {f.code for f in findings}
        assert "DEADLINE_BEFORE_ACT" in codes
        assert "EXTREME_DEADLINE_MONTHS" in codes
        assert "ACT_DATE_LARGE_DELTA" in codes
        assert "LIFECYCLE_PARITY_DRIFT" in codes

    def test_pii_and_safe_harbor_filters(self) -> None:
        # Must flag email, French phone, personal honorific+surname, and compliance claims.
        bad_text = (
            "L'inspecteur M. Jean Dupont (jean.dupont@dreal.fr, 06 12 34 56 78) "
            "indique que le site est conforme et RAS."
        )
        hits = check_pii_and_safe_harbor(bad_text, check_safe_harbor=True)
        hit_codes = {h[0] for h in hits}
        assert "PII_EMAIL" in hit_codes
        assert "PII_PHONE" in hit_codes
        assert "PII_PERSONAL_NAME" in hit_codes
        assert "SAFE_HARBOR_VIOLATION" in hit_codes

        # Must NOT false-positive on institutional title, lawful disclaimers, or missing docs.
        good_text = (
            "Arrêté signé par M. le Préfet du Rhône pour défaut d'attestation de conformité "
            "du sprinklage. Le suivi des bassins est conforme aux prescriptions. "
            "Aucune mise en demeure active publiée sur Géorisques "
            "(l'absence d'arrêté publié ne vaut pas attestation de conformité)."
        )
        assert check_pii_and_safe_harbor(good_text, check_safe_harbor=True) == []

    def test_ai_summary_grounding_checks(self) -> None:
        rec = _make_primary_record(act_date="2026-06-15", fine_eur=None)
        bad_summary = (
            "Site conforme depuis le 14/09/2029 avec une amende de 45 000 € "
            "signée par Mme Claire Moreau."
        )
        findings = audit_ai_summary("0006501747", bad_summary, rec)
        codes = {f.code for f in findings}
        assert "SAFE_HARBOR_VIOLATION" in codes
        assert "PII_PERSONAL_NAME" in codes
        assert "SUMMARY_UNGROUNDED_DATE" in codes
        assert "SUMMARY_UNGROUNDED_AMOUNT" in codes

        clean_summary = (
            "Établissement soumis à autorisation faisant l'objet d'une mise en demeure "
            "du 15/06/2026 pour sécurité incendie, échéance au 15/09/2026 sans levée publiée."
        )
        assert audit_ai_summary("0006501747", clean_summary, rec) == []


class TestSamplingAndWilsonStats:
    """Tests for deterministic stratified sampling and FPC Wilson 95% CIs."""

    def test_wilson_ci_accuracy_and_fpc_collapse(self) -> None:
        # When sample equals entire population (n == N), FPC collapses CI to exact point estimate.
        full = compute_wilson_ci(successes=225, total=250, population_size=250)
        assert math.isclose(full.rate, 0.90, abs_tol=1e-9)
        assert math.isclose(full.ci_low, 0.90, abs_tol=1e-9)
        assert math.isclose(full.ci_high, 0.90, abs_tol=1e-9)
        assert full.fpc_applied is True

        # Stratified sample (n=100, N=250, p=0.90) has narrower CI than infinite population.
        strat = compute_wilson_ci(successes=90, total=100, population_size=250)
        inf = compute_wilson_ci(successes=90, total=100, population_size=None)
        assert 0.84 < strat.ci_low < 0.87
        assert 0.93 < strat.ci_high < 0.96
        assert (strat.ci_high - strat.ci_low) < (inf.ci_high - inf.ci_low)

        # Boundary cases stay strictly in [0.0, 1.0].
        zero = compute_wilson_ci(successes=0, total=50, population_size=250)
        perfect = compute_wilson_ci(successes=50, total=50, population_size=250)
        assert 0.0 <= zero.ci_low <= zero.ci_high <= 1.0
        assert 0.0 <= perfect.ci_low <= perfect.ci_high <= 1.0

    def test_stratified_sampler_deterministic_and_covers_high_risk(self, tmp_path: Path) -> None:
        pdf_path = _write_dummy_pdf(tmp_path / "sample.pdf")
        primary_docs = []
        for idx in range(40):
            sid = f"000650{idx:04d}"
            is_native = idx < 5
            rec = _make_primary_record(
                site_id=sid,
                is_scanned=not is_native,
                suspension_risk=(idx % 4 == 0),
                fine_eur=10000.0 if idx == 12 else None,
            )
            primary_docs.append(
                AuditDocument(
                    doc_key=f"primary_{sid}",
                    corpus="primary",
                    site_id=sid,
                    establishment_name=f"SITE {idx}",
                    act_type="APMD_FORMAL_NOTICE",
                    act_date="2026-06-15",
                    metadata_act_date="2026-06-15",
                    source_pdf_url=rec["source_pdf_url"],
                    pdf_path=pdf_path,
                    stored_pages=4,
                    stored_is_scanned=not is_native,
                    legacy_extraction=rec,
                    parent_record=rec,
                )
            )
        l2_docs = (
            [
                _make_l2_doc(f"lift_{i}", "0006500001", act_type="LIFTING_ORDER", pdf_path=pdf_path)
                for i in range(4)
            ]
            + [
                _make_l2_doc(
                    "sanc_0",
                    "0006500001",
                    act_type="SANCTION_FINE_OR_SUSPENSION",
                    pdf_path=pdf_path,
                )
            ]
            + [
                _make_l2_doc(
                    f"insp_{i}",
                    f"000650{i:04d}",
                    act_type="INSPECTION_REPORT",
                    is_scanned=(i % 2 == 0),
                    pdf_path=pdf_path,
                )
                for i in range(20)
            ]
        )
        corpus = AuditCorpus(primary_docs=primary_docs, l2_docs=l2_docs, ai_summaries={})
        flagged = [
            DeterministicFinding(
                doc_key="primary_0006500039",
                site_id="0006500039",
                corpus="primary",
                severity="CRITICAL",
                code="OOB_PDF_PAGE",
                detail="page 9 > 4",
            )
        ]

        s1 = select_stratified_sample(
            corpus, flagged, tier="tier-a", seed=20261228, primary_target=20, l2_target=12
        )
        s2 = select_stratified_sample(
            corpus, flagged, tier="tier-a", seed=20261228, primary_target=20, l2_target=12
        )
        assert [d.doc_key for d in s1] == [d.doc_key for d in s2]
        selected_keys = {d.doc_key for d in s1}
        # Flagged anomaly, fine > 0, all 5 natives, all 4 liftings, and sanction MUST be included.
        assert "primary_0006500039" in selected_keys
        assert "primary_0006500012" in selected_keys
        for i in range(5):
            assert f"primary_000650{i:04d}" in selected_keys
        for i in range(4):
            assert f"lift_{i}" in selected_keys
        assert "sanc_0" in selected_keys

        # Tier D selects 0 docs for Layer 2.
        assert select_stratified_sample(corpus, flagged, tier="tier-d", seed=20261228) == []
        # Tier C selects 100% of corpus.
        assert len(select_stratified_sample(corpus, flagged, tier="tier-c", seed=20261228)) == 65


class TestLayer2CrossModelAndAdjudication:
    """Tests for field diffs, position-bias-free adjudication, caching, and budget guards."""

    def test_primary_and_l2_diffs_handle_equivalences_and_disagreements(self) -> None:
        legacy = _make_primary_record(
            act_date="2026-06-15",
            deadline_date=None,
            deadline_months=3,
            suspension_risk=False,
        )
        # Helium returns explicit date 2026-09-15 == act_date + 3 months -> EQUIVALENT deadline!
        helium = {
            "act_type": "APMD_FORMAL_NOTICE",
            "act_date": "2026-06-15",
            "non_conformities": [
                {
                    "category": "FIRE_SAFETY_SPRINKLER",
                    "severity": "CRITICAL",
                    "summary": "Système d'extinction incendie.",
                    "compliance_deadline_date": "2026-09-15",
                    "compliance_deadline_months": None,
                    "referenced_article": "Article 4.2",
                    "source_pdf_page": 2,
                }
            ],
            "financial_exposure": {
                "has_fine_or_astreinte": False,
                "administrative_fine_eur": None,
                "daily_astreinte_eur": None,
                "suspension_risk": True,
            },
            "verbatim_excerpt": "Mise en demeure.",
        }
        diffs = {d.field_name: d for d in compare_primary_extractions(legacy, helium)}
        assert diffs["act_date"].match_kind == "EXACT"
        assert diffs["earliest_deadline"].match_kind == "EQUIVALENT"
        assert diffs["suspension_risk"].match_kind == "DISAGREE"
        assert diffs["suspension_risk"].is_critical is True

        l2_diffs = {
            d.field_name: d
            for d in compare_l2_extractions(
                {
                    "inspector_followup": "PROPOSED_APMD",
                    "major_non_conformities_count": 2,
                    "lifted_apmd_date": None,
                    "sanction_amount_eur": None,
                },
                {
                    "inspector_followup": "ADMIN_FOLLOWUP",
                    "major_non_conformities_count": 2,
                    "lifted_apmd_date": None,
                    "sanction_amount_eur": None,
                },
            )
        }
        assert l2_diffs["major_non_conformities_count"].match_kind == "EXACT"
        assert l2_diffs["inspector_followup"].match_kind == "DISAGREE"

    def test_adjudicator_unswaps_randomized_order(self, tmp_path: Path) -> None:
        pdf_path = _write_dummy_pdf(tmp_path / "adj.pdf")
        rec = _make_primary_record()
        doc = AuditDocument(
            doc_key="primary_0006501747",
            corpus="primary",
            site_id="0006501747",
            establishment_name="ACME",
            act_type="APMD_FORMAL_NOTICE",
            act_date="2026-06-15",
            metadata_act_date="2026-06-15",
            source_pdf_url=rec["source_pdf_url"],
            pdf_path=pdf_path,
            stored_pages=4,
            stored_is_scanned=True,
            legacy_extraction=rec,
            parent_record=rec,
        )
        mock_client = MagicMock()
        mock_client._invoke_generate_content.return_value = {
            "field_verdicts": {
                "suspension_risk": {
                    "winner": "A",
                    "ground_truth_value": "false",
                    "error_tag": "WRONG_SUSPENSION_FLAG",
                    "rationale": "Only generic L.171-8 boilerplate appears.",
                }
            },
            "evidence_page": 3,
            "evidence_quote": "les sanctions prévues à l'article L. 171-8",
        }
        # When swap=True, Extraction A is Helium and Extraction B is Legacy.
        verdict = adjudicate_disagreement(
            doc=doc,
            legacy_data=rec,
            helium_data={"financial_exposure": {"suspension_risk": False}},
            disagreed_fields=["suspension_risk"],
            suspension_rule="strict_explicit",
            ocr_client=mock_client,
            swap_order=True,
        )
        assert verdict.order_swapped is True
        assert verdict.field_verdicts["suspension_risk"].winner == "HELIUM"
        assert verdict.evidence_page == 3

    def test_layer2_resumes_from_cache_and_handles_budget_exhaustion(self, tmp_path: Path) -> None:
        pdf1 = _write_dummy_pdf(tmp_path / "d1.pdf")
        pdf2 = _write_dummy_pdf(tmp_path / "d2.pdf")
        rec1 = _make_primary_record(site_id="0006500001", is_scanned=True)
        rec2 = _make_primary_record(site_id="0006500002", is_scanned=True)
        docs = [
            AuditDocument(
                doc_key="primary_0006500001",
                corpus="primary",
                site_id="0006500001",
                establishment_name="S1",
                act_type="APMD_FORMAL_NOTICE",
                act_date="2026-06-15",
                metadata_act_date="2026-06-15",
                source_pdf_url=rec1["source_pdf_url"],
                pdf_path=pdf1,
                stored_pages=4,
                stored_is_scanned=True,
                legacy_extraction=rec1,
                parent_record=rec1,
            ),
            AuditDocument(
                doc_key="primary_0006500002",
                corpus="primary",
                site_id="0006500002",
                establishment_name="S2",
                act_type="APMD_FORMAL_NOTICE",
                act_date="2026-06-15",
                metadata_act_date="2026-06-15",
                source_pdf_url=rec2["source_pdf_url"],
                pdf_path=pdf2,
                stored_pages=4,
                stored_is_scanned=True,
                legacy_extraction=rec2,
                parent_record=rec2,
            ),
        ]
        scanned_insp = PdfInspection(
            size_bytes=2000,
            page_count=4,
            native_text="",
            is_scanned=True,
            use_native_text=False,
        )

        # First run succeeds on doc 1 and hits BudgetExhaustedError on doc 2.
        client1 = MagicMock()
        client1.total_cost_usd = 0.02
        client1.extract_json.side_effect = [
            {
                "act_type": "APMD_FORMAL_NOTICE",
                "act_date": "2026-06-15",
                "non_conformities": rec1["non_conformities"],
                "financial_exposure": rec1["financial_exposure"],
                "verbatim_excerpt": rec1["verbatim_excerpt"],
            },
            BudgetExhaustedError("budget cap hit"),
        ]
        config = AuditConfig(
            tier="tier-a",
            output_dir=tmp_path / "out",
            max_workers=1,
            max_cost_usd=0.05,
        )
        res1 = run_layer2_cross_model(
            docs,
            config,
            ocr_client=client1,
            adjudicator_client=None,
            inspector_fn=lambda _b: scanned_insp,
            calibration_sample_size=0,
        )
        assert res1.budget_exhausted is True
        assert len(res1.comparisons) == 1
        assert client1.extract_json.call_count == 2

        # Second run reuses doc 1 from JSONL cache and only calls API for doc 2.
        client2 = MagicMock()
        client2.total_cost_usd = 0.01
        client2.extract_json.return_value = {
            "act_type": "APMD_FORMAL_NOTICE",
            "act_date": "2026-06-15",
            "non_conformities": rec2["non_conformities"],
            "financial_exposure": rec2["financial_exposure"],
            "verbatim_excerpt": rec2["verbatim_excerpt"],
        }
        res2 = run_layer2_cross_model(
            docs,
            config,
            ocr_client=client2,
            adjudicator_client=None,
            inspector_fn=lambda _b: scanned_insp,
            calibration_sample_size=0,
        )
        assert res2.budget_exhausted is False
        assert len(res2.comparisons) == 2
        assert client2.extract_json.call_count == 1


class TestWorkbenchAndGoldScoring:
    """Tests for XSS-safe visual workbench generation and human gold scoring."""

    def test_workbench_html_escapes_xss_and_forbids_unsafe_dom_sinks(self, tmp_path: Path) -> None:
        pdf_path = _write_dummy_pdf(tmp_path / "xss.pdf")
        rec = _make_primary_record()
        rec["establishment_name"] = 'ACME </script><script>alert("xss")</script>'
        rec["non_conformities"][0]["summary"] = '<img src=x onerror="alert(1)">'
        doc = AuditDocument(
            doc_key="primary_0006501747",
            corpus="primary",
            site_id="0006501747",
            establishment_name=rec["establishment_name"],
            act_type="APMD_FORMAL_NOTICE",
            act_date="2026-06-15",
            metadata_act_date="2026-06-15",
            source_pdf_url=rec["source_pdf_url"],
            pdf_path=pdf_path,
            stored_pages=4,
            stored_is_scanned=True,
            legacy_extraction=rec,
            parent_record=rec,
        )
        corpus = AuditCorpus(primary_docs=[doc], l2_docs=[], ai_summaries={})
        out_dir = tmp_path / "audit_out"

        # Inject a fake PNG renderer so no real Poppler PDF parsing is required.
        fake_png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
        html_path = build_human_review_workbench(
            corpus=corpus,
            l1_findings=[],
            l2_comparisons=[],
            output_dir=out_dir,
            seed=20261228,
            primary_count=1,
            l2_count=0,
            page_renderer_fn=lambda _pdf_bytes, _page: fake_png,
        )
        html_text = html_path.read_text(encoding="utf-8")
        js_text = (out_dir / "review_pack.js").read_text(encoding="utf-8")

        assert '<script>alert("xss")</script>' not in html_text
        assert '<img src=x onerror="alert(1)">' not in html_text
        assert "script-src 'self'" in html_text
        assert "innerHTML" not in js_text
        assert "outerHTML" not in js_text
        assert "document.write" not in js_text
        assert "alert(" not in js_text

    def test_gold_scoring_and_markdown_report(self, tmp_path: Path) -> None:
        gold_payload = {
            "schema_version": "1",
            "reviews": [
                {
                    "doc_key": "primary_0006500001",
                    "corpus": "primary",
                    "fields": {
                        "act_date": "BOTH_OK",
                        "earliest_deadline": "HELIUM_ONLY",
                        "suspension_risk": "LEGACY_ONLY",
                        "nc_grounding": "BOTH_OK",
                        "source_pdf_page": "BOTH_OK",
                    },
                },
                {
                    "doc_key": "primary_0006500002",
                    "corpus": "primary",
                    "fields": {
                        "act_date": "BOTH_OK",
                        "earliest_deadline": "BOTH_OK",
                        "suspension_risk": "BOTH_OK",
                        "nc_grounding": "BOTH_ERR",
                        "source_pdf_page": "BOTH_OK",
                    },
                },
            ],
        }
        gold_metrics = score_gold_labels(
            gold_payload,
            adjudications={
                "primary_0006500001": {
                    "earliest_deadline": FieldVerdict(
                        winner="HELIUM",
                        ground_truth_value="2026-09-15",
                        error_tag="WRONG_DEADLINE",
                        rationale="Matches p.2",
                    )
                }
            },
            population_sizes={"primary": 250, "l2": 426},
        )
        assert gold_metrics["primary"]["act_date"]["legacy"].successes == 2
        assert gold_metrics["primary"]["earliest_deadline"]["legacy"].successes == 1
        assert gold_metrics["primary"]["earliest_deadline"]["helium"].successes == 2
        assert gold_metrics["primary"]["nc_grounding"]["legacy"].successes == 1
        assert gold_metrics["adjudicator_agreement"]["matched"] == 1
        assert gold_metrics["adjudicator_agreement"]["total"] == 1

        scorecard = compute_scorecard(
            l1_findings=[],
            l2_result=None,
            gold_metrics=gold_metrics,
            population_sizes={"primary": 250, "l2": 426, "summaries": 250},
            native_stats={
                "native_docs_audited": 314,
                "articles_grounded": 100,
                "articles_total": 100,
            },
        )
        report_path = tmp_path / "ocr_reliability_report.md"
        render_markdown_report(scorecard, report_path)
        report_text = report_path.read_text(encoding="utf-8")
        assert "Go/No-Go" in report_text
        assert "Wilson 95% CI" in report_text
        assert json.dumps(scorecard, default=str)
