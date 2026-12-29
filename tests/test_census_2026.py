"""Unit tests for the exhaustive 2026 national ICPE APMD census pipeline."""

from __future__ import annotations

import csv
import http.client
import json
import re
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
from census_2026 import (
    DEFAULT_ON_DEMAND_USD_PER_PDF,
    CensusDocument,
    CensusError,
    CostLimitExceededError,
    bucket_deadline_months,
    classify_enforcement_kind,
    collect_site_enforcement_docs,
    compute_aggregates,
    deduplicate_documents,
    estimate_ocr_cost,
    extract_department_code,
    is_in_calendar_year,
    load_env_var,
    load_existing_sample_cache,
    run_dry_run,
    run_extract,
    run_fetch_and_probe,
    write_tidy_exports,
)
from probe_and_fetch import PdfMetrics, UpstreamApiError


def _make_site(
    code_aiot: str = "0001234567",
    postal_code: str = "77100",
    insee_code: str = "77284",
    siret: str | None = "12345678901234",
    regime: str = "Autorisation",
    seveso: str = "Non Seveso",
    ied: bool = False,
    prio_nat: bool = False,
    rubriques: list[str] | None = None,
    docs: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build a minimal API Georisques v1 site payload for tests."""
    return {
        "codeAIOT": code_aiot,
        "codePostal": postal_code,
        "codeInsee": insee_code,
        "siret": siret,
        "regime": regime,
        "statutSeveso": seveso,
        "ied": ied,
        "prioriteNationale": prio_nat,
        "date_maj": "2027-01-04",
        "rubriques": [{"numeroRubrique": r} for r in (rubriques or ["1510"])],
        "documentsHorsInspection": docs if docs is not None else [],
    }


def _make_census_doc(
    site_id: str = "0001",
    url: str = "https://georisques.gouv.fr/webappReport/ws/installations/1.pdf",
    act_date: str = "2026-06-15",
    department_code: str = "77",
    is_metropolitan: bool = True,
    rubriques: tuple[str, ...] = ("1510",),
    is_seveso: bool = False,
    is_ied: bool = False,
) -> CensusDocument:
    """Build a minimal CensusDocument fixture."""
    return CensusDocument(
        site_id=site_id,
        regime="AUTORISATION",
        siret="12345678901234",
        siren="123456789",
        department_code=department_code,
        is_metropolitan=is_metropolitan,
        is_seveso=is_seveso,
        seveso_status="SEUIL_BAS" if is_seveso else "NON_SEVESO",
        is_ied=is_ied,
        priorite_nationale=False,
        rubriques=rubriques,
        document_id="doc-1",
        nom_fichier="apmd.pdf",
        type_fichier="AP mise en demeure",
        enforcement_kind="APMD",
        act_type="APMD_FORMAL_NOTICE",
        act_date=act_date,
        url=url,
        georisques_date_maj="2027-01-04",
        site_has_later_lifting=False,
        site_has_later_sanction=False,
    )


class TestDateAndClassification:
    """Verify calendar-year windowing and enforcement act classification."""

    @pytest.mark.parametrize(
        ("raw_date", "expected"),
        [
            ("2025-12-31", False),
            ("2026-01-01", True),
            ("2026-06-15", True),
            ("2026-12-31", True),
            ("2027-01-01", False),
            ("2026-02-30", False),
            ("invalid", False),
            ("", False),
            (None, False),
        ],
    )
    def test_is_in_calendar_year_boundaries(self, raw_date: str | None, expected: bool) -> None:
        assert is_in_calendar_year(raw_date, 2026) is expected

    @pytest.mark.parametrize(
        ("doc_type", "filename", "expected"),
        [
            ("AP mise en demeure", "apmd_2026.pdf", "APMD"),
            ("Arrêté de mise en demeure", "med_site.pdf", "APMD"),
            ("AP levée de mise en demeure", "levee_med_2026.pdf", "LEVEE"),
            ("Arrêté d'abrogation", "abrogation_apmd.pdf", "LEVEE"),
            ("AP mesures d'urgence", "urgence_2026.pdf", "URGENCE"),
            ("AP mesures conservatoires", "conservatoire.pdf", "CONSERVATOIRE"),
            ("AP amende administrative", "sanction_amende.pdf", "SANCTION"),
            ("AP astreinte journalière", "astreinte.pdf", "SANCTION"),
            ("AP suspension", "suspension_activite.pdf", "SANCTION"),
            ("AP prescriptions complémentaires", "apc_2026.pdf", "NON_ENFORCEMENT"),
            ("AP d'autorisation", "apa_2026.pdf", "NON_ENFORCEMENT"),
            ("Autre", "note_diverse.pdf", "NON_ENFORCEMENT"),
            ("Autre", "intermediate_report.pdf", "NON_ENFORCEMENT"),
        ],
    )
    def test_classify_enforcement_kind(self, doc_type: str, filename: str, expected: str) -> None:
        assert classify_enforcement_kind(doc_type, filename) == expected


class TestDepartmentAndDeduplication:
    """Verify department extraction (metro, Corsica, DROM) and dedup logic."""

    @pytest.mark.parametrize(
        ("postal", "insee", "expected"),
        [
            ("77100", "77284", ("77", True)),
            ("06000", "06088", ("06", True)),
            ("20000", "2A004", ("2A", True)),
            ("20200", "2B033", ("2B", True)),
            ("20100", "", ("2A", True)),
            ("20600", "", ("2B", True)),
            ("97100", "97105", ("971", False)),
            ("97200", "97209", ("972", False)),
            ("97300", "97302", ("973", False)),
            ("97400", "97411", ("974", False)),
            ("97600", "97608", ("976", False)),
            ("", "", ("UNKNOWN", True)),
        ],
    )
    def test_extract_department_code(
        self, postal: str, insee: str, expected: tuple[str, bool]
    ) -> None:
        site = {"codePostal": postal, "codeInsee": insee}
        assert extract_department_code(site) == expected

    def test_collect_site_enforcement_docs_filters_year_and_tracks_later_lifting(self) -> None:
        site = _make_site(
            seveso="Seuil haut",
            docs=[
                {
                    "identifiantFichier": "d1",
                    "typeFichier": "AP mise en demeure",
                    "nomFichier": "apmd_2025.pdf",
                    "dateFichier": "2025-12-31",
                    "urlFichier": "https://georisques.gouv.fr/webappReport/2025.pdf",
                },
                {
                    "identifiantFichier": "d2",
                    "typeFichier": "AP mise en demeure",
                    "nomFichier": "apmd_2026.pdf",
                    "dateFichier": "2026-03-10",
                    "urlFichier": "https://georisques.gouv.fr/webappReport/2026.pdf",
                },
                {
                    "identifiantFichier": "d3",
                    "typeFichier": "AP levée de mise en demeure",
                    "nomFichier": "levee_2026.pdf",
                    "dateFichier": "2026-09-01",
                    "urlFichier": "https://georisques.gouv.fr/webappReport/levee.pdf",
                },
                {
                    "identifiantFichier": "d4",
                    "typeFichier": "AP mesures d'urgence",
                    "nomFichier": "urg_2026.pdf",
                    "dateFichier": "2026-04-01",
                    "urlFichier": "https://georisques.gouv.fr/webappReport/urg.pdf",
                },
                {
                    "identifiantFichier": "d5",
                    "typeFichier": "AP mise en demeure",
                    "nomFichier": "evil.pdf",
                    "dateFichier": "2026-05-01",
                    "urlFichier": "https://evil.example.com/bad.pdf",
                },
            ],
        )
        apmds, counts = collect_site_enforcement_docs(site, year=2026, regime_hint="A")
        assert len(apmds) == 1
        assert apmds[0].url == "https://georisques.gouv.fr/webappReport/2026.pdf"
        assert apmds[0].site_has_later_lifting is True
        assert apmds[0].site_has_later_sanction is False
        assert apmds[0].georisques_date_maj == "2027-01-04"
        assert apmds[0].is_seveso is True
        assert apmds[0].seveso_status == "SEUIL_HAUT"
        assert counts == {"APMD": 1, "LEVEE": 1, "URGENCE": 1}

    def test_deduplicate_documents_by_site_and_url(self) -> None:
        d1 = _make_census_doc(
            site_id="0001", url="https://georisques.gouv.fr/a.pdf", act_date="2026-02-01"
        )
        d1_dup = _make_census_doc(
            site_id="0001", url="https://georisques.gouv.fr/a.pdf", act_date="2026-02-02"
        )
        d2 = _make_census_doc(
            site_id="0002", url="https://georisques.gouv.fr/a.pdf", act_date="2026-01-15"
        )
        deduped = deduplicate_documents([d1, d1_dup, d2])
        assert [(d.site_id, d.act_date) for d in deduped] == [
            ("0002", "2026-01-15"),
            ("0001", "2026-02-01"),
        ]


class TestCostCacheAndEnv:
    """Verify cache reuse, cost math, deadline bucketing, and dotenv loading."""

    def test_load_existing_sample_cache(self, tmp_path: Path) -> None:
        sample = tmp_path / "sample.json"
        sample.write_text(
            json.dumps(
                [
                    {"source_pdf_url": "https://georisques.gouv.fr/1.pdf", "non_conformities": []},
                    {"source_pdf_url": "   "},
                ]
            ),
            encoding="utf-8",
        )
        missing = tmp_path / "does_not_exist.json"
        cache = load_existing_sample_cache([sample, missing])
        assert list(cache.keys()) == ["https://georisques.gouv.fr/1.pdf"]

    def test_estimate_ocr_cost_clamps_net_new_to_zero(self) -> None:
        net, od, batch = estimate_ocr_cost(100, 25, on_demand_rate=0.01, batch_rate=0.005)
        assert (net, od, batch) == (75, 0.75, 0.375)
        assert estimate_ocr_cost(10, 20) == (0, 0.0, 0.0)

    @pytest.mark.parametrize(
        ("months", "expected"),
        [
            (None, "UNSPECIFIED"),
            (0, "UNSPECIFIED"),
            (-1, "UNSPECIFIED"),
            (0.5, "LE_1M"),
            (1, "LE_1M"),
            (2, "2_3M"),
            (3, "2_3M"),
            (6, "4_6M"),
            (12, "7_12M"),
            (18, "GT_12M"),
        ],
    )
    def test_bucket_deadline_months(self, months: float | int | None, expected: str) -> None:
        assert bucket_deadline_months(months) == expected

    def test_load_env_var_reads_dotenv_without_mutating_env(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("GEORISQUES_API_TOKEN", raising=False)
        env_file = tmp_path / ".env"
        env_file.write_text('# comment\nGEORISQUES_API_TOKEN="tok_secret_123"\n', encoding="utf-8")
        assert load_env_var("GEORISQUES_API_TOKEN", env_file) == "tok_secret_123"
        assert load_env_var("MISSING_KEY", env_file) is None


class TestDryRunAndRetries:
    """Verify dry-run pagination, resumability, and IncompleteRead retry handling."""

    def test_run_dry_run_paginates_dedups_and_writes_manifest(self, tmp_path: Path) -> None:
        pages: dict[tuple[str, int], dict[str, Any]] = {
            ("A", 1): {
                "results": 2,
                "page": 1,
                "total_pages": 2,
                "data": [
                    _make_site(
                        code_aiot="A1",
                        postal_code="77100",
                        docs=[
                            {
                                "identifiantFichier": "f1",
                                "typeFichier": "AP mise en demeure",
                                "nomFichier": "m1.pdf",
                                "dateFichier": "2026-01-10",
                                "urlFichier": "https://georisques.gouv.fr/m1.pdf",
                            }
                        ],
                    )
                ],
            },
            ("A", 2): {
                "results": 2,
                "page": 2,
                "total_pages": 2,
                "data": [
                    # Duplicate site shifted across pagination boundary.
                    _make_site(
                        code_aiot="A1",
                        postal_code="77100",
                        docs=[
                            {
                                "identifiantFichier": "f1",
                                "typeFichier": "AP mise en demeure",
                                "nomFichier": "m1.pdf",
                                "dateFichier": "2026-01-10",
                                "urlFichier": "https://georisques.gouv.fr/m1.pdf",
                            }
                        ],
                    ),
                    _make_site(
                        code_aiot="A2",
                        postal_code="97400",
                        insee_code="97411",
                        siret=None,
                        docs=[
                            {
                                "identifiantFichier": "f2",
                                "typeFichier": "AP mise en demeure",
                                "nomFichier": "m2.pdf",
                                "dateFichier": "2026-08-20",
                                "urlFichier": "https://georisques.gouv.fr/m2.pdf",
                            }
                        ],
                    ),
                ],
            },
        }
        attempts = 0

        def fake_fetch(url: str) -> dict[str, Any]:
            nonlocal attempts
            attempts += 1
            if "page=1" in url and attempts == 1:
                raise UpstreamApiError("transient IncompleteRead") from http.client.IncompleteRead(
                    b""
                )
            regime = "A" if "regime=A" in url else "E"
            page = 1 if "page=1" in url else 2
            return pages[(regime, page)]

        summary = run_dry_run(
            year=2026,
            data_dir=tmp_path,
            regimes=("A",),
            page_size=1,
            min_interval_s=0.0,
            cached_urls={"https://georisques.gouv.fr/m1.pdf"},
            fetch_json=fake_fetch,
            snapshot_date="2027-01-05",
            max_page_retries=2,
            retry_sleep_s=0.0,
        )
        assert summary.total_sites_scanned == 2
        assert summary.metro_sites_scanned == 1
        assert summary.drom_sites_scanned == 1
        assert summary.sites_with_siret_14 == 1
        assert summary.apmd_total == 2
        assert summary.apmd_cached == 1
        assert summary.apmd_net_new == 1
        assert summary.estimated_on_demand_usd == DEFAULT_ON_DEMAND_USD_PER_PDF
        assert (tmp_path / "manifest.jsonl").is_file()
        assert (tmp_path / "dry_run_summary.json").is_file()
        # Ensure no establishment_name PII leaks into manifest.jsonl.
        raw_manifest = (tmp_path / "manifest.jsonl").read_text(encoding="utf-8")
        assert "establishment_name" not in raw_manifest


class TestFetchProbeAndExtractGuards:
    """Verify corrupted-CMap rejection, cache reuse, and --max-cost-usd hard stop."""

    def test_fetch_and_probe_flags_corrupted_cmap_as_unreadable(self, tmp_path: Path) -> None:
        doc = _make_census_doc(site_id="0001", url="https://georisques.gouv.fr/cmap.pdf")
        manifest = tmp_path / "manifest.jsonl"
        manifest.write_text(json.dumps(doc.to_dict()) + "\n", encoding="utf-8")
        fake_pdf = tmp_path / "pdfs" / "abc.pdf"
        fake_pdf.parent.mkdir(parents=True)
        fake_pdf.write_bytes(b"%PDF-1.4\n%%EOF\n")

        with (
            patch("census_2026.download_pdf", return_value=fake_pdf),
            patch(
                "census_2026.inspect_pdf",
                return_value=PdfMetrics(
                    file_path=str(fake_pdf),
                    size_bytes=1200,
                    page_count=4,
                    extracted_chars=500,
                    chars_per_page=125.0,
                    is_scanned=False,
                    pii_email_hits=0,
                    pii_phone_hits=0,
                ),
            ),
            patch(
                "census_2026._extract_native_pdf_text",
                return_value="!@#$%^&*()_+[]{};:'\",.<>/?|" * 20,
            ),
        ):
            results = run_fetch_and_probe(data_dir=tmp_path, pdf_interval_s=0.0)

        assert len(results) == 1
        row = results[doc.url]
        assert row["is_native_layer_present"] is True
        assert row["is_readable_native"] is False
        assert row["is_corrupted_cmap"] is True

    def test_run_extract_reuses_cache_and_enforces_max_cost_usd(self, tmp_path: Path) -> None:
        d1 = _make_census_doc(site_id="S1", url="https://georisques.gouv.fr/1.pdf")
        d2 = _make_census_doc(site_id="S2", url="https://georisques.gouv.fr/2.pdf")
        d3 = _make_census_doc(site_id="S3", url="https://georisques.gouv.fr/3.pdf")
        (tmp_path / "manifest.jsonl").write_text(
            "\n".join(json.dumps(d.to_dict()) for d in (d1, d2, d3)) + "\n",
            encoding="utf-8",
        )
        pdf_path = tmp_path / "pdfs" / "sample.pdf"
        pdf_path.parent.mkdir(parents=True)
        pdf_path.write_bytes(b"%PDF-1.4\n%%EOF\n")
        (tmp_path / "probe_results.jsonl").write_text(
            "\n".join(
                json.dumps(
                    {
                        "url": d.url,
                        "file_path": str(pdf_path),
                        "size_bytes": 1000,
                        "page_count": 4,
                        "is_scanned": True,
                        "is_readable_native": False,
                        "is_corrupted_cmap": False,
                    }
                )
                for d in (d1, d2, d3)
            )
            + "\n",
            encoding="utf-8",
        )

        external_cache = {
            d1.url: {
                "source_pdf_url": d1.url,
                "non_conformities": [{"category": "FIRE_SAFETY_SPRINKLER", "severity": "MAJOR"}],
                "financial_exposure": {"suspension_risk": True, "has_fine_or_astreinte": False},
            }
        }
        calls: list[str] = []

        def fake_call(payload: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
            calls.append(payload["contents"][0]["parts"][0]["text"])
            return (
                {
                    "act_type": "APMD_FORMAL_NOTICE",
                    "act_date": "2026-06-15",
                    "non_conformities": [
                        {
                            "category": "RETENTION_CONTAINMENT",
                            "severity": "MAJOR",
                            "summary": "Contact test@example.com or 06 12 34 56 78",
                            "compliance_deadline_months": 3,
                            "source_pdf_page": 2,
                        }
                    ],
                    "financial_exposure": {
                        "suspension_risk": False,
                        "has_fine_or_astreinte": False,
                    },
                },
                {"promptTokenCount": 1800, "candidatesTokenCount": 700},
            )

        with pytest.raises(CostLimitExceededError):
            run_extract(
                data_dir=tmp_path,
                max_cost_usd=0.015,  # Allows 1 live call at 0.01, blocks the 2nd.
                estimated_unit_cost_usd=0.01,
                external_cache=external_cache,
                gemini_caller=fake_call,
            )

        # d1 reused cache (0 calls), d2 extracted (1 call), d3 blocked before call.
        assert len(calls) == 1
        saved = [
            json.loads(line)
            for line in (tmp_path / "extractions.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        assert {row["url"] for row in saved} == {d1.url, d2.url}
        d2_row = next(row for row in saved if row["url"] == d2.url)
        assert "test@example.com" not in json.dumps(d2_row)
        assert "06 12 34 56 78" not in json.dumps(d2_row)


class TestAggregationAndTidyExports:
    """Verify anonymized aggregate CSV/JSON reconciliation and zero-PII invariants."""

    def test_compute_and_write_tidy_exports_reconciles_autres_and_headers(
        self, tmp_path: Path
    ) -> None:
        docs: list[dict[str, Any]] = []
        extractions: dict[str, dict[str, Any]] = {}
        # 6 sites in dept 77 (above threshold), 2 sites in dept 974 (folded into AUTRES).
        for idx in range(6):
            doc = _make_census_doc(
                site_id=f"M{idx}",
                url=f"https://georisques.gouv.fr/m{idx}.pdf",
                department_code="77",
                is_metropolitan=True,
                rubriques=("1510", "2925"),
                is_seveso=(idx == 0),
                is_ied=(idx < 2),
            )
            docs.append(doc.to_dict())
            extractions[doc.url] = {
                "url": doc.url,
                "status": "EXTRACTED",
                "is_scanned": True,
                "is_corrupted_cmap": False,
                "page_count": 4,
                "non_conformities": [
                    {
                        "category": "FIRE_SAFETY_SPRINKLER",
                        "severity": "MAJOR",
                        "compliance_deadline_months": 3,
                    }
                ],
                "financial_exposure": {"suspension_risk": idx < 2, "has_fine_or_astreinte": False},
            }
        for idx in range(2):
            doc = _make_census_doc(
                site_id=f"D{idx}",
                url=f"https://georisques.gouv.fr/d{idx}.pdf",
                department_code="974",
                is_metropolitan=False,
                rubriques=("2714",),
            )
            docs.append(doc.to_dict())
            extractions[doc.url] = {
                "url": doc.url,
                "status": "EXTRACTED",
                "is_scanned": False,
                "is_corrupted_cmap": False,
                "page_count": 2,
                "non_conformities": [
                    {
                        "category": "WASTE_MANAGEMENT",
                        "severity": "MINOR",
                        "compliance_deadline_months": None,
                    }
                ],
                "financial_exposure": {"suspension_risk": False, "has_fine_or_astreinte": True},
            }

        agg = compute_aggregates(
            manifest_docs=docs,
            extractions=extractions,
            summary_meta={
                "year": 2026,
                "snapshot_date": "2027-01-05",
                "total_sites_scanned": 58192,
                "metro_sites_scanned": 57000,
                "drom_sites_scanned": 1192,
                "sites_with_siret_14": 56000,
                "enforcement_counts": {"APMD": 8, "LEVEE": 1},
            },
            min_dept_sites=6,
        )
        written = write_tidy_exports(agg, tmp_path, year=2026)
        assert len(written) == 6  # 5 CSVs + 1 JSON

        dept_csv = tmp_path / "census_icpe_2026_departements.csv"
        raw_bytes = dept_csv.read_bytes()
        assert not raw_bytes.startswith(b"\xef\xbb\xbf")  # UTF-8 without BOM
        assert b"\r\n" not in raw_bytes  # LF only

        with dept_csv.open(encoding="utf-8", newline="") as fh:
            reader = csv.DictReader(fh)
            assert reader.fieldnames is not None
            for col in reader.fieldnames:
                assert len(col.encode("utf-8")) <= 63
                assert re.match(r"^[a-z][a-z0-9_]*$", col)
            rows = list(reader)

        assert [r["department_code"] for r in rows] == ["77", "AUTRES"]
        assert sum(int(r["sites_count"]) for r in rows) == 8
        assert sum(int(r["nc_count"]) for r in rows) == 8

        # Confirm zero SIRET (14-digit) or Georisques PDF URLs in any exported file.
        for path in written:
            content = path.read_text(encoding="utf-8")
            assert not re.search(r"\b\d{14}\b", content), f"14-digit ID leaked in {path.name}"
            assert "webappReport" not in content

    def test_unknown_category_folds_into_other_and_arretify_requires_token(
        self, tmp_path: Path
    ) -> None:
        with pytest.raises(CensusError, match="GEORISQUES_API_TOKEN"):
            run_fetch_and_probe(data_dir=tmp_path, check_arretify_v2=True, v2_token=None)

        doc = _make_census_doc(site_id="U1", url="https://georisques.gouv.fr/u1.pdf")
        agg = compute_aggregates(
            manifest_docs=[doc.to_dict()],
            extractions={
                doc.url: {
                    "url": doc.url,
                    "status": "EXTRACTED",
                    "non_conformities": [{"category": "UNEXPECTED_ENUM"}],
                    "financial_exposure": {},
                }
            },
            summary_meta={"year": 2026, "snapshot_date": "2027-01-05"},
        )
        assert sum(int(r["nc_count"]) for r in agg["categories_nc"]) == 1
        other_row = next(r for r in agg["categories_nc"] if r["category_code"] == "OTHER")
        assert other_row["nc_count"] == 1


class TestDigestSidecarAndArretifyV2Fix:
    """Verify opt-in digest candidate capture and API v2 Spring content pagination."""

    def test_collect_site_digest_candidates_captures_urgence_sanction_and_inspections(self) -> None:
        from census_2026 import collect_site_digest_candidates

        site = _make_site(
            code_aiot="0009998888",
            siret="54201442800149",
            ied=True,
            rubriques=["1510", "2921"],
            docs=[
                {
                    "identifiantFichier": "u1",
                    "nomFichier": "20260910_urgence.pdf",
                    "typeFichier": "AP mesures d'urgence",
                    "dateFichier": "2026-09-10",
                    "urlFichier": "https://georisques.gouv.fr/webappReport/ws/installations/document/u1",
                },
                {
                    "identifiantFichier": "l1",
                    "nomFichier": "20260912_levee.pdf",
                    "typeFichier": "AP levée de mise en demeure",
                    "dateFichier": "2026-09-12",
                    "urlFichier": "https://georisques.gouv.fr/webappReport/ws/installations/document/l1",
                },
                {
                    "identifiantFichier": "s1",
                    "nomFichier": "20260915_amende.pdf",
                    "typeFichier": "AP amende administrative",
                    "dateFichier": "2026-09-15",
                    "urlFichier": "https://georisques.gouv.fr/webappReport/ws/installations/document/s1",
                },
            ],
        )
        site["raisonSociale"] = "ACME LOGISTIQUE SAS"
        site["commune"] = "Meaux"
        site["inspections"] = [
            {
                "dateInspection": "2024-05-01",
                "fichierInspection": {
                    "urlFichier": "https://georisques.gouv.fr/webappReport/ws/installations/inspection/old"
                },
            },
            {
                "dateInspection": "2026-09-01",
                "fichierInspection": {
                    "urlFichier": "https://georisques.gouv.fr/webappReport/ws/installations/inspection/new1"
                },
            },
            {
                "dateInspection": "2026-03-15",
                "fichierInspection": {
                    "urlFichier": "https://georisques.gouv.fr/webappReport/ws/installations/inspection/new2"
                },
            },
        ]

        candidates = collect_site_digest_candidates(site, year=2026)
        assert [c.enforcement_kind for c in candidates] == ["URGENCE", "SANCTION"]
        assert candidates[0].establishment_name == "ACME LOGISTIQUE SAS"
        assert candidates[0].municipality == "Meaux"
        # Keeps at most 2 newest inspections sorted descending.
        assert candidates[0].recent_inspections == (
            (
                "2026-09-01",
                "https://georisques.gouv.fr/webappReport/ws/installations/inspection/new1",
            ),
            (
                "2026-03-15",
                "https://georisques.gouv.fr/webappReport/ws/installations/inspection/new2",
            ),
        )

    def test_run_dry_run_emit_digest_candidates_keeps_manifest_apmd_only(
        self, tmp_path: Path
    ) -> None:
        site = _make_site(
            code_aiot="0001112223",
            docs=[
                {
                    "identifiantFichier": "apmd1",
                    "nomFichier": "apmd.pdf",
                    "typeFichier": "AP mise en demeure",
                    "dateFichier": "2026-06-01",
                    "urlFichier": "https://georisques.gouv.fr/webappReport/ws/installations/document/a1",
                },
                {
                    "identifiantFichier": "urg1",
                    "nomFichier": "urgence.pdf",
                    "typeFichier": "AP mesures d'urgence",
                    "dateFichier": "2026-06-05",
                    "urlFichier": "https://georisques.gouv.fr/webappReport/ws/installations/document/u1",
                },
            ],
        )
        site["raisonSociale"] = "ACME SAS"

        def fake_fetch(_url: str) -> dict[str, Any]:
            return {"total_pages": 1, "data": [site]}

        # Default (emit_digest_candidates=False) must NOT create digest_candidates.jsonl.
        dir_default = tmp_path / "default"
        run_dry_run(
            year=2026,
            data_dir=dir_default,
            regimes=("A",),
            min_interval_s=0.0,
            fetch_json=fake_fetch,
        )
        assert not (dir_default / "digest_candidates.jsonl").exists()

        # Opt-in emit_digest_candidates=True writes both APMD and URGENCE to sidecar,
        # while manifest.jsonl remains strictly APMD-only.
        dir_optin = tmp_path / "optin"
        run_dry_run(
            year=2026,
            data_dir=dir_optin,
            regimes=("A",),
            min_interval_s=0.0,
            fetch_json=fake_fetch,
            emit_digest_candidates=True,
        )
        manifest_rows = [
            json.loads(line)
            for line in (dir_optin / "manifest.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        sidecar_rows = [
            json.loads(line)
            for line in (dir_optin / "digest_candidates.jsonl")
            .read_text(encoding="utf-8")
            .splitlines()
            if line.strip()
        ]
        assert [r["enforcement_kind"] for r in manifest_rows] == ["APMD"]
        assert {r["enforcement_kind"] for r in sidecar_rows} == {"APMD", "URGENCE"}

    def test_fetch_arretify_html_ids_parses_spring_content_pagination(self) -> None:
        from census_2026 import _fetch_arretify_html_ids

        class _FakeResp:
            def __enter__(self) -> _FakeResp:
                return self

            def __exit__(self, *_a: Any) -> None:
                return None

            def read(self) -> bytes:
                return json.dumps(
                    {
                        "totalElements": 1,
                        "content": [{"identifiantFichier": "8ac510ca61d7524b0161d75dd1360007"}],
                    }
                ).encode("utf-8")

        bearer_fixture = "unit-test-bearer"
        with patch("census_2026.urllib.request.urlopen", return_value=_FakeResp()):
            ids = _fetch_arretify_html_ids("0003201386", bearer_fixture)
        assert ids == {"8ac510ca61d7524b0161d75dd1360007"}
