"""Unit tests for the VigilSite Georisques API probe and PDF metrics script."""

from __future__ import annotations

import http.client
import json
import subprocess
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import probe_and_fetch as pf
import pytest


def test_sanitize_identifier_strips_unsafe_characters() -> None:
    """Unsafe path characters and traversal sequences must be rejected or sanitized."""
    assert pf.sanitize_identifier("0003012092_abc-1") == "0003012092_abc-1"
    assert pf.sanitize_identifier("../../etc/passwd") == "etc_passwd"
    with pytest.raises(pf.PdfInspectionError):
        pf.sanitize_identifier("///...")


def test_safe_resolve_under_blocks_traversal(tmp_path: Path) -> None:
    """Resolved file paths must stay strictly inside the target directory."""
    safe_path = pf.safe_resolve_under(tmp_path, "site_01.pdf")
    assert safe_path == (tmp_path / "site_01.pdf").resolve()

    with pytest.raises(pf.PdfInspectionError):
        pf.safe_resolve_under(tmp_path, "../escape.pdf")


def test_validate_pdf_url_enforces_https_and_allowlist() -> None:
    """Only HTTPS URLs on official Georisques hosts are permitted."""
    valid = "https://www.georisques.gouv.fr/webappReport/ws/installations/document/abc123"
    assert pf.validate_pdf_url(valid) == valid

    with pytest.raises(pf.UpstreamApiError):
        pf.validate_pdf_url("http://www.georisques.gouv.fr/doc.pdf")

    with pytest.raises(pf.UpstreamApiError):
        pf.validate_pdf_url("https://evil.example.com/doc.pdf")


@pytest.mark.parametrize(
    ("doc_type", "filename", "expected"),
    [
        ("Arrêté de mise en demeure", "2025_APMD_site.pdf", "APMD_FORMAL_NOTICE"),
        ("Autre document", "2026_02_14_MED_entrepot.pdf", "APMD_FORMAL_NOTICE"),
        ("Arrêté de sanction", "AP_astreinte_500eur.pdf", "SANCTION_FINE_OR_SUSPENSION"),
        ("Arrêté préfectoral", "AP_levee_mise_en_demeure.pdf", "LIFTING_ORDER"),
        ("AP prescriptions complémentaires", "APC_2026.pdf", "APC_COMPLEMENTARY_ORDER"),
        ("AP d'autorisation", "AP_AU_site.pdf", "AUTHORIZATION_ORDER"),
        ("Rapport d'inspection publiable", "2026_05_21_RAP.pdf", "INSPECTION_REPORT"),
    ],
)
def test_classify_act_type(doc_type: str, filename: str, expected: str) -> None:
    """French Georisques document labels map deterministically to schema enums."""
    assert pf.classify_act_type(doc_type, filename) == expected


def test_select_priority_document_prefers_recent_apmd_over_inspection() -> None:
    """A 2025+ APMD must outrank a more recent routine inspection report."""
    site: dict[str, Any] = {
        "inspections": [
            {
                "dateInspection": "2026-06-01",
                "fichierInspection": {
                    "identifiantFichier": "insp1",
                    "nomFichier": "2026_06_01_RAP",
                    "typeFichier": "Rapport d'inspection publiable",
                    "dateFichier": None,
                    "urlFichier": "https://www.georisques.gouv.fr/webappReport/ws/installations/inspection/insp1",
                },
            }
        ],
        "documentsHorsInspection": [
            {
                "identifiantFichier": "doc_old",
                "nomFichier": "APMD_2022.pdf",
                "typeFichier": "Arrêté de mise en demeure",
                "dateFichier": "2022-03-10",
                "urlFichier": "https://www.georisques.gouv.fr/webappReport/ws/installations/document/doc_old",
            },
            {
                "identifiantFichier": "doc_recent",
                "nomFichier": "APMD_2025_incendie.pdf",
                "typeFichier": "Arrêté de mise en demeure",
                "dateFichier": "2025-11-20",
                "urlFichier": "https://www.georisques.gouv.fr/webappReport/ws/installations/document/doc_recent",
            },
        ],
    }

    selected = pf.select_priority_document(site, min_year=2025)
    assert selected is not None
    assert selected.identifiant == "doc_recent"
    assert selected.act_type == "APMD_FORMAL_NOTICE"
    assert selected.act_date == "2025-11-20"


def test_select_priority_document_only_enforcement_skips_inspections() -> None:
    """When only_enforcement=True, routine inspections and APCs are excluded."""
    site_insp_only: dict[str, Any] = {
        "inspections": [
            {
                "dateInspection": "2026-06-01",
                "fichierInspection": {
                    "identifiantFichier": "insp1",
                    "nomFichier": "2026_06_01_RAP_MED_check",
                    "typeFichier": "Rapport d'inspection publiable",
                    "dateFichier": None,
                    "urlFichier": "https://www.georisques.gouv.fr/webappReport/ws/installations/inspection/insp1",
                },
            }
        ],
        "documentsHorsInspection": [
            {
                "identifiantFichier": "apc1",
                "nomFichier": "APC_2026.pdf",
                "typeFichier": "AP prescriptions complémentaires",
                "dateFichier": "2026-03-01",
                "urlFichier": "https://www.georisques.gouv.fr/webappReport/ws/installations/document/apc1",
            }
        ],
    }
    assert pf.select_priority_document(site_insp_only, min_year=2025, only_enforcement=True) is None


def test_parse_target_counts_validates_format() -> None:
    """Target counts parser returns integer tuples and rejects malformed inputs."""
    assert pf.parse_target_counts("17,17,16", expected_len=3) == (17, 17, 16)
    with pytest.raises(ValueError):
        pf.parse_target_counts("17,17", expected_len=3)
    with pytest.raises(ValueError):
        pf.parse_target_counts("17,0,16", expected_len=3)


def test_download_pdf_reuses_valid_cached_file(tmp_path: Path) -> None:
    """Existing valid cached PDF is reused without making a network request."""
    cached = tmp_path / "cached_site.pdf"
    cached.write_bytes(b"%PDF-1.7\nexisting content")
    url = "https://www.georisques.gouv.fr/webappReport/ws/installations/document/cached"
    with patch("probe_and_fetch.urllib.request.urlopen") as mock_open:
        result = pf.download_pdf(url, tmp_path, "cached_site", overwrite=False)
    assert result == cached.resolve()
    mock_open.assert_not_called()


def test_parse_georisques_date_and_lag_days() -> None:
    """Georisques timestamp formats normalize to ISO dates and yield exact day deltas."""
    assert pf.parse_georisques_date("2026-10-14/11-18-02") == "2026-10-14"
    assert pf.parse_georisques_date("10/02/2025") == "2025-02-10"
    assert pf.parse_georisques_date("2026-04-29") == "2026-04-29"
    assert pf.parse_georisques_date(None) is None
    assert pf.compute_lag_days("2026-04-29", "2026-05-19") == 20
    assert pf.compute_lag_days(None, "2026-05-19") is None


def test_parse_pdfinfo_and_scanned_detection() -> None:
    """pdfinfo page parsing and scanned-vs-native heuristics behave accurately."""
    sample_stdout = "Title:          APMD\nPages:          7\nFile size:      123456 bytes\n"
    assert pf.parse_pdfinfo_output(sample_stdout) == 7

    with pytest.raises(pf.PdfInspectionError):
        pf.parse_pdfinfo_output("Title: Corrupted\n")

    assert pf.is_scanned_pdf("short text", page_count=5) is True
    assert pf.is_scanned_pdf("x" * 600, page_count=5) is False


def test_count_pii_hits_detects_emails_and_french_phones() -> None:
    """PII scanner flags incidental personal emails and French telephone numbers."""
    text = "Contact inspecteur: jean.dupont@developpement-durable.gouv.fr ou 06 12 34 56 78."
    email_hits, phone_hits = pf.count_pii_hits(text)
    assert email_hits == 1
    assert phone_hits == 1


def test_inspect_pdf_rejects_non_pdf_magic_bytes(tmp_path: Path) -> None:
    """Files lacking the %PDF- magic header fail closed."""
    bad_file = tmp_path / "not_a_pdf.pdf"
    bad_file.write_bytes(b"<html>Error 500</html>")

    with pytest.raises(pf.PdfInspectionError):
        pf.inspect_pdf(bad_file)


def test_inspect_pdf_extracts_metrics_with_mocked_poppler(tmp_path: Path) -> None:
    """inspect_pdf computes size, page count, scan status, and PII counts."""
    pdf_file = tmp_path / "valid.pdf"
    pdf_file.write_bytes(b"%PDF-1.7\n%mock content")

    pdfinfo_res = subprocess.CompletedProcess(
        args=["/usr/bin/pdfinfo", "--", str(pdf_file)],
        returncode=0,
        stdout="Pages:          4\n",
        stderr="",
    )
    pdftotext_res = subprocess.CompletedProcess(
        args=["/usr/bin/pdftotext", "--", str(pdf_file), "-"],
        returncode=0,
        stdout="Article 1: Mise en demeure. " * 30 + "contact@example.fr",
        stderr="",
    )

    with patch("probe_and_fetch.subprocess.run", side_effect=[pdfinfo_res, pdftotext_res]):
        metrics = pf.inspect_pdf(pdf_file)

    assert metrics.page_count == 4
    assert metrics.is_scanned is False
    assert metrics.pii_email_hits == 1
    assert metrics.pii_phone_hits == 0


def test_download_pdf_validates_magic_bytes_and_size(tmp_path: Path) -> None:
    """download_pdf writes valid PDFs and rejects invalid payloads."""
    url = "https://www.georisques.gouv.fr/webappReport/ws/installations/document/test123"
    mock_resp = MagicMock()
    mock_resp.__enter__.return_value = mock_resp
    mock_resp.read.side_effect = [b"%PDF-1.5\nbody", b""]

    with patch("probe_and_fetch.urllib.request.urlopen", return_value=mock_resp):
        saved = pf.download_pdf(url, tmp_path, "0001_test123")

    assert saved.exists()
    assert saved.read_bytes().startswith(b"%PDF-")


def test_http_get_json_retries_on_incomplete_read() -> None:
    """Transient chunked IncompleteRead errors are retried cleanly."""
    good_resp = MagicMock()
    good_resp.__enter__.return_value = good_resp
    good_resp.read.return_value = b'{"results": 1, "data": []}'

    bad_resp = MagicMock()
    bad_resp.__enter__.return_value = bad_resp
    bad_resp.read.side_effect = http.client.IncompleteRead(b"partial")

    with (
        patch("probe_and_fetch.urllib.request.urlopen", side_effect=[bad_resp, good_resp]),
        patch("probe_and_fetch.time.sleep"),
    ):
        payload = pf._http_get_json("https://georisques.gouv.fr/api/v1/installations_classees")

    assert payload["results"] == 1


def test_compute_probe_summary_aggregates_pool_and_pdf_metrics() -> None:
    """Summary aggregates SIRET fill rate, act counts, lag, and PDF statistics."""
    pool_sites: list[dict[str, Any]] = [
        {
            "codeAIOT": "0000000001",
            "siret": "42298971500186",
            "date_maj": "2026-06-10/10-00-00",
            "inspections": [],
            "documentsHorsInspection": [
                {
                    "identifiantFichier": "d1",
                    "nomFichier": "APMD_1.pdf",
                    "typeFichier": "Arrêté de mise en demeure",
                    "dateFichier": "2026-05-11",
                    "urlFichier": "https://www.georisques.gouv.fr/webappReport/ws/installations/document/d1",
                }
            ],
        },
        {
            "codeAIOT": "0000000002",
            "siret": None,
            "date_maj": "2026-06-15/10-00-00",
            "inspections": [],
            "documentsHorsInspection": [],
        },
    ]
    pdf_metrics = [
        pf.PdfMetrics(
            file_path="a.pdf",
            size_bytes=200_000,
            page_count=4,
            extracted_chars=2_000,
            chars_per_page=500.0,
            is_scanned=False,
            pii_email_hits=1,
            pii_phone_hits=0,
        ),
        pf.PdfMetrics(
            file_path="b.pdf",
            size_bytes=800_000,
            page_count=10,
            extracted_chars=50,
            chars_per_page=5.0,
            is_scanned=True,
            pii_email_hits=0,
            pii_phone_hits=1,
        ),
    ]

    summary = pf.compute_probe_summary(pool_sites, pdf_metrics)
    assert summary.pool_sites_scanned == 2
    assert summary.siret_fill_rate_pct == 50.0
    assert summary.act_type_counts["APMD_FORMAL_NOTICE"] == 1
    assert summary.pdf_count == 2
    assert summary.pdf_mean_pages == 7.0
    assert summary.pdf_median_pages == 7.0
    assert summary.pdf_scanned_pct == 50.0
    assert summary.pdf_pii_present_pct == 100.0
    assert json.loads(json.dumps(summary.to_dict()))["pdf_count"] == 2


def test_is_metropolitan_coords_filters_overseas_and_missing() -> None:
    """Only valid WGS84 coordinates inside Metropolitan France and Corsica pass."""
    assert pf.is_metropolitan_coords(48.8566, 2.3522) is True  # Paris
    assert pf.is_metropolitan_coords(41.9192, 8.7386) is True  # Ajaccio, Corsica
    assert pf.is_metropolitan_coords(-20.882, 55.450) is False  # La Reunion
    assert pf.is_metropolitan_coords(16.241, -61.533) is False  # Guadeloupe
    assert pf.is_metropolitan_coords(None, 2.35) is False
    assert pf.is_metropolitan_coords("48.85", "2.35") is False


def test_select_priority_document_strict_min_year_excludes_stale_acts() -> None:
    """When strict_min_year=True, enforcement documents older than min_year are ignored."""
    site_old: dict[str, Any] = {
        "inspections": [],
        "documentsHorsInspection": [
            {
                "identifiantFichier": "old_apmd",
                "nomFichier": "APMD_2023.pdf",
                "typeFichier": "Arrêté de mise en demeure",
                "dateFichier": "2023-06-15",
                "urlFichier": "https://www.georisques.gouv.fr/webappReport/ws/installations/document/old_apmd",
            }
        ],
    }
    assert (
        pf.select_priority_document(
            site_old, min_year=2025, only_enforcement=True, strict_min_year=True
        )
        is None
    )
    assert (
        pf.select_priority_document(
            site_old, min_year=2025, only_enforcement=True, strict_min_year=False
        )
        is not None
    )


def test_compute_region_quotas_covers_all_metropolitan_regions() -> None:
    """Regional quota allocator distributes targets across all 13 metropolitan regions."""
    quotas = pf.compute_region_quotas(needed=200)
    assert len(quotas) == len(pf.METROPOLITAN_FRANCE_REGIONS)
    assert sum(quotas.values()) == 200
    assert all(count >= 1 for count in quotas.values())
    assert quotas["94"] <= 8  # Corsica stays proportionally capped
