"""Unit tests for the VigilSite Gemini structured extraction script."""

from __future__ import annotations

import csv
import json
import urllib.error
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import extract_sample as es
import pytest


def test_load_api_key_reads_dotenv_when_env_unset(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """API key loads cleanly from .env when not present in process environment."""
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    env_file = tmp_path / ".env"
    env_file.write_text("# comment\nGEMINI_API_KEY='fake-test-key-123'\n", encoding="utf-8")

    assert es.load_api_key(env_file) == "fake-test-key-123"


def test_load_api_key_raises_when_missing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Missing API key must fail closed with GeminiExtractionError."""
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    with pytest.raises(es.GeminiExtractionError):
        es.load_api_key(tmp_path / ".env")


def test_strip_pii_redacts_emails_and_french_phones() -> None:
    """Incidental personal contact details are redacted before JSON/CSV export."""
    raw = "Inspecteur: alice.martin@dreal.gouv.fr, tel +33 6 12 34 56 78 ou 01.45.67.89.10."
    cleaned = es.strip_pii(raw)
    assert "alice.martin@dreal.gouv.fr" not in cleaned
    assert "01.45.67.89.10" not in cleaned
    assert "+33 6 12 34 56 78" not in cleaned
    assert "[REDACTED_EMAIL]" in cleaned
    assert "[REDACTED_PHONE]" in cleaned


def test_annotate_pdf_pages_inserts_one_based_markers() -> None:
    """Form-feed separated pdftotext output receives explicit 1-based page headers."""
    annotated = es.annotate_pdf_pages("First page\fSecond page\f")
    assert "=== PAGE 1 ===\nFirst page" in annotated
    assert "=== PAGE 2 ===\nSecond page" in annotated
    assert "PAGE 3" not in annotated


def test_build_gemini_request_payload_uses_text_for_native_and_inline_for_scanned() -> None:
    """Native PDFs send extracted text; scanned PDFs attach inline base64 PDF bytes."""
    manifest_native: dict[str, Any] = {
        "site_id": "0001",
        "establishment_name": "ACME LOGISTICS",
        "pdf_metrics": {"is_scanned": False, "page_count": 3},
        "selected_document": {"act_type": "APMD_FORMAL_NOTICE", "act_date": "2026-01-15"},
    }
    payload_text = es.build_gemini_request_payload(
        manifest_native, pdf_text="Article 1: Mise en demeure incendie.", pdf_bytes=b"%PDF-1.5"
    )
    parts_text = payload_text["contents"][0]["parts"]
    assert all("inlineData" not in part for part in parts_text)

    manifest_scanned = {
        **manifest_native,
        "pdf_metrics": {"is_scanned": True, "page_count": 3},
    }
    payload_pdf = es.build_gemini_request_payload(
        manifest_scanned, pdf_text="", pdf_bytes=b"%PDF-1.5\nscanned"
    )
    parts_pdf = payload_pdf["contents"][0]["parts"]
    assert any(
        part.get("inlineData", {}).get("mimeType") == "application/pdf" for part in parts_pdf
    )


def test_call_gemini_api_passes_key_in_header_not_url() -> None:
    """Gemini API key MUST be transmitted via x-goog-api-key header, never in URL."""
    mock_resp = MagicMock()
    mock_resp.__enter__.return_value = mock_resp
    mock_resp.read.return_value = json.dumps(
        {
            "candidates": [
                {
                    "content": {
                        "parts": [
                            {
                                "text": json.dumps(
                                    {
                                        "act_type": "APMD_FORMAL_NOTICE",
                                        "act_date": "2026-01-15",
                                        "parent_group_name": None,
                                        "non_conformities": [],
                                        "financial_exposure": {
                                            "has_fine_or_astreinte": False,
                                            "administrative_fine_eur": None,
                                            "daily_astreinte_eur": None,
                                            "suspension_risk": False,
                                        },
                                        "verbatim_excerpt": "Article 1: mise en demeure.",
                                    }
                                )
                            }
                        ]
                    }
                }
            ]
        }
    ).encode("utf-8")

    captured_requests: list[Any] = []

    def fake_urlopen(req: Any, timeout: float = 90.0) -> Any:
        captured_requests.append(req)
        return mock_resp

    with patch("extract_sample.urllib.request.urlopen", side_effect=fake_urlopen):
        result = es.call_gemini_api(
            payload={"contents": []},
            api_key="super-secret-test-key",
            model="gemini-3.5-flash",
            endpoint="vertex-express",
        )

    assert result["act_type"] == "APMD_FORMAL_NOTICE"
    assert len(captured_requests) == 1
    req = captured_requests[0]
    assert req.full_url.startswith("https://aiplatform.googleapis.com/v1/publishers/google/models/")
    assert "super-secret-test-key" not in req.full_url
    assert req.get_header("X-goog-api-key") == "super-secret-test-key"


def test_call_gemini_api_rejects_invalid_model_and_endpoint() -> None:
    """Model and endpoint parameters are strictly allow-listed."""
    with pytest.raises(es.GeminiExtractionError):
        es.call_gemini_api(payload={}, api_key="key", model="../evil/path")
    with pytest.raises(es.GeminiExtractionError):
        es.call_gemini_api(payload={}, api_key="key", endpoint="evil-host")


def test_normalize_and_validate_record_enforces_schema_and_pii_stripping() -> None:
    """Merged records conform to schema.json and contain zero incidental PII."""
    manifest_record: dict[str, Any] = {
        "site_id": "0003012092",
        "siret": "50880007500014",
        "siren": "508800075",
        "establishment_name": "CELTEX FRANCE",
        "location": {
            "address": "18 RUE PIERRE-MARIE FACHE",
            "postal_code": "52410",
            "municipality": "Chamouilley",
            "insee_code": "52099",
            "department": "52",
            "latitude": 48.598304,
            "longitude": 5.04246,
        },
        "classification": {
            "regime": "ENREGISTREMENT",
            "seveso_status": "NON_SEVESO",
            "is_ied": False,
            "rubriques": ["1510", "2445"],
        },
        "georisques_date_maj": "2026-08-31",
        "selected_document": {
            "act_type": "APMD_FORMAL_NOTICE",
            "act_date": "2026-05-06",
            "url": "https://www.georisques.gouv.fr/webappReport/ws/installations/document/xyz",
        },
        "pdf_metrics": {
            "page_count": 4,
            "is_scanned": False,
        },
    }
    extracted: dict[str, Any] = {
        "act_type": "APMD_FORMAL_NOTICE",
        "act_date": "2026-05-06",
        "parent_group_name": None,
        "non_conformities": [
            {
                "category": "FIRE_SAFETY_SPRINKLER",
                "severity": "CRITICAL",
                "summary": "Defaut sprinklage signale par bob@dreal.gouv.fr",
                "compliance_deadline_date": "2026-08-06",
                "compliance_deadline_months": 3,
                "referenced_article": "Article 1",
                "source_pdf_page": 2,
            }
        ],
        "financial_exposure": {
            "has_fine_or_astreinte": False,
            "administrative_fine_eur": None,
            "daily_astreinte_eur": None,
            "suspension_risk": True,
        },
        "verbatim_excerpt": "La societe est mise en demeure (tel 06 11 22 33 44).",
    }

    merged = es.normalize_and_validate_record(manifest_record, extracted)
    assert es.validate_record(merged) == []
    assert merged["non_conformities"][0]["source_pdf_page"] == 2
    assert "bob@dreal.gouv.fr" not in merged["non_conformities"][0]["summary"]
    assert "06 11 22 33 44" not in merged["verbatim_excerpt"]
    assert merged["source_pdf_is_scanned"] is False
    assert merged["georisques_date_maj"] == "2026-08-31"


def test_validate_record_catches_invalid_enums_and_page_numbers() -> None:
    """Schema validator flags bad categories, missing required fields, and page < 1."""
    bad_record: dict[str, Any] = {
        "country_code": "FR",
        "regime_framework": "FR_ICPE",
        "site_id": "0001",
        "establishment_name": "TEST",
        "act_type": "NOT_AN_ENUM",
        "act_date": "2026-01-01",
        "source_pdf_url": "https://www.georisques.gouv.fr/doc.pdf",
        "extracted_at": "2026-12-10T10:00:00Z",
        "non_conformities": [
            {
                "category": "INVALID_CAT",
                "severity": "CRITICAL",
                "summary": "x",
                "source_pdf_page": 0,
            }
        ],
    }
    errors = es.validate_record(bad_record)
    assert len(errors) >= 3


def test_export_csv_and_review_checklist(tmp_path: Path) -> None:
    """CSV and Markdown review exports serialize flattened fields cleanly."""
    records: list[dict[str, Any]] = [
        {
            "country_code": "FR",
            "regime_framework": "FR_ICPE",
            "site_id": "0001",
            "siret": "12345678901234",
            "siren": "123456789",
            "parent_group_name": None,
            "establishment_name": "ACME SITE",
            "location": {"department": "69", "municipality": "Lyon"},
            "classification": {
                "regime": "AUTORISATION",
                "seveso_status": "NON_SEVESO",
                "is_ied": False,
                "rubriques": ["1510"],
            },
            "act_type": "APMD_FORMAL_NOTICE",
            "act_date": "2026-03-01",
            "georisques_date_maj": "2026-03-15",
            "source_pdf_pages": 5,
            "source_pdf_is_scanned": False,
            "source_pdf_url": "https://www.georisques.gouv.fr/doc/1",
            "non_conformities": [
                {
                    "category": "FIRE_SAFETY_SPRINKLER",
                    "severity": "CRITICAL",
                    "summary": "Sprinkler pump fault",
                    "compliance_deadline_date": "2026-06-01",
                    "compliance_deadline_months": 3,
                    "referenced_article": "Art. 1",
                    "source_pdf_page": 2,
                }
            ],
            "financial_exposure": {
                "has_fine_or_astreinte": False,
                "administrative_fine_eur": None,
                "daily_astreinte_eur": None,
                "suspension_risk": True,
            },
            "verbatim_excerpt": "Mise en demeure sous 3 mois.",
            "extracted_at": "2026-12-10T10:00:00Z",
        }
    ]

    csv_path = tmp_path / "sample.csv"
    md_path = tmp_path / "review.md"
    es.export_csv(records, csv_path)
    es.export_review_checklist(records, md_path)

    with csv_path.open("r", encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert len(rows) == 1
    assert rows[0]["site_id"] == "0001"
    assert rows[0]["categories"] == "FIRE_SAFETY_SPRINKLER"
    assert rows[0]["max_severity"] == "CRITICAL"

    checklist_text = md_path.read_text(encoding="utf-8")
    assert "ACME SITE" in checklist_text
    assert "p.2" in checklist_text


def test_build_gemini_request_payload_sets_thinking_budget() -> None:
    """Explicit thinking_budget populates generationConfig.thinkingConfig."""
    manifest_native: dict[str, Any] = {
        "site_id": "0001",
        "establishment_name": "ACME",
        "pdf_metrics": {"is_scanned": False, "page_count": 2},
        "selected_document": {"act_type": "APMD_FORMAL_NOTICE", "act_date": "2026-01-10"},
    }
    payload = es.build_gemini_request_payload(
        manifest_native,
        pdf_text="Article 1: Mise en demeure.",
        pdf_bytes=None,
        thinking_budget=256,
    )
    assert payload["generationConfig"]["thinkingConfig"] == {"thinkingBudget": 256}


def test_call_gemini_api_with_usage_returns_tokens() -> None:
    """call_gemini_api_with_usage returns both parsed JSON and usageMetadata."""
    mock_resp = MagicMock()
    mock_resp.__enter__.return_value = mock_resp
    mock_resp.read.return_value = json.dumps(
        {
            "candidates": [
                {"content": {"parts": [{"text": json.dumps({"act_type": "APMD_FORMAL_NOTICE"})}]}}
            ],
            "usageMetadata": {
                "promptTokenCount": 2500,
                "candidatesTokenCount": 320,
                "thoughtsTokenCount": 120,
            },
        }
    ).encode("utf-8")

    with patch("extract_sample.urllib.request.urlopen", return_value=mock_resp):
        parsed, usage = es.call_gemini_api_with_usage(
            payload={"contents": []},
            api_key="secret",
            model="gemini-3.5-flash",
            endpoint="vertex-express",
        )

    assert parsed["act_type"] == "APMD_FORMAL_NOTICE"
    assert usage["promptTokenCount"] == 2500
    assert usage["thoughtsTokenCount"] == 120


def test_load_existing_records_and_export_sandbox_bundle(tmp_path: Path) -> None:
    """Incremental resume indexes prior records and sandbox bundle validates cleanly."""
    sample_record: dict[str, Any] = {
        "country_code": "FR",
        "regime_framework": "FR_ICPE",
        "site_id": "0001",
        "siret": "12345678901234",
        "siren": "123456789",
        "parent_group_name": None,
        "establishment_name": "ACME SITE",
        "location": {"department": "69", "municipality": "Lyon"},
        "classification": {
            "regime": "AUTORISATION",
            "seveso_status": "NON_SEVESO",
            "is_ied": False,
            "rubriques": ["1510"],
        },
        "act_type": "APMD_FORMAL_NOTICE",
        "act_date": "2026-03-01",
        "georisques_date_maj": "2026-03-10",
        "source_pdf_pages": 4,
        "source_pdf_is_scanned": True,
        "source_pdf_url": "https://www.georisques.gouv.fr/webappReport/ws/installations/document/abc",
        "non_conformities": [],
        "financial_exposure": {
            "has_fine_or_astreinte": False,
            "administrative_fine_eur": None,
            "daily_astreinte_eur": None,
            "suspension_risk": False,
        },
        "verbatim_excerpt": "Mise en demeure.",
        "extracted_at": "2026-12-10T10:00:00Z",
    }
    prev_path = tmp_path / "prev_sample.json"
    prev_path.write_text(json.dumps([sample_record]), encoding="utf-8")

    indexed = es.load_existing_records(prev_path)
    assert ("0001", sample_record["source_pdf_url"]) in indexed

    metrics_path = tmp_path / "probe_metrics.json"
    metrics_path.write_text(
        json.dumps({"summary": {"pool_sites_scanned": 500, "siret_fill_rate_pct": 99.0}}),
        encoding="utf-8",
    )
    bundle_path = tmp_path / "sandbox" / "sample_50.json"
    es.export_sandbox_bundle([sample_record], metrics_path, bundle_path)

    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    assert len(bundle["records"]) == 1
    assert bundle["probe_summary"]["pool_sites_scanned"] == 500
    assert "Licence Ouverte" in bundle["source_attribution"]

    # load_existing_records must also index curated bundle dicts with a "records" key
    indexed_bundle = es.load_existing_records(bundle_path)
    assert ("0001", sample_record["source_pdf_url"]) in indexed_bundle


def test_call_gemini_api_with_usage_retries_transient_http_503() -> None:
    """Transient HTTP 429/503 errors are retried with backoff before failing."""
    mock_resp = MagicMock()
    mock_resp.__enter__.return_value = mock_resp
    mock_resp.read.return_value = json.dumps(
        {
            "candidates": [
                {"content": {"parts": [{"text": json.dumps({"act_type": "APMD_FORMAL_NOTICE"})}]}}
            ],
            "usageMetadata": {"promptTokenCount": 1000, "candidatesTokenCount": 100},
        }
    ).encode("utf-8")

    http_503 = urllib.error.HTTPError(
        url="https://aiplatform.googleapis.com/test",
        code=503,
        msg="Service Unavailable",
        hdrs=MagicMock(),
        fp=None,
    )

    with (
        patch("extract_sample.urllib.request.urlopen", side_effect=[http_503, mock_resp]),
        patch("extract_sample.time.sleep"),
    ):
        parsed, usage = es.call_gemini_api_with_usage(
            payload={"contents": []},
            api_key="secret",
            model="gemini-3.5-flash",
            endpoint="vertex-express",
            max_retries=2,
        )

    assert parsed["act_type"] == "APMD_FORMAL_NOTICE"
    assert usage["promptTokenCount"] == 1000


def test_run_extraction_supports_parallel_workers_and_target_cap(tmp_path: Path) -> None:
    """Parallel extraction preserves manifest order and respects target_records cap."""
    pdf_a = tmp_path / "a.pdf"
    pdf_b = tmp_path / "b.pdf"
    pdf_c = tmp_path / "c.pdf"
    for path in (pdf_a, pdf_b, pdf_c):
        path.write_bytes(b"%PDF-1.7\nbody")

    def make_item(site_id: str, pdf_path: Path) -> dict[str, Any]:
        return {
            "sector": "region_11_idf",
            "site_id": site_id,
            "siret": "12345678901234",
            "siren": "123456789",
            "establishment_name": f"SITE {site_id}",
            "location": {
                "department": "75",
                "municipality": "Paris",
                "latitude": 48.85,
                "longitude": 2.35,
            },
            "classification": {
                "regime": "AUTORISATION",
                "seveso_status": "NON_SEVESO",
                "is_ied": False,
                "rubriques": ["1510"],
            },
            "georisques_date_maj": "2026-03-10",
            "selected_document": {
                "act_type": "APMD_FORMAL_NOTICE",
                "act_date": "2026-03-01",
                "url": f"https://www.georisques.gouv.fr/webappReport/ws/installations/document/{site_id}",
            },
            "pdf_metrics": {
                "file_path": str(pdf_path),
                "page_count": 2,
                "is_scanned": True,
            },
        }

    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(
        json.dumps([make_item("0001", pdf_a), make_item("0002", pdf_b), make_item("0003", pdf_c)]),
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"

    fake_response: tuple[dict[str, Any], dict[str, int]] = (
        {
            "act_type": "APMD_FORMAL_NOTICE",
            "act_date": "2026-03-01",
            "parent_group_name": None,
            "non_conformities": [],
            "financial_exposure": {
                "has_fine_or_astreinte": False,
                "administrative_fine_eur": None,
                "daily_astreinte_eur": None,
                "suspension_risk": False,
            },
            "verbatim_excerpt": "Mise en demeure.",
        },
        {"promptTokenCount": 500, "candidatesTokenCount": 50, "thoughtsTokenCount": 20},
    )

    with (
        patch("extract_sample.load_api_key", return_value="fake-key"),
        patch("extract_sample.call_gemini_api_with_usage", return_value=fake_response),
        patch("extract_sample.time.sleep"),
    ):
        records = es.run_extraction(
            manifest_path=manifest_path,
            output_dir=out_dir,
            max_workers=2,
            target_records=2,
            delay_seconds=0.0,
        )

    assert [rec["site_id"] for rec in records] == ["0001", "0002"]
