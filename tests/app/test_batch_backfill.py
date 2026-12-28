"""TDD tests for temporary one-shot Vertex AI Batch backfill helper (deleted post-backfill)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from vigilsite.pipeline.batch_backfill import (
    build_ocr_batch_jsonl_rows,
    build_summary_batch_jsonl_rows,
    export_anonymized_national_census,
    ingest_ocr_batch_outputs,
    ingest_summary_batch_outputs,
)
from vigilsite.pipeline.daily_sync import SyncStateStore
from vigilsite.pipeline.ocr_extractor import compute_site_history_fingerprint


class _MemBlob:
    def __init__(self, data: bytes | None = None) -> None:
        self.data = data

    def exists(self) -> bool:
        return self.data is not None

    def download_as_bytes(self) -> bytes:
        if self.data is None:
            raise FileNotFoundError("missing")
        return self.data

    def upload_from_string(self, data: bytes | str, *, content_type: str | None = None) -> None:
        self.data = data.encode("utf-8") if isinstance(data, str) else data


class _MemBucket:
    def __init__(self) -> None:
        self.blobs: dict[str, _MemBlob] = {}

    def blob(self, name: str) -> _MemBlob:
        if name not in self.blobs:
            self.blobs[name] = _MemBlob()
        return self.blobs[name]


class _MemStorage:
    def __init__(self) -> None:
        self.buckets: dict[str, _MemBucket] = {}

    def bucket(self, name: str) -> _MemBucket:
        if name not in self.buckets:
            self.buckets[name] = _MemBucket()
        return self.buckets[name]


def test_build_ocr_batch_rows_enforces_option_a_and_skips_cached() -> None:
    """Option A builds Vertex fileData rows for 2025+ enforcement orders only, skipping cached."""
    storage = _MemStorage()
    store = SyncStateStore("vigilsite-lakehouse", storage_client=storage)

    apmd_url = "https://www.georisques.gouv.fr/webappReport/ws/installations/apmd26.pdf"
    levee_url = "https://www.georisques.gouv.fr/webappReport/ws/installations/levee26.pdf"
    insp_url = "https://www.georisques.gouv.fr/webappReport/ws/installations/insp26.pdf"
    old_url = "https://www.georisques.gouv.fr/webappReport/ws/installations/apmd23.pdf"

    pdf_index = {
        apmd_url: "pdfs/apmd/2026/" + "a" * 64 + ".pdf",
        levee_url: "pdfs/levee/2026/" + "b" * 64 + ".pdf",
        insp_url: "pdfs/inspection/2026/" + "c" * 64 + ".pdf",
        old_url: "pdfs/apmd/2023/" + "d" * 64 + ".pdf",
    }
    sites = {
        "0005501001": {
            "site_id": "0005501001",
            "establishment_name": "ACME INDUS",
            "timeline": [
                {
                    "date": "2026-03-10",
                    "act_type": "APMD_FORMAL_NOTICE",
                    "source_pdf_url": apmd_url,
                },
                {"date": "2026-05-10", "act_type": "LIFTING_ORDER", "source_pdf_url": levee_url},
                {"date": "2026-04-10", "act_type": "INSPECTION_REPORT", "source_pdf_url": insp_url},
                {"date": "2023-03-10", "act_type": "APMD_FORMAL_NOTICE", "source_pdf_url": old_url},
            ],
        }
    }

    rows, meta = build_ocr_batch_jsonl_rows(
        sites_by_id=sites,
        pdf_index=pdf_index,
        state_store=store,
        gcs_bucket="vigilsite-lakehouse",
        min_enforcement_year=2025,
        ocr_scope="enforcement-only",
    )
    assert len(rows) == 2
    modes = {m["mode"] for m in meta.values()}
    assert modes == {"primary", "l2"}
    first_req = rows[0]["request"]
    assert first_req["generationConfig"]["maxOutputTokens"] == 8192
    assert first_req["generationConfig"]["thinkingConfig"] == {"thinkingLevel": "LOW"}
    file_parts = [p for p in first_req["contents"][0]["parts"] if "fileData" in p]
    assert len(file_parts) == 1
    assert file_parts[0]["fileData"]["fileUri"].startswith("gs://vigilsite-lakehouse/pdfs/")


def test_ingest_ocr_and_summary_batch_outputs_sanitizes_and_caches() -> None:
    """Batch JSONL outputs pass PII stripping and populate GCS extractions/ and summaries/."""
    storage = _MemStorage()
    store = SyncStateStore("vigilsite-lakehouse", storage_client=storage)

    sha = "e" * 64
    ocr_key = f"primary::{sha}"
    ocr_line = json.dumps(
        {
            "key": ocr_key,
            "response": {
                "candidates": [
                    {
                        "content": {
                            "parts": [
                                {
                                    "text": json.dumps(
                                        {
                                            "act_type": "APMD_FORMAL_NOTICE",
                                            "act_date": "2026-03-10",
                                            "non_conformities": [
                                                {
                                                    "category": "FIRE_SAFETY_SPRINKLER",
                                                    "severity": "CRITICAL",
                                                    "summary": (
                                                        "Contact test@dreal.fr 06 11 22 33 44."
                                                    ),
                                                    "compliance_deadline_months": 3,
                                                    "source_pdf_page": 2,
                                                }
                                            ],
                                            "financial_exposure": {"suspension_risk": True},
                                            "verbatim_excerpt": "Article 1",
                                        }
                                    )
                                }
                            ]
                        }
                    }
                ]
            },
        }
    )
    ocr_stats = ingest_ocr_batch_outputs([ocr_line, "{bad-json"], state_store=store)
    assert ocr_stats["saved"] == 1
    assert ocr_stats["failed"] == 1
    cached = store.load_cached_extraction(sha)
    assert cached is not None
    assert "test@dreal.fr" not in cached["non_conformities"][0]["summary"]
    assert cached["financial_exposure"]["suspension_risk"] is True

    site_rec: dict[str, Any] = {
        "site_id": "0005501001",
        "establishment_name": "ACME INDUS",
        "act_type": "APMD_FORMAL_NOTICE",
        "act_date": "2026-03-10",
        "enforcement_status": {"code": "OPEN"},
        "timeline": [{"date": "2026-03-10", "act_type": "APMD_FORMAL_NOTICE"}],
    }
    fp = compute_site_history_fingerprint(site_rec)
    sum_rows = build_summary_batch_jsonl_rows(
        sites_by_id={"0005501001": site_rec},
        state_store=store,
        min_enforcement_year=2025,
    )
    assert len(sum_rows) == 1
    assert sum_rows[0]["key"] == f"0005501001::{fp}"

    sum_line = json.dumps(
        {
            "key": f"0005501001::{fp}",
            "response": {
                "candidates": [
                    {
                        "content": {
                            "parts": [
                                {
                                    "text": json.dumps(
                                        {
                                            "summary": (
                                                "Site sous APMD du 10/03/2026 (sécurité incendie)."
                                            )
                                        }
                                    )
                                }
                            ]
                        }
                    }
                ]
            },
        }
    )
    sum_stats = ingest_summary_batch_outputs(
        [sum_line], state_store=store, now_iso="2026-12-28T20:00:00Z"
    )
    assert sum_stats["saved"] == 1
    cached_sum = store.load_cached_summary("0005501001")
    assert cached_sum is not None
    assert cached_sum["fingerprint"] == fp


def test_export_anonymized_national_census_strips_all_identities(tmp_path: Path) -> None:
    """Anonymized census export contains zero establishment names, SIRETs, SIRENs, or PII."""
    sites: dict[str, dict[str, Any]] = {
        "0005501001": {
            "site_id": "0005501001",
            "siret": "31963279000733",
            "siren": "319632790",
            "establishment_name": "ARKEMA SECRET CORP",
            "parent_group_name": "ARKEMA SA",
            "act_type": "APMD_FORMAL_NOTICE",
            "act_date": "2026-06-10",
            "source_pdf_url": "https://www.georisques.gouv.fr/webappReport/ws/installations/a.pdf",
            "location": {"municipality": "Lacq", "department": "64"},
            "classification": {"regime": "AUTORISATION", "rubriques": ["1510"]},
            "enforcement_status": {"code": "OPEN", "label_fr": "En cours"},
            "financial_exposure": {"suspension_risk": True},
            "non_conformities": [
                {
                    "category": "FIRE_SAFETY_SPRINKLER",
                    "severity": "CRITICAL",
                    "summary": "Défaut sprinklage.",
                    "compliance_deadline_months": 3,
                }
            ],
            "site_stats": {"inspections_total": 4, "acts_total": 5, "apmd_total": 1},
            "timeline": [{"date": "2026-06-10", "act_type": "APMD_FORMAL_NOTICE"}],
        },
        "0005509999": {
            "site_id": "0005509999",
            "siret": "99988877700011",
            "establishment_name": "CLEAN SITE CORP",
            "enforcement_status": {"code": "NONE"},
            "location": {"municipality": "Lyon", "department": "69", "postal_code": "69001"},
            "classification": {"regime": "ENREGISTREMENT", "rubriques": ["2925"]},
            "timeline": [],
        },
        "0005502001": {
            "site_id": "0005502001",
            "siret": "11122233300011",
            "establishment_name": "CORSE SITE",
            "act_type": "APMD_FORMAL_NOTICE",
            "act_date": "2025-11-10",
            "location": {"municipality": "Bastia", "department": "20", "postal_code": "20200"},
            "classification": {"regime": "AUTORISATION", "rubriques": ["1510"]},
            "enforcement_status": {"code": "OPEN"},
            "non_conformities": [],
            "timeline": [{"date": "2025-11-10", "act_type": "APMD_FORMAL_NOTICE"}],
        },
        "0005509701": {
            "site_id": "0005509701",
            "siret": "22233344400011",
            "establishment_name": "OUTREMER SITE",
            "act_type": "APMD_FORMAL_NOTICE",
            "act_date": "2026-01-10",
            "location": {
                "municipality": "Pointe-a-Pitre",
                "department": "97",
                "postal_code": "97110",
            },
            "classification": {"regime": "AUTORISATION", "rubriques": ["1510"]},
            "enforcement_status": {"code": "OPEN"},
            "non_conformities": [],
            "timeline": [{"date": "2026-01-10", "act_type": "APMD_FORMAL_NOTICE"}],
        },
    }
    out = tmp_path / "census_2025_2026.json"
    summary = export_anonymized_national_census(sites, out, min_enforcement_year=2025)
    raw = out.read_text(encoding="utf-8")
    parsed = json.loads(raw)
    assert summary["total_ae_sites_scanned"] == 3
    assert summary["enforcement_sites_exported"] == 2
    assert parsed["is_exhaustive_census"] is True
    assert parsed["probe_summary"]["valid_siret_sites"] == 2
    assert parsed["probe_summary"]["unique_sirets"] == 2
    depts = {r["location"]["department"] for r in parsed["records"]}
    assert depts == {"64", "2B"}
    for forbidden in (
        "ARKEMA",
        "CLEAN SITE",
        "CORSE SITE",
        "OUTREMER",
        "31963279000733",
        "319632790",
        "99988877700011",
        "11122233300011",
    ):
        assert forbidden not in raw
