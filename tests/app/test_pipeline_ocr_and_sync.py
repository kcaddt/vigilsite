"""TDD tests for Gemini Helium OCR extractor, daily sync job, and SQLite hot-reload.

Covers:
- DREAL ToUnicode CMap broken text detection (is_readable_native_text).
- Gemini Helium payload shape (thinkingConfig.thinkingLevel='LOW', no thinkingBudget).
- Vertex AI IAM/ADC global endpoint construction + cost accounting + hard --max-cost-usd cap.
- PII redaction on extracted OCR summaries and non-conformities.
- Daily sync outage resilience (Georisques 503 preserves catalog & cursor, sets upstream_ok=False).
- Seed-from-sample mode building catalog.sqlite.gz with pdf_doc_id/pdf_gcs_object.
- Thread-safe SqliteCatalogRepository GCS generation hot-reload.
"""

from __future__ import annotations

import gzip
import json
from datetime import date
from pathlib import Path
from typing import Any

import httpx
import pytest

from vigilsite.catalog.builder import build_catalog_from_records
from vigilsite.domain.models import compute_pdf_doc_id
from vigilsite.pipeline.daily_sync import (
    DailySyncConfig,
    SyncStateStore,
    _compute_enforcement_status,
    compute_incremental_since_date,
    run_daily_sync,
)
from vigilsite.pipeline.georisques_client import GeorisquesClient, GeorisquesUpstreamError
from vigilsite.pipeline.ocr_extractor import (
    DEFAULT_GEMINI_MODEL,
    DEFAULT_SUMMARY_THINKING_LEVEL,
    DEFAULT_THINKING_LEVEL,
    BudgetExhaustedError,
    VertexGeminiOcrClient,
    build_helium_ocr_payload,
    build_site_summary_payload,
    compute_site_history_fingerprint,
    is_readable_native_text,
    is_site_eligible_for_llm_summary,
    strip_pii,
)
from vigilsite.repositories.sqlite_catalog import SqliteCatalogRepository


class _InMemoryBlob:
    def __init__(self, initial: bytes | None = None, *, generation: int = 1) -> None:
        self.data: bytes | None = initial
        self.content_type: str | None = None
        self.metadata: dict[str, str] | None = None
        self.generation: int = generation

    @property
    def size(self) -> int:
        return len(self.data) if self.data is not None else 0

    def exists(self) -> bool:
        return self.data is not None

    def reload(self) -> None:
        if self.data is None:
            raise FileNotFoundError("blob missing")

    def download_as_bytes(self) -> bytes:
        if self.data is None:
            raise FileNotFoundError("blob missing")
        return self.data

    def download_to_file(self, file_obj: Any) -> None:
        if self.data is None:
            raise FileNotFoundError("blob missing")
        file_obj.write(self.data)

    def upload_from_string(self, data: bytes | str, *, content_type: str | None = None) -> None:
        self.data = data.encode("utf-8") if isinstance(data, str) else data
        self.content_type = content_type
        self.generation += 1

    def upload_from_filename(self, filename: str, *, content_type: str | None = None) -> None:
        self.data = Path(filename).read_bytes()
        self.content_type = content_type
        self.generation += 1


class _InMemoryBucket:
    def __init__(self) -> None:
        self.blobs: dict[str, _InMemoryBlob] = {}

    def blob(self, name: str) -> _InMemoryBlob:
        if name not in self.blobs:
            self.blobs[name] = _InMemoryBlob()
        return self.blobs[name]


class _InMemoryStorageClient:
    def __init__(self) -> None:
        self.buckets: dict[str, _InMemoryBucket] = {}

    def bucket(self, name: str) -> _InMemoryBucket:
        if name not in self.buckets:
            self.buckets[name] = _InMemoryBucket()
        return self.buckets[name]


def test_is_readable_native_text_catches_broken_dreal_cmap() -> None:
    """Rejects ToUnicode CMap punctuation soup while accepting clean French prose."""
    broken_cmap = ("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~ " * 15) + "123456"
    clean_french = (
        "Arrêté préfectoral de mise en demeure portant prescriptions de sécurité incendie "
        "et rétention des eaux d'extinction sur l'installation classée rubrique 1510. "
        "Article 1 : l'exploitant est mis en demeure de transmettre l'attestation APSAD."
    )
    assert is_readable_native_text(broken_cmap) is False
    assert is_readable_native_text("Trop court") is False
    assert is_readable_native_text(clean_french) is True


def test_strip_pii_redacts_emails_and_french_phones() -> None:
    """Redacts emails and French phone numbers while preserving regulatory text."""
    raw = (
        "Contacter jean.dupont@dreal.gouv.fr ou au 01 42 68 50 00 / +33 6 12 34 56 78 "
        "pour l'arrêté du 12/04/2026 (art. L.171-8 II)."
    )
    cleaned = strip_pii(raw)
    assert "jean.dupont@dreal.gouv.fr" not in cleaned
    assert "01 42 68 50 00" not in cleaned
    assert "+33 6 12 34 56 78" not in cleaned
    assert "art. L.171-8 II" in cleaned


def test_build_helium_ocr_payload_uses_thinking_level_low() -> None:
    """Payload sends thinkingConfig.thinkingLevel='LOW' and omits legacy thinkingBudget."""
    assert DEFAULT_GEMINI_MODEL == "gemini-helium"
    assert DEFAULT_THINKING_LEVEL == "LOW"

    native_payload = build_helium_ocr_payload(
        site_name="ARKEMA LACQ",
        site_id="0005501234",
        act_type="APMD_FORMAL_NOTICE",
        act_date="2026-06-01",
        page_count=4,
        native_text="Page 1 text\fPage 2 text",
        pdf_bytes=None,
        use_native_text=True,
        mode="primary",
    )
    gen_cfg = native_payload["generationConfig"]
    assert gen_cfg["thinkingConfig"] == {"thinkingLevel": "LOW"}
    assert "thinkingBudget" not in gen_cfg
    assert gen_cfg["responseMimeType"] == "application/json"
    assert "=== PAGE 1 ===" in native_payload["contents"][0]["parts"][1]["text"]

    scanned_payload = build_helium_ocr_payload(
        site_name="ARKEMA LACQ",
        site_id="0005501234",
        act_type="APMD_FORMAL_NOTICE",
        act_date="2026-06-01",
        page_count=4,
        native_text="",
        pdf_bytes=b"%PDF-1.7\nscan\n%%EOF\n",
        use_native_text=False,
        mode="primary",
    )
    assert scanned_payload["contents"][0]["parts"][1]["inlineData"]["mimeType"] == "application/pdf"


def test_vertex_gemini_ocr_client_uses_global_adc_and_enforces_budget() -> None:
    """Calls Vertex global gemini-helium with Bearer ADC token and enforces max_cost_usd."""
    captured_requests: list[httpx.Request] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        captured_requests.append(request)
        return httpx.Response(
            200,
            json={
                "candidates": [
                    {
                        "content": {
                            "parts": [
                                {
                                    "text": json.dumps(
                                        {
                                            "act_type": "APMD_FORMAL_NOTICE",
                                            "act_date": "2026-09-10",
                                            "non_conformities": [
                                                {
                                                    "category": "FIRE_SAFETY_SPRINKLER",
                                                    "severity": "CRITICAL",
                                                    "summary": (
                                                        "Défaut sprinklage (contact "
                                                        "inspecteur@dreal.fr 06 11 22 33 44)."
                                                    ),
                                                    "compliance_deadline_date": "2026-12-10",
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
                                            "verbatim_excerpt": "Mise en demeure art. L.171-8 II",
                                        }
                                    )
                                }
                            ]
                        }
                    }
                ],
                "usageMetadata": {
                    "promptTokenCount": 4000,
                    "candidatesTokenCount": 400,
                    "thoughtsTokenCount": 100,
                },
            },
        )

    with httpx.Client(transport=httpx.MockTransport(_handler)) as http_client:
        client = VertexGeminiOcrClient(
            project_id="marble-fund",
            location="global",
            model="gemini-helium",
            thinking_level="LOW",
            endpoint_mode="vertex-adc",
            max_cost_usd=0.025,
            token_provider=lambda: "fake-adc-bearer-token",
            http_client=http_client,
            sleep_fn=lambda _s: None,
        )
        payload = build_helium_ocr_payload(
            site_name="SITE DEMO",
            site_id="0005501234",
            act_type="APMD_FORMAL_NOTICE",
            act_date="2026-09-10",
            page_count=3,
            native_text="",
            pdf_bytes=b"%PDF-1.7\nbody\n%%EOF\n",
            use_native_text=False,
        )
        parsed = client.extract_json(payload, mode="primary")
        assert parsed["act_type"] == "APMD_FORMAL_NOTICE"
        assert "inspecteur@dreal.fr" not in parsed["non_conformities"][0]["summary"]
        assert "06 11 22 33 44" not in parsed["non_conformities"][0]["summary"]
        assert client.calls_made == 1
        assert client.total_cost_usd > 0

        # Verify exact Vertex global endpoint and Bearer token header.
        assert len(captured_requests) == 1
        req = captured_requests[0]
        assert (
            str(req.url)
            == "https://aiplatform.googleapis.com/v1/projects/marble-fund/locations/global/"
            "publishers/google/models/gemini-helium:generateContent"
        )
        assert req.headers["authorization"] == "Bearer fake-adc-bearer-token"

        # Next call exceeds hard max_cost_usd cap and raises BudgetExhaustedError before HTTP call.
        with pytest.raises(BudgetExhaustedError):
            client.extract_json(payload, mode="primary")
        assert len(captured_requests) == 1


def test_compute_incremental_since_date_uses_cursor_minus_overlap() -> None:
    """Cursor subtracts 3-day overlap so outage windows are always caught up."""
    assert compute_incremental_since_date("2026-12-20", today=date(2026, 12, 28)) == "2026-12-17"
    assert compute_incremental_since_date(None, today=date(2026, 12, 28)) == "2026-12-21"


def test_daily_sync_seed_and_outage_resilience(tmp_path: Path) -> None:
    """Seed builds mirrored SQLite; subsequent 503 outage preserves sites and cursor."""
    storage = _InMemoryStorageClient()
    pdf_url = "https://www.georisques.gouv.fr/webappReport/ws/installations/apmd_seed.pdf"
    local_pdf_dir = tmp_path / "local_pdfs"
    local_pdf_dir.mkdir()
    sample_pdf_bytes = b"%PDF-1.7\nseed-pdf-content\n%%EOF\n"
    (local_pdf_dir / "0005509999_apmd_seed.pdf").write_bytes(sample_pdf_bytes)

    sample_json = tmp_path / "sample.json"
    sample_json.write_text(
        json.dumps(
            {
                "generated_at": "2026-12-20T06:00:00Z",
                "records": [
                    {
                        "site_id": "0005509999",
                        "siret": "31963279000733",
                        "siren": "319632790",
                        "establishment_name": "ARKEMA SEED TEST",
                        "location": {"municipality": "Lacq", "department": "64"},
                        "classification": {"regime": "AUTORISATION", "seveso_status": "SEUIL_HAUT"},
                        "act_type": "APMD_FORMAL_NOTICE",
                        "act_date": "2026-06-01",
                        "source_pdf_url": pdf_url,
                        "source_pdf_pages": 4,
                        "source_pdf_is_scanned": True,
                        "enforcement_status": {
                            "code": "OPEN",
                            "label_fr": "En cours (sans levée publiée)",
                            "earliest_deadline_date": "2027-01-15",
                        },
                        "non_conformities": [
                            {
                                "category": "FIRE_SAFETY_SPRINKLER",
                                "severity": "MAJOR",
                                "summary": "Test prescription.",
                                "compliance_deadline_date": "2027-01-15",
                                "source_pdf_page": 2,
                            }
                        ],
                        "timeline": [
                            {
                                "date": "2026-06-01",
                                "act_type": "APMD_FORMAL_NOTICE",
                                "title": "AP mise en demeure",
                                "source_pdf_url": pdf_url,
                                "ocr_status": "PRIMARY_APMD",
                            }
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    def _pdf_handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == pdf_url:
            return httpx.Response(200, content=sample_pdf_bytes)
        return httpx.Response(503, text="Upstream down")

    with httpx.Client(transport=httpx.MockTransport(_pdf_handler)) as http_client:
        geo = GeorisquesClient(
            http_client=http_client,
            max_retries=1,
            request_delay_seconds=0.0,
            pdf_delay_seconds=0.0,
            sleep_fn=lambda _s: None,
        )
        seed_result = run_daily_sync(
            DailySyncConfig(
                mode="seed-from-sample",
                gcs_bucket="vigilsite-lakehouse",
                sample_path=sample_json,
                local_pdf_dirs=(local_pdf_dir,),
                download_missing_pdfs=True,
                enable_ai_summaries=False,
                work_dir=tmp_path / "work_seed",
            ),
            storage_client=storage,
            georisques_client=geo,
            today=date(2026, 12, 20),
        )

    assert seed_result.georisques_upstream_ok is True
    assert seed_result.sites_total == 1
    assert seed_result.mirrored_pdfs_total == 1

    bucket = storage.bucket("vigilsite-lakehouse")
    assert "catalog/catalog.sqlite.gz" in bucket.blobs

    # Decompress published catalog and confirm mirrored doc_id resolves safely.
    cat_db = tmp_path / "verified_seed.sqlite"
    cat_db.write_bytes(
        gzip.decompress(bucket.blob("catalog/catalog.sqlite.gz").download_as_bytes())
    )
    repo = SqliteCatalogRepository(cat_db)
    try:
        meta = repo.get_meta()
        assert meta.source_count == 1
        assert meta.mirrored_pdf_count == 1
        assert meta.georisques_upstream_ok is True

        expected_doc_id = compute_pdf_doc_id(pdf_url)
        resolved = repo.resolve_site_pdf("0005509999", expected_doc_id)
        assert resolved is not None
        gcs_obj, filename = resolved
        assert filename == "arrete-0005509999.pdf"
        assert bucket.blob(gcs_obj).exists()
    finally:
        repo.close()

    # Now simulate a Géorisques 503 outage during incremental sync:
    # Existing site & mirrored PDF must remain intact, cursor must NOT advance,
    # and catalog_meta.georisques_upstream_ok flips to False.
    def _down_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, text="Holiday maintenance")

    with httpx.Client(transport=httpx.MockTransport(_down_handler)) as down_http:
        down_geo = GeorisquesClient(
            http_client=down_http,
            max_retries=2,
            sleep_fn=lambda _s: None,
        )
        outage_result = run_daily_sync(
            DailySyncConfig(
                mode="incremental",
                gcs_bucket="vigilsite-lakehouse",
                enable_ocr=False,
                enable_ai_summaries=False,
                work_dir=tmp_path / "work_outage",
            ),
            storage_client=storage,
            georisques_client=down_geo,
            today=date(2026, 12, 26),
        )

    assert outage_result.georisques_upstream_ok is False
    assert outage_result.sites_total == 1
    state = SyncStateStore("vigilsite-lakehouse", storage_client=storage).load_sync_state()
    # Cursor stays at 2026-12-20 so recovery catches up the full holiday gap!
    assert state["last_successful_sync_date"] == "2026-12-20"
    assert state["georisques_upstream_ok"] is False

    cat_after_outage = tmp_path / "verified_outage.sqlite"
    cat_after_outage.write_bytes(
        gzip.decompress(bucket.blob("catalog/catalog.sqlite.gz").download_as_bytes())
    )
    repo_outage = SqliteCatalogRepository(cat_after_outage)
    try:
        meta2 = repo_outage.get_meta()
        assert meta2.source_count == 1
        assert meta2.mirrored_pdf_count == 1
        assert meta2.georisques_upstream_ok is False
    finally:
        repo_outage.close()


def test_sqlite_catalog_hot_reload_swaps_on_gcs_generation_change(tmp_path: Path) -> None:
    """Warm SqliteCatalogRepository atomically swaps handle when GCS generation changes."""
    storage = _InMemoryStorageClient()
    bucket = storage.bucket("vigilsite-lakehouse")

    # Version 1 catalog (1 site).
    v1_db = tmp_path / "v1.sqlite"
    build_catalog_from_records(
        [
            {
                "site_id": "0005500001",
                "establishment_name": "SITE V1",
                "location": {"municipality": "Lyon", "department": "69"},
                "classification": {"regime": "AUTORISATION"},
            }
        ],
        v1_db,
        write_gzip=True,
    )
    bucket.blob("catalog/catalog.sqlite.gz").upload_from_filename(
        str(v1_db.with_suffix(".sqlite.gz"))
    )
    gen1 = str(bucket.blob("catalog/catalog.sqlite.gz").generation)

    local_db = tmp_path / "live.sqlite"
    local_db.write_bytes(v1_db.read_bytes())

    repo = SqliteCatalogRepository(
        local_db,
        gcs_bucket="vigilsite-lakehouse",
        gcs_object="catalog/catalog.sqlite.gz",
        refresh_interval_seconds=900,
        storage_client=storage,
        initial_generation=gen1,
    )
    try:
        assert repo.get_site_summary("0005500001") is not None
        assert repo.get_site_summary("0005500002") is None
        # Same generation -> no reload.
        assert repo.maybe_refresh_from_gcs(force=True) is False

        # Publish version 2 catalog (2 sites, new GCS generation).
        v2_db = tmp_path / "v2.sqlite"
        build_catalog_from_records(
            [
                {
                    "site_id": "0005500001",
                    "establishment_name": "SITE V1",
                    "location": {"municipality": "Lyon", "department": "69"},
                    "classification": {"regime": "AUTORISATION"},
                },
                {
                    "site_id": "0005500002",
                    "establishment_name": "SITE V2 NEW",
                    "location": {"municipality": "Lille", "department": "59"},
                    "classification": {"regime": "ENREGISTREMENT"},
                },
            ],
            v2_db,
            write_gzip=True,
        )
        bucket.blob("catalog/catalog.sqlite.gz").upload_from_filename(
            str(v2_db.with_suffix(".sqlite.gz"))
        )

        assert repo.maybe_refresh_from_gcs(force=True) is True
        assert repo.get_site_summary("0005500002") is not None
        assert repo.get_meta().source_count == 2
        assert GeorisquesUpstreamError.http_status == 503
    finally:
        repo.close()


def test_event_driven_ai_summary_fingerprint_option_a_and_minimal_thinking(
    tmp_path: Path,
) -> None:
    """Option A generates Helium MINIMAL summaries only on enforcement history changes."""
    assert DEFAULT_SUMMARY_THINKING_LEVEL == "MINIMAL"

    enforcement_site: dict[str, Any] = {
        "site_id": "0005501001",
        "establishment_name": "USINE APMD DEMO",
        "location": {"municipality": "Lacq", "department": "64"},
        "classification": {"regime": "AUTORISATION", "seveso_status": "SEUIL_HAUT"},
        "act_type": "APMD_FORMAL_NOTICE",
        "act_date": "2026-06-01",
        "georisques_date_maj": "2026-12-01",
        "enforcement_status": {
            "code": "OPEN",
            "earliest_deadline_date": "2027-01-15",
        },
        "non_conformities": [
            {
                "category": "FIRE_SAFETY_SPRINKLER",
                "severity": "MAJOR",
                "summary": "Absence d'attestation APSAD.",
                "compliance_deadline_date": "2027-01-15",
            }
        ],
        "timeline": [
            {
                "date": "2026-06-01",
                "act_type": "APMD_FORMAL_NOTICE",
                "title": "AP mise en demeure",
            }
        ],
    }
    clean_site: dict[str, Any] = {
        "site_id": "0005501002",
        "establishment_name": "ENTREPOT PROPRE",
        "location": {"municipality": "Lille", "department": "59"},
        "classification": {"regime": "ENREGISTREMENT"},
        "enforcement_status": {"code": "NONE"},
        "non_conformities": [],
        "timeline": [
            {
                "date": "2026-05-01",
                "act_type": "INSPECTION_REPORT",
                "title": "Rapport d'inspection",
            }
        ],
    }

    assert is_site_eligible_for_llm_summary(enforcement_site) is True
    assert is_site_eligible_for_llm_summary(clean_site) is False

    # Cosmetic dateMaj tick must NOT alter the regulatory history fingerprint.
    fp1 = compute_site_history_fingerprint(enforcement_site)
    cosmetic_copy = dict(enforcement_site, georisques_date_maj="2026-12-28")
    assert compute_site_history_fingerprint(cosmetic_copy) == fp1

    # Adding a new lifting event MUST change the fingerprint.
    updated_copy = dict(enforcement_site)
    updated_copy["timeline"] = [
        *enforcement_site["timeline"],
        {"date": "2026-12-20", "act_type": "LIFTING_ORDER", "title": "AP levée"},
    ]
    assert compute_site_history_fingerprint(updated_copy) != fp1

    # Verify payload uses thinkingLevel='MINIMAL' and excludes raw PDFs.
    payload = build_site_summary_payload(enforcement_site)
    assert payload["generationConfig"]["thinkingConfig"] == {"thinkingLevel": "MINIMAL"}
    assert payload["generationConfig"]["maxOutputTokens"] == 512

    # End-to-end seed test: 1 LLM call for enforcement_site, 0 for clean_site,
    # and 0 calls on second idempotent run (preserving original generated_at!).
    storage = _InMemoryStorageClient()
    sample_path = tmp_path / "sample_two.json"
    sample_path.write_text(
        json.dumps({"records": [enforcement_site, clean_site]}),
        encoding="utf-8",
    )

    llm_calls = 0

    def _vertex_handler(request: httpx.Request) -> httpx.Response:
        nonlocal llm_calls
        llm_calls += 1
        body = json.loads(request.content.decode("utf-8"))
        assert body["generationConfig"]["thinkingConfig"] == {"thinkingLevel": "MINIMAL"}
        return httpx.Response(
            200,
            json={
                "candidates": [
                    {
                        "content": {
                            "parts": [
                                {
                                    "text": json.dumps(
                                        {
                                            "summary": (
                                                f"Synthèse Helium #{llm_calls} : mise en demeure "
                                                "incendie en cours (contact test@dreal.fr)."
                                            )
                                        }
                                    )
                                }
                            ]
                        }
                    }
                ],
                "usageMetadata": {"promptTokenCount": 900, "candidatesTokenCount": 95},
            },
        )

    with httpx.Client(transport=httpx.MockTransport(_vertex_handler)) as vertex_http:
        ocr_client = VertexGeminiOcrClient(
            project_id="marble-fund",
            location="global",
            model="gemini-helium",
            max_cost_usd=1.0,
            token_provider=lambda: "fake-token",
            http_client=vertex_http,
            sleep_fn=lambda _s: None,
        )
        geo = GeorisquesClient(
            http_client=httpx.Client(transport=httpx.MockTransport(lambda _r: httpx.Response(404))),
            sleep_fn=lambda _s: None,
        )
        res1 = run_daily_sync(
            DailySyncConfig(
                mode="seed-from-sample",
                gcs_bucket="vigilsite-lakehouse",
                sample_path=sample_path,
                download_missing_pdfs=False,
                enable_ai_summaries=True,
                summary_workers=1,
                work_dir=tmp_path / "w1",
            ),
            storage_client=storage,
            georisques_client=geo,
            ocr_client=ocr_client,
            today=date(2026, 12, 28),
        )
        assert res1.summaries_generated == 1
        assert llm_calls == 1

        # Verify SQLite dossier stores PII-stripped Helium summary + generated_at timestamp.
        bucket = storage.bucket("vigilsite-lakehouse")
        db_path = tmp_path / "out1.sqlite"
        db_path.write_bytes(
            gzip.decompress(bucket.blob("catalog/catalog.sqlite.gz").download_as_bytes())
        )
        repo = SqliteCatalogRepository(db_path)
        try:
            enf_dossier = repo.get_site_dossier("0005501001")
            clean_dossier = repo.get_site_dossier("0005501002")
            assert enf_dossier is not None
            assert clean_dossier is not None
            assert "Synthèse Helium #1" in enf_dossier.ai_summary
            assert "test@dreal.fr" not in enf_dossier.ai_summary
            assert enf_dossier.ai_summary_generated_at is not None
            assert enf_dossier.ai_summary_model == "gemini-helium:minimal"
            assert enf_dossier.ai_summary_fingerprint == fp1
            first_generated_at = enf_dossier.ai_summary_generated_at

            # Clean site fell back to deterministic 0 EUR summary.
            assert clean_dossier.ai_summary_model == "deterministic"
            assert clean_dossier.ai_summary_generated_at is None
        finally:
            repo.close()

        # Re-run with unchanged history -> ZERO LLM calls & original generated_at preserved!
        res2 = run_daily_sync(
            DailySyncConfig(
                mode="seed-from-sample",
                gcs_bucket="vigilsite-lakehouse",
                sample_path=sample_path,
                download_missing_pdfs=False,
                enable_ai_summaries=True,
                summary_workers=1,
                work_dir=tmp_path / "w2",
            ),
            storage_client=storage,
            georisques_client=geo,
            ocr_client=ocr_client,
            today=date(2026, 12, 29),
        )
        assert res2.summaries_generated == 0
        assert llm_calls == 1

        db_path2 = tmp_path / "out2.sqlite"
        db_path2.write_bytes(
            gzip.decompress(bucket.blob("catalog/catalog.sqlite.gz").download_as_bytes())
        )
        repo2 = SqliteCatalogRepository(db_path2)
        try:
            enf_dossier2 = repo2.get_site_dossier("0005501001")
            assert enf_dossier2 is not None
            assert enf_dossier2.ai_summary_generated_at == first_generated_at
        finally:
            repo2.close()

        # Now add a real lifting event -> fingerprint changes -> 1 regeneration call!
        sample_path.write_text(
            json.dumps({"records": [updated_copy, clean_site]}),
            encoding="utf-8",
        )
        res3 = run_daily_sync(
            DailySyncConfig(
                mode="seed-from-sample",
                gcs_bucket="vigilsite-lakehouse",
                sample_path=sample_path,
                download_missing_pdfs=False,
                enable_ai_summaries=True,
                summary_workers=1,
                work_dir=tmp_path / "w3",
            ),
            storage_client=storage,
            georisques_client=geo,
            ocr_client=ocr_client,
            today=date(2026, 12, 30),
        )
        assert res3.summaries_generated == 1
        assert llm_calls == 2
        geo.close()


def test_build_helium_ocr_payload_sets_8192_tokens_and_locked_prompt_rules() -> None:
    """Primary payload uses 8192 maxOutputTokens and enforces strict suspension/corporate rules."""
    payload = build_helium_ocr_payload(
        site_name="SITE DENSE",
        site_id="0003012614",
        act_type="APMD_FORMAL_NOTICE",
        act_date="2026-11-27",
        page_count=6,
        native_text="",
        pdf_bytes=b"%PDF-1.7\nscan\n%%EOF\n",
        use_native_text=False,
        mode="primary",
    )
    assert payload["generationConfig"]["maxOutputTokens"] == 8192
    sys_prompt = payload["systemInstruction"]["parts"][0]["text"]
    assert "L.171-8-II 3" in sys_prompt or "L. 171-8-II 3" in sys_prompt
    assert "corporate" in sys_prompt.lower()
    assert "sans délai" in sys_prompt.lower()


def test_compute_enforcement_status_ignores_lifting_of_older_apmd() -> None:
    """A same-day LIFTING_ORDER targeting an older APMD must NOT mark a newer APMD LIFTED."""
    result = _compute_enforcement_status(
        act_date="2026-12-03",
        non_conformities=[
            {
                "category": "OTHER",
                "severity": "MAJOR",
                "summary": "Nouvelle prescription.",
                "compliance_deadline_months": 3,
            }
        ],
        timeline=[
            {
                "date": "2026-12-03",
                "act_type": "APMD_FORMAL_NOTICE",
                "source_pdf_url": "https://www.georisques.gouv.fr/webappReport/ws/installations/document/new",
            },
            {
                "date": "2026-12-03",
                "act_type": "LIFTING_ORDER",
                "source_pdf_url": "https://www.georisques.gouv.fr/webappReport/ws/installations/document/old_lift",
                "ocr_summary": {
                    "summary": "Abrogation de la mise en demeure du 25 mars 2026.",
                    "lifted_apmd_date": "2026-03-25",
                },
            },
        ],
        today=date(2026, 12, 28),
    )
    assert result["code"] == "OPEN"
    assert result["lifted_date"] is None


def test_compute_enforcement_status_matches_lifting_within_14d_tolerance() -> None:
    """LIFTING_ORDER referencing lifted_apmd_date within +/-14d of act_date marks site LIFTED."""
    result = _compute_enforcement_status(
        act_date="2026-06-15",
        non_conformities=[{"compliance_deadline_months": 3}],
        timeline=[
            {"date": "2026-06-15", "act_type": "APMD_FORMAL_NOTICE"},
            {
                "date": "2026-09-20",
                "act_type": "LIFTING_ORDER",
                "ocr_summary": {"lifted_apmd_date": "2026-06-08"},
            },
        ],
        today=date(2026, 12, 28),
    )
    assert result["code"] == "LIFTED"
    assert result["lifted_date"] == "2026-09-20"


def test_compute_enforcement_status_sanctioned_unless_strictly_later_matching_lifting() -> None:
    """SANCTIONED wins unless a matching LIFTING_ORDER is dated strictly after the sanction."""
    sanctioned = _compute_enforcement_status(
        act_date="2026-03-01",
        non_conformities=[{"compliance_deadline_months": 2}],
        timeline=[
            {"date": "2026-03-01", "act_type": "APMD_FORMAL_NOTICE"},
            {"date": "2026-07-01", "act_type": "SANCTION_FINE_OR_SUSPENSION"},
            {
                "date": "2026-06-01",
                "act_type": "LIFTING_ORDER",
                "ocr_summary": {"lifted_apmd_date": "2026-03-01"},
            },
        ],
        today=date(2026, 12, 28),
    )
    assert sanctioned["code"] == "SANCTIONED"
    assert sanctioned["sanction_date"] == "2026-07-01"

    lifted_after = _compute_enforcement_status(
        act_date="2026-03-01",
        non_conformities=[{"compliance_deadline_months": 2}],
        timeline=[
            {"date": "2026-03-01", "act_type": "APMD_FORMAL_NOTICE"},
            {"date": "2026-07-01", "act_type": "SANCTION_FINE_OR_SUSPENSION"},
            {
                "date": "2026-09-01",
                "act_type": "LIFTING_ORDER",
                "ocr_summary": {"lifted_apmd_date": "2026-03-01"},
            },
        ],
        today=date(2026, 12, 28),
    )
    assert lifted_after["code"] == "LIFTED"
    assert lifted_after["lifted_date"] == "2026-09-01"


def test_pre_2025_enforcement_excluded_from_active_status_and_llm_summary() -> None:
    """Historical pre-2025 APMD stays in timeline/stats but never triggers OVERDUE or LLM spend."""
    old_status = _compute_enforcement_status(
        act_date="2023-05-10",
        non_conformities=[],
        timeline=[{"date": "2023-05-10", "act_type": "APMD_FORMAL_NOTICE"}],
        today=date(2026, 12, 28),
        min_enforcement_year=2025,
    )
    assert old_status["code"] == "NONE"

    old_rec = {
        "site_id": "0005509999",
        "act_type": "APMD_FORMAL_NOTICE",
        "act_date": "2023-05-10",
        "enforcement_status": {"code": "NONE"},
        "timeline": [{"date": "2023-05-10", "act_type": "APMD_FORMAL_NOTICE"}],
    }
    assert is_site_eligible_for_llm_summary(old_rec, min_enforcement_year=2025) is False

    recent_rec = {
        "site_id": "0005509998",
        "act_type": "APMD_FORMAL_NOTICE",
        "act_date": "2025-02-15",
        "enforcement_status": {"code": "OPEN"},
        "timeline": [{"date": "2025-02-15", "act_type": "APMD_FORMAL_NOTICE"}],
    }
    assert is_site_eligible_for_llm_summary(recent_rec, min_enforcement_year=2025) is True


def test_crawl_metadata_preserves_seed_ocr_caps_timeline_and_skips_pre2025_status(
    tmp_path: Path,
) -> None:
    """crawl-metadata performs zero PDF/OCR calls, keeps seed OCR, and caps timeline at 25."""
    storage = _InMemoryStorageClient()
    state_store = SyncStateStore("vigilsite-lakehouse", storage_client=storage)
    state_store.save_sites_state(
        {
            "0005501111": {
                "site_id": "0005501111",
                "establishment_name": "SEED SITE",
                "act_type": "APMD_FORMAL_NOTICE",
                "act_date": "2026-04-01",
                "source_pdf_url": "https://www.georisques.gouv.fr/webappReport/ws/installations/apmd26.pdf",
                "non_conformities": [
                    {
                        "category": "FIRE_SAFETY_SPRINKLER",
                        "severity": "CRITICAL",
                        "summary": "Sprinklage HS.",
                        "compliance_deadline_date": "2026-07-01",
                    }
                ],
                "financial_exposure": {"suspension_risk": True},
                "ai_summary": "Synthèse existante conservée.",
                "ai_summary_generated_at": "2026-12-28T10:00:00Z",
                "ai_summary_model": "gemini-helium:minimal",
                "ai_summary_fingerprint": "fp-old",
            }
        }
    )

    many_docs = [
        {
            "identifiantFichier": f"d{idx}",
            "typeFichier": "Arrêté préfectoral complémentaire",
            "dateFichier": f"2024-01-{idx + 1:02d}",
            "urlFichier": f"https://www.georisques.gouv.fr/webappReport/ws/installations/apc_{idx}.pdf",
        }
        for idx in range(28)
    ]
    many_docs.append(
        {
            "identifiantFichier": "old_apmd",
            "typeFichier": "AP mise en demeure",
            "dateFichier": "2022-06-15",
            "urlFichier": "https://www.georisques.gouv.fr/webappReport/ws/installations/old22.pdf",
        }
    )

    def _geo_handler(request: httpx.Request) -> httpx.Response:
        regime = request.url.params.get("regime")
        if regime == "A":
            return httpx.Response(
                200,
                json={
                    "total_pages": 1,
                    "data": [
                        {
                            "codeAIOT": "0005501111",
                            "siret": "12345678900011",
                            "raisonSociale": "SEED SITE",
                            "commune": "Lyon",
                            "codePostal": "69001",
                            "regime": "Autorisation",
                            "documentsHorsInspection": [
                                {
                                    "identifiantFichier": "apmd26",
                                    "typeFichier": "AP mise en demeure",
                                    "dateFichier": "2026-04-01",
                                    "urlFichier": "https://www.georisques.gouv.fr/webappReport/ws/installations/apmd26.pdf",
                                }
                            ],
                            "inspections": [],
                        },
                        {
                            "codeAIOT": "0005502222",
                            "siret": "98765432100022",
                            "raisonSociale": "OLD APMD SITE",
                            "commune": "Lille",
                            "codePostal": "59000",
                            "regime": "Autorisation",
                            "documentsHorsInspection": many_docs,
                            "inspections": [],
                        },
                    ],
                },
            )
        return httpx.Response(200, json={"total_pages": 0, "data": []})

    geo = GeorisquesClient(
        http_client=httpx.Client(transport=httpx.MockTransport(_geo_handler)),
        request_delay_seconds=0.0,
        pdf_delay_seconds=0.0,
    )
    try:
        res = run_daily_sync(
            DailySyncConfig(
                mode="crawl-metadata",
                gcs_bucket="vigilsite-lakehouse",
                min_enforcement_year=2025,
                max_timeline_entries=25,
                work_dir=tmp_path / "crawl",
            ),
            storage_client=storage,
            georisques_client=geo,
            today=date(2026, 12, 28),
        )
    finally:
        geo.close()

    assert res.sites_total == 2
    assert res.mirrored_pdfs_uploaded == 0
    assert res.ocr_calls_made == 0
    assert res.catalog_published is True

    saved = state_store.load_sites_state()
    assert len(saved["0005501111"]["non_conformities"]) == 1
    assert saved["0005501111"]["enforcement_status"]["code"] == "OVERDUE"
    assert saved["0005502222"]["enforcement_status"]["code"] == "NONE"
    assert saved["0005502222"]["site_stats"]["apmd_total"] == 1
    assert len(saved["0005502222"]["timeline"]) == 25


def test_mirror_pdfs_and_rebuild_catalog_from_cached_gcs_state(tmp_path: Path) -> None:
    """mirror-pdfs downloads only >=2025 S1 PDFs; rebuild-catalog applies cached extractions."""
    import hashlib

    storage = _InMemoryStorageClient()
    state_store = SyncStateStore("vigilsite-lakehouse", storage_client=storage)
    apmd_url = "https://www.georisques.gouv.fr/webappReport/ws/installations/apmd25.pdf"
    old_url = "https://www.georisques.gouv.fr/webappReport/ws/installations/apmd22.pdf"
    state_store.save_sites_state(
        {
            "0005503333": {
                "site_id": "0005503333",
                "siret": "11122233300033",
                "establishment_name": "BACKFILL SITE",
                "location": {"municipality": "Paris", "department": "75", "postal_code": "75001"},
                "classification": {"regime": "AUTORISATION", "seveso_status": "NON_SEVESO"},
                "act_type": "APMD_FORMAL_NOTICE",
                "act_date": "2025-11-01",
                "source_pdf_url": apmd_url,
                "timeline": [
                    {
                        "date": "2025-11-01",
                        "act_type": "APMD_FORMAL_NOTICE",
                        "title": "AP mise en demeure",
                        "source_pdf_url": apmd_url,
                    },
                    {
                        "date": "2022-04-01",
                        "act_type": "APMD_FORMAL_NOTICE",
                        "title": "AP mise en demeure",
                        "source_pdf_url": old_url,
                    },
                ],
            }
        }
    )

    downloaded: list[str] = []

    def _pdf_handler(request: httpx.Request) -> httpx.Response:
        downloaded.append(str(request.url))
        return httpx.Response(200, content=b"%PDF-1.7\nbody\n%%EOF\n")

    geo = GeorisquesClient(
        http_client=httpx.Client(transport=httpx.MockTransport(_pdf_handler)),
        request_delay_seconds=0.0,
        pdf_delay_seconds=0.0,
    )
    try:
        mirror_res = run_daily_sync(
            DailySyncConfig(
                mode="mirror-pdfs",
                gcs_bucket="vigilsite-lakehouse",
                min_enforcement_year=2025,
                work_dir=tmp_path / "m",
            ),
            storage_client=storage,
            georisques_client=geo,
            today=date(2026, 12, 28),
        )
    finally:
        geo.close()

    assert downloaded == [apmd_url]
    assert mirror_res.mirrored_pdfs_uploaded == 1

    url_sha = hashlib.sha256(apmd_url.encode("utf-8")).hexdigest()
    state_store.save_cached_extraction(
        url_sha,
        {
            "act_type": "APMD_FORMAL_NOTICE",
            "act_date": "2025-11-01",
            "non_conformities": [
                {
                    "category": "RETENTION_CONTAINMENT",
                    "severity": "MAJOR",
                    "summary": "Rétention absente.",
                    "compliance_deadline_date": "2026-02-01",
                    "compliance_deadline_months": 3,
                    "referenced_article": "Art. 1",
                    "source_pdf_page": 2,
                }
            ],
            "financial_exposure": {"suspension_risk": False},
            "verbatim_excerpt": "Article 1er",
            "_meta": {"mode": "primary", "pages": 3, "is_scanned": True},
        },
    )
    state_store.save_cached_summary(
        "0005503333",
        {
            "site_id": "0005503333",
            "summary": "Établissement sous APMD du 01/11/2025 pour défaut de rétention.",
            "generated_at": "2026-12-28T20:00:00Z",
            "model": "gemini-helium:minimal",
            "fingerprint": "any",
        },
    )

    rebuild_res = run_daily_sync(
        DailySyncConfig(
            mode="rebuild-catalog",
            gcs_bucket="vigilsite-lakehouse",
            min_enforcement_year=2025,
            work_dir=tmp_path / "r",
        ),
        storage_client=storage,
        georisques_client=GeorisquesClient(
            http_client=httpx.Client(transport=httpx.MockTransport(lambda _r: httpx.Response(500)))
        ),
        today=date(2026, 12, 28),
    )
    assert rebuild_res.catalog_published is True
    repo = SqliteCatalogRepository(tmp_path / "r" / "catalog.sqlite")
    try:
        dossier = repo.get_site_dossier("0005503333")
        assert dossier is not None
        assert dossier.status_code == "OVERDUE"
        assert dossier.primary_category == "RETENTION_CONTAINMENT"
        assert dossier.ai_summary.startswith("Établissement sous APMD")
    finally:
        repo.close()
