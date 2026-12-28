"""TDD tests for Géorisques v1 incremental client and GCS PDF mirror policy.

Covers:
- Incremental ``dateMaj`` pagination and deduplication across A+E regimes.
- Retry resilience against F5 BIG-IP transport drops and HTTP 503 outages.
- Strict HTTPS + Géorisques host allowlisting on initial URLs and redirect hops.
- Oversized (> 15 MiB) and non-%PDF- payload rejection.
- Full 11-category document taxonomy classification and S1 vs S2 mirror rules.
- Idempotent SHA-256 GCS upload skipping already-mirrored blobs.
"""

from __future__ import annotations

import hashlib
from typing import Any

import httpx
import pytest

from vigilsite.domain.models import PDF_GCS_OBJECT_PATTERN, compute_pdf_doc_id
from vigilsite.pipeline.georisques_client import (
    MAX_PDF_DOWNLOAD_BYTES,
    GeorisquesClient,
    GeorisquesUpstreamError,
    PdfValidationError,
    parse_georisques_date,
    validate_georisques_pdf_url,
)
from vigilsite.pipeline.pdf_mirror import (
    GcsPdfMirror,
    SiteDocumentRef,
    build_gcs_pdf_object_path,
    classify_georisques_document,
    extract_site_documents,
    should_mirror_document,
)


class _FakeMirrorBlob:
    """Minimal in-memory GCS Blob supporting exists() and upload_from_string()."""

    def __init__(self, initial: bytes | None = None) -> None:
        self.data: bytes | None = initial
        self.content_type: str | None = None
        self.metadata: dict[str, str] | None = None
        self.upload_calls: int = 0

    def exists(self) -> bool:
        return self.data is not None

    def upload_from_string(self, data: bytes, *, content_type: str | None = None) -> None:
        self.data = data
        self.content_type = content_type
        self.upload_calls += 1


class _FakeMirrorBucket:
    def __init__(self) -> None:
        self.blobs: dict[str, _FakeMirrorBlob] = {}

    def blob(self, name: str) -> _FakeMirrorBlob:
        if name not in self.blobs:
            self.blobs[name] = _FakeMirrorBlob()
        return self.blobs[name]


class _FakeMirrorStorageClient:
    def __init__(self) -> None:
        self.buckets: dict[str, _FakeMirrorBucket] = {}

    def bucket(self, name: str) -> _FakeMirrorBucket:
        if name not in self.buckets:
            self.buckets[name] = _FakeMirrorBucket()
        return self.buckets[name]


@pytest.mark.parametrize(
    ("raw_url", "expected"),
    [
        (
            "https://www.georisques.gouv.fr/webappReport/ws/installations/doc1.pdf",
            "https://www.georisques.gouv.fr/webappReport/ws/installations/doc1.pdf",
        ),
        (
            "https://georisques.gouv.fr/webappReport/ws/installations/doc2.pdf",
            "https://www.georisques.gouv.fr/webappReport/ws/installations/doc2.pdf",
        ),
    ],
)
def test_validate_georisques_pdf_url_accepts_and_canonicalizes(
    raw_url: str,
    expected: str,
) -> None:
    """Valid Géorisques HTTPS URLs normalize to www.georisques.gouv.fr."""
    assert validate_georisques_pdf_url(raw_url) == expected


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://www.georisques.gouv.fr/doc.pdf",
        "https://evil.example.com/doc.pdf",
        "https://www.georisques.gouv.fr.evil.com/doc.pdf",
        "https://user:pass@www.georisques.gouv.fr/doc.pdf",
        "https://169.254.169.254/latest/meta-data/",
        "file:///etc/passwd",
        "https://www.georisques.gouv.fr/doc.pdf\r\nX-Injected: 1",
    ],
)
def test_validate_georisques_pdf_url_blocks_ssrf_and_spoofing(bad_url: str) -> None:
    """SSRF hosts, HTTP scheme, credentials, and control chars are strictly rejected."""
    with pytest.raises(PdfValidationError):
        validate_georisques_pdf_url(bad_url)


def test_parse_georisques_date_formats() -> None:
    """Parses ISO dates, ISO slash-timestamps, and French DD/MM/YYYY dates."""
    assert parse_georisques_date("2026-12-18/14-20-00") == "2026-12-18"
    assert parse_georisques_date("18/12/2026") == "2026-12-18"
    assert parse_georisques_date("2026-05-01") == "2026-05-01"
    assert parse_georisques_date("invalid") is None
    assert parse_georisques_date(None) is None


def test_georisques_client_incremental_pagination_and_retries() -> None:
    """Crawls paginated dateMaj responses across A+E regimes and retries transient 503."""
    calls: list[tuple[str, str, str]] = []
    flaky_once = {"failed": False}

    def _handler(request: httpx.Request) -> httpx.Response:
        regime = request.url.params.get("regime", "")
        page = request.url.params.get("page", "1")
        date_maj = request.url.params.get("dateMaj", "")
        calls.append((regime, page, date_maj))

        if regime == "A" and page == "1" and not flaky_once["failed"]:
            flaky_once["failed"] = True
            return httpx.Response(503, text="Upstream maintenance")

        if regime == "A" and page == "1":
            return httpx.Response(
                200,
                json={
                    "results": 2,
                    "total_pages": 2,
                    "data": [{"codeAIOT": "0005500001", "raisonSociale": "SITE A1"}],
                },
            )
        if regime == "A" and page == "2":
            return httpx.Response(
                200,
                json={
                    "results": 2,
                    "total_pages": 2,
                    "data": [{"codeAIOT": "0005500002", "raisonSociale": "SITE A2"}],
                },
            )
        # Regime E returns a duplicate codeAIOT plus one unique E site.
        return httpx.Response(
            200,
            json={
                "results": 2,
                "total_pages": 1,
                "data": [
                    {"codeAIOT": "0005500002", "raisonSociale": "SITE A2 DUP"},
                    {"codeAIOT": "0005500003", "raisonSociale": "SITE E1"},
                ],
            },
        )

    transport = httpx.MockTransport(_handler)
    with httpx.Client(transport=transport, follow_redirects=False) as http_client:
        client = GeorisquesClient(
            http_client=http_client,
            request_delay_seconds=0.0,
            pdf_delay_seconds=0.0,
            sleep_fn=lambda _s: None,
        )
        sites = client.crawl_modified_sites(regimes=("A", "E"), date_maj="2026-12-20")

    assert [s["codeAIOT"] for s in sites] == ["0005500001", "0005500002", "0005500003"]
    assert all(date_maj == "2026-12-20" for _, _, date_maj in calls)


def test_georisques_client_raises_on_persistent_503() -> None:
    """Persistent upstream outage raises GeorisquesUpstreamError after bounded retries."""
    attempts = 0

    def _handler(_request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        return httpx.Response(503, text="Christmas maintenance")

    with httpx.Client(transport=httpx.MockTransport(_handler)) as http_client:
        client = GeorisquesClient(
            http_client=http_client,
            max_retries=3,
            sleep_fn=lambda _s: None,
        )
        with pytest.raises(GeorisquesUpstreamError):
            client.crawl_modified_sites(regimes=("A",), date_maj="2026-12-25")

    assert attempts == 3


def test_download_pdf_blocks_off_host_redirect_non_pdf_and_oversized() -> None:
    """PDF downloader rejects SSRF redirects, HTML error pages, and > max_bytes."""
    valid_pdf = b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF\n"

    def _handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/redirect-evil.pdf":
            return httpx.Response(302, headers={"Location": "https://evil.example.com/pwn.pdf"})
        if path == "/redirect-ok.pdf":
            return httpx.Response(
                302,
                headers={"Location": "https://www.georisques.gouv.fr/final.pdf"},
            )
        if path == "/final.pdf":
            return httpx.Response(200, content=valid_pdf)
        if path == "/html-error.pdf":
            return httpx.Response(200, content=b"<html>Maintenance</html>")
        if path == "/huge.pdf":
            return httpx.Response(200, content=b"%PDF-1.7" + (b"A" * 2048))
        return httpx.Response(404)

    with httpx.Client(
        transport=httpx.MockTransport(_handler), follow_redirects=False
    ) as http_client:
        client = GeorisquesClient(
            http_client=http_client,
            pdf_delay_seconds=0.0,
            sleep_fn=lambda _s: None,
        )
        # Safe same-origin redirect succeeds.
        assert (
            client.download_pdf_bytes("https://www.georisques.gouv.fr/redirect-ok.pdf") == valid_pdf
        )

        # Off-host redirect is blocked (SSRF protection).
        with pytest.raises(PdfValidationError):
            client.download_pdf_bytes("https://www.georisques.gouv.fr/redirect-evil.pdf")

        # HTML disguised as PDF fails magic-bytes check.
        with pytest.raises(PdfValidationError):
            client.download_pdf_bytes("https://www.georisques.gouv.fr/html-error.pdf")

        # Oversized PDF fails streaming cap.
        with pytest.raises(PdfValidationError):
            client.download_pdf_bytes(
                "https://www.georisques.gouv.fr/huge.pdf",
                max_bytes=512,
            )


@pytest.mark.parametrize(
    ("type_fichier", "nom_fichier", "source_kind", "expected_kind"),
    [
        ("AP mise en demeure", "apmd_2026.pdf", "document_hors_inspection", "apmd"),
        ("Arrêté de mise en demeure", "med_site.pdf", "document_hors_inspection", "apmd"),
        (
            "AP levée de mise en demeure",
            "levee_med_2026.pdf",
            "document_hors_inspection",
            "levee",
        ),
        ("AP mesures d'urgence", "urgence_incendie.pdf", "document_hors_inspection", "urgence"),
        (
            "AP mesures conservatoires",
            "conservatoire.pdf",
            "document_hors_inspection",
            "conservatoire",
        ),
        (
            "AP sanction administrative",
            "astreinte_2026.pdf",
            "document_hors_inspection",
            "sanction",
        ),
        (
            "AP de mesures d'évaluations et/ou remèdes",
            "remedes.pdf",
            "document_hors_inspection",
            "sanction",
        ),
        (
            "Rapport d'inspection",
            "suivi_levee_MED_2026.pdf",
            "inspection",
            "inspection",
        ),
        (
            "AP prescriptions complémentaires",
            "apc.pdf",
            "document_hors_inspection",
            "operating_decree",
        ),
        ("AP d'autorisation", "apa_1998.pdf", "document_hors_inspection", "operating_decree"),
        (
            "AP servitude d'utilité publique",
            "sup.pdf",
            "document_hors_inspection",
            "operating_decree",
        ),
        ("Fiche Seveso", "seveso.pdf", "document_hors_inspection", "ignored"),
        ("Document de procédure", "avis_enquete.pdf", "document_hors_inspection", "ignored"),
        ("Autre", "divers.pdf", "document_hors_inspection", "ignored"),
    ],
)
def test_classify_georisques_document_11_categories(
    type_fichier: str,
    nom_fichier: str,
    source_kind: str,
    expected_kind: str,
) -> None:
    """All 11 Géorisques categories classify deterministically without filename traps."""
    assert (
        classify_georisques_document(type_fichier, nom_fichier, source_kind=source_kind)
        == expected_kind
    )


def test_should_mirror_document_s1_vs_s2_policy() -> None:
    """Scope S1 mirrors 100% enforcement + targeted inspections; S2 adds all recent inspections."""
    base_url = "https://www.georisques.gouv.fr/webappReport/ws/installations/doc.pdf"
    apmd = SiteDocumentRef(
        "id1",
        "apmd",
        "APMD_FORMAL_NOTICE",
        "AP mise en demeure",
        "2026-04-01",
        base_url,
        "document_hors_inspection",
    )
    levee = SiteDocumentRef(
        "id2",
        "levee",
        "LIFTING_ORDER",
        "AP levée",
        "2026-06-01",
        base_url,
        "document_hors_inspection",
    )
    insp_2026 = SiteDocumentRef(
        "id3", "inspection", "INSPECTION_REPORT", "Rapport", "2026-05-01", base_url, "inspection"
    )
    insp_2022 = SiteDocumentRef(
        "id4", "inspection", "INSPECTION_REPORT", "Rapport", "2022-05-01", base_url, "inspection"
    )
    apc = SiteDocumentRef(
        "id5",
        "operating_decree",
        "APC_COMPLEMENTARY_ORDER",
        "APC",
        "2026-05-01",
        base_url,
        "document_hors_inspection",
    )
    ignored = SiteDocumentRef(
        "id6", "ignored", "OTHER", "Autre", "2026-05-01", base_url, "document_hors_inspection"
    )

    assert should_mirror_document(apmd, scope="s1", site_has_recent_enforcement=False) is True
    assert should_mirror_document(levee, scope="s1", site_has_recent_enforcement=False) is True
    assert should_mirror_document(apc, scope="s1", site_has_recent_enforcement=True) is False
    assert should_mirror_document(ignored, scope="s1", site_has_recent_enforcement=True) is False

    # S1: inspection mirrored only if recent AND (recent enforcement OR watched).
    assert should_mirror_document(insp_2026, scope="s1", site_has_recent_enforcement=False) is False
    assert should_mirror_document(insp_2026, scope="s1", site_has_recent_enforcement=True) is True
    assert (
        should_mirror_document(
            insp_2026, scope="s1", site_has_recent_enforcement=False, site_is_watched=True
        )
        is True
    )
    assert should_mirror_document(insp_2022, scope="s1", site_has_recent_enforcement=True) is False

    # S2: all recent inspections mirrored regardless of enforcement status.
    assert should_mirror_document(insp_2026, scope="s2", site_has_recent_enforcement=False) is True

    # Enforcement year floor: pre-2025 enforcement acts are excluded from mirroring/OCR.
    apmd_2023 = SiteDocumentRef(
        "id7",
        "apmd",
        "APMD_FORMAL_NOTICE",
        "AP mise en demeure",
        "2023-04-01",
        base_url,
        "document_hors_inspection",
    )
    apmd_undated = SiteDocumentRef(
        "id8",
        "apmd",
        "APMD_FORMAL_NOTICE",
        "AP mise en demeure",
        None,
        base_url,
        "document_hors_inspection",
    )
    assert should_mirror_document(apmd_2023, scope="s1", site_has_recent_enforcement=True) is False
    assert (
        should_mirror_document(apmd_undated, scope="s1", site_has_recent_enforcement=True) is False
    )
    assert (
        should_mirror_document(
            apmd_2023,
            scope="s1",
            site_has_recent_enforcement=True,
            min_enforcement_year=2022,
        )
        is True
    )


def test_should_ocr_document_enforcement_only_vs_s1_full() -> None:
    """Option A (enforcement-only) skips LLM OCR on inspections; s1-full includes them."""
    from vigilsite.pipeline.pdf_mirror import should_ocr_document

    base_url = "https://www.georisques.gouv.fr/webappReport/ws/installations/doc.pdf"
    apmd = SiteDocumentRef(
        "id1",
        "apmd",
        "APMD_FORMAL_NOTICE",
        "AP mise en demeure",
        "2026-04-01",
        base_url,
        "document_hors_inspection",
    )
    levee = SiteDocumentRef(
        "id2",
        "levee",
        "LIFTING_ORDER",
        "AP levée",
        "2026-06-01",
        base_url,
        "document_hors_inspection",
    )
    insp = SiteDocumentRef(
        "id3", "inspection", "INSPECTION_REPORT", "Rapport", "2026-05-01", base_url, "inspection"
    )
    apc = SiteDocumentRef(
        "id4",
        "operating_decree",
        "APC_COMPLEMENTARY_ORDER",
        "APC",
        "2026-05-01",
        base_url,
        "document_hors_inspection",
    )

    assert should_ocr_document(apmd, ocr_scope="enforcement-only") is True
    assert should_ocr_document(levee, ocr_scope="enforcement-only") is True
    assert should_ocr_document(insp, ocr_scope="enforcement-only") is False
    assert should_ocr_document(apc, ocr_scope="enforcement-only") is False
    assert should_ocr_document(insp, ocr_scope="s1-full") is True


def test_gcs_pdf_mirror_idempotent_upload_and_path_contract() -> None:
    """First mirror uploads once with Etalab metadata; second call skips download & upload."""
    storage = _FakeMirrorStorageClient()
    mirror = GcsPdfMirror("vigilsite-lakehouse", storage_client=storage)
    url = "https://www.georisques.gouv.fr/webappReport/ws/installations/apmd_42.pdf"
    pdf_bytes = b"%PDF-1.7\nbody\n%%EOF\n"

    expected_path = build_gcs_pdf_object_path("apmd", "2026-07-15", url)
    assert PDF_GCS_OBJECT_PATTERN.fullmatch(expected_path)

    provider_calls = 0

    def _fetch() -> bytes:
        nonlocal provider_calls
        provider_calls += 1
        return pdf_bytes

    first = mirror.ensure_mirrored(
        url,
        kind="apmd",
        act_date="2026-07-15",
        pdf_bytes_provider=_fetch,
    )
    assert first.status == "uploaded"
    assert first.gcs_object == expected_path
    assert first.doc_id == compute_pdf_doc_id(url)
    assert first.content_sha256 == hashlib.sha256(pdf_bytes).hexdigest()
    assert provider_calls == 1

    blob = storage.bucket("vigilsite-lakehouse").blob(expected_path)
    assert blob.content_type == "application/pdf"
    assert blob.upload_calls == 1
    assert blob.metadata is not None
    assert "Etalab v2.0" in blob.metadata["source_attribution"]

    # Second run is 100% idempotent: provider is never called again.
    second = mirror.ensure_mirrored(
        url,
        kind="apmd",
        act_date="2026-07-15",
        pdf_bytes_provider=_fetch,
    )
    assert second.status == "already_mirrored"
    assert second.gcs_object == expected_path
    assert provider_calls == 1
    assert blob.upload_calls == 1


def test_extract_site_documents_filters_untrusted_urls() -> None:
    """Upstream site records with untrusted hosts are silently ignored."""
    raw_site: dict[str, Any] = {
        "codeAIOT": "0005501234",
        "documentsHorsInspection": [
            {
                "identifiantFichier": "doc-ok",
                "typeFichier": "AP mise en demeure",
                "nomFichier": "apmd.pdf",
                "dateFichier": "2026-08-10",
                "urlFichier": "https://georisques.gouv.fr/webappReport/ws/installations/ok.pdf",
            },
            {
                "identifiantFichier": "doc-evil",
                "typeFichier": "AP mise en demeure",
                "nomFichier": "evil.pdf",
                "dateFichier": "2026-08-10",
                "urlFichier": "https://evil.example.com/bad.pdf",
            },
        ],
        "inspections": [
            {
                "dateInspection": "2026-07-01",
                "fichierInspection": {
                    "identifiantFichier": "insp-ok",
                    "typeFichier": "Rapport d'inspection",
                    "nomFichier": "rapport_2026.pdf",
                    "dateFichier": "2026-07-05",
                    "urlFichier": "https://www.georisques.gouv.fr/webappReport/ws/installations/insp.pdf",
                },
            }
        ],
    }

    docs = extract_site_documents(raw_site)
    assert len(docs) == 2
    assert docs[0].kind == "apmd"
    assert docs[0].canonical_url.startswith("https://www.georisques.gouv.fr/")
    assert docs[1].kind == "inspection"
    assert MAX_PDF_DOWNLOAD_BYTES == 15 * 1024 * 1024
