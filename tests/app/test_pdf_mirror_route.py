"""Security and UI tests for GET /dossier/{site_id}/pdf/{doc_id} and AI summary date.

Covers:
- Unauthenticated redirect (303 /connexion) on mirrored PDF endpoint.
- Authenticated inline PDF streaming with strict headers (Content-Type,
  nosniff, X-Frame-Options: DENY, X-Robots-Tag: noindex, Cache-Control: private,
  PDF-specific strict CSP).
- Rejection of forged doc_ids, path traversal segments, cross-site doc_ids, and
  corrupt non-%PDF- blobs.
- Workspace-scoped rate limiting (429 on 31st request in 15 min).
- Option M1 links in dossier.html & deadlines.html, Synthèse IA date stamp,
  and upstream outage amber banner.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from vigilsite.catalog.builder import build_catalog_from_records
from vigilsite.config import Settings
from vigilsite.domain.models import compute_pdf_doc_id
from vigilsite.repositories.memory_tenant import MemoryTenantRepository
from vigilsite.repositories.sqlite_catalog import SqliteCatalogRepository
from vigilsite.services.email_sender import MemoryEmailSender
from vigilsite.web.app import create_app


class _FakePdfBlob:
    def __init__(self, payload: bytes) -> None:
        self._payload = payload
        self.size = len(payload)

    def reload(self) -> None:
        return None

    def download_to_file(self, file_obj: Any) -> None:
        file_obj.write(self._payload)


class _FakePdfBucket:
    def __init__(self, blobs: dict[str, _FakePdfBlob]) -> None:
        self._blobs = blobs

    def blob(self, name: str) -> _FakePdfBlob:
        if name not in self._blobs:
            raise FileNotFoundError(name)
        return self._blobs[name]


class _FakePdfStorageClient:
    def __init__(self, bucket_name: str, blobs: dict[str, _FakePdfBlob]) -> None:
        self._buckets = {bucket_name: _FakePdfBucket(blobs)}

    def bucket(self, name: str) -> _FakePdfBucket:
        return self._buckets[name]


def _login_client(client: TestClient, email_sender: MemoryEmailSender, email: str) -> None:
    """Authenticate a TestClient via the full passwordless Magic Link flow."""
    login_page = client.get("/connexion")
    assert login_page.status_code == 200
    csrf_cookie = client.cookies.get("vigilsite_csrf")
    assert csrf_cookie is not None

    resp = client.post(
        "/connexion",
        data={"email": email, "csrf_token": csrf_cookie},
        headers={"Origin": "http://127.0.0.1:8000"},
        follow_redirects=False,
    )
    assert resp.status_code == 200
    assert email_sender.messages
    raw_link = email_sender.messages[-1].magic_link_url
    assert raw_link is not None
    token = raw_link.split("t=")[-1]

    verify_page = client.get(f"/auth/verify?t={token}")
    assert verify_page.status_code == 200
    csrf_after = client.cookies.get("vigilsite_csrf")
    assert csrf_after is not None

    confirm = client.post(
        "/auth/verify",
        data={"token": token, "csrf_token": csrf_after},
        headers={"Origin": "http://127.0.0.1:8000"},
        follow_redirects=False,
    )
    assert confirm.status_code == 303


def _watch_site(client: TestClient, site_id: str) -> None:
    """Add ``site_id`` to the authenticated workspace's watchlist (P0-7)."""
    home = client.get("/")
    assert home.status_code == 200
    match = re.search(r'<meta\s+name="csrf-token"\s+content="([^"]+)"', home.text)
    assert match is not None
    resp = client.post(
        "/watchlist/add",
        data={"csrf_token": match.group(1), "site_id": site_id},
        headers={"Origin": "http://127.0.0.1:8000"},
        follow_redirects=False,
    )
    assert resp.status_code == 303


def _build_test_app(
    tmp_path: Path,
    *,
    pdf_blobs: dict[str, _FakePdfBlob],
    georisques_upstream_ok: bool = True,
    rate_limit_enabled: bool = True,
) -> tuple[TestClient, MemoryEmailSender, str, str, str]:
    """Build a test FastAPI app with 2 mirrored sites and deterministic PDF blobs."""
    url_a = "https://www.georisques.gouv.fr/webappReport/ws/installations/apmd_site_a.pdf"
    url_b = "https://www.georisques.gouv.fr/webappReport/ws/installations/apmd_site_b.pdf"
    doc_id_a = compute_pdf_doc_id(url_a)
    doc_id_b = compute_pdf_doc_id(url_b)
    obj_a = f"pdfs/apmd/2026/{hashlib.sha256(url_a.encode()).hexdigest()}.pdf"
    obj_b = f"pdfs/apmd/2026/{hashlib.sha256(url_b.encode()).hexdigest()}.pdf"

    records: list[dict[str, Any]] = [
        {
            "site_id": "0005500001",
            "siret": "31963279000733",
            "siren": "319632790",
            "establishment_name": "ARKEMA LACQ MIRROR",
            "location": {"municipality": "Lacq", "department": "64"},
            "classification": {"regime": "AUTORISATION", "seveso_status": "SEUIL_HAUT"},
            "act_type": "APMD_FORMAL_NOTICE",
            "act_date": "2026-06-01",
            "source_pdf_url": url_a,
            "source_pdf_pages": 4,
            "source_pdf_is_scanned": True,
            "ai_summary": "Synthèse factuelle générée par Gemini Helium sur l'historique ICPE.",
            "ai_summary_generated_at": "2026-12-28T05:35:00Z",
            "ai_summary_model": "gemini-helium:minimal",
            "enforcement_status": {
                "code": "OPEN",
                "label_fr": "En cours (sans levée publiée)",
                "earliest_deadline_date": "2027-01-15",
            },
            "non_conformities": [
                {
                    "category": "FIRE_SAFETY_SPRINKLER",
                    "severity": "MAJOR",
                    "summary": "Absence d'attestation APSAD.",
                    "compliance_deadline_date": "2027-01-15",
                    "source_pdf_page": 3,
                }
            ],
            "timeline": [
                {
                    "date": "2026-06-01",
                    "act_type": "APMD_FORMAL_NOTICE",
                    "title": "AP mise en demeure",
                    "source_pdf_url": url_a,
                    "source_pdf_page": 3,
                }
            ],
        },
        {
            "site_id": "0005500002",
            "siret": "54207095800039",
            "siren": "542070958",
            "establishment_name": "AUTRE SITE MIRROR",
            "location": {"municipality": "Rouen", "department": "76"},
            "classification": {"regime": "AUTORISATION"},
            "act_type": "APMD_FORMAL_NOTICE",
            "act_date": "2026-07-01",
            "source_pdf_url": url_b,
            "enforcement_status": {"code": "OPEN"},
            "non_conformities": [],
            "timeline": [],
        },
    ]

    db_path = tmp_path / "mirror_test.sqlite"
    build_catalog_from_records(
        records,
        db_path,
        pdf_index={url_a: obj_a, url_b: obj_b},
        georisques_upstream_ok=georisques_upstream_ok,
    )
    catalog_repo = SqliteCatalogRepository(db_path)
    tenant_repo = MemoryTenantRepository()
    email_sender = MemoryEmailSender()
    settings = Settings(
        env="test",
        app_base_url="http://127.0.0.1:8000",
        dev_insecure_cookie=True,
        catalog_gcs_bucket="vigilsite-lakehouse",
        rate_limit_enabled=rate_limit_enabled,
    )
    app = create_app(
        settings=settings,
        tenant_repo=tenant_repo,
        catalog_repo=catalog_repo,
        email_sender=email_sender,
        pdf_storage_client=_FakePdfStorageClient("vigilsite-lakehouse", pdf_blobs),
    )
    return TestClient(app), email_sender, doc_id_a, doc_id_b, obj_a


def test_pdf_mirror_requires_authentication(tmp_path: Path) -> None:
    """Anonymous visitors cannot read mirrored PDFs and are redirected to /connexion."""
    url_a = "https://www.georisques.gouv.fr/webappReport/ws/installations/apmd_site_a.pdf"
    obj_a = f"pdfs/apmd/2026/{hashlib.sha256(url_a.encode()).hexdigest()}.pdf"
    client, _, doc_id_a, _, _ = _build_test_app(
        tmp_path,
        pdf_blobs={obj_a: _FakePdfBlob(b"%PDF-1.7\nok\n%%EOF\n")},
    )
    resp = client.get(f"/dossier/0005500001/pdf/{doc_id_a}", follow_redirects=False)
    assert resp.status_code == 303
    assert resp.headers["location"].startswith("/connexion")


def test_pdf_mirror_streams_with_strict_headers_and_blocks_forged_ids(tmp_path: Path) -> None:
    """Authenticated user receives valid PDF with strict headers; forged/cross-site IDs 404."""
    url_a = "https://www.georisques.gouv.fr/webappReport/ws/installations/apmd_site_a.pdf"
    url_b = "https://www.georisques.gouv.fr/webappReport/ws/installations/apmd_site_b.pdf"
    obj_a = f"pdfs/apmd/2026/{hashlib.sha256(url_a.encode()).hexdigest()}.pdf"
    obj_b = f"pdfs/apmd/2026/{hashlib.sha256(url_b.encode()).hexdigest()}.pdf"
    pdf_payload = b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF\n"

    client, email_sender, doc_id_a, doc_id_b, _ = _build_test_app(
        tmp_path,
        pdf_blobs={
            obj_a: _FakePdfBlob(pdf_payload),
            obj_b: _FakePdfBlob(b"<html>Corrupt non-PDF</html>"),
        },
        georisques_upstream_ok=False,
    )
    _login_client(client, email_sender, "analyst@cabinet-ssp.fr")

    # 0. P0-7: unwatched site PDF returns 403 Forbidden and unwatched dossier redirects 303.
    assert client.get(f"/dossier/0005500001/pdf/{doc_id_a}").status_code == 403
    unwatched_dossier = client.get("/dossier/0005500001", follow_redirects=False)
    assert unwatched_dossier.status_code == 303
    assert unwatched_dossier.headers["location"] == "/?flash=dossier_watch_required"

    # Watch both test sites so authorized PDF and dossier flows are exercised.
    _watch_site(client, "0005500001")
    _watch_site(client, "0005500002")

    # 1. Valid PDF mirror response with hardened headers.
    resp = client.get(f"/dossier/0005500001/pdf/{doc_id_a}")
    assert resp.status_code == 200
    assert resp.content == pdf_payload
    assert resp.headers["content-type"].startswith("application/pdf")
    assert resp.headers["content-disposition"] == 'inline; filename="arrete-0005500001.pdf"'
    assert resp.headers["x-content-type-options"] == "nosniff"
    assert resp.headers["x-frame-options"] == "DENY"
    assert resp.headers["x-robots-tag"] == "noindex, nofollow"
    assert resp.headers["cache-control"] == "private, max-age=3600"
    assert (
        resp.headers["content-security-policy"]
        == "default-src 'none'; object-src 'self'; frame-ancestors 'none'"
    )

    # 2. Cross-site doc_id spoofing returns 404.
    assert client.get(f"/dossier/0005500001/pdf/{doc_id_b}").status_code == 404

    # 3. Path traversal / malformed doc_id returns 404.
    assert client.get("/dossier/0005500001/pdf/..%2Fcatalog.sqlite.gz").status_code == 404
    assert client.get("/dossier/0005500001/pdf/not-a-valid-hex-id").status_code == 404

    # 4. Corrupt non-%PDF- blob fails closed with 503.
    assert client.get(f"/dossier/0005500002/pdf/{doc_id_b}").status_code == 503

    # 5. Dossier HTML renders Option M1 primary mirror link, Synthèse IA date,
    # discreet official Géorisques link, and amber outage banner!
    dossier_resp = client.get("/dossier/0005500001")
    assert dossier_resp.status_code == 200
    html = dossier_resp.text
    assert f"/dossier/0005500001/pdf/{doc_id_a}#page=3" in html
    assert "Mise à jour le 28/12/2026" in html
    assert "Synthèse factuelle générée par Gemini Helium" in html
    assert "Source officielle" in html
    assert "Géorisques ↗" in html
    assert "Synchro Géorisques temporairement indisponible" in html


def test_pdf_mirror_enforces_workspace_rate_limit(tmp_path: Path) -> None:
    """Exceeding 30 PDF downloads per 15 min per workspace returns HTTP 429."""
    url_a = "https://www.georisques.gouv.fr/webappReport/ws/installations/apmd_site_a.pdf"
    obj_a = f"pdfs/apmd/2026/{hashlib.sha256(url_a.encode()).hexdigest()}.pdf"
    client, email_sender, doc_id_a, _, _ = _build_test_app(
        tmp_path,
        pdf_blobs={obj_a: _FakePdfBlob(b"%PDF-1.7\nbody\n%%EOF\n")},
        rate_limit_enabled=True,
    )
    _login_client(client, email_sender, "rate@cabinet-ssp.fr")
    _watch_site(client, "0005500001")

    for _ in range(30):
        ok = client.get(f"/dossier/0005500001/pdf/{doc_id_a}")
        assert ok.status_code == 200

    blocked = client.get(f"/dossier/0005500001/pdf/{doc_id_a}")
    assert blocked.status_code == 429
