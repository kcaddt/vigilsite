"""TDD test suite for P0-8 infra, P1-2 RGPD purge, P1-10 /health, and P2-2 HEAD.

Verifies:
- Complete atomic RGPD free-workspace deletion (orphan user purge + canary_requests
  redaction + preservation of multi-workspace users) on both Memory and Firestore.
- Atomic ``claim_digest_delivery`` idempotency and concurrency safety.
- ``GET /health`` mirroring ``/healthz`` (200 healthy, 503 degraded).
- ``HEAD /connexion``, ``HEAD /health``, and ``HEAD /healthz`` returning 200 with
  empty bodies and strict security headers.
- ``MaxRequestBodySizeMiddleware`` allowing 544 KiB on ``/api/csv/diagnostic``.
- ``dependencies.py`` non-blocking ``trigger_background_refresh()``,
  ``pdf_mirror_enabled`` context flag, and new allow-listed flash keys.
- Production startup GCS boot catalog written to a generation-suffixed path.
"""

from __future__ import annotations

import hashlib
import secrets
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from vigilsite.catalog.builder import build_catalog_from_records
from vigilsite.config import Settings
from vigilsite.domain.models import (
    CanaryRequest,
    SessionRecord,
    WorkspaceMember,
)
from vigilsite.exceptions import ValidationError
from vigilsite.repositories.firestore_tenant import FirestoreTenantRepository
from vigilsite.repositories.interfaces import TenantRepository
from vigilsite.repositories.memory_tenant import MemoryTenantRepository
from vigilsite.repositories.sqlite_catalog import SqliteCatalogRepository
from vigilsite.services.email_sender import MemoryEmailSender
from vigilsite.web.app import _load_startup_catalog, create_app
from vigilsite.web.dependencies import FLASH_MESSAGES, build_portal_context

from .test_tenant_repos import _FakeFirestoreClient

BASE_NOW = datetime(2026, 12, 29, 9, 0, tzinfo=UTC)
DEFAULT_TEST_BASE_URL = "http://127.0.0.1:8000"


def _sha256(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


@pytest.fixture(params=["memory", "firestore"])
def tenant_repo(request: pytest.FixtureRequest) -> TenantRepository:
    if request.param == "memory":
        return MemoryTenantRepository()
    return FirestoreTenantRepository(client=_FakeFirestoreClient())


def test_rgpd_delete_purges_orphan_users_and_redacts_canary_requests(
    tenant_repo: TenantRepository,
) -> None:
    """P1-2: Free workspace deletion removes orphan users and redacts canary PII."""
    u_free, ws_free, _ = tenant_repo.get_or_create_user_and_workspace(
        email_canonical="victim@rgpd-free.fr",
        email_masked="v***@rgpd-free.fr",
        domain="rgpd-free.fr",
        now=BASE_NOW,
    )
    u_other, ws_other, _ = tenant_repo.get_or_create_user_and_workspace(
        email_canonical="keep@rgpd-keep.fr",
        email_masked="k***@rgpd-keep.fr",
        domain="rgpd-keep.fr",
        now=BASE_NOW,
    )

    # Seed Canary requests on both workspaces.
    tenant_repo.create_canary_request(
        CanaryRequest(
            request_id="req_free_1",
            workspace_id=ws_free.workspace_id,
            user_masked_email="v***@rgpd-free.fr",
            user_email="victim@rgpd-free.fr",
            event_type="SIGNUP_PRO",
            payload_summary="Inscription pro victim@rgpd-free.fr (source=home_hero)",
            created_at=BASE_NOW,
        )
    )
    tenant_repo.create_canary_request(
        CanaryRequest(
            request_id="req_free_2",
            workspace_id=ws_free.workspace_id,
            user_masked_email="v***@rgpd-free.fr",
            user_email="victim@rgpd-free.fr",
            event_type="QUOTA_80PCT",
            payload_summary="4/5 SIRET atteints",
            created_at=BASE_NOW + timedelta(minutes=1),
        )
    )
    tenant_repo.create_canary_request(
        CanaryRequest(
            request_id="req_other_1",
            workspace_id=ws_other.workspace_id,
            user_masked_email="k***@rgpd-keep.fr",
            user_email="keep@rgpd-keep.fr",
            event_type="SIGNUP_PRO",
            payload_summary="Espace tiers à conserver",
            created_at=BASE_NOW,
        )
    )

    sess = SessionRecord(
        session_id_hash=_sha256("rgpd-sess"),
        user_id=u_free.user_id,
        workspace_id=ws_free.workspace_id,
        csrf_secret=secrets.token_urlsafe(16),
        created_at=BASE_NOW,
        expires_at=BASE_NOW + timedelta(days=14),
    )
    tenant_repo.create_session(sess)

    revoked = tenant_repo.delete_free_workspace_atomic(
        ws_free.workspace_id,
        now=BASE_NOW + timedelta(minutes=5),
    )
    assert revoked == 1

    # Orphan user deleted completely.
    assert tenant_repo.get_user(u_free.user_id) is None
    assert tenant_repo.get_user_by_email("victim@rgpd-free.fr") is None
    assert tenant_repo.get_workspace(ws_free.workspace_id) is None

    # Canary requests on deleted workspace are anonymized/redacted.
    redacted = tenant_repo.list_canary_requests(workspace_id=ws_free.workspace_id)
    assert len(redacted) == 2
    for req in redacted:
        assert req.user_email == ""
        assert req.user_masked_email == "[supprimé RGPD]"
        assert req.payload_summary == "[supprimé RGPD]"
        assert req.display_email == "[supprimé RGPD]"
        assert "victim@rgpd-free.fr" not in str(req.model_dump())

    # Other workspace user and canary requests remain intact.
    assert tenant_repo.get_user(u_other.user_id) is not None
    other_reqs = tenant_repo.list_canary_requests(workspace_id=ws_other.workspace_id)
    assert len(other_reqs) == 1
    assert other_reqs[0].user_email == "keep@rgpd-keep.fr"
    assert other_reqs[0].payload_summary == "Espace tiers à conserver"


def test_rgpd_delete_preserves_user_with_remaining_membership(
    tenant_repo: TenantRepository,
) -> None:
    """P1-2: A user still belonging to another workspace must NOT be deleted from users."""
    u_shared, ws_free, _ = tenant_repo.get_or_create_user_and_workspace(
        email_canonical="shared@multi.fr",
        email_masked="s***@multi.fr",
        domain="multi.fr",
        now=BASE_NOW,
    )
    _, ws_second, _ = tenant_repo.get_or_create_user_and_workspace(
        email_canonical="other@second.fr",
        email_masked="o***@second.fr",
        domain="second.fr",
        now=BASE_NOW,
    )

    # Manually attach a second workspace membership for u_shared to simulate multi-workspace user.
    second_member = WorkspaceMember(
        workspace_id=ws_second.workspace_id,
        user_id=u_shared.user_id,
        email_canonical=u_shared.email_canonical,
        email_masked=u_shared.email_masked,
        added_at=BASE_NOW,
    )
    if isinstance(tenant_repo, MemoryTenantRepository):
        tenant_repo._members[(ws_second.workspace_id, u_shared.user_id)] = second_member
    elif isinstance(tenant_repo, FirestoreTenantRepository):
        tenant_repo._client.collection("workspace_members").document(
            f"{ws_second.workspace_id}__{u_shared.user_id}"
        ).set(second_member.model_dump())

    tenant_repo.delete_free_workspace_atomic(
        ws_free.workspace_id, now=BASE_NOW + timedelta(minutes=2)
    )
    assert tenant_repo.get_workspace(ws_free.workspace_id) is None
    # User preserved because they still belong to ws_second.
    assert tenant_repo.get_user(u_shared.user_id) is not None


def test_claim_digest_delivery_atomic_and_validated(tenant_repo: TenantRepository) -> None:
    """P0-3: claim_digest_delivery is atomic, idempotent, and rejects invalid keys."""
    assert (
        tenant_repo.claim_digest_delivery(
            "ws_001:weekly:2026-W52",
            workspace_id="ws_001",
            cadence="weekly",
            period_key="2026-W52",
            recipient_count=2,
            now=BASE_NOW,
        )
        is True
    )
    assert (
        tenant_repo.claim_digest_delivery(
            "ws_001:weekly:2026-W52",
            workspace_id="ws_001",
            cadence="weekly",
            period_key="2026-W52",
            recipient_count=2,
            now=BASE_NOW + timedelta(seconds=5),
        )
        is False
    )

    for bad_key in ("", "   ", "bad/slash", "../traversal", "a" * 201):
        with pytest.raises(ValidationError):
            tenant_repo.claim_digest_delivery(
                bad_key,
                workspace_id="ws_001",
                cadence="weekly",
                period_key="2026-W52",
                recipient_count=1,
                now=BASE_NOW,
            )


def test_memory_claim_digest_delivery_concurrency() -> None:
    """Exactly one concurrent caller wins claim_digest_delivery on the same key."""
    repo = MemoryTenantRepository()

    def _try_claim(_: int) -> bool:
        return repo.claim_digest_delivery(
            "ws_race:daily:2026-12-29",
            workspace_id="ws_race",
            cadence="daily",
            period_key="2026-12-29",
            recipient_count=1,
            now=BASE_NOW,
        )

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(_try_claim, range(8)))
    assert results.count(True) == 1
    assert results.count(False) == 7


def test_health_endpoint_head_methods_and_csv_diagnostic_body_cap(tmp_path: Path) -> None:
    """P1-10/P2-2/#101: /health mirrors /healthz, HEAD returns 200, diagnostic allows >64KiB."""
    db_path = tmp_path / "app_test.sqlite"
    build_catalog_from_records(
        [
            {
                "site_id": "0003800001",
                "establishment_name": "TEST SITE",
                "location": {"municipality": "Lyon", "department": "69"},
                "classification": {"regime": "AUTORISATION"},
            }
        ],
        db_path,
    )
    catalog = SqliteCatalogRepository(db_path)
    try:
        settings = Settings(
            env="test",
            app_base_url=DEFAULT_TEST_BASE_URL,
            dev_insecure_cookie=True,
            pdf_mirror_enabled=False,
        )
        app = create_app(
            settings,
            tenant_repo=MemoryTenantRepository(),
            catalog_repo=catalog,
            email_sender=MemoryEmailSender(),
        )
        client = TestClient(app, base_url=DEFAULT_TEST_BASE_URL)

        # GET /health mirrors GET /healthz
        r_health = client.get("/health")
        r_healthz = client.get("/healthz")
        assert r_health.status_code == 200
        assert r_health.json() == {"status": "ok", "catalog_ready": True}
        assert r_health.json() == r_healthz.json()

        # HEAD /health, HEAD /healthz, HEAD /connexion return 200 with empty body.
        for path in ("/health", "/healthz", "/connexion"):
            r_head = client.head(path)
            assert r_head.status_code == 200, f"HEAD {path} returned {r_head.status_code}"
            assert r_head.content == b""
            assert "content-security-policy" in r_head.headers

        # Disallowed methods remain 405; HEAD on POST-only routes remains 405.
        assert client.request("PUT", "/health").status_code == 405
        assert client.request("DELETE", "/connexion").status_code == 405
        assert client.head("/api/csv/diagnostic").status_code == 405

        # Body size middleware: 600 KiB payload on /api/csv/diagnostic is NOT rejected 413
        # (2 MiB + 32 KiB cap; reaches auth -> 401), whereas > 2.08 MiB returns 413.
        # /api/csv/preview remains capped at 544 KiB (600 KiB -> 413), and /connexion at 64 KiB.
        medium_payload = b"a" * (600 * 1024)
        r_diag_ok_size = client.post("/api/csv/diagnostic", content=medium_payload)
        assert r_diag_ok_size.status_code != 413

        r_preview_too_big = client.post("/api/csv/preview", content=medium_payload)
        assert r_preview_too_big.status_code == 413

        huge_payload = b"a" * (2 * 1024 * 1024 + 64 * 1024)
        r_diag_too_big = client.post("/api/csv/diagnostic", content=huge_payload)
        assert r_diag_too_big.status_code == 413

        r_other_too_big = client.post("/connexion", content=b"a" * (100 * 1024))
        assert r_other_too_big.status_code == 413

        # Degraded /health returns 503 when catalog is absent.
        app_degraded = create_app(
            Settings(
                env="test",
                app_base_url=DEFAULT_TEST_BASE_URL,
                catalog_sqlite_path=str(tmp_path / "missing.sqlite"),
                dev_insecure_cookie=True,
            ),
            tenant_repo=MemoryTenantRepository(),
            catalog_repo=None,
            email_sender=MemoryEmailSender(),
        )
        degraded_client = TestClient(app_degraded, base_url=DEFAULT_TEST_BASE_URL)
        r_bad = degraded_client.get("/health")
        assert r_bad.status_code == 503
        assert r_bad.json() == {"status": "degraded", "catalog_ready": False}
        assert degraded_client.head("/health").status_code == 503
    finally:
        catalog.close()


def test_dependencies_flash_keys_pdf_mirror_context_and_async_refresh(tmp_path: Path) -> None:
    """dependencies.py exposes flash keys, pdf_mirror_enabled, and async refresh."""
    assert FLASH_MESSAGES["dossier_watch_required"] == (
        "Ajoutez cet établissement à votre portefeuille pour consulter "
        "sa fiche DREAL et son arrêté PDF.",
        "info",
    )
    assert FLASH_MESSAGES["ws_update_error"] == (
        "Impossible d'enregistrer les modifications de l'espace : "
        "vérifiez les emails saisis et les plafonds.",
        "warning",
    )

    db_path = tmp_path / "dep_test.sqlite"
    build_catalog_from_records([], db_path)

    class _TrackingCatalog(SqliteCatalogRepository):
        def __init__(self, path: Path) -> None:
            super().__init__(path)
            self.bg_calls = 0
            self.sync_calls = 0

        def trigger_background_refresh(self, *, force: bool = False) -> bool:
            self.bg_calls += 1
            return False

        def maybe_refresh_from_gcs(self, *, force: bool = False) -> bool:
            self.sync_calls += 1
            return False

    catalog = _TrackingCatalog(db_path)
    try:
        tenant = MemoryTenantRepository()
        settings = Settings(
            env="test",
            app_base_url=DEFAULT_TEST_BASE_URL,
            dev_insecure_cookie=True,
            pdf_mirror_enabled=False,
        )
        app = create_app(
            settings,
            tenant_repo=tenant,
            catalog_repo=catalog,
            email_sender=MemoryEmailSender(),
        )
        # Verify /health triggers background refresh, NEVER synchronous maybe_refresh_from_gcs.
        client = TestClient(app, base_url=DEFAULT_TEST_BASE_URL)
        assert client.get("/health").status_code == 200
        assert catalog.bg_calls >= 1
        assert catalog.sync_calls == 0

        # Verify build_portal_context exposes pdf_mirror_enabled and uses async refresh.
        user, ws, _ = tenant.get_or_create_user_and_workspace(
            email_canonical="ctx@corp.fr",
            email_masked="c***@corp.fr",
            domain="corp.fr",
            now=BASE_NOW,
        )
        sess = SessionRecord(
            session_id_hash=_sha256("ctx-sess"),
            user_id=user.user_id,
            workspace_id=ws.workspace_id,
            csrf_secret=secrets.token_urlsafe(16),
            created_at=BASE_NOW,
            expires_at=BASE_NOW + timedelta(days=14),
        )
        from starlette.requests import Request as StarletteRequest

        from vigilsite.domain.models import AuthenticatedContext

        ctx = AuthenticatedContext(user=user, workspace=ws, session=sess)
        scope = {
            "type": "http",
            "method": "GET",
            "path": "/",
            "headers": [],
            "app": app,
        }
        fake_req = StarletteRequest(scope)
        tpl_ctx = build_portal_context(
            fake_req,
            ctx,
            active_nav="portfolio",
            page_title="Portefeuille",
            page_subtitle="Test",
        )
        assert tpl_ctx["pdf_mirror_enabled"] is False
        assert catalog.sync_calls == 0
    finally:
        catalog.close()


def test_startup_gcs_catalog_writes_generation_suffixed_path(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """P0-8: Production startup writes GCS boot catalog to a generation-suffixed path."""
    src_db = tmp_path / "src.sqlite"
    build_catalog_from_records(
        [
            {
                "site_id": "0003800001",
                "establishment_name": "BOOT SITE",
                "location": {"municipality": "Lyon", "department": "69"},
                "classification": {"regime": "AUTORISATION"},
            }
        ],
        src_db,
        write_gzip=True,
    )
    gz_bytes = src_db.with_suffix(".sqlite.gz").read_bytes()

    class _BootBlob:
        def __init__(self) -> None:
            self.generation = "99001"
            self.size = len(gz_bytes)

        def reload(self) -> None:
            pass

        def download_to_file(self, fobj: Any) -> None:
            fobj.write(gz_bytes)

    class _BootBucket:
        def blob(self, name: str) -> _BootBlob:
            return _BootBlob()

    class _BootClient:
        def bucket(self, name: str) -> _BootBucket:
            return _BootBucket()

    monkeypatch.setattr("vigilsite.repositories.sqlite_catalog.gcs_storage.Client", _BootClient)

    boot_dir = tmp_path / "boot_tmp"
    base_path = boot_dir / "vigilsite-catalog.sqlite"
    prod_settings = Settings(
        env="prod",
        app_base_url="https://app.vigilsite.com",
        session_hmac_key="s" * 40,
        csrf_secret="c" * 40,
        resend_api_key="re_live_test_key_123",
        founder_admin_emails="founder@vigilsite.com",
        catalog_sqlite_path=str(base_path),
        catalog_gcs_bucket="vigilsite-lakehouse",
        catalog_gcs_object="catalog/catalog.sqlite.gz",
    )

    repo = _load_startup_catalog(prod_settings)
    assert repo is not None
    try:
        assert not base_path.exists()
        sqlite_files = list(boot_dir.glob("*.sqlite"))
        assert len(sqlite_files) == 1
        assert sqlite_files[0].name == "vigilsite-catalog.99001.sqlite"
        assert repo.get_site_summary("0003800001") is not None
    finally:
        repo.close()
