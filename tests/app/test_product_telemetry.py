"""TDD suite for server-side first-party product telemetry and ``/admin/usage``.

Covers:
- Strict ``ProductEvent`` domain contract (closed enums, ``extra="forbid"``,
  structural rejection of SIRET/site_id/search/email fields, no automatic TTL
  with backward compatibility for legacy ``expires_at`` documents).
- ``MemoryTenantRepository`` and ``FirestoreTenantRepository`` parity for
  ``append_product_event``, ``list_product_events_since``, and chunked
  ``delete_workspace_product_events`` (exercising >400-event batch purge).
- ``TelemetryService`` bucketing, fail-open storage error handling, founder
  filtering, and activation funnel aggregation.
- End-to-end FastAPI route instrumentation across auth, portfolio, dossier,
  PDF mirror, exports, diagnostic, digest, connectors, and extension flows
  with strict zero-SIRET/zero-PII verification and untouched ``STRICT_CSP``.
- RGPD cascade purge of ``product_events`` on self-serve free workspace deletion.
- ``GET /admin/usage`` fail-closed authorization (303 anon, 403 member, 200
  founder), CSP/XSS hygiene, and window/founder filters.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pydantic
import pytest
from fastapi.testclient import TestClient

from vigilsite.catalog.builder import build_catalog_from_records
from vigilsite.config import Settings
from vigilsite.domain.models import (
    ProductEvent,
    ProductEventName,
    ProductEventReason,
    ProductRouteTemplate,
)
from vigilsite.exceptions import VigilSiteError
from vigilsite.repositories.firestore_tenant import FirestoreTenantRepository
from vigilsite.repositories.memory_tenant import MemoryTenantRepository
from vigilsite.repositories.sqlite_catalog import SqliteCatalogRepository
from vigilsite.security.headers import STRICT_CSP
from vigilsite.services.email_sender import MemoryEmailSender
from vigilsite.services.telemetry_service import TelemetryService, bucket_count
from vigilsite.web.app import create_app

from .test_tenant_repos import _FakeFirestoreClient

BASE_NOW = datetime(2026, 12, 30, 12, 0, 0, tzinfo=UTC)
DEFAULT_BASE_URL = "http://127.0.0.1:8000"
FOUNDER_EMAIL = "founder@vigilsite.com"
CORP_EMAIL = "alice@cabinet-ssp-demo.fr"
OTHER_EMAIL = "bob@assur-autre-demo.fr"
PDF_PREFIX = "https://www.georisques.gouv.fr/webappReport/ws/installations/document"
META_CSRF_RE = re.compile(r'<meta\s+name="csrf-token"\s+content="([^"]+)"')
INPUT_CSRF_RE = re.compile(r'name="csrf_token"\s+value="([^"]+)"')

SENSITIVE_SIRET = "31963279000733"
SENSITIVE_SITE_ID = "0005205103"
SENSITIVE_SITE_NAME = "ARKEMA LACQ SECRET"
SENSITIVE_SEARCH_QUERY = "ARKEMA LACQ SECRET 31963279000733"
SENSITIVE_CSV_FILENAME = "portefeuille_confidentiel_clients_2026.csv"


class _BatchAwareFakeFirestoreClient(_FakeFirestoreClient):
    """Extend ``_FakeFirestoreClient`` with Firestore ``WriteBatch`` support."""

    def batch(self) -> _FakeWriteBatch:
        return _FakeWriteBatch(self)


class _FakeWriteBatch:
    """In-memory stand-in for ``google.cloud.firestore.WriteBatch``."""

    def __init__(self, client: _FakeFirestoreClient) -> None:
        self._client = client
        self._deletes: list[Any] = []
        self.commit_count = 0

    def delete(self, ref: Any) -> None:
        self._deletes.append(ref)

    def commit(self) -> None:
        # Enforce Firestore's hard 500-write ceiling per WriteBatch commit.
        assert len(self._deletes) <= 500, f"WriteBatch exceeded 500 ops ({len(self._deletes)})"
        for ref in self._deletes:
            self._client._collections.get(ref.collection_name, {}).pop(ref.id, None)
        self._deletes.clear()
        self.commit_count += 1


def _make_catalog_records(count: int = 12) -> list[dict[str, Any]]:
    """Build synthetic ICPE records including a known sensitive site canary."""
    records: list[dict[str, Any]] = [
        {
            "site_id": SENSITIVE_SITE_ID,
            "siret": SENSITIVE_SIRET,
            "siren": SENSITIVE_SIRET[:9],
            "establishment_name": SENSITIVE_SITE_NAME,
            "location": {"municipality": "Lacq", "department": "64"},
            "classification": {
                "regime": "AUTORISATION",
                "seveso_status": "SEUIL_HAUT",
                "is_ied": True,
            },
            "act_date": "2026-11-10",
            "enforcement_status": {
                "code": "OVERDUE",
                "label_fr": "Échéance dépassée",
                "earliest_deadline_date": "2026-11-30",
            },
            "financial_exposure": {"suspension_risk": True},
            "source_pdf_url": f"{PDF_PREFIX}/doc-sensitive-0",
            "non_conformities": [
                {
                    "category": "FIRE_SAFETY_SPRINKLER",
                    "severity": "CRITICAL",
                    "summary": "Absence de test sprinkler.",
                    "compliance_deadline_date": "2026-11-30",
                    "source_pdf_page": 2,
                }
            ],
            "timeline": [],
        }
    ]
    for idx in range(1, count):
        siren = f"{200000000 + idx:09d}"
        siret = f"{siren}00019"
        records.append(
            {
                "site_id": f"000910{idx:04d}",
                "siret": siret,
                "siren": siren,
                "establishment_name": f"USINE TEST {idx}",
                "location": {"municipality": "Lyon", "department": "69"},
                "classification": {
                    "regime": "AUTORISATION",
                    "seveso_status": "NON_SEVESO",
                    "is_ied": False,
                },
                "act_date": "2026-09-01",
                "enforcement_status": {
                    "code": "OPEN",
                    "label_fr": "APMD en cours",
                    "earliest_deadline_date": "2027-02-01",
                },
                "financial_exposure": {"suspension_risk": False},
                "source_pdf_url": f"{PDF_PREFIX}/doc-{idx}",
                "non_conformities": [],
                "timeline": [],
            }
        )
    return records


def _extract_input_csrf(html: str) -> str:
    match = INPUT_CSRF_RE.search(html)
    assert match is not None, "Missing hidden csrf_token input"
    return match.group(1)


def _extract_meta_csrf(html: str) -> str:
    match = META_CSRF_RE.search(html)
    assert match is not None, "Missing meta csrf-token"
    return match.group(1)


def _login_user(
    client: TestClient,
    sender: MemoryEmailSender,
    email: str,
    *,
    source: str | None = None,
) -> None:
    """Complete Magic Link login flow for ``email`` via TestClient."""
    url = f"/connexion?source={source}" if source else "/connexion"
    login_page = client.get(url)
    assert login_page.status_code == 200
    anon_csrf = _extract_input_csrf(login_page.text)

    sent_before = len(sender.messages)
    resp = client.post(
        "/connexion",
        data={
            "csrf_token": anon_csrf,
            "email": email,
            "source": source or "",
            "next_action": "",
        },
        headers={"Origin": DEFAULT_BASE_URL},
    )
    assert resp.status_code == 200
    assert len(sender.messages) == sent_before + 1
    body_text = sender.messages[-1].text_body
    token_match = re.search(r"/auth/verify\?t=([A-Za-z0-9_-]+)", body_text)
    assert token_match is not None
    raw_token = token_match.group(1)

    verify_get = client.get(f"/auth/verify?t={raw_token}")
    assert verify_get.status_code == 200
    verify_csrf = _extract_input_csrf(verify_get.text)

    verify_post = client.post(
        "/auth/verify",
        data={"csrf_token": verify_csrf, "token": raw_token},
        headers={"Origin": DEFAULT_BASE_URL},
        follow_redirects=False,
    )
    assert verify_post.status_code == 303


@pytest.fixture()
def telemetry_web_stack(
    tmp_path: Path,
) -> Iterator[tuple[TestClient, MemoryTenantRepository, MemoryEmailSender]]:
    """Provide an isolated FastAPI TestClient wired to SQLite + MemoryTenantRepository."""
    db_path = tmp_path / "telemetry_catalog.sqlite"
    build_catalog_from_records(
        _make_catalog_records(12),
        db_path,
        synced_at_raw="2026-12-30T08:00:00Z",
    )
    catalog = SqliteCatalogRepository(db_path)
    tenant = MemoryTenantRepository()
    sender = MemoryEmailSender()
    settings = Settings(
        env="test",
        app_base_url=DEFAULT_BASE_URL,
        catalog_sqlite_path=str(db_path),
        dev_insecure_cookie=True,
        rate_limit_enabled=False,
        founder_admin_emails=FOUNDER_EMAIL,
    )
    app = create_app(
        settings,
        tenant_repo=tenant,
        catalog_repo=catalog,
        email_sender=sender,
    )
    client = TestClient(app, base_url=DEFAULT_BASE_URL)
    try:
        yield client, tenant, sender
    finally:
        catalog.close()


class TestProductEventContractAndBucketing:
    """Strict domain model validation and count bucketing invariants."""

    def test_product_event_rejects_extra_fields_and_invalid_enums(self) -> None:
        """ProductEvent forbids extra fields (SIRET/site_id/email) and unknown enum values."""
        ev = ProductEvent(
            event_id="evt_0123456789abcdef",
            event_name="dossier_viewed",
            route_template="/dossier/{site_id}",
            workspace_id="ws_1",
            tier="free",
            is_founder=False,
            source="home_hero",
            reason=None,
            count_bucket="1",
            created_at=BASE_NOW,
        )
        assert ev.route_template == "/dossier/{site_id}"
        assert ev.expires_at is None

        # Legacy Firestore documents written with expires_at still validate cleanly.
        legacy_ev = ProductEvent(
            event_id="evt_0123456789abcdef",
            event_name="dossier_viewed",
            route_template="/dossier/{site_id}",
            created_at=BASE_NOW,
            expires_at=BASE_NOW + timedelta(days=90),
        )
        assert legacy_ev.expires_at is not None

        with pytest.raises(pydantic.ValidationError):
            ProductEvent(
                event_id="evt_0123456789abcdef",
                event_name="dossier_viewed",
                route_template="/dossier/{site_id}",
                created_at=BASE_NOW,
                expires_at=BASE_NOW + timedelta(days=90),
                **{"siret": SENSITIVE_SIRET},  # type: ignore[arg-type]
            )

        with pytest.raises(pydantic.ValidationError):
            ProductEvent(
                event_id="evt_0123456789abcdef",
                event_name="dossier_viewed",
                route_template=f"/dossier/{SENSITIVE_SITE_ID}",  # type: ignore[arg-type]
                created_at=BASE_NOW,
                expires_at=BASE_NOW + timedelta(days=90),
            )

        with pytest.raises(pydantic.ValidationError):
            ProductEvent(
                event_id="bad_id",
                event_name="dossier_viewed",
                route_template="/dossier/{site_id}",
                created_at=BASE_NOW,
                expires_at=BASE_NOW + timedelta(days=90),
            )

    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            (0, "0"),
            (1, "1"),
            (2, "2_5"),
            (5, "2_5"),
            (6, "6_25"),
            (25, "6_25"),
            (26, "26_100"),
            (100, "26_100"),
            (101, "101_plus"),
            (5000, "101_plus"),
        ],
    )
    def test_bucket_count_boundaries(self, value: int, expected: str) -> None:
        """bucket_count maps integer magnitudes onto closed coarse buckets."""
        assert bucket_count(value) == expected


class TestProductEventRepositoriesParity:
    """Verify MemoryTenantRepository and FirestoreTenantRepository product-event parity."""

    @pytest.mark.parametrize("backend", ["memory", "firestore"])
    def test_append_list_and_chunked_delete_workspace_events(self, backend: str) -> None:
        """Both backends support append, date-filtered listing, and >400-doc chunked deletion."""
        if backend == "memory":
            repo: Any = MemoryTenantRepository()
        else:
            fake_client = _BatchAwareFakeFirestoreClient()
            repo = FirestoreTenantRepository(client=fake_client)

        old_ev = ProductEvent(
            event_id="evt_0000000000000001",
            event_name="dossier_viewed",
            route_template="/dossier/{site_id}",
            workspace_id="ws_keep",
            tier="free",
            created_at=BASE_NOW - timedelta(days=45),
            expires_at=BASE_NOW + timedelta(days=45),
        )
        recent_keep = ProductEvent(
            event_id="evt_0000000000000002",
            event_name="csv_exported",
            route_template="/exports/sites.csv",
            workspace_id="ws_keep",
            tier="free",
            reason="sites",
            count_bucket="2_5",
            created_at=BASE_NOW - timedelta(days=2),
            expires_at=BASE_NOW + timedelta(days=88),
        )
        repo.append_product_event(old_ev)
        repo.append_product_event(recent_keep)

        # Insert 420 events for ws_purge to force multi-batch deletion (>400 limit).
        for idx in range(420):
            ev = ProductEvent(
                event_id=f"evt_{idx + 100:016x}",
                event_name="catalog_searched",
                route_template="/api/catalog/search",
                workspace_id="ws_purge",
                tier="free",
                count_bucket="1",
                created_at=BASE_NOW - timedelta(minutes=idx),
                expires_at=BASE_NOW + timedelta(days=90),
            )
            repo.append_product_event(ev)

        recent_30d = repo.list_product_events_since(
            since=BASE_NOW - timedelta(days=30),
            limit=1000,
        )
        assert len(recent_30d) == 421
        assert recent_30d[0].created_at >= recent_30d[-1].created_at
        assert all(ev.event_id != old_ev.event_id for ev in recent_30d)

        deleted = repo.delete_workspace_product_events("ws_purge")
        assert deleted == 420

        remaining = repo.list_product_events_since(
            since=BASE_NOW - timedelta(days=90),
            limit=1000,
        )
        assert {ev.event_id for ev in remaining} == {old_ev.event_id, recent_keep.event_id}


class TestTelemetryServiceFailOpenAndSummary:
    """Verify TelemetryService fail-open safety and founder-aware funnel aggregation."""

    def test_record_is_fail_open_on_storage_error(
        self,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """A storage error during telemetry persistence never raises to the caller."""

        class _BrokenRepo(MemoryTenantRepository):
            def append_product_event(self, event: ProductEvent) -> None:
                raise VigilSiteError("Simulated Firestore outage")

        svc = TelemetryService(_BrokenRepo())
        result = svc.record(
            event_name="dossier_viewed",
            route_template="/dossier/{site_id}",
            workspace_id="ws_1",
            tier="free",
            now=BASE_NOW,
        )
        assert result is None
        assert "dossier_viewed" in caplog.text

    def test_build_usage_summary_excludes_founder_by_default_and_computes_funnel(self) -> None:
        """Activation funnel excludes founder test traffic unless include_founder=True."""
        repo = MemoryTenantRepository()
        svc = TelemetryService(repo)

        # Customer workspace 1: full journey through upgrade request.
        cust_journey: tuple[
            tuple[ProductEventName, ProductRouteTemplate, ProductEventReason | None], ...
        ] = (
            ("auth_login_succeeded", "/auth/verify", None),
            ("site_added", "/watchlist/add", "single"),
            ("dossier_viewed", "/dossier/{site_id}", None),
            ("csv_exported", "/exports/sites.csv", "sites"),
            ("extension_viewed", "/offres", "quota"),
            ("upgrade_request_submitted", "/offres", "quota"),
        )
        for name, route, reason in cust_journey:
            svc.record(
                event_name=name,
                route_template=route,
                workspace_id="ws_cust_1",
                tier="free",
                is_founder=False,
                source="home_hero" if name == "auth_login_succeeded" else None,
                reason=reason,
                now=BASE_NOW - timedelta(hours=2),
            )

        # Customer workspace 2: logged in + added site only.
        svc.record(
            event_name="auth_login_succeeded",
            route_template="/auth/verify",
            workspace_id="ws_cust_2",
            tier="free",
            is_founder=False,
            source="obs-rubrique-1510",
            now=BASE_NOW - timedelta(hours=1),
        )
        svc.record(
            event_name="site_added",
            route_template="/api/watchlist/add-batch",
            workspace_id="ws_cust_2",
            tier="free",
            is_founder=False,
            reason="batch",
            count=3,
            now=BASE_NOW - timedelta(minutes=50),
        )

        # Pre-auth friction event.
        svc.record(
            event_name="auth_blocked_freemail",
            route_template="/connexion",
            workspace_id=None,
            tier="anon",
            is_founder=False,
            source="home_hero",
            now=BASE_NOW - timedelta(minutes=30),
        )

        # Founder QA event (should be excluded by default).
        svc.record(
            event_name="auth_login_succeeded",
            route_template="/auth/verify",
            workspace_id="ws_founder",
            tier="free",
            is_founder=True,
            source="nav_cta",
            now=BASE_NOW - timedelta(minutes=10),
        )

        summary = svc.get_usage_summary(window_days=30, include_founder=False, now=BASE_NOW)
        assert summary.successful_logins == 2
        assert summary.active_workspaces == 2
        assert summary.founder_events_excluded == 1
        assert summary.conversion_signals == 2  # extension_viewed + upgrade_request_submitted
        assert summary.freemail_blocks == 1
        funnel_by_key = {step.key: step.workspaces_count for step in summary.funnel_steps}
        assert funnel_by_key == {
            "logged_in": 2,
            "site_added": 2,
            "dossier_or_pdf": 1,
            "export_or_diagnostic": 1,
            "pricing_or_connectors": 1,
            "upgrade_requested": 1,
        }

        summary_with_founder = svc.get_usage_summary(
            window_days=30, include_founder=True, now=BASE_NOW
        )
        assert summary_with_founder.successful_logins == 3
        assert summary_with_founder.active_workspaces == 3
        assert summary_with_founder.founder_events_excluded == 0


class TestPortalTelemetryInstrumentationAndAdminUsage:
    """End-to-end HTTP telemetry, zero-SIRET leak verification, RGPD purge, and /admin/usage."""

    def test_end_to_end_routes_record_sanitized_events_and_preserve_strict_csp(
        self,
        telemetry_web_stack: tuple[TestClient, MemoryTenantRepository, MemoryEmailSender],
    ) -> None:
        """Portal routes record sanitized events with zero SIRET/PII leaks and strict CSP."""
        client, tenant, sender = telemetry_web_stack

        # 1. Blocked freemail attempt on /connexion.
        login_get = client.get("/connexion?source=home_hero")
        assert login_get.status_code == 200
        assert login_get.headers["content-security-policy"] == STRICT_CSP
        assert "umami" not in login_get.text.lower()
        anon_csrf = _extract_input_csrf(login_get.text)
        blocked_resp = client.post(
            "/connexion",
            data={
                "csrf_token": anon_csrf,
                "email": "persotest@gmail.com",
                "source": "home_hero",
                "next_action": "",
            },
            headers={"Origin": DEFAULT_BASE_URL},
        )
        assert blocked_resp.status_code == 400

        # 2. Corporate Magic Link login.
        _login_user(client, sender, CORP_EMAIL, source="home_hero")
        home = client.get("/")
        assert home.status_code == 200
        assert home.headers["content-security-policy"] == STRICT_CSP
        csrf = _extract_meta_csrf(home.text)

        # 3. Catalog search with sensitive query string.
        search_resp = client.get(
            "/api/catalog/search",
            params={"q": SENSITIVE_SEARCH_QUERY},
        )
        assert search_resp.status_code == 200

        # 4. Add sensitive site to watchlist, open dossier, export CSV, update digest, visit offers.
        add_resp = client.post(
            "/watchlist/add",
            data={"csrf_token": csrf, "site_id": SENSITIVE_SITE_ID},
            headers={"Origin": DEFAULT_BASE_URL},
            follow_redirects=False,
        )
        assert add_resp.status_code == 303

        dossier_resp = client.get(f"/dossier/{SENSITIVE_SITE_ID}")
        assert dossier_resp.status_code == 200
        assert dossier_resp.headers["content-security-policy"] == STRICT_CSP

        csv_sites_resp = client.get("/exports/sites.csv")
        assert csv_sites_resp.status_code == 200

        # 5. Run aggregate diagnostic with 12 SIRETs and sensitive filename.
        csv_body = "\n".join(
            [
                "siret;libelle",
                f"{SENSITIVE_SIRET};Site confidentiel",
                *[f"{200000000 + i:09d}00019;Usine {i}" for i in range(1, 12)],
            ]
        ).encode("utf-8")
        diag_resp = client.post(
            "/api/csv/diagnostic",
            headers={"Origin": DEFAULT_BASE_URL, "X-CSRF-Token": csrf},
            files={"file": (SENSITIVE_CSV_FILENAME, csv_body, "text/csv")},
        )
        assert diag_resp.status_code == 200

        # 6. Visit connectors and offers pages, then submit upgrade request.
        assert client.get("/connecteurs").status_code == 200
        assert client.get("/offres?reason=quota").status_code == 200
        upgrade_resp = client.post(
            "/offres",
            data={
                "csrf_token": csrf,
                "tier": "portfolio",
                "billing": "annual",
                "context_note": "Besoin 50 sites",
            },
            headers={"Origin": DEFAULT_BASE_URL},
            follow_redirects=False,
        )
        assert upgrade_resp.status_code == 303

        # Inspect ALL recorded product events: zero sensitive substrings anywhere!
        events = tenant.list_product_events_since(
            since=datetime.now(UTC) - timedelta(hours=1),
            limit=500,
        )
        assert all(ev.expires_at is None for ev in events)
        names = {ev.event_name for ev in events}
        for expected_name in (
            "auth_login_viewed",
            "auth_blocked_freemail",
            "auth_magic_requested",
            "auth_login_succeeded",
            "catalog_searched",
            "site_added",
            "dossier_viewed",
            "csv_exported",
            "diagnostic_completed",
            "connectors_viewed",
            "extension_viewed",
            "upgrade_request_submitted",
        ):
            assert expected_name in names, f"Missing telemetry event {expected_name!r} in {names}"

        serialized = "\n".join(ev.model_dump_json() for ev in events)
        for forbidden_secret in (
            SENSITIVE_SIRET,
            SENSITIVE_SITE_ID,
            SENSITIVE_SITE_NAME,
            SENSITIVE_SEARCH_QUERY,
            SENSITIVE_CSV_FILENAME,
            CORP_EMAIL,
            "persotest@gmail.com",
            "Besoin 50 sites",
        ):
            assert forbidden_secret not in serialized, (
                f"Sensitive value leaked into product_events: {forbidden_secret!r}"
            )

        # Standard user is strictly forbidden from /admin/usage (403).
        forbidden_admin = client.get("/admin/usage")
        assert forbidden_admin.status_code == 403

        # 7. RGPD self-serve free workspace deletion purges workspace product_events.
        members_page = client.get("/membres")
        assert members_page.status_code == 200
        del_csrf = _extract_meta_csrf(members_page.text)
        ws_id = next(ev.workspace_id for ev in events if ev.workspace_id is not None)

        # Add an unrelated workspace event to verify isolation during purge.
        tenant.append_product_event(
            ProductEvent(
                event_id="evt_ffffffffffffffff",
                event_name="dossier_viewed",
                route_template="/dossier/{site_id}",
                workspace_id="ws_other_tenant",
                tier="free",
                created_at=datetime.now(UTC),
                expires_at=datetime.now(UTC) + timedelta(days=90),
            )
        )

        del_resp = client.post(
            "/membres/supprimer-espace",
            data={"csrf_token": del_csrf, "confirm_text": "SUPPRIMER"},
            headers={"Origin": DEFAULT_BASE_URL},
            follow_redirects=False,
        )
        assert del_resp.status_code == 303

        after_delete = tenant.list_product_events_since(
            since=datetime.now(UTC) - timedelta(hours=1),
            limit=500,
        )
        assert all(ev.workspace_id != ws_id for ev in after_delete)
        assert any(ev.workspace_id == "ws_other_tenant" for ev in after_delete)

    def test_admin_usage_access_control_rendering_and_filters(
        self,
        telemetry_web_stack: tuple[TestClient, MemoryTenantRepository, MemoryEmailSender],
    ) -> None:
        """/admin/usage redirects anon to /connexion, renders KPIs/funnel for founder cleanly."""
        client, tenant, sender = telemetry_web_stack

        # Anonymous visitor redirected to /connexion.
        anon_resp = client.get("/admin/usage", follow_redirects=False)
        assert anon_resp.status_code == 303
        assert urlsplit(anon_resp.headers["location"]).path == "/connexion"

        # Seed a non-founder event so the founder dashboard displays non-zero client metrics.
        now = datetime.now(UTC)
        tenant.append_product_event(
            ProductEvent(
                event_id="evt_1111111111111111",
                event_name="auth_login_succeeded",
                route_template="/auth/verify",
                workspace_id="ws_demo_client",
                tier="free",
                is_founder=False,
                source="home_hero",
                created_at=now - timedelta(hours=2),
                expires_at=now + timedelta(days=90),
            )
        )
        tenant.append_product_event(
            ProductEvent(
                event_id="evt_2222222222222222",
                event_name="site_added",
                route_template="/watchlist/add",
                workspace_id="ws_demo_client",
                tier="free",
                is_founder=False,
                reason="single",
                count_bucket="1",
                created_at=now - timedelta(hours=1),
                expires_at=now + timedelta(days=90),
            )
        )

        # Log in as founder admin.
        _login_user(client, sender, FOUNDER_EMAIL, source="nav_cta")

        usage_resp = client.get("/admin/usage?days=30&include_founder=0")
        assert usage_resp.status_code == 200
        assert usage_resp.headers["content-security-policy"] == STRICT_CSP
        html = usage_resp.text
        assert "Usage produit" in html
        assert "Funnel d'activation" in html
        assert "home_hero" in html
        assert "umami" not in html.lower()
        assert "style=" not in html.lower()
        assert SENSITIVE_SIRET not in html

        # Including founder traffic increases successful login count cleanly.
        founder_inc = client.get("/admin/usage?days=7&include_founder=1")
        assert founder_inc.status_code == 200
        assert "nav_cta" in founder_inc.text

        # Invalid days query falls back or rejects safely without 500.
        bad_days = client.get("/admin/usage?days=999")
        assert bad_days.status_code == 400
