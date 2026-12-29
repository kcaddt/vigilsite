"""TDD test suite for P0-3 email digest dispatcher, Resend 429 retry, and formatters.

Covers weekly/daily dispatch filtering, atomic idempotency via ``digest_deliveries``,
paid-only daily event/deadline triggers, Resend 100/day free quota shield (60/day
cap + 0.6s pacing), daily founder rollup, Jinja2 auto-escaping / CR-LF injection
defenses, urgency ordering in DigestService (P1-12), and Resend HTTP 429 backoff.
"""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pydantic
import pytest

from vigilsite.catalog.builder import build_catalog_from_records
from vigilsite.config import Settings
from vigilsite.domain.models import (
    CanaryRequest,
    MemberSpec,
    Workspace,
)
from vigilsite.pipeline.digest_dispatcher import (
    DEFAULT_RESEND_PACING_SECONDS,
    has_daily_digest_trigger,
    run_digest_dispatch,
)
from vigilsite.pipeline.digest_dispatcher import main as dispatcher_cli_main
from vigilsite.repositories.firestore_tenant import FirestoreTenantRepository
from vigilsite.repositories.memory_tenant import MemoryTenantRepository
from vigilsite.repositories.sqlite_catalog import SqliteCatalogRepository
from vigilsite.services.digest_service import DigestService
from vigilsite.services.email_sender import (
    EmailDeliveryError,
    MemoryEmailSender,
    ResendEmailSender,
    format_founder_rollup_summary,
    render_digest_email_bodies,
    render_founder_rollup_bodies,
)

from .test_tenant_repos import _FakeFirestoreClient

BASE_NOW = datetime(2026, 12, 29, 7, 30, tzinfo=UTC)
REF_DATE = date(2026, 12, 29)
PDF_BASE = "https://www.georisques.gouv.fr/webappReport/ws/installations/document"


def _build_test_catalog(tmp_path: Path) -> SqliteCatalogRepository:
    """Build a small realistic ICPE catalog covering all urgency & daily trigger cases."""
    records: list[dict[str, Any]] = [
        {
            "site_id": "0003800001",
            "siret": "11111111100011",
            "siren": "111111111",
            "establishment_name": "SITE OVERDUE CRITIQUE",
            "location": {"municipality": "Lyon", "department": "69"},
            "classification": {"regime": "AUTORISATION", "seveso_status": "NON_SEVESO"},
            "act_date": "2026-10-01",
            "enforcement_status": {
                "code": "OVERDUE",
                "label_fr": "Échéance dépassée (sans levée publiée)",
                "earliest_deadline_date": "2026-12-10",
            },
            "financial_exposure": {"suspension_risk": True},
            "non_conformities": [
                {
                    "category": "FIRE_SAFETY_SPRINKLER",
                    "severity": "MAJOR",
                    "summary": "Défaut sprinklage.",
                    "compliance_deadline_date": "2026-12-10",
                }
            ],
            "source_pdf_url": f"{PDF_BASE}/overdue1",
        },
        {
            "site_id": "0003800002",
            "siret": "22222222200022",
            "siren": "222222222",
            "establishment_name": "SITE SANCTIONNE",
            "location": {"municipality": "Lille", "department": "59"},
            "classification": {"regime": "AUTORISATION", "seveso_status": "SEUIL_BAS"},
            "act_date": "2026-11-15",
            "enforcement_status": {
                "code": "SANCTIONED",
                "label_fr": "Sanction publiée",
                "earliest_deadline_date": "2027-01-20",
            },
            "financial_exposure": {"suspension_risk": True, "has_fine_or_astreinte": True},
            "source_pdf_url": f"{PDF_BASE}/sanc2",
        },
        {
            "site_id": "0003800003",
            "siret": "33333333300033",
            "siren": "333333333",
            "establishment_name": "SITE OPEN J30 EXACT",
            "location": {"municipality": "Rouen", "department": "76"},
            "classification": {"regime": "ENREGISTREMENT"},
            "act_date": "2026-11-01",
            "enforcement_status": {
                "code": "OPEN",
                "label_fr": "En cours (sans levée publiée)",
                "earliest_deadline_date": (REF_DATE + timedelta(days=30)).isoformat(),
            },
            "non_conformities": [
                {
                    "category": "WATER_DISCHARGE_VLE",
                    "severity": "MAJOR",
                    "summary": "Rejet aqueux.",
                    "compliance_deadline_date": (REF_DATE + timedelta(days=30)).isoformat(),
                }
            ],
        },
        {
            "site_id": "0003800004",
            "siret": "44444444400044",
            "siren": "444444444",
            "establishment_name": "SITE OPEN J5 URGENT",
            "location": {"municipality": "Nantes", "department": "44"},
            "classification": {"regime": "ENREGISTREMENT"},
            "act_date": "2026-11-01",
            "enforcement_status": {
                "code": "OPEN",
                "label_fr": "En cours (sans levée publiée)",
                "earliest_deadline_date": (REF_DATE + timedelta(days=5)).isoformat(),
            },
            "non_conformities": [
                {
                    "category": "WASTE_MANAGEMENT",
                    "severity": "MAJOR",
                    "summary": "Stockage déchets.",
                    "compliance_deadline_date": (REF_DATE + timedelta(days=5)).isoformat(),
                }
            ],
        },
        {
            "site_id": "0003800005",
            "siret": "55555555500055",
            "siren": "555555555",
            "establishment_name": "SITE OPEN CALME J45",
            "location": {"municipality": "Bordeaux", "department": "33"},
            "classification": {"regime": "ENREGISTREMENT"},
            "act_date": "2026-10-15",
            "enforcement_status": {
                "code": "OPEN",
                "label_fr": "En cours (sans levée publiée)",
                "earliest_deadline_date": (REF_DATE + timedelta(days=45)).isoformat(),
            },
            "non_conformities": [
                {
                    "category": "NOISE_NUISANCE",
                    "severity": "MINOR",
                    "summary": "Étude acoustique.",
                    "compliance_deadline_date": (REF_DATE + timedelta(days=45)).isoformat(),
                }
            ],
        },
        {
            "site_id": "0003800006",
            "siret": "66666666600066",
            "siren": "666666666",
            "establishment_name": "SITE ACTE RECENT LEVEE",
            "location": {"municipality": "Marseille", "department": "13"},
            "classification": {"regime": "AUTORISATION"},
            "act_date": (REF_DATE - timedelta(days=1)).isoformat(),
            "enforcement_status": {
                "code": "LIFTED",
                "label_fr": "Levée publiée",
            },
        },
        {
            "site_id": "0003800007",
            "siret": "77777777700077",
            "siren": "777777777",
            "establishment_name": "SITE PROPRE NONE",
            "location": {"municipality": "Toulouse", "department": "31"},
            "classification": {"regime": "ENREGISTREMENT"},
            "enforcement_status": {
                "code": "NONE",
                "label_fr": "Aucune APMD publiée",
            },
        },
        {
            "site_id": "0003800008",
            "siret": "88888888800088",
            "siren": "888888888",
            "establishment_name": "SITE <script>alert('xss')</script>",
            "location": {"municipality": "Strasbourg", "department": "67"},
            "classification": {"regime": "AUTORISATION"},
            "act_date": (REF_DATE - timedelta(days=1)).isoformat(),
            "enforcement_status": {
                "code": "OPEN",
                "label_fr": "En cours",
                "earliest_deadline_date": (REF_DATE + timedelta(days=2)).isoformat(),
            },
        },
    ]
    db_path = tmp_path / "digest_test.sqlite"
    build_catalog_from_records(records, db_path)
    return SqliteCatalogRepository(db_path)


def _make_settings(**overrides: Any) -> Settings:
    defaults: dict[str, Any] = {
        "env": "test",
        "app_base_url": "https://app.vigilsite.com",
        "founder_admin_emails": "founder@vigilsite.com,ops@vigilsite.com",
        "max_daily_digest_emails": 60,
    }
    defaults.update(overrides)
    return Settings(**defaults)


def test_settings_max_daily_digest_emails_bounds() -> None:
    """max_daily_digest_emails defaults to 60 and rejects out-of-range values."""
    s = Settings(env="test")
    assert s.max_daily_digest_emails == 60
    assert Settings(env="test", max_daily_digest_emails=1).max_daily_digest_emails == 1
    assert Settings(env="test", max_daily_digest_emails=500).max_daily_digest_emails == 500
    with pytest.raises(pydantic.ValidationError):
        Settings(env="test", max_daily_digest_emails=0)
    with pytest.raises(pydantic.ValidationError):
        Settings(env="test", max_daily_digest_emails=501)


def test_digest_service_sorts_by_urgency_and_builds_workspace_payload(tmp_path: Path) -> None:
    """P1-12: DigestService sorts by urgency and returns canonical recipient emails."""
    catalog = _build_test_catalog(tmp_path)
    try:
        tenant = MemoryTenantRepository()
        user, ws, _ = tenant.get_or_create_user_and_workspace(
            email_canonical="lead@corp-alpha.fr",
            email_masked="l***@corp-alpha.fr",
            domain="corp-alpha.fr",
            now=BASE_NOW,
        )
        ws, _, _ = tenant.admin_update_workspace(
            ws.workspace_id,
            tier="portfolio",
            siret_limit=100,
            member_limit=5,
            status="active",
            gate_j90_qualified=True,
            internal_note="",
            members=[
                MemberSpec(
                    email_canonical="lead@corp-alpha.fr",
                    email_masked="l***@corp-alpha.fr",
                    domain="corp-alpha.fr",
                ),
                MemberSpec(
                    email_canonical="qse@corp-alpha.fr",
                    email_masked="q***@corp-alpha.fr",
                    domain="corp-alpha.fr",
                ),
            ],
            now=BASE_NOW,
        )
        # Insert in reverse urgency order: OPEN J45 -> OPEN J30 -> OVERDUE -> SANCTIONED
        for sid in ("0003800005", "0003800003", "0003800001", "0003800002"):
            tenant.add_watchlist_entry_atomic(ws.workspace_id, sid, user.user_id, now=BASE_NOW)

        svc = DigestService(tenant, catalog)
        preview, recipients = svc.build_digest_for_workspace(ws, reference_date=REF_DATE)

        assert recipients == ("lead@corp-alpha.fr", "qse@corp-alpha.fr")
        # Urgency order: SANCTIONED (0002) -> OVERDUE (0001) -> OPEN J30 (0003) -> OPEN J45 (0005)
        assert [s.site_id for s in preview.highlighted_sites] == [
            "0003800002",
            "0003800001",
            "0003800003",
            "0003800005",
        ]
    finally:
        catalog.close()


def test_render_digest_and_founder_rollup_auto_escape_xss_and_crlf(tmp_path: Path) -> None:
    """Digest and founder rollup formatters strictly escape HTML and strip CR/LF."""
    catalog = _build_test_catalog(tmp_path)
    try:
        tenant = MemoryTenantRepository()
        user, ws, _ = tenant.get_or_create_user_and_workspace(
            email_canonical="sec@corp-xss.fr",
            email_masked="s***@corp-xss.fr",
            domain="corp-xss.fr",
            now=BASE_NOW,
        )
        tenant.add_watchlist_entry_atomic(ws.workspace_id, "0003800008", user.user_id, now=BASE_NOW)
        svc = DigestService(tenant, catalog)
        preview, _ = svc.build_digest_for_workspace(ws, reference_date=REF_DATE)

        malicious_ws = "Acme <script>alert(1)</script>\r\nBcc: evil@attacker.tld"
        html_body, text_body = render_digest_email_bodies(
            workspace_name=malicious_ws,
            preview=preview,
            app_base_url="https://app.vigilsite.com",
        )
        assert "<script>" not in html_body
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_body
        assert "&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;" in html_body
        assert "https://app.vigilsite.com/dossier/0003800008" in html_body
        assert "https://app.vigilsite.com/alertes" in html_body
        assert "\r" not in text_body
        assert "https://app.vigilsite.com" in text_body

        # Reject javascript: base URL.
        with pytest.raises(ValueError):
            render_digest_email_bodies(
                workspace_name="Safe",
                preview=preview,
                app_base_url="javascript:alert(1)",
            )

        req = CanaryRequest(
            request_id="req_xss",
            workspace_id=ws.workspace_id,
            user_masked_email="s***@corp-xss.fr",
            user_email="sec@corp-xss.fr",
            event_type="SIGNUP_PRO",
            payload_summary="Nouveau compte <img src=x onerror=alert(1)>\r\nInjected",
            created_at=BASE_NOW - timedelta(hours=1),
        )
        rollup_html, rollup_text = render_founder_rollup_bodies(
            period_key="2026-12-29",
            requests=[req],
            app_base_url="https://app.vigilsite.com",
        )
        assert "<img " not in rollup_html
        assert "&lt;img src=x onerror=alert(1)&gt;" in rollup_html
        assert "SIGNUP_PRO" in rollup_text
        assert "https://app.vigilsite.com/admin/demandes" in rollup_text

        summary = format_founder_rollup_summary(
            period_key="2026-12-29",
            requests=[req],
            app_base_url="https://app.vigilsite.com",
        )
        assert "SIGNUP_PRO" in summary
        assert "sec@corp-xss.fr" in summary
    finally:
        catalog.close()


def test_resend_429_bounded_retry_with_capped_retry_after() -> None:
    """ResendEmailSender retries HTTP 429 up to 2 times with sleep capped at 2.0s."""
    sleeps: list[float] = []
    attempts = 0

    def _handler_recover(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return httpx.Response(429, headers={"Retry-After": "9"})
        if attempts == 2:
            return httpx.Response(429, headers={"Retry-After": "0.5"})
        return httpx.Response(200, json={"id": "msg_ok"})

    with httpx.Client(transport=httpx.MockTransport(_handler_recover)) as client:
        sender = ResendEmailSender(
            api_key="re_test_key_12345",
            from_email="VigilSite <noreply@auth.vigilsite.com>",
            client=client,
            sleep_fn=sleeps.append,
        )
        sender.send_digest_email(
            to_email="qse@corp.fr",
            workspace_name="Corp",
            subject="Synthèse",
            text_body="Bonjour",
            html_body="<p>Bonjour</p>",
        )

    assert attempts == 3
    assert sleeps == [2.0, 0.5]

    # Exhausting 2 retries (3 total 429 responses) raises EmailDeliveryError.
    sleeps_fail: list[float] = []
    attempts_fail = 0

    def _handler_always_429(request: httpx.Request) -> httpx.Response:
        nonlocal attempts_fail
        attempts_fail += 1
        return httpx.Response(429, headers={"Retry-After": "12"})

    with httpx.Client(transport=httpx.MockTransport(_handler_always_429)) as client:
        sender_fail = ResendEmailSender(
            api_key="re_test_key_12345",
            from_email="VigilSite <noreply@auth.vigilsite.com>",
            client=client,
            sleep_fn=sleeps_fail.append,
        )
        with pytest.raises(EmailDeliveryError):
            sender_fail.send_digest_email(
                to_email="qse@corp.fr",
                workspace_name="Corp",
                subject="Synthèse",
                text_body="Bonjour",
                html_body="<p>Bonjour</p>",
            )

    assert attempts_fail == 3
    assert sleeps_fail == [2.0, 2.0]

    # Non-429 errors (e.g., 500) do not retry.
    sleeps_500: list[float] = []
    attempts_500 = 0

    def _handler_500(request: httpx.Request) -> httpx.Response:
        nonlocal attempts_500
        attempts_500 += 1
        return httpx.Response(500, text="error")

    with httpx.Client(transport=httpx.MockTransport(_handler_500)) as client:
        sender_500 = ResendEmailSender(
            api_key="re_test_key_12345",
            from_email="VigilSite <noreply@auth.vigilsite.com>",
            client=client,
            sleep_fn=sleeps_500.append,
        )
        with pytest.raises(EmailDeliveryError):
            sender_500.send_digest_email(
                to_email="qse@corp.fr",
                workspace_name="Corp",
                subject="Synthèse",
                text_body="Bonjour",
                html_body="<p>Bonjour</p>",
            )

    assert attempts_500 == 1
    assert sleeps_500 == []


def test_weekly_dispatch_filtering_and_idempotency(tmp_path: Path) -> None:
    """Weekly dispatch sends only to active weekly workspaces with sites and never duplicates."""
    catalog = _build_test_catalog(tmp_path)
    try:
        tenant = MemoryTenantRepository()
        sender = MemoryEmailSender()
        sleeps: list[float] = []
        settings = _make_settings()

        # 1. Eligible free weekly workspace with 1 site.
        u1, ws_free_ok, _ = tenant.get_or_create_user_and_workspace(
            email_canonical="a@free-ok.fr",
            email_masked="a***@free-ok.fr",
            domain="free-ok.fr",
            now=BASE_NOW,
        )
        tenant.add_watchlist_entry_atomic(
            ws_free_ok.workspace_id, "0003800001", u1.user_id, now=BASE_NOW
        )

        # 2. Eligible paid weekly workspace with 2 members.
        u2, ws_paid_weekly, _ = tenant.get_or_create_user_and_workspace(
            email_canonical="b1@paid-week.fr",
            email_masked="b***@paid-week.fr",
            domain="paid-week.fr",
            now=BASE_NOW,
        )
        tenant.admin_update_workspace(
            ws_paid_weekly.workspace_id,
            tier="portfolio",
            siret_limit=100,
            member_limit=5,
            status="active",
            gate_j90_qualified=True,
            internal_note="",
            members=[
                MemberSpec(
                    email_canonical="b1@paid-week.fr",
                    email_masked="b***@paid-week.fr",
                    domain="paid-week.fr",
                ),
                MemberSpec(
                    email_canonical="b2@paid-week.fr",
                    email_masked="b***@paid-week.fr",
                    domain="paid-week.fr",
                ),
            ],
            now=BASE_NOW,
        )
        tenant.add_watchlist_entry_atomic(
            ws_paid_weekly.workspace_id, "0003800003", u2.user_id, now=BASE_NOW
        )

        # 3. Paused workspace -> skipped.
        u3, ws_paused, _ = tenant.get_or_create_user_and_workspace(
            email_canonical="c@paused.fr",
            email_masked="c***@paused.fr",
            domain="paused.fr",
            now=BASE_NOW,
        )
        tenant.add_watchlist_entry_atomic(
            ws_paused.workspace_id, "0003800001", u3.user_id, now=BASE_NOW
        )
        tenant.update_workspace_digest(
            ws_paused.workspace_id, digest_enabled=False, digest_freq="weekly", now=BASE_NOW
        )

        # 4. Empty watchlist -> skipped.
        tenant.get_or_create_user_and_workspace(
            email_canonical="d@empty.fr",
            email_masked="d***@empty.fr",
            domain="empty.fr",
            now=BASE_NOW,
        )

        # 5. Suspended workspace -> skipped.
        u5, ws_susp, _ = tenant.get_or_create_user_and_workspace(
            email_canonical="e@susp.fr",
            email_masked="e***@susp.fr",
            domain="susp.fr",
            now=BASE_NOW,
        )
        tenant.add_watchlist_entry_atomic(
            ws_susp.workspace_id, "0003800001", u5.user_id, now=BASE_NOW
        )
        tenant.admin_update_workspace(
            ws_susp.workspace_id,
            tier="free",
            siret_limit=5,
            member_limit=1,
            status="suspended",
            gate_j90_qualified=False,
            internal_note="",
            now=BASE_NOW,
        )

        # 6. Paid daily workspace -> skipped on weekly cadence.
        u6, ws_daily, _ = tenant.get_or_create_user_and_workspace(
            email_canonical="f@daily.fr",
            email_masked="f***@daily.fr",
            domain="daily.fr",
            now=BASE_NOW,
        )
        tenant.admin_update_workspace(
            ws_daily.workspace_id,
            tier="essentiel",
            siret_limit=25,
            member_limit=3,
            status="active",
            gate_j90_qualified=True,
            internal_note="",
            now=BASE_NOW,
        )
        tenant.update_workspace_digest(
            ws_daily.workspace_id, digest_enabled=True, digest_freq="daily", now=BASE_NOW
        )
        tenant.add_watchlist_entry_atomic(
            ws_daily.workspace_id, "0003800001", u6.user_id, now=BASE_NOW
        )

        result1 = run_digest_dispatch(
            tenant_repo=tenant,
            catalog_repo=catalog,
            email_sender=sender,
            settings=settings,
            cadence="weekly",
            now=BASE_NOW,
            reference_date=REF_DATE,
            sleep_fn=sleeps.append,
        )
        assert result1.workspaces_dispatched == 2
        assert result1.emails_sent == 3
        assert result1.skipped_already_sent == 0
        assert result1.quota_capped is False
        assert len(sender.messages) == 3
        assert {m.to_emails[0] for m in sender.messages} == {
            "a@free-ok.fr",
            "b1@paid-week.fr",
            "b2@paid-week.fr",
        }
        # Pacing enforced between sends (3 sends -> 2 sleeps of 0.6s).
        assert sleeps == [DEFAULT_RESEND_PACING_SECONDS, DEFAULT_RESEND_PACING_SECONDS]

        # Second run same ISO week sends 0 duplicate emails!
        result2 = run_digest_dispatch(
            tenant_repo=tenant,
            catalog_repo=catalog,
            email_sender=sender,
            settings=settings,
            cadence="weekly",
            now=BASE_NOW + timedelta(hours=2),
            reference_date=REF_DATE,
            sleep_fn=sleeps.append,
        )
        assert result2.workspaces_dispatched == 0
        assert result2.emails_sent == 0
        assert result2.skipped_already_sent == 2
        assert len(sender.messages) == 3

        # Next ISO week sends cleanly again.
        next_week_now = BASE_NOW + timedelta(days=7)
        result3 = run_digest_dispatch(
            tenant_repo=tenant,
            catalog_repo=catalog,
            email_sender=sender,
            settings=settings,
            cadence="weekly",
            now=next_week_now,
            reference_date=REF_DATE + timedelta(days=7),
            sleep_fn=sleeps.append,
        )
        assert result3.workspaces_dispatched == 2
        assert result3.emails_sent == 3
    finally:
        catalog.close()


def test_daily_dispatch_paid_only_and_event_deadline_triggers(tmp_path: Path) -> None:
    """Daily cadence sends ONLY to paid daily workspaces with recent acts or urgent deadlines."""
    catalog = _build_test_catalog(tmp_path)
    try:
        tenant = MemoryTenantRepository()
        sender = MemoryEmailSender()
        settings = _make_settings()

        def _make_paid_daily(email: str, domain: str, site_id: str) -> Workspace:
            u, ws, _ = tenant.get_or_create_user_and_workspace(
                email_canonical=email,
                email_masked=f"{email[0]}***@{domain}",
                domain=domain,
                now=BASE_NOW,
            )
            ws, _, _ = tenant.admin_update_workspace(
                ws.workspace_id,
                tier="essentiel",
                siret_limit=25,
                member_limit=3,
                status="active",
                gate_j90_qualified=True,
                internal_note="",
                now=BASE_NOW,
            )
            ws = tenant.update_workspace_digest(
                ws.workspace_id, digest_enabled=True, digest_freq="daily", now=BASE_NOW
            )
            tenant.add_watchlist_entry_atomic(ws.workspace_id, site_id, u.user_id, now=BASE_NOW)
            return ws

        # Triggering workspaces:
        _make_paid_daily("overdue@d1.fr", "d1.fr", "0003800001")  # OVERDUE
        _make_paid_daily("j30@d2.fr", "d2.fr", "0003800003")  # deadline == 30d
        _make_paid_daily("j5@d3.fr", "d3.fr", "0003800004")  # deadline <= 7d
        _make_paid_daily("recent@d4.fr", "d4.fr", "0003800006")  # act_date >= ref - 2d

        # Non-triggering paid daily workspaces:
        _make_paid_daily("calm@d5.fr", "d5.fr", "0003800005")  # OPEN J45, old act
        _make_paid_daily("clean@d6.fr", "d6.fr", "0003800007")  # NONE

        # Free workspace with OVERDUE site (must be excluded from daily!)
        u_free, ws_free, _ = tenant.get_or_create_user_and_workspace(
            email_canonical="free@d7.fr",
            email_masked="f***@d7.fr",
            domain="d7.fr",
            now=BASE_NOW,
        )
        tenant.add_watchlist_entry_atomic(
            ws_free.workspace_id, "0003800001", u_free.user_id, now=BASE_NOW
        )

        result = run_digest_dispatch(
            tenant_repo=tenant,
            catalog_repo=catalog,
            email_sender=sender,
            settings=settings,
            cadence="daily",
            now=BASE_NOW,
            reference_date=REF_DATE,
            sleep_fn=lambda _: None,
        )
        assert result.workspaces_dispatched == 4
        assert result.emails_sent == 4
        assert result.skipped_no_daily_trigger == 2
        assert {m.to_emails[0] for m in sender.messages} == {
            "overdue@d1.fr",
            "j30@d2.fr",
            "j5@d3.fr",
            "recent@d4.fr",
        }

        # Direct unit check of has_daily_digest_trigger boundary (day 29 / day 31).
        calm_site = catalog.get_site_summary("0003800005")
        assert calm_site is not None
        assert has_daily_digest_trigger([calm_site], [], ref_date=REF_DATE) is False
        d29_site = calm_site.model_copy(update={"deadline_date": REF_DATE + timedelta(days=29)})
        assert has_daily_digest_trigger([d29_site], [], ref_date=REF_DATE) is False
        d30_site = calm_site.model_copy(update={"deadline_date": REF_DATE + timedelta(days=30)})
        assert has_daily_digest_trigger([d30_site], [], ref_date=REF_DATE) is True
        d7_site = calm_site.model_copy(update={"deadline_date": REF_DATE + timedelta(days=7)})
        assert has_daily_digest_trigger([d7_site], [], ref_date=REF_DATE) is True
    finally:
        catalog.close()


def test_founder_rollup_aggregates_24h_signals_idempotently(tmp_path: Path) -> None:
    """--founder-rollup sends 1 single email for 24h SIGNUP_PRO + QUOTA_80PCT, idempotently."""
    catalog = _build_test_catalog(tmp_path)
    try:
        tenant = MemoryTenantRepository()
        sender = MemoryEmailSender()
        settings = _make_settings()

        # Recent SIGNUP_PRO (included)
        tenant.create_canary_request(
            CanaryRequest(
                request_id="req_1",
                workspace_id="ws_1",
                user_masked_email="a***@corp1.fr",
                user_email="alice@corp1.fr",
                event_type="SIGNUP_PRO",
                status="new",
                payload_summary="Nouvel espace gratuit",
                created_at=BASE_NOW - timedelta(hours=3),
            )
        )
        # Recent QUOTA_80PCT (included)
        tenant.create_canary_request(
            CanaryRequest(
                request_id="req_2",
                workspace_id="ws_2",
                user_masked_email="b***@corp2.fr",
                user_email="bob@corp2.fr",
                event_type="QUOTA_80PCT",
                status="new",
                payload_summary="4/5 SIRET atteints",
                created_at=BASE_NOW - timedelta(hours=12),
            )
        )
        # Old SIGNUP_PRO (> 24h ago, excluded)
        tenant.create_canary_request(
            CanaryRequest(
                request_id="req_old",
                workspace_id="ws_3",
                user_masked_email="c***@corp3.fr",
                user_email="old@corp3.fr",
                event_type="SIGNUP_PRO",
                status="new",
                payload_summary="Ancien signup",
                created_at=BASE_NOW - timedelta(hours=30),
            )
        )
        # Already done (excluded)
        tenant.create_canary_request(
            CanaryRequest(
                request_id="req_done",
                workspace_id="ws_4",
                user_masked_email="d***@corp4.fr",
                user_email="done@corp4.fr",
                event_type="SIGNUP_PRO",
                status="done",
                payload_summary="Traité",
                created_at=BASE_NOW - timedelta(hours=1),
            )
        )
        # UPGRADE_REQUEST (not rolled up — sent immediately in portal, excluded)
        tenant.create_canary_request(
            CanaryRequest(
                request_id="req_upg",
                workspace_id="ws_5",
                user_masked_email="e***@corp5.fr",
                user_email="upg@corp5.fr",
                event_type="UPGRADE_REQUEST",
                status="new",
                payload_summary="Upgrade",
                created_at=BASE_NOW - timedelta(hours=1),
            )
        )

        res1 = run_digest_dispatch(
            tenant_repo=tenant,
            catalog_repo=catalog,
            email_sender=sender,
            settings=settings,
            cadence="daily",
            founder_rollup=True,
            now=BASE_NOW,
            reference_date=REF_DATE,
            sleep_fn=lambda _: None,
        )
        assert res1.founder_rollup_sent is True
        assert res1.founder_rollup_signals_count == 2
        assert res1.emails_sent == 1
        assert len(sender.messages) == 1
        msg = sender.messages[0]
        assert msg.kind == "canary_alert"
        assert msg.to_emails == ("founder@vigilsite.com", "ops@vigilsite.com")
        assert "alice@corp1.fr" in msg.text_body
        assert "bob@corp2.fr" in msg.text_body
        assert "old@corp3.fr" not in msg.text_body
        assert "done@corp4.fr" not in msg.text_body
        assert "upg@corp5.fr" not in msg.text_body

        # Idempotency check: exact key founder:rollup:2026-12-29 prevents duplicate.
        assert (
            tenant.claim_digest_delivery(
                "founder:rollup:2026-12-29",
                workspace_id="__founder__",
                cadence="founder_rollup",
                period_key="2026-12-29",
                recipient_count=2,
                now=BASE_NOW,
            )
            is False
        )
        res2 = run_digest_dispatch(
            tenant_repo=tenant,
            catalog_repo=catalog,
            email_sender=sender,
            settings=settings,
            cadence="daily",
            founder_rollup=True,
            now=BASE_NOW + timedelta(hours=1),
            reference_date=REF_DATE,
            sleep_fn=lambda _: None,
        )
        assert res2.founder_rollup_sent is False
        assert res2.emails_sent == 0
        assert len(sender.messages) == 1
    finally:
        catalog.close()


def test_quota_shield_caps_daily_emails_and_dry_run_makes_no_mutations(tmp_path: Path) -> None:
    """Hard cap stops cleanly without exceeding max_emails; dry-run never claims or sends."""
    catalog = _build_test_catalog(tmp_path)
    try:
        tenant = MemoryTenantRepository()
        sender = MemoryEmailSender()
        settings = _make_settings(max_daily_digest_emails=2)

        for idx in range(4):
            u, ws, _ = tenant.get_or_create_user_and_workspace(
                email_canonical=f"user{idx}@cap{idx}.fr",
                email_masked=f"u***@cap{idx}.fr",
                domain=f"cap{idx}.fr",
                now=BASE_NOW + timedelta(minutes=idx),
            )
            tenant.add_watchlist_entry_atomic(
                ws.workspace_id, "0003800001", u.user_id, now=BASE_NOW
            )

        # Dry run reports planned counts without claiming or sending.
        sleeps_dry: list[float] = []
        dry_res = run_digest_dispatch(
            tenant_repo=tenant,
            catalog_repo=catalog,
            email_sender=sender,
            settings=settings,
            cadence="weekly",
            dry_run=True,
            now=BASE_NOW,
            reference_date=REF_DATE,
            sleep_fn=sleeps_dry.append,
        )
        assert dry_res.dry_run is True
        assert dry_res.emails_sent == 0
        assert dry_res.planned_emails == 2
        assert dry_res.quota_capped is True
        assert sender.messages == ()
        assert sleeps_dry == []

        # Real run sends at most 2 emails and leaves the other 2 workspaces unclaimed!
        real_res = run_digest_dispatch(
            tenant_repo=tenant,
            catalog_repo=catalog,
            email_sender=sender,
            settings=settings,
            cadence="weekly",
            now=BASE_NOW,
            reference_date=REF_DATE,
            sleep_fn=lambda _: None,
        )
        assert real_res.emails_sent == 2
        assert real_res.workspaces_dispatched == 2
        assert real_res.quota_capped is True
        assert len(sender.messages) == 2

        # A subsequent run with higher cap dispatches the remaining 2 unclaimed workspaces.
        res_rest = run_digest_dispatch(
            tenant_repo=tenant,
            catalog_repo=catalog,
            email_sender=sender,
            settings=_make_settings(max_daily_digest_emails=60),
            cadence="weekly",
            now=BASE_NOW + timedelta(minutes=5),
            reference_date=REF_DATE,
            sleep_fn=lambda _: None,
        )
        assert res_rest.emails_sent == 2
        assert res_rest.skipped_already_sent == 2
        assert len(sender.messages) == 4
    finally:
        catalog.close()


def test_digest_dispatcher_cli_dry_run_smoke(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CLI entrypoint parses flags and exits 0 cleanly in --dry-run mode."""
    db_path = tmp_path / "cli_digest.sqlite"
    build_catalog_from_records([], db_path)
    monkeypatch.setenv("ENV", "test")
    monkeypatch.setenv("TENANT_BACKEND", "memory")
    monkeypatch.setenv("EMAIL_BACKEND", "memory")
    monkeypatch.setenv("CATALOG_SQLITE_PATH", str(db_path))

    rc = dispatcher_cli_main(
        ["--cadence", "weekly", "--founder-rollup", "--dry-run", "--max-emails", "15"]
    )
    assert rc == 0


def test_firestore_idempotent_digest_dispatch(tmp_path: Path) -> None:
    """FirestoreTenantRepository enforces atomic digest_deliveries idempotency."""
    catalog = _build_test_catalog(tmp_path)
    try:
        fake_fs = _FakeFirestoreClient()
        tenant = FirestoreTenantRepository(client=fake_fs)
        sender = MemoryEmailSender()
        settings = _make_settings()

        u, ws, _ = tenant.get_or_create_user_and_workspace(
            email_canonical="fs@corp-fs.fr",
            email_masked="f***@corp-fs.fr",
            domain="corp-fs.fr",
            now=BASE_NOW,
        )
        tenant.add_watchlist_entry_atomic(ws.workspace_id, "0003800001", u.user_id, now=BASE_NOW)

        r1 = run_digest_dispatch(
            tenant_repo=tenant,
            catalog_repo=catalog,
            email_sender=sender,
            settings=settings,
            cadence="weekly",
            now=BASE_NOW,
            reference_date=REF_DATE,
            sleep_fn=lambda _: None,
        )
        r2 = run_digest_dispatch(
            tenant_repo=tenant,
            catalog_repo=catalog,
            email_sender=sender,
            settings=settings,
            cadence="weekly",
            now=BASE_NOW + timedelta(minutes=1),
            reference_date=REF_DATE,
            sleep_fn=lambda _: None,
        )
        assert r1.emails_sent == 1
        assert r2.emails_sent == 0
        assert r2.skipped_already_sent == 1
        assert len(fake_fs._collections["digest_deliveries"]) == 1
    finally:
        catalog.close()
