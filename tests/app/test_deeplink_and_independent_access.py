"""TDD & security tests for ?next=diagnostic deep-link and independent access workflow.

Covers:
1. ?next=diagnostic deep-link:
   - Closed allowlist prevents Open Redirect (CWE-601) across URLs/paths.
   - Continuity banner on /connexion, hidden next_action propagation, default source.
   - Full Magic Link flow -> POST /auth/verify redirects 303 to /?open=diagnostic.
   - GET /?open=diagnostic emits data-auto-open-diagnostic="true" (strict CSP).
   - Already-authenticated GET /connexion?next=diagnostic bounces to /?open=diagnostic.
2. Independent access popup & founder 1-click approval:
   - Freemail error renders native modal button (no dead external link).
   - POST /connexion/demande-independant enforces __Host-csrf, same-origin, honeypot,
     disposable-domain block, 14-digit SIRET rejection, IP/email rate limits, and
     daily founder Resend alert cap.
   - Non-founder POST /admin/demandes/{id}/approuver-independant returns 403.
   - Founder 1-click approval creates 5-SIRET Free workspace, sets nominative
     User.freemail_approved=True, marks request done, logs immutable audit entry.
   - Approved freemail user can log in via Magic Link (even with ALLOWED_LOGIN_DOMAINS
     locked) while any other gmail.com user remains blocked.
   - Founder can later update the approved independent's workspace in /admin/espaces
     without losing their nominative override, while non-approved freemails remain rejected.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient

from vigilsite.config import Settings
from vigilsite.domain.models import normalize_auth_next
from vigilsite.repositories.memory_tenant import MemoryTenantRepository
from vigilsite.security.rate_limit import SlidingWindowRateLimiter
from vigilsite.services.email_sender import MemoryEmailSender, SentEmail
from vigilsite.web.app import create_app

from .test_quotas_and_swaps import FakeCatalogRepository

DEFAULT_BASE_URL = "http://127.0.0.1:8000"
INPUT_CSRF_RE = re.compile(r'name="csrf_token"\s+value="([^"]+)"')
META_CSRF_RE = re.compile(r'<meta\s+name="csrf-token"\s+content="([^"]+)"')
VERIFY_TOKEN_RE = re.compile(r'name="token"\s+value="([^"]+)"')


def _make_settings(
    *,
    allowed_login_domains: str = "",
    rate_limit_enabled: bool = True,
) -> Settings:
    """Build test settings with dev cookie mode and founder allowlist."""
    return Settings(
        env="dev",
        app_base_url=DEFAULT_BASE_URL,
        tenant_backend="memory",
        email_backend="memory",
        session_hmac_key="s" * 48,
        csrf_secret="c" * 48,
        founder_admin_emails="founder@vigilsite.com",
        allowed_login_domains=allowed_login_domains,
        dev_insecure_cookie=True,
        rate_limit_enabled=rate_limit_enabled,
    )


def _extract_input_csrf(html: str) -> str:
    match = INPUT_CSRF_RE.search(html)
    assert match is not None, "Missing hidden csrf_token input"
    return match.group(1)


def _extract_meta_csrf(html: str) -> str:
    match = META_CSRF_RE.search(html)
    assert match is not None, "Missing meta csrf-token"
    return match.group(1)


def _magic_links(sender: MemoryEmailSender) -> list[SentEmail]:
    return [m for m in sender.messages if m.kind == "magic_link"]


def _canary_alerts(sender: MemoryEmailSender) -> list[SentEmail]:
    return [m for m in sender.messages if m.kind == "canary_alert"]


def _login_user(
    client: TestClient,
    email_sender: MemoryEmailSender,
    email: str,
    *,
    query: str = "",
) -> str:
    """Execute full GET /connexion -> POST /connexion -> GET/POST /auth/verify flow."""
    get_resp = client.get(f"/connexion{query}", follow_redirects=False)
    assert get_resp.status_code == 200
    csrf = _extract_input_csrf(get_resp.text)

    next_val = ""
    if "next=diagnostic" in query:
        next_val = "diagnostic"

    post_resp = client.post(
        "/connexion",
        data={
            "csrf_token": csrf,
            "email": email,
            "source": "",
            "next_action": next_val,
        },
        headers={"Origin": DEFAULT_BASE_URL},
        follow_redirects=False,
    )
    assert post_resp.status_code == 200, post_resp.text
    links = _magic_links(email_sender)
    assert links, "Expected Magic Link email to be sent"
    magic_url = links[-1].magic_link_url
    assert magic_url is not None
    raw_token = parse_qs(urlsplit(magic_url).query)["t"][0]

    verify_get = client.get(f"/auth/verify?t={raw_token}", follow_redirects=False)
    assert verify_get.status_code == 200
    verify_csrf = _extract_input_csrf(verify_get.text)

    verify_post = client.post(
        "/auth/verify",
        data={"csrf_token": verify_csrf, "token": raw_token},
        headers={"Origin": DEFAULT_BASE_URL},
        follow_redirects=False,
    )
    assert verify_post.status_code == 303
    return str(verify_post.headers["location"])


@pytest.fixture
def app_bundle() -> Iterator[tuple[TestClient, MemoryTenantRepository, MemoryEmailSender]]:
    """Build an isolated TestClient backed by in-memory tenant repo and fake catalog."""
    settings = _make_settings(rate_limit_enabled=True)
    tenant_repo = MemoryTenantRepository()
    email_sender = MemoryEmailSender()
    catalog_repo = FakeCatalogRepository()
    app = create_app(
        settings=settings,
        tenant_repo=tenant_repo,
        catalog_repo=catalog_repo,
        email_sender=email_sender,
        rate_limiter=SlidingWindowRateLimiter(),
    )
    with TestClient(app, base_url=DEFAULT_BASE_URL) as client:
        yield client, tenant_repo, email_sender


# ---------------------------------------------------------------------------
# 1. ?next=diagnostic Deep-Link & CWE-601 Open Redirect Prevention
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("diagnostic", "diagnostic"),
        ("  DIAGNOSTIC  ", "diagnostic"),
        (None, None),
        ("", None),
        ("/admin", None),
        ("https://evil.example/phish", None),
        ("//evil.example", None),
        ("javascript:alert(1)", None),
        ("diagnostic\r\nSet-Cookie: evil=1", None),
    ],
)
def test_normalize_auth_next_enforces_closed_allowlist(
    raw: str | None, expected: str | None
) -> None:
    """Closed allowlist rejects arbitrary URLs, paths, schemes, and CRLF payloads."""
    assert normalize_auth_next(raw) == expected


def test_next_diagnostic_full_magic_link_flow_and_auto_open(
    app_bundle: tuple[TestClient, MemoryTenantRepository, MemoryEmailSender],
) -> None:
    """?next=diagnostic shows banner, redirects to /?open=diagnostic, and sets DOM trigger."""
    client, _repo, email_sender = app_bundle

    # 1. Unauthenticated GET /connexion?next=diagnostic shows continuity banner & hidden field
    resp = client.get("/connexion?next=diagnostic")
    assert resp.status_code == 200
    assert 'id="auth-next-diagnostic-banner"' in resp.text
    assert 'name="next_action" value="diagnostic"' in resp.text
    assert 'name="source" value="diag_csv"' in resp.text

    # 2. Malicious ?next=https://evil.com must NOT render banner or propagate
    evil_resp = client.get("/connexion?next=https://evil.com")
    assert evil_resp.status_code == 200
    assert 'id="auth-next-diagnostic-banner"' not in evil_resp.text
    assert 'name="next_action" value=""' in evil_resp.text
    assert "evil.com" not in evil_resp.text

    # 3. Completing Magic Link login redirects 303 directly to /diagnostic
    location = _login_user(
        client,
        email_sender,
        "alice@assur-corp.fr",
        query="?next=diagnostic",
    )
    assert location == "/diagnostic"

    # 4. GET /diagnostic renders the dedicated diagnostic page (strict CSP, zero modal)
    diag_resp = client.get("/diagnostic")
    assert diag_resp.status_code == 200
    assert 'id="diag-upload-card"' in diag_resp.text
    assert 'id="free-csv-diagnostic-modal"' not in diag_resp.text

    # 5. Legacy GET /?open=diagnostic redirects 303 -> /diagnostic
    legacy_resp = client.get("/?open=diagnostic", follow_redirects=False)
    assert legacy_resp.status_code == 303
    assert legacy_resp.headers["location"] == "/diagnostic"

    # 6. Already-authenticated GET /connexion?next=diagnostic bounces directly to /diagnostic
    bounce = client.get("/connexion?next=diagnostic", follow_redirects=False)
    assert bounce.status_code == 303
    assert bounce.headers["location"] == "/diagnostic"

    # 7. Already-authenticated GET /connexion?next=https://evil.com bounces safely to /
    safe_bounce = client.get("/connexion?next=https://evil.com", follow_redirects=False)
    assert safe_bounce.status_code == 303
    assert safe_bounce.headers["location"] == "/"


# ---------------------------------------------------------------------------
# 2. Independent Access Popup, Anti-Abuse & Admin 1-Click Approval
# ---------------------------------------------------------------------------


def test_freemail_login_rejection_exposes_native_modal_not_broken_external_link(
    app_bundle: tuple[TestClient, MemoryTenantRepository, MemoryEmailSender],
) -> None:
    """Blocked freemail shows native modal trigger instead of dead vigilsite.com link."""
    client, _repo, _sender = app_bundle

    get_resp = client.get("/connexion")
    csrf = _extract_input_csrf(get_resp.text)
    resp = client.post(
        "/connexion",
        data={"csrf_token": csrf, "email": "jean.dupont@gmail.com"},
        headers={"Origin": DEFAULT_BASE_URL},
    )
    assert resp.status_code == 400
    assert 'data-open-indep-modal="true"' in resp.text
    assert 'id="indep-access-modal"' in resp.text
    assert "from=independent-access" not in resp.text


def test_independent_request_security_guards_csrf_honeypot_disposable_siret_and_ratelimit(
    app_bundle: tuple[TestClient, MemoryTenantRepository, MemoryEmailSender],
) -> None:
    """Unauthenticated modal endpoint enforces CSRF, honeypot, disposable block, SIRET, and caps."""
    client, repo, email_sender = app_bundle

    # 1. Missing CSRF -> 403
    no_csrf = client.post(
        "/connexion/demande-independant",
        data={"email": "indep@gmail.com", "workspace_name": "Cabinet SSP"},
        headers={"Origin": DEFAULT_BASE_URL, "Accept": "application/json"},
    )
    assert no_csrf.status_code == 403
    assert repo.list_canary_requests() == []

    get_resp = client.get("/connexion")
    csrf = _extract_input_csrf(get_resp.text)

    # 2. Honeypot filled -> silent 200 without Firestore write or founder email
    hp_resp = client.post(
        "/connexion/demande-independant",
        data={
            "csrf_token": csrf,
            "email": "bot@gmail.com",
            "workspace_name": "Spam Corp",
            "website": "https://spam.example",
        },
        headers={"Origin": DEFAULT_BASE_URL, "Accept": "application/json"},
    )
    assert hp_resp.status_code == 200
    assert repo.list_canary_requests() == []
    assert _canary_alerts(email_sender) == []

    # 3. Disposable domain (yopmail) -> 400 rejected
    disp_resp = client.post(
        "/connexion/demande-independant",
        data={
            "csrf_token": csrf,
            "email": "throwaway@yopmail.com",
            "workspace_name": "Cabinet Test",
        },
        headers={"Origin": DEFAULT_BASE_URL, "Accept": "application/json"},
    )
    assert disp_resp.status_code == 400
    assert repo.list_canary_requests() == []

    # 4. 14-digit SIRET inside workspace name or note -> 400 rejected
    siret_resp = client.post(
        "/connexion/demande-independant",
        data={
            "csrf_token": csrf,
            "email": "indep@gmail.com",
            "workspace_name": "Audit 31963279000733",
        },
        headers={"Origin": DEFAULT_BASE_URL, "Accept": "application/json"},
    )
    assert siret_resp.status_code == 400
    assert repo.list_canary_requests() == []

    # 5. Valid submission -> 200, persists INDEPENDENT_ACCESS_REQUEST, sends founder alert
    ok_resp = client.post(
        "/connexion/demande-independant",
        data={
            "csrf_token": csrf,
            "email": "jean.dupont@gmail.com",
            "workspace_name": "Cabinet Dupont SSP",
            "note": "Consultant indépendant ICPE",
        },
        headers={"Origin": DEFAULT_BASE_URL, "Accept": "application/json"},
    )
    assert ok_resp.status_code == 200
    assert ok_resp.json()["ok"] is True

    reqs = repo.list_canary_requests(event_type="INDEPENDENT_ACCESS_REQUEST")
    assert len(reqs) == 1
    assert reqs[0].user_email == "jean.dupont@gmail.com"
    assert reqs[0].requested_workspace_name == "Cabinet Dupont SSP"
    assert reqs[0].workspace_id == "pending_independent"
    alerts = _canary_alerts(email_sender)
    assert len(alerts) == 1
    assert "INDEPENDENT_ACCESS_REQUEST" in alerts[0].subject
    assert "jean.dupont@gmail.com" in alerts[0].text_body

    # 6. Duplicate submission using +alias within 24h -> 429 rate-limited
    dup_resp = client.post(
        "/connexion/demande-independant",
        data={
            "csrf_token": csrf,
            "email": "jean.dupont+2@gmail.com",
            "workspace_name": "Cabinet Dupont 2",
        },
        headers={"Origin": DEFAULT_BASE_URL, "Accept": "application/json"},
    )
    assert dup_resp.status_code == 429


def test_independent_request_founder_email_daily_shield() -> None:
    """Global 24h cap prevents distributed bots from exhausting Resend Magic Link quota."""
    settings = _make_settings(rate_limit_enabled=True)
    repo = MemoryTenantRepository()
    email_sender = MemoryEmailSender()
    rate_limiter = SlidingWindowRateLimiter()
    app = create_app(
        settings=settings,
        tenant_repo=repo,
        catalog_repo=FakeCatalogRepository(),
        email_sender=email_sender,
        rate_limiter=rate_limiter,
    )
    now = datetime(2026, 12, 29, 10, 0, 0, tzinfo=UTC)
    auth_svc = app.state.services.auth_service

    for idx in range(12):
        auth_svc.submit_independent_access_request(
            raw_email=f"consultant{idx}@gmail.com",
            workspace_name=f"Cabinet Indep {idx}",
            client_ip=f"198.51.100.{idx + 1}",
            now=now + timedelta(seconds=idx),
        )

    assert len(repo.list_canary_requests(event_type="INDEPENDENT_ACCESS_REQUEST")) == 12
    assert len(_canary_alerts(email_sender)) == 10


def test_admin_approve_independent_request_e2e_and_nominative_isolation() -> None:
    """Founder 1-click approval enables strictly that freemail (even under domain lock)."""
    settings = _make_settings(
        allowed_login_domains="vigilsite.com",
        rate_limit_enabled=False,
    )
    repo = MemoryTenantRepository()
    email_sender = MemoryEmailSender()
    app = create_app(
        settings=settings,
        tenant_repo=repo,
        catalog_repo=FakeCatalogRepository(),
        email_sender=email_sender,
        rate_limiter=SlidingWindowRateLimiter(),
    )

    with TestClient(app, base_url=DEFAULT_BASE_URL) as founder_client:
        # 1. Independent user submits popup request
        get_login = founder_client.get("/connexion")
        anon_csrf = _extract_input_csrf(get_login.text)
        req_resp = founder_client.post(
            "/connexion/demande-independant",
            data={
                "csrf_token": anon_csrf,
                "email": "claire.martin@gmail.com",
                "workspace_name": "Cabinet Claire Martin",
                "note": "Courtier industriel indépendant",
            },
            headers={"Origin": DEFAULT_BASE_URL, "Accept": "application/json"},
        )
        assert req_resp.status_code == 200
        pending = repo.list_canary_requests(event_type="INDEPENDENT_ACCESS_REQUEST")[0]

        # 2. Before approval, claire.martin@gmail.com is rejected on /connexion
        blocked = founder_client.post(
            "/connexion",
            data={"csrf_token": anon_csrf, "email": "claire.martin@gmail.com"},
            headers={"Origin": DEFAULT_BASE_URL},
        )
        assert blocked.status_code == 400

        # 3. Founder logs in, inspects /admin/demandes, and clicks 1-click Approve
        _login_user(founder_client, email_sender, "founder@vigilsite.com")
        demandes_resp = founder_client.get("/admin/demandes?status=new")
        assert demandes_resp.status_code == 200
        assert "Accès indépendant" in demandes_resp.text
        assert "claire.martin@gmail.com" in demandes_resp.text
        assert f"/admin/demandes/{pending.request_id}/approuver-independant" in demandes_resp.text

        admin_csrf = _extract_meta_csrf(demandes_resp.text)
        approve_resp = founder_client.post(
            f"/admin/demandes/{pending.request_id}/approuver-independant",
            data={
                "csrf_token": admin_csrf,
                "return_status": "new",
                "return_event_type": "INDEPENDENT_ACCESS_REQUEST",
            },
            headers={"Origin": DEFAULT_BASE_URL},
            follow_redirects=False,
        )
        assert approve_resp.status_code == 303
        assert "flash=indep_approved" in approve_resp.headers["location"]

        # Verify provisioned workspace, nominative flag, request status, and audit trail
        updated_req = repo.get_canary_request(pending.request_id)
        assert updated_req is not None and updated_req.status == "done"
        assert updated_req.workspace_id != "pending_independent"
        ws = repo.get_workspace(updated_req.workspace_id)
        assert ws is not None
        assert ws.name == "Cabinet Claire Martin"
        assert ws.tier == "free" and ws.siret_limit == 5 and ws.member_limit == 1
        approved_user = repo.get_user_by_email("claire.martin@gmail.com")
        assert approved_user is not None and approved_user.freemail_approved is True
        audits = repo.list_audit_logs(workspace_id=ws.workspace_id)
        assert any(a.action == "ADMIN_APPROVE_INDEPENDENT_ACCESS" for a in audits)

        # 4. Founder can later upgrade the approved independent's workspace keeping her email,
        #    while adding a non-approved stranger@gmail.com is still rejected.
        upgrade_ok = founder_client.post(
            f"/admin/espaces/{ws.workspace_id}",
            data={
                "csrf_token": admin_csrf,
                "tier": "essentiel",
                "siret_limit": "25",
                "member_limit": "3",
                "status": "active",
                "gate_j90_qualified": "true",
                "internal_note": "Pilote indépendant validé",
                "member_emails": "claire.martin@gmail.com",
            },
            headers={"Origin": DEFAULT_BASE_URL},
            follow_redirects=False,
        )
        assert upgrade_ok.status_code == 303
        assert "flash=ws_updated" in upgrade_ok.headers["location"]

        upgrade_bad = founder_client.post(
            f"/admin/espaces/{ws.workspace_id}",
            data={
                "csrf_token": admin_csrf,
                "tier": "essentiel",
                "siret_limit": "25",
                "member_limit": "3",
                "status": "active",
                "gate_j90_qualified": "true",
                "internal_note": "",
                "member_emails": "claire.martin@gmail.com\nstranger@gmail.com",
            },
            headers={"Origin": DEFAULT_BASE_URL},
            follow_redirects=False,
        )
        assert upgrade_bad.status_code == 303
        assert "flash=ws_update_error" in upgrade_bad.headers["location"]

    # 5. Approved independent can now log in via Magic Link (even with ALLOWED_LOGIN_DOMAINS set!)
    with TestClient(app, base_url=DEFAULT_BASE_URL) as indep_client:
        loc = _login_user(indep_client, email_sender, "claire.martin@gmail.com")
        assert loc == "/"
        home = indep_client.get("/")
        assert home.status_code == 200
        assert "claire.martin@gmail.com" in home.text

        # Non-founder cannot call /admin/demandes/{id}/approuver-independant
        user_csrf = _extract_meta_csrf(home.text)
        forbidden = indep_client.post(
            f"/admin/demandes/{pending.request_id}/approuver-independant",
            data={"csrf_token": user_csrf},
            headers={"Origin": DEFAULT_BASE_URL},
        )
        assert forbidden.status_code == 403

    # 6. Another non-approved gmail.com user remains strictly blocked!
    with TestClient(app, base_url=DEFAULT_BASE_URL) as stranger_client:
        s_get = stranger_client.get("/connexion")
        s_csrf = _extract_input_csrf(s_get.text)
        s_post = stranger_client.post(
            "/connexion",
            data={"csrf_token": s_csrf, "email": "other.person@gmail.com"},
            headers={"Origin": DEFAULT_BASE_URL},
        )
        assert s_post.status_code == 400
