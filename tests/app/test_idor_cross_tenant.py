"""End-to-end IDOR, cross-tenant isolation, CSRF, auth, quota, and admin security tests.

Exercises the full FastAPI application stack wired with ``create_app``,
``MemoryTenantRepository``, ``MemoryEmailSender``, and a real read-only
``SqliteCatalogRepository`` compiled from ``sample/sandbox/data/sample_250.json``.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi import APIRouter, FastAPI
from fastapi.testclient import TestClient

from vigilsite.catalog.builder import build_catalog_from_json
from vigilsite.config import Settings
from vigilsite.domain.models import MemberSpec, SiteSummary
from vigilsite.repositories.memory_tenant import MemoryTenantRepository
from vigilsite.repositories.sqlite_catalog import SqliteCatalogRepository
from vigilsite.security.headers import STRICT_CSP
from vigilsite.security.rate_limit import SlidingWindowRateLimiter
from vigilsite.services.csv_import_service import MAX_CSV_BYTES
from vigilsite.services.email_sender import MemoryEmailSender
from vigilsite.web.app import create_app

SAMPLE_JSON_PATH = (
    Path(__file__).resolve().parents[2] / "sample" / "sandbox" / "data" / "sample_250.json"
)
META_CSRF_RE = re.compile(r'<meta\s+name="csrf-token"\s+content="([^"]+)"')
INPUT_CSRF_RE = re.compile(r'name="csrf_token"\s+value="([^"]+)"')


@pytest.fixture(scope="module")
def catalog_repo(tmp_path_factory: pytest.TempPathFactory) -> Iterator[SqliteCatalogRepository]:
    """Build and open a real read-only SQLite FTS5 catalog from ``sample_250.json``."""
    db_path = tmp_path_factory.mktemp("catalog") / "catalog.sqlite"
    build_catalog_from_json(SAMPLE_JSON_PATH, db_path)
    repo = SqliteCatalogRepository(db_path)
    try:
        yield repo
    finally:
        repo.close()


@pytest.fixture(scope="module")
def sample_sites(catalog_repo: SqliteCatalogRepository) -> list[SiteSummary]:
    """Select real pre-indexed ICPE sites with SIRETs and active deadlines for tests."""
    all_sites = catalog_repo.search_sites("", limit=100)
    with_deadlines = [
        site
        for site in all_sites
        if site.siret is not None
        and site.status_code in {"OVERDUE", "OPEN"}
        and site.deadline_date is not None
    ]
    assert len(with_deadlines) >= 12
    return with_deadlines[:12]


DEFAULT_TEST_BASE_URL = "http://127.0.0.1:8000"


def _make_settings(
    *,
    founder_admin_emails: str = "founder@vigilsite.com",
    dev_insecure_cookie: bool = True,
    app_base_url: str = DEFAULT_TEST_BASE_URL,
    rate_limit_enabled: bool = True,
) -> Settings:
    """Create deterministic test ``Settings``."""
    return Settings(
        env="test",
        app_base_url=app_base_url,
        founder_admin_emails=founder_admin_emails,
        dev_insecure_cookie=dev_insecure_cookie,
        rate_limit_enabled=rate_limit_enabled,
    )


def _extract_input_csrf(html_body: str) -> str:
    """Extract hidden ``csrf_token`` value from rendered auth/form HTML."""
    match = INPUT_CSRF_RE.search(html_body)
    assert match is not None, "Expected hidden csrf_token input in HTML response."
    return match.group(1)


def _extract_meta_csrf(html_body: str) -> str:
    """Extract ``<meta name='csrf-token'>`` value from authenticated portal HTML."""
    match = META_CSRF_RE.search(html_body)
    if match is not None:
        return match.group(1)
    return _extract_input_csrf(html_body)


def _extract_magic_token(email_sender: MemoryEmailSender, recipient: str) -> str:
    """Extract raw Magic Link query token ``t`` sent to ``recipient``."""
    target = recipient.strip().lower()
    for msg in reversed(email_sender.messages):
        if msg.kind == "magic_link" and target in msg.to_emails:
            assert msg.magic_link_url is not None
            qs = parse_qs(urlsplit(msg.magic_link_url).query)
            return qs["t"][0]
    raise AssertionError(f"No magic_link email found for {recipient}.")


def _login_client(
    app_client: TestClient,
    email_sender: MemoryEmailSender,
    email: str,
) -> str:
    """Complete the full Magic Link login flow and return the session CSRF token."""
    get_resp = app_client.get("/connexion")
    assert get_resp.status_code == 200
    anon_csrf = _extract_input_csrf(get_resp.text)

    post_resp = app_client.post(
        "/connexion",
        data={"csrf_token": anon_csrf, "email": email},
    )
    assert post_resp.status_code == 200

    raw_token = _extract_magic_token(email_sender, email)

    # Read-only GET step (anti-Safe-Links) must not consume the token.
    verify_get = app_client.get("/auth/verify", params={"t": raw_token})
    assert verify_get.status_code == 200
    verify_csrf = _extract_input_csrf(verify_get.text)

    verify_post = app_client.post(
        "/auth/verify",
        data={"csrf_token": verify_csrf, "token": raw_token},
        follow_redirects=False,
    )
    assert verify_post.status_code == 303
    assert verify_post.headers["location"] == "/"

    home_resp = app_client.get("/")
    assert home_resp.status_code == 200
    return _extract_meta_csrf(home_resp.text)


def _make_stack(
    catalog_repo: SqliteCatalogRepository | None,
    *,
    founder_admin_emails: str = "founder@vigilsite.com",
    dev_insecure_cookie: bool = True,
    app_base_url: str = DEFAULT_TEST_BASE_URL,
    rate_limit_enabled: bool = True,
) -> tuple[
    MemoryTenantRepository,
    MemoryEmailSender,
    Settings,
    FastAPI,
    TestClient,
]:
    """Construct an isolated app stack with a primary TestClient."""
    tenant_repo = MemoryTenantRepository()
    email_sender = MemoryEmailSender()
    settings = _make_settings(
        founder_admin_emails=founder_admin_emails,
        dev_insecure_cookie=dev_insecure_cookie,
        app_base_url=app_base_url,
        rate_limit_enabled=rate_limit_enabled,
    )
    limiter = SlidingWindowRateLimiter(enabled=rate_limit_enabled)
    app = create_app(
        settings,
        tenant_repo=tenant_repo,
        catalog_repo=catalog_repo,
        email_sender=email_sender,
        rate_limiter=limiter,
    )
    client = TestClient(app, base_url=app_base_url)
    return tenant_repo, email_sender, settings, app, client


# ---------------------------------------------------------------------------
# 1. App Health, Autoescape, Security Headers, Allowed Methods & Cookie Flags
# ---------------------------------------------------------------------------


def test_healthz_autoescape_headers_and_allowed_methods(
    catalog_repo: SqliteCatalogRepository,
) -> None:
    """Verify /healthz 200/503, Jinja2 autoescape=True, strict CSP, and method allowlist."""
    _, _, _, app, client = _make_stack(catalog_repo)
    assert app.state.services.templates.env.autoescape is True

    health_ok = client.get("/healthz")
    assert health_ok.status_code == 200
    assert health_ok.json() == {"status": "ok", "catalog_ready": True}
    assert health_ok.headers["content-security-policy"] == STRICT_CSP
    assert health_ok.headers["x-content-type-options"] == "nosniff"
    assert health_ok.headers["x-frame-options"] == "DENY"
    assert health_ok.headers["cache-control"] == "no-store"

    # Disallowed HTTP methods must be rejected with 405.
    for verb in ("PUT", "DELETE", "PATCH", "TRACE"):
        resp = client.request(verb, "/api/catalog/search")
        assert resp.status_code == 405
        assert "GET" in resp.headers.get("allow", "")

    # Degraded health when no catalog is loaded (missing non-existent sqlite path).
    missing_settings = Settings(
        env="test",
        app_base_url=DEFAULT_TEST_BASE_URL,
        catalog_sqlite_path="/nonexistent/vigilsite-missing.sqlite",
        dev_insecure_cookie=True,
    )
    app_no_catalog = create_app(
        missing_settings,
        tenant_repo=MemoryTenantRepository(),
        catalog_repo=None,
        email_sender=MemoryEmailSender(),
    )
    no_cat_client = TestClient(app_no_catalog, base_url=DEFAULT_TEST_BASE_URL)
    health_bad = no_cat_client.get("/healthz")
    assert health_bad.status_code == 503
    assert health_bad.json()["catalog_ready"] is False


def test_prod_style_host_session_cookie_flags(catalog_repo: SqliteCatalogRepository) -> None:
    """Verify ``__Host-session`` cookie sets Secure, HttpOnly, SameSite=Lax, Path=/, no Domain."""
    _, email_sender, _, _, client = _make_stack(
        catalog_repo,
        dev_insecure_cookie=False,
        app_base_url="https://app.vigilsite.com",
    )
    get_resp = client.get("/connexion")
    assert get_resp.status_code == 200
    csrf_cookie_header = get_resp.headers.get("set-cookie", "")
    assert "__Host-csrf=" in csrf_cookie_header
    assert "Secure" in csrf_cookie_header
    assert "HttpOnly" in csrf_cookie_header
    assert "Domain=" not in csrf_cookie_header

    anon_csrf = _extract_input_csrf(get_resp.text)
    post_resp = client.post(
        "/connexion",
        data={"csrf_token": anon_csrf, "email": "alice@usine-alpha.fr"},
    )
    assert post_resp.status_code == 200
    token = _extract_magic_token(email_sender, "alice@usine-alpha.fr")

    vget = client.get("/auth/verify", params={"t": token})
    assert vget.status_code == 200
    vpost = client.post(
        "/auth/verify",
        data={"csrf_token": _extract_input_csrf(vget.text), "token": token},
        follow_redirects=False,
    )
    assert vpost.status_code == 303
    sess_header = vpost.headers.get("set-cookie", "")
    assert "__Host-session=" in sess_header
    assert "HttpOnly" in sess_header
    assert "Secure" in sess_header
    assert "SameSite=lax" in sess_header or "samesite=lax" in sess_header.lower()
    assert "Path=/" in sess_header
    assert "Domain=" not in sess_header


# ---------------------------------------------------------------------------
# 2. Magic Link Anti-Safe-Links, Single-Use Replay, Corporate Policy & Logout
# ---------------------------------------------------------------------------


def test_safe_links_get_never_consumes_and_post_single_use_replay(
    catalog_repo: SqliteCatalogRepository,
) -> None:
    """Multiple GET /auth/verify prefetches do not consume token; 2nd POST fails."""
    _, email_sender, _, app, client = _make_stack(catalog_repo)
    conn_resp = client.get("/connexion")
    anon_csrf = _extract_input_csrf(conn_resp.text)

    req_resp = client.post(
        "/connexion",
        data={"csrf_token": anon_csrf, "email": "qse@industrie-nord.fr"},
    )
    assert req_resp.status_code == 200
    token = _extract_magic_token(email_sender, "qse@industrie-nord.fr")

    # Simulate Microsoft Safe Links / Mimecast issuing repeated GET requests.
    for _ in range(3):
        prefetch = client.get("/auth/verify", params={"t": token})
        assert prefetch.status_code == 200
        assert "q***@industrie-nord.fr" in prefetch.text

    verify_csrf = _extract_input_csrf(prefetch.text)
    first_post = client.post(
        "/auth/verify",
        data={"csrf_token": verify_csrf, "token": token},
        follow_redirects=False,
    )
    assert first_post.status_code == 303
    assert first_post.headers["location"] == "/"

    # Replaying the exact same Magic Link token from a second client must fail 400.
    replay_client = TestClient(app, base_url=DEFAULT_TEST_BASE_URL)
    replay_get = replay_client.get("/auth/verify", params={"t": token})
    assert replay_get.status_code == 400
    replay_csrf = _extract_input_csrf(replay_client.get("/connexion").text)
    replay_post = replay_client.post(
        "/auth/verify",
        data={"csrf_token": replay_csrf, "token": token},
        follow_redirects=False,
    )
    assert replay_post.status_code == 400
    assert "vigilsite_session" not in replay_post.headers.get("set-cookie", "")


def test_freemail_disposable_refusal_and_domain_free_cap(
    catalog_repo: SqliteCatalogRepository,
) -> None:
    """Block consumer freemails, disposable domains, and 3rd free workspace on one domain."""
    _, email_sender, _, app, client = _make_stack(catalog_repo, rate_limit_enabled=False)
    conn = client.get("/connexion")
    anon_csrf = _extract_input_csrf(conn.text)

    for blocked_email in ("alice@gmail.com", "BOB@ORANGE.FR", "tmp@yopmail.com"):
        resp = client.post(
            "/connexion",
            data={"csrf_token": anon_csrf, "email": blocked_email},
        )
        assert resp.status_code == 400
        assert "Indépendant sans domaine dédié" in resp.text

    assert len(email_sender.messages) == 0

    # Provision 2 separate free workspaces under the same corporate domain.
    c1 = TestClient(app, base_url=DEFAULT_TEST_BASE_URL)
    _login_client(c1, email_sender, "user1@capdomain.fr")
    c2 = TestClient(app, base_url=DEFAULT_TEST_BASE_URL)
    _login_client(c2, email_sender, "user2@capdomain.fr")

    # 3rd free user on the same domain must be blocked with 403 domain_cap.
    c3 = TestClient(app, base_url=DEFAULT_TEST_BASE_URL)
    c3_csrf = _extract_input_csrf(c3.get("/connexion").text)
    cap_resp = c3.post(
        "/connexion",
        data={"csrf_token": c3_csrf, "email": "user3@capdomain.fr"},
    )
    assert cap_resp.status_code == 403
    assert "capdomain.fr" in cap_resp.text


def test_logout_revokes_session_and_clears_cookie(
    catalog_repo: SqliteCatalogRepository,
) -> None:
    """POST /auth/logout revokes server session so replaying old cookie fails."""
    _, email_sender, _, app, client = _make_stack(catalog_repo)
    csrf = _login_client(client, email_sender, "logout@corp-a.fr")
    old_cookie = client.cookies.get("vigilsite_session")
    assert old_cookie is not None

    logout_resp = client.post(
        "/auth/logout",
        data={"csrf_token": csrf},
        follow_redirects=False,
    )
    assert logout_resp.status_code == 303
    assert logout_resp.headers["location"] == "/connexion?notice=logged_out"

    # Replaying the revoked session cookie on a new client must be rejected.
    replay = TestClient(app, base_url=DEFAULT_TEST_BASE_URL)
    replay.cookies.set("vigilsite_session", old_cookie)
    home = replay.get("/", follow_redirects=False)
    assert home.status_code == 303
    assert home.headers["location"] == "/connexion?notice=session_expired"
    api = replay.get("/api/catalog/search")
    assert api.status_code == 401


# ---------------------------------------------------------------------------
# 3. Cross-Tenant Isolation (IDOR) — Workspace A vs Workspace B
# ---------------------------------------------------------------------------


def test_cross_tenant_idor_isolation_across_all_portal_routes(
    catalog_repo: SqliteCatalogRepository,
    sample_sites: list[SiteSummary],
) -> None:
    """Workspace A and Workspace B are strictly isolated across every read/write route."""
    tenant_repo, email_sender, _, app, _ = _make_stack(catalog_repo, rate_limit_enabled=False)

    client_a = TestClient(app, base_url=DEFAULT_TEST_BASE_URL)
    client_b = TestClient(app, base_url=DEFAULT_TEST_BASE_URL)
    csrf_a = _login_client(client_a, email_sender, "alpha@tenant-a.fr")
    csrf_b = _login_client(client_b, email_sender, "beta@tenant-b.fr")

    user_a = tenant_repo.get_user_by_email("alpha@tenant-a.fr")
    user_b = tenant_repo.get_user_by_email("beta@tenant-b.fr")
    assert user_a is not None and user_b is not None
    mem_a = tenant_repo.get_membership_for_user(user_a.user_id)
    mem_b = tenant_repo.get_membership_for_user(user_b.user_id)
    assert mem_a is not None and mem_b is not None
    ws_a_id, ws_b_id = mem_a.workspace_id, mem_b.workspace_id
    assert ws_a_id != ws_b_id

    site_a1, site_a2 = sample_sites[0], sample_sites[1]
    site_b1, site_b2 = sample_sites[2], sample_sites[3]
    assert site_a1.siret and site_b1.siret and site_a1.site_id != site_b1.site_id

    # Each tenant adds its own disjoint sites.
    for s in (site_a1, site_a2):
        r = client_a.post(
            "/watchlist/add",
            data={"csrf_token": csrf_a, "site_id": s.site_id},
            follow_redirects=False,
        )
        assert r.status_code == 303
    for s in (site_b1, site_b2):
        r = client_b.post(
            "/watchlist/add",
            data={"csrf_token": csrf_b, "site_id": s.site_id},
            follow_redirects=False,
        )
        assert r.status_code == 303

    # 1. Portfolio `/` + forged workspace_id query parameter ignored.
    home_a = client_a.get("/", params={"workspace_id": ws_b_id})
    assert home_a.status_code == 200
    assert site_a1.siret in home_a.text
    assert site_b1.siret not in home_a.text

    home_b = client_b.get("/", params={"workspace_id": ws_a_id})
    assert home_b.status_code == 200
    assert site_b1.siret in home_b.text
    assert site_a1.siret not in home_b.text

    # 2. Dossier `/dossier/{site_id}`: A cannot view B's unwatched site (P0-7 303 redirect)
    # and cannot remove it from B's watchlist.
    dossier_b_as_a = client_a.get(f"/dossier/{site_b1.site_id}", follow_redirects=False)
    assert dossier_b_as_a.status_code == 303
    assert dossier_b_as_a.headers["location"] == "/?flash=dossier_watch_required"
    assert site_b1.siret not in dossier_b_as_a.text

    rm_idor = client_a.post(
        "/watchlist/remove",
        data={
            "csrf_token": csrf_a,
            "site_id": site_b1.site_id,
            "workspace_id": ws_b_id,
        },
        follow_redirects=False,
    )
    assert rm_idor.status_code == 404
    assert tenant_repo.get_watchlist_entry(ws_b_id, site_b1.site_id) is not None

    # 3. Forged workspace_id on POST /watchlist/add adds strictly to A, never to B.
    extra_site = sample_sites[4]
    add_forged = client_a.post(
        "/watchlist/add",
        data={
            "csrf_token": csrf_a,
            "site_id": extra_site.site_id,
            "workspace_id": ws_b_id,
        },
        follow_redirects=False,
    )
    assert add_forged.status_code == 303
    assert tenant_repo.get_watchlist_entry(ws_a_id, extra_site.site_id) is not None
    assert tenant_repo.get_watchlist_entry(ws_b_id, extra_site.site_id) is None

    # 4. CSV exports `/exports/sites.csv` & `/exports/echeances.csv` strictly scoped.
    sites_csv_a = client_a.get("/exports/sites.csv", params={"workspace_id": ws_b_id})
    assert sites_csv_a.status_code == 200
    assert sites_csv_a.headers["content-disposition"].startswith("attachment;")
    assert sites_csv_a.headers["x-content-type-options"] == "nosniff"
    assert site_a1.siret in sites_csv_a.text
    assert site_b1.siret not in sites_csv_a.text

    deadlines_csv_a = client_a.get("/exports/echeances.csv", params={"workspace_id": ws_b_id})
    assert deadlines_csv_a.status_code == 200
    assert site_b1.siret not in deadlines_csv_a.text

    # 5. `/alertes` isolation (pausing A does not affect B; preview isolates recipients/sites).
    pause_a = client_a.post(
        "/alertes",
        data={
            "csrf_token": csrf_a,
            "digest_enabled": "false",
            "digest_freq": "weekly",
            "workspace_id": ws_b_id,
        },
        follow_redirects=False,
    )
    assert pause_a.status_code == 303
    ws_a_after = tenant_repo.get_workspace(ws_a_id)
    ws_b_after = tenant_repo.get_workspace(ws_b_id)
    assert ws_a_after is not None and ws_a_after.digest_enabled is False
    assert ws_b_after is not None and ws_b_after.digest_enabled is True

    alerts_a = client_a.get("/alertes")
    assert alerts_a.status_code == 200
    assert "a***@tenant-a.fr" in alerts_a.text
    assert "b***@tenant-b.fr" not in alerts_a.text

    # 6. `/membres` isolation.
    members_a = client_a.get("/membres", params={"workspace_id": ws_b_id})
    assert members_a.status_code == 200
    assert "a***@tenant-a.fr" in members_a.text
    assert "b***@tenant-b.fr" not in members_a.text

    # 7. Free tier blocked 403 on `/api/csv/preview` and `/api/csv/confirm`.
    free_prev = client_a.post(
        "/api/csv/preview",
        headers={"X-CSRF-Token": csrf_a},
        data={"raw_text": f"{site_b1.siret}\n", "filename": "list.csv"},
    )
    assert free_prev.status_code == 403
    free_conf = client_a.post(
        "/api/csv/confirm",
        headers={"X-CSRF-Token": csrf_a},
        json={"site_ids": [site_b1.site_id]},
    )
    assert free_conf.status_code == 403

    # Upgrade both A and B to paid and verify CSV preview/confirm isolation + 413 guard.
    now = datetime.now(UTC)
    for ws_id in (ws_a_id, ws_b_id):
        tenant_repo.admin_update_workspace(
            ws_id,
            tier="portfolio",
            siret_limit=100,
            member_limit=5,
            status="active",
            gate_j90_qualified=True,
            internal_note="",
            members=None,
            now=now,
        )

    # Oversized upload (> 512 KiB) must be rejected 413 before parsing full payload.
    oversized_resp = client_a.post(
        "/api/csv/preview",
        headers={"X-CSRF-Token": csrf_a},
        files={"file": ("huge.csv", b"1" * (MAX_CSV_BYTES + 40_000), "text/csv")},
    )
    assert oversized_resp.status_code == 413

    # Exact-edge upload (512 KiB + 1 byte) also rejected 413 by bounded chunk reader.
    edge_resp = client_a.post(
        "/api/csv/preview",
        headers={"X-CSRF-Token": csrf_a},
        files={"file": ("edge.csv", b"1" * (MAX_CSV_BYTES + 1), "text/csv")},
    )
    assert edge_resp.status_code == 413

    # A previews A's watched site (DUPLICATE) and B's watched site (READY -> zero leak!).
    prev_a = client_a.post(
        "/api/csv/preview",
        headers={"X-CSRF-Token": csrf_a},
        data={"raw_text": f"{site_a1.siret}\n{site_b1.siret}\n", "filename": "batch.csv"},
    )
    assert prev_a.status_code == 200
    report = prev_a.json()
    by_siret = {row["normalized_siret"]: row["status"] for row in report["rows"]}
    assert by_siret[site_a1.siret] == "DUPLICATE"
    assert by_siret[site_b1.siret] == "READY"

    # Extra forged workspace_id in JSON confirm payload is rejected by extra="forbid".
    forged_conf = client_a.post(
        "/api/csv/confirm",
        headers={"X-CSRF-Token": csrf_a},
        json={"site_ids": [sample_sites[5].site_id], "workspace_id": ws_b_id},
    )
    assert forged_conf.status_code == 400

    # Legitimate CSV confirm adds strictly to Workspace A, not Workspace B.
    conf_a = client_a.post(
        "/api/csv/confirm",
        headers={"X-CSRF-Token": csrf_a},
        json={"site_ids": [sample_sites[5].site_id]},
    )
    assert conf_a.status_code == 200
    assert conf_a.json()["added_count"] == 1
    assert tenant_repo.get_watchlist_entry(ws_a_id, sample_sites[5].site_id) is not None
    assert tenant_repo.get_watchlist_entry(ws_b_id, sample_sites[5].site_id) is None


# ---------------------------------------------------------------------------
# 4. Immediate Session Revocation (Member Removed & Workspace Suspended)
# ---------------------------------------------------------------------------


def test_removed_member_and_suspended_workspace_immediately_revoked(
    catalog_repo: SqliteCatalogRepository,
) -> None:
    """Admin removing a member or suspending a workspace revokes active sessions instantly."""
    tenant_repo, email_sender, _, app, _ = _make_stack(
        catalog_repo,
        founder_admin_emails="founder@vigilsite.com",
        rate_limit_enabled=False,
    )

    founder_client = TestClient(app, base_url=DEFAULT_TEST_BASE_URL)
    founder_csrf = _login_client(founder_client, email_sender, "founder@vigilsite.com")

    member1_client = TestClient(app, base_url=DEFAULT_TEST_BASE_URL)
    _login_client(member1_client, email_sender, "lead@teamcorp.fr")
    lead_user = tenant_repo.get_user_by_email("lead@teamcorp.fr")
    assert lead_user is not None
    lead_mem = tenant_repo.get_membership_for_user(lead_user.user_id)
    assert lead_mem is not None
    ws_id = lead_mem.workspace_id

    # Admin upgrades workspace to Portefeuille and authorizes a second member.
    upgrade = founder_client.post(
        f"/admin/espaces/{ws_id}",
        data={
            "csrf_token": founder_csrf,
            "tier": "portfolio",
            "siret_limit": "100",
            "member_limit": "5",
            "status": "active",
            "gate_j90_qualified": "true",
            "internal_note": "Pilote signe",
            "member_emails": "lead@teamcorp.fr\ncolleague@teamcorp.fr",
        },
        follow_redirects=False,
    )
    assert upgrade.status_code == 303

    member2_client = TestClient(app, base_url=DEFAULT_TEST_BASE_URL)
    _login_client(member2_client, email_sender, "colleague@teamcorp.fr")
    assert member2_client.get("/").status_code == 200

    # Admin removes colleague@teamcorp.fr -> colleague's active session is instantly revoked.
    remove_m2 = founder_client.post(
        f"/admin/espaces/{ws_id}",
        data={
            "csrf_token": founder_csrf,
            "tier": "portfolio",
            "siret_limit": "100",
            "member_limit": "5",
            "status": "active",
            "gate_j90_qualified": "true",
            "internal_note": "Retrait membre",
            "member_emails": "lead@teamcorp.fr",
        },
        follow_redirects=False,
    )
    assert remove_m2.status_code == 303

    m2_home = member2_client.get("/", follow_redirects=False)
    assert m2_home.status_code == 303
    assert m2_home.headers["location"] == "/connexion?notice=session_expired"
    assert member2_client.get("/api/catalog/search").status_code == 401

    # Remaining member still has access.
    assert member1_client.get("/").status_code == 200

    # Admin suspends the entire workspace -> member1 is immediately locked out.
    suspend = founder_client.post(
        f"/admin/espaces/{ws_id}",
        data={
            "csrf_token": founder_csrf,
            "tier": "portfolio",
            "siret_limit": "100",
            "member_limit": "5",
            "status": "suspended",
            "gate_j90_qualified": "false",
            "internal_note": "Suspension abusive",
            "member_emails": "lead@teamcorp.fr",
        },
        follow_redirects=False,
    )
    assert suspend.status_code == 303

    m1_home = member1_client.get("/", follow_redirects=False)
    assert m1_home.status_code == 303
    assert m1_home.headers["location"] == "/connexion?notice=session_expired"
    assert member1_client.get("/api/catalog/search").status_code == 401

    # Suspended user cannot request a new Magic Link either (403 suspended).
    fresh_client = TestClient(app, base_url=DEFAULT_TEST_BASE_URL)
    anon_csrf = _extract_input_csrf(fresh_client.get("/connexion").text)
    relogin = fresh_client.post(
        "/connexion",
        data={"csrf_token": anon_csrf, "email": "lead@teamcorp.fr"},
    )
    assert relogin.status_code == 403


# ---------------------------------------------------------------------------
# 5. Founder Admin Fail-Closed Guards & Zero-SIRET Confidentiality
# ---------------------------------------------------------------------------


def test_admin_routes_require_founder_and_never_expose_customer_sirets(
    catalog_repo: SqliteCatalogRepository,
    sample_sites: list[SiteSummary],
) -> None:
    """Non-founders and empty allowlists get 403; /admin never exposes tenant SIRETs."""
    tenant_repo, email_sender, _, app, _ = _make_stack(
        catalog_repo,
        founder_admin_emails="founder@vigilsite.com",
        rate_limit_enabled=False,
    )

    # Regular customer adds a confidential SIRET.
    cust_client = TestClient(app, base_url=DEFAULT_TEST_BASE_URL)
    cust_csrf = _login_client(cust_client, email_sender, "client@secret-ma.fr")
    watched_site = sample_sites[0]
    assert watched_site.siret is not None
    add_resp = cust_client.post(
        "/watchlist/add",
        data={"csrf_token": cust_csrf, "site_id": watched_site.site_id},
        follow_redirects=False,
    )
    assert add_resp.status_code == 303

    cust_user = tenant_repo.get_user_by_email("client@secret-ma.fr")
    assert cust_user is not None
    cust_mem = tenant_repo.get_membership_for_user(cust_user.user_id)
    assert cust_mem is not None
    cust_ws_id = cust_mem.workspace_id
    reqs = tenant_repo.list_canary_requests(workspace_id=cust_ws_id)
    assert len(reqs) >= 1
    req_id = reqs[0].request_id

    # Non-founder must get 403 on EVERY GET and POST /admin* route.
    for path in ("/admin", "/admin/demandes", "/admin/espaces"):
        assert cust_client.get(path).status_code == 403

    assert (
        cust_client.post(
            f"/admin/demandes/{req_id}/statut",
            data={"csrf_token": cust_csrf, "status": "done"},
        ).status_code
        == 403
    )
    assert (
        cust_client.post(
            f"/admin/espaces/{cust_ws_id}",
            data={
                "csrf_token": cust_csrf,
                "tier": "enterprise",
                "siret_limit": "500",
                "member_limit": "15",
                "status": "active",
            },
        ).status_code
        == 403
    )

    # Authorized founder can inspect all 3 admin views, see clear emails, and ZERO SIRETs leak.
    founder_client = TestClient(app, base_url=DEFAULT_TEST_BASE_URL)
    founder_csrf = _login_client(founder_client, email_sender, "founder@vigilsite.com")

    # Authenticated user sees their own clear email in the bottom-left portal sidebar.
    assert "client@secret-ma.fr" in cust_client.get("/").text
    assert "founder@vigilsite.com" in founder_client.get("/").text

    for admin_path in ("/admin", "/admin/demandes", "/admin/espaces"):
        resp = founder_client.get(admin_path)
        assert resp.status_code == 200
        assert watched_site.siret not in resp.text
        assert watched_site.site_id not in resp.text
        assert "founder@vigilsite.com" in resp.text
        assert "client@secret-ma.fr" in resp.text

    mark_done = founder_client.post(
        f"/admin/demandes/{req_id}/statut",
        data={"csrf_token": founder_csrf, "status": "done"},
        follow_redirects=False,
    )
    assert mark_done.status_code == 303
    assert mark_done.headers["location"] == "/admin/demandes?flash=req_updated"


def test_admin_fails_closed_when_founder_allowlist_empty(
    catalog_repo: SqliteCatalogRepository,
) -> None:
    """Empty founder_admin_emails must deny /admin to everyone with 403."""
    _, email_sender, _, _, client = _make_stack(
        catalog_repo,
        founder_admin_emails="",
        rate_limit_enabled=False,
    )
    _login_client(client, email_sender, "founder@vigilsite.com")
    assert client.get("/admin").status_code == 403
    assert client.get("/admin/demandes").status_code == 403
    assert client.get("/admin/espaces").status_code == 403


# ---------------------------------------------------------------------------
# 6. CSRF Enforcement & Open-Redirect Prevention
# ---------------------------------------------------------------------------


def test_csrf_missing_invalid_cross_session_and_cross_origin_rejected(
    catalog_repo: SqliteCatalogRepository,
    sample_sites: list[SiteSummary],
) -> None:
    """Every POST rejects missing, invalid, cross-session, or cross-origin CSRF."""
    _, email_sender, _, app, _ = _make_stack(catalog_repo, rate_limit_enabled=False)

    client_a = TestClient(app, base_url=DEFAULT_TEST_BASE_URL)
    client_b = TestClient(app, base_url=DEFAULT_TEST_BASE_URL)
    csrf_a = _login_client(client_a, email_sender, "a@csrf-corp.fr")
    csrf_b = _login_client(client_b, email_sender, "b@csrf-corp.fr")
    site_id = sample_sites[0].site_id

    # Missing CSRF token.
    assert client_a.post("/watchlist/add", data={"site_id": site_id}).status_code == 403
    # Forged CSRF token.
    assert (
        client_a.post(
            "/watchlist/add",
            data={"csrf_token": "0" * 64, "site_id": site_id},
        ).status_code
        == 403
    )
    # Cross-session CSRF token (B's valid token replayed on A's session).
    assert (
        client_a.post(
            "/watchlist/add",
            data={"csrf_token": csrf_b, "site_id": site_id},
        ).status_code
        == 403
    )
    # Cross-origin Origin header even WITH A's own valid CSRF token.
    assert (
        client_a.post(
            "/watchlist/add",
            headers={"Origin": "https://evil.example"},
            data={"csrf_token": csrf_a, "site_id": site_id},
        ).status_code
        == 403
    )
    # Pre-auth login CSRF missing/mismatched.
    anon_client = TestClient(app, base_url=DEFAULT_TEST_BASE_URL)
    assert (
        anon_client.post(
            "/connexion",
            data={"email": "x@corp.fr"},
        ).status_code
        == 403
    )


def test_open_redirect_attempts_on_next_url_rejected(
    catalog_repo: SqliteCatalogRepository,
    sample_sites: list[SiteSummary],
) -> None:
    """Malicious next_url payloads on /watchlist/add always fall back to safe relative /."""
    _, email_sender, _, _, client = _make_stack(catalog_repo, rate_limit_enabled=False)
    csrf = _login_client(client, email_sender, "redir@corp-sec.fr")

    malicious_targets = (
        "https://evil.com",
        "http://evil.com/phish",
        "//evil.com",
        "/\\evil.com",
        "/../etc/passwd",
        "/auth/logout",
    )
    for idx, bad_next in enumerate(malicious_targets):
        site_id = sample_sites[idx % 4].site_id
        resp = client.post(
            "/watchlist/add",
            data={
                "csrf_token": csrf,
                "site_id": site_id,
                "next_url": bad_next,
            },
            follow_redirects=False,
        )
        assert resp.status_code == 303
        loc = resp.headers["location"]
        parsed = urlsplit(loc)
        assert parsed.scheme == ""
        assert parsed.netloc == ""
        assert parsed.path == "/"

    # Safe relative internal path is honored.
    safe_target = f"/dossier/{sample_sites[0].site_id}"
    ok_resp = client.post(
        "/watchlist/add",
        data={
            "csrf_token": csrf,
            "site_id": sample_sites[0].site_id,
            "next_url": safe_target,
        },
        follow_redirects=False,
    )
    assert ok_resp.status_code == 303
    assert urlsplit(ok_resp.headers["location"]).path == safe_target


# ---------------------------------------------------------------------------
# 7. Free 5-SIRET Cap, 2-Swap Cap, & RGPD Self-Serve Deletion
# ---------------------------------------------------------------------------


def test_free_5_siret_cap_and_2_swap_cap_via_http(
    catalog_repo: SqliteCatalogRepository,
    sample_sites: list[SiteSummary],
) -> None:
    """Free workspace enforces 5-SIRET cap and 2-swap/30d cap with /offres redirects."""
    tenant_repo, email_sender, _, _, client = _make_stack(catalog_repo, rate_limit_enabled=False)
    csrf = _login_client(client, email_sender, "quota@free-corp.fr")

    user = tenant_repo.get_user_by_email("quota@free-corp.fr")
    assert user is not None
    mem = tenant_repo.get_membership_for_user(user.user_id)
    assert mem is not None
    ws_id = mem.workspace_id

    # Add 5 sites -> all succeed.
    for site in sample_sites[:5]:
        r = client.post(
            "/watchlist/add",
            data={"csrf_token": csrf, "site_id": site.site_id},
            follow_redirects=False,
        )
        assert r.status_code == 303
        assert urlsplit(r.headers["location"]).path == "/"
    assert tenant_repo.count_watchlist(ws_id) == 5

    # 6th site -> redirected 303 to /offres?reason=quota, count stays 5.
    r6 = client.post(
        "/watchlist/add",
        data={"csrf_token": csrf, "site_id": sample_sites[5].site_id},
        follow_redirects=False,
    )
    assert r6.status_code == 303
    assert r6.headers["location"] == "/offres?reason=quota"
    assert tenant_repo.count_watchlist(ws_id) == 5

    # Backdate watchlist entries past 120s typo-grace so removals count as real swaps.
    old_ts = datetime.now(UTC) - timedelta(minutes=10)
    with tenant_repo._lock:
        for key, entry in list(tenant_repo._watchlists.items()):
            if key[0] == ws_id:
                tenant_repo._watchlists[key] = entry.model_copy(update={"added_at": old_ts})

    # 1st & 2nd removals succeed.
    for idx in (0, 1):
        rm = client.post(
            "/watchlist/remove",
            data={"csrf_token": csrf, "site_id": sample_sites[idx].site_id},
            follow_redirects=False,
        )
        assert rm.status_code == 303
        assert rm.headers["location"] == "/?flash=site_removed"

    # 3rd removal exceeds 2 swaps/30d -> redirected 303 to /offres?reason=swap_cap.
    rm3 = client.post(
        "/watchlist/remove",
        data={"csrf_token": csrf, "site_id": sample_sites[2].site_id},
        follow_redirects=False,
    )
    assert rm3.status_code == 303
    assert rm3.headers["location"] == "/offres?reason=swap_cap"
    assert tenant_repo.get_watchlist_entry(ws_id, sample_sites[2].site_id) is not None


def test_rgpd_delete_free_workspace_vs_paid_forbidden(
    catalog_repo: SqliteCatalogRepository,
    sample_sites: list[SiteSummary],
) -> None:
    """Free RGPD delete requires SUPPRIMER & revokes session; Paid workspace returns 403."""
    tenant_repo, email_sender, _, app, _ = _make_stack(catalog_repo, rate_limit_enabled=False)

    # --- Free workspace flow ---
    free_client = TestClient(app, base_url=DEFAULT_TEST_BASE_URL)
    free_csrf = _login_client(free_client, email_sender, "rgpd@free-only.fr")
    free_user = tenant_repo.get_user_by_email("rgpd@free-only.fr")
    assert free_user is not None
    free_mem = tenant_repo.get_membership_for_user(free_user.user_id)
    assert free_mem is not None
    free_ws_id = free_mem.workspace_id
    saved_cookie = free_client.cookies.get("vigilsite_session")
    assert saved_cookie is not None

    # Wrong confirmation text returns 400 and preserves workspace.
    bad_del = free_client.post(
        "/membres/supprimer-espace",
        data={"csrf_token": free_csrf, "confirm_text": "supprimer"},
        follow_redirects=False,
    )
    assert bad_del.status_code == 400
    assert tenant_repo.get_workspace(free_ws_id) is not None

    # Exact SUPPRIMER deletes workspace, clears cookie, and invalidates old session.
    ok_del = free_client.post(
        "/membres/supprimer-espace",
        data={"csrf_token": free_csrf, "confirm_text": "SUPPRIMER"},
        follow_redirects=False,
    )
    assert ok_del.status_code == 303
    assert ok_del.headers["location"] == "/connexion?notice=deleted_rgpd"
    assert tenant_repo.get_workspace(free_ws_id) is None

    replay_free = TestClient(app, base_url=DEFAULT_TEST_BASE_URL)
    replay_free.cookies.set("vigilsite_session", saved_cookie)
    assert replay_free.get("/", follow_redirects=False).status_code == 303

    # --- Paid workspace flow ---
    paid_client = TestClient(app, base_url=DEFAULT_TEST_BASE_URL)
    paid_csrf = _login_client(paid_client, email_sender, "owner@paid-corp.fr")
    paid_user = tenant_repo.get_user_by_email("owner@paid-corp.fr")
    assert paid_user is not None
    paid_mem = tenant_repo.get_membership_for_user(paid_user.user_id)
    assert paid_mem is not None
    paid_ws_id = paid_mem.workspace_id

    tenant_repo.admin_update_workspace(
        paid_ws_id,
        tier="essentiel",
        siret_limit=25,
        member_limit=3,
        status="active",
        gate_j90_qualified=False,
        internal_note="Paid account",
        members=[
            MemberSpec(
                email_canonical="owner@paid-corp.fr",
                email_masked="o***@paid-corp.fr",
                domain="paid-corp.fr",
            )
        ],
        now=datetime.now(UTC),
    )

    paid_del = paid_client.post(
        "/membres/supprimer-espace",
        data={"csrf_token": paid_csrf, "confirm_text": "SUPPRIMER"},
        follow_redirects=False,
    )
    assert paid_del.status_code == 403
    assert tenant_repo.get_workspace(paid_ws_id) is not None


# ---------------------------------------------------------------------------
# 8. Unhandled 500 Error Handler Never Leaks Internals
# ---------------------------------------------------------------------------


def test_unhandled_500_never_leaks_tracebacks_or_db_details(
    catalog_repo: SqliteCatalogRepository,
) -> None:
    """Unhandled exceptions render generic 500 JSON/HTML with zero secret/SQL leaks."""
    _, _, _, app, _ = _make_stack(catalog_repo)
    boom_router = APIRouter()

    @boom_router.get("/_test_boom_html")
    async def _boom_html() -> None:
        raise RuntimeError("SENSITIVE_SQL_TABLE_SECRET_12345")

    @boom_router.get("/api/_test_boom_api")
    async def _boom_api() -> None:
        raise RuntimeError("SENSITIVE_FIRESTORE_KEY_98765")

    app.include_router(boom_router)
    safe_client = TestClient(app, base_url=DEFAULT_TEST_BASE_URL, raise_server_exceptions=False)

    html_500 = safe_client.get("/_test_boom_html")
    assert html_500.status_code == 500
    assert "SENSITIVE_SQL_TABLE_SECRET_12345" not in html_500.text
    assert "Traceback" not in html_500.text

    api_500 = safe_client.get("/api/_test_boom_api")
    assert api_500.status_code == 500
    assert api_500.json() == {"detail": "Une erreur interne est survenue."}
    assert "SENSITIVE_FIRESTORE_KEY_98765" not in api_500.text


# ---------------------------------------------------------------------------
# 9. Full Route Coverage, Daily-Digest Tier Gate & Lifespan Auto-Build
# ---------------------------------------------------------------------------


def test_remaining_portal_routes_and_free_daily_digest_gate(
    catalog_repo: SqliteCatalogRepository,
    sample_sites: list[SiteSummary],
) -> None:
    """Exercise /echeances, /connecteurs, /offres, /membres, /api/catalog/search, and gates."""
    tenant_repo, email_sender, _, _, client = _make_stack(
        catalog_repo,
        founder_admin_emails="founder@vigilsite.com",
        rate_limit_enabled=False,
    )
    csrf = _login_client(client, email_sender, "ops@full-flow.fr")

    # Onboarding team request (0-SIRET flow).
    team_req = client.post(
        "/onboarding/team-request",
        data={"csrf_token": csrf, "emails": "colleague@full-flow.fr"},
        follow_redirects=False,
    )
    assert team_req.status_code == 303
    assert team_req.headers["location"] == "/?flash=team_req_ok"

    # Catalog search API returns JSON annotated with watched status & P0-7 masking.
    target = sample_sites[0]
    assert target.siret is not None
    search_resp = client.get("/api/catalog/search", params={"q": target.siret, "limit": 5})
    assert search_resp.status_code == 200
    payload = search_resp.json()
    assert len(payload["results"]) >= 1
    assert payload["results"][0]["is_watched"] is False
    assert payload["results"][0]["status_masked"] is True
    assert payload["results"][0]["site"]["status_code"] == "NONE"

    # Add site, inspect /echeances, /connecteurs, /offres, /membres.
    assert (
        client.post(
            "/watchlist/add",
            data={"csrf_token": csrf, "site_id": target.site_id},
            follow_redirects=False,
        ).status_code
        == 303
    )
    assert client.get("/echeances").status_code == 200
    assert client.get("/connecteurs").status_code == 200
    assert client.get("/offres", params={"reason": "quota"}).status_code == 200
    assert client.get("/membres").status_code == 200

    # Static assets receive cacheable header while private pages stay no-store.
    css_resp = client.get("/static/portal.css")
    assert css_resp.status_code == 200
    assert "max-age=3600" in css_resp.headers["cache-control"]

    # Free workspace attempting daily digest must be denied 403.
    daily_free = client.post(
        "/alertes",
        data={"csrf_token": csrf, "digest_enabled": "true", "digest_freq": "daily"},
    )
    assert daily_free.status_code == 403

    # Commercial & operational Canary forms persist cleanly without SIRETs.
    assert (
        client.post(
            "/connecteurs",
            data={
                "csrf_token": csrf,
                "mode": "Teams / Slack",
                "volume": "25-100",
                "tool_note": "Webhook canal EHS",
            },
            follow_redirects=False,
        ).headers["location"]
        == "/connecteurs?flash=connector_req_ok"
    )
    assert (
        client.post(
            "/offres",
            data={
                "csrf_token": csrf,
                "tier": "portfolio",
                "volume": "25-100",
                "need": "Veille multi-sites",
                "billing": "annual",
                "context_note": "Demande pilote 60 jours",
            },
            follow_redirects=False,
        ).headers["location"]
        == "/offres?flash=upgrade_req_ok"
    )
    # Free workspace attempting team member management or shared closure must get 403.
    assert (
        client.post(
            "/membres/demande",
            data={
                "csrf_token": csrf,
                "action_type": "add",
                "emails": "peer@full-flow.fr",
                "note": "Ajout collaborateur",
            },
            follow_redirects=False,
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/membres/cloture",
            data={"csrf_token": csrf},
            follow_redirects=False,
        ).status_code
        == 403
    )

    # Upgrade workspace to paid and verify paid member management + closure requests succeed.
    ops_user = tenant_repo.get_user_by_email("ops@full-flow.fr")
    assert ops_user is not None
    ops_mem = tenant_repo.get_membership_for_user(ops_user.user_id)
    assert ops_mem is not None
    tenant_repo.admin_update_workspace(
        ops_mem.workspace_id,
        tier="portfolio",
        siret_limit=100,
        member_limit=5,
        status="active",
        gate_j90_qualified=True,
        internal_note="Paid test workspace",
        members=None,
        now=datetime.now(UTC),
    )

    assert (
        client.post(
            "/membres/demande",
            data={
                "csrf_token": csrf,
                "action_type": "add",
                "emails": "peer@full-flow.fr",
                "note": "Ajout collaborateur",
            },
            follow_redirects=False,
        ).headers["location"]
        == "/membres?flash=members_req_ok"
    )
    assert (
        client.post(
            "/membres/cloture",
            data={"csrf_token": csrf},
            follow_redirects=False,
        ).headers["location"]
        == "/membres?flash=close_req_ok"
    )

    event_types = {r.event_type for r in tenant_repo.list_canary_requests()}
    assert {
        "SIGNUP_PRO",
        "TEAM_ONBOARDING_REQUEST",
        "API_ACCESS_REQUEST",
        "UPGRADE_REQUEST",
        "TEAM_MEMBERS_REQUEST",
        "WORKSPACE_CLOSE_REQUEST",
    }.issubset(event_types)


def test_lifespan_auto_builds_dev_catalog_and_closes_cleanly(tmp_path: Path) -> None:
    """Lifespan builds catalog.sqlite from sample_250.json in dev/test and closes on exit."""
    target_sqlite = tmp_path / "auto_catalog.sqlite"
    assert not target_sqlite.exists()

    settings = Settings(
        env="dev",
        app_base_url=DEFAULT_TEST_BASE_URL,
        catalog_sqlite_path=str(target_sqlite),
        dev_insecure_cookie=True,
    )
    app = create_app(
        settings,
        tenant_repo=MemoryTenantRepository(),
        catalog_repo=None,
        email_sender=MemoryEmailSender(),
    )

    with TestClient(app, base_url=DEFAULT_TEST_BASE_URL) as client:
        assert target_sqlite.is_file()
        health = client.get("/healthz")
        assert health.status_code == 200
        assert health.json() == {"status": "ok", "catalog_ready": True}

    # Owned catalog repository must be cleanly released after lifespan shutdown.
    assert app.state.services.catalog_repo is None
    assert app.state.services.owns_catalog_repo is False


# ---------------------------------------------------------------------------
# 10. Audit Hardening Regressions (Chunked Body DoS, Rate Limits, CF Secret, Admin Nav)
# ---------------------------------------------------------------------------


def test_streaming_chunked_body_caps_and_no_cookie_anon_csrf(
    catalog_repo: SqliteCatalogRepository,
) -> None:
    """Chunked bodies without Content-Length hit 413 at cap; cookie-less POST gets 403 early."""
    tenant_repo, email_sender, _, app, client = _make_stack(catalog_repo, rate_limit_enabled=False)

    def _chunk_stream(total_bytes: int, chunk_size: int = 8192) -> Iterator[bytes]:
        sent = 0
        while sent < total_bytes:
            size = min(chunk_size, total_bytes - sent)
            yield b"a" * size
            sent += size

    # Unauthenticated chunked POST /connexion > 64 KiB must fail 413 with strict CSP.
    conn_resp = client.get("/connexion")
    assert conn_resp.status_code == 200
    chunked_login = client.post(
        "/connexion",
        content=_chunk_stream(80 * 1024),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert chunked_login.status_code == 413
    assert chunked_login.headers["content-security-policy"] == STRICT_CSP

    # Cookie-less POST /connexion fails 403 immediately before body parsing.
    bare_client = TestClient(app, base_url=DEFAULT_TEST_BASE_URL)
    no_cookie_resp = bare_client.post(
        "/connexion",
        data={"csrf_token": "x" * 43, "email": "alice@corp.fr"},
    )
    assert no_cookie_resp.status_code == 403

    # Paid user sending chunked > 544 KiB to /api/csv/preview without Content-Length hits 413.
    paid_client = TestClient(app, base_url=DEFAULT_TEST_BASE_URL)
    paid_csrf = _login_client(paid_client, email_sender, "csv@chunked-corp.fr")
    user = tenant_repo.get_user_by_email("csv@chunked-corp.fr")
    assert user is not None
    mem = tenant_repo.get_membership_for_user(user.user_id)
    assert mem is not None
    tenant_repo.admin_update_workspace(
        mem.workspace_id,
        tier="portfolio",
        siret_limit=100,
        member_limit=5,
        status="active",
        gate_j90_qualified=True,
        internal_note="",
        members=None,
        now=datetime.now(UTC),
    )

    chunked_csv = paid_client.post(
        "/api/csv/preview",
        content=_chunk_stream(MAX_CSV_BYTES + 48 * 1024),
        headers={
            "X-CSRF-Token": paid_csrf,
            "Content-Type": "multipart/form-data; boundary=----vsbound",
        },
    )
    assert chunked_csv.status_code == 413
    assert chunked_csv.headers["content-security-policy"] == STRICT_CSP

    # Verify streaming ASGI receive() aborts immediately past 64 KiB
    # without draining remaining chunks.
    import asyncio

    from starlette.types import Message, Receive, Scope, Send

    from vigilsite.web.app import MaxRequestBodySizeMiddleware

    chunks_read = 0
    captured_status = 0

    async def _run_streaming_check() -> None:
        nonlocal chunks_read, captured_status

        async def _sink_app(_scope: Scope, receive: Receive, send: Send) -> None:
            while True:
                msg = await receive()
                if not msg.get("more_body", False):
                    break
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

        middleware = MaxRequestBodySizeMiddleware(_sink_app)
        scope: Scope = {
            "type": "http",
            "method": "POST",
            "path": "/connexion",
            "headers": [(b"transfer-encoding", b"chunked")],
        }

        async def _receive() -> Message:
            nonlocal chunks_read
            chunks_read += 1
            return {
                "type": "http.request",
                "body": b"z" * 16_384,
                "more_body": chunks_read < 20,
            }

        async def _send(message: Message) -> None:
            nonlocal captured_status
            if message.get("type") == "http.response.start":
                captured_status = int(message["status"])

        await middleware(scope, _receive, _send)

    asyncio.run(_run_streaming_check())
    assert captured_status == 413
    assert chunks_read == 5  # 5 * 16 KiB = 80 KiB > 64 KiB; remaining 15 chunks never read!


def test_canary_submit_and_auth_verify_rate_limits_enforced(
    catalog_repo: SqliteCatalogRepository,
) -> None:
    """Canary POST endpoints (5/15m) and /auth/verify (30/15m) return 429 on flood."""
    _, email_sender, _, app, client = _make_stack(catalog_repo, rate_limit_enabled=True)
    csrf = _login_client(client, email_sender, "burst@rate-corp.fr")

    # 5 Canary submissions succeed; 6th within window returns 429 with Retry-After.
    for idx in range(5):
        resp = client.post(
            "/offres",
            data={
                "csrf_token": csrf,
                "tier": "portfolio",
                "volume": "25-100",
                "need": f"Demande {idx}",
                "billing": "annual",
            },
            follow_redirects=False,
        )
        assert resp.status_code == 303

    sixth = client.post(
        "/offres",
        data={
            "csrf_token": csrf,
            "tier": "portfolio",
            "volume": "25-100",
            "need": "Overflow",
            "billing": "annual",
        },
        follow_redirects=False,
    )
    assert sixth.status_code == 429
    assert "retry-after" in sixth.headers

    # /auth/verify rate-limits at 30 hits per IP window (2 already used during _login_client).
    anon = TestClient(app, base_url=DEFAULT_TEST_BASE_URL)
    for _ in range(28):
        r = anon.get("/auth/verify", params={"t": "invalid"})
        assert r.status_code == 400
    blocked = anon.get("/auth/verify", params={"t": "invalid"})
    assert blocked.status_code == 429
    assert "retry-after" in blocked.headers


def test_prod_cf_origin_secret_blocks_spoofed_cf_connecting_ip(
    catalog_repo: SqliteCatalogRepository,
) -> None:
    """In prod, spoofed CF-Connecting-IP without X-VigilSite-Origin-Secret cannot bypass IP cap."""
    cf_secret = "S" * 40
    prod_settings = Settings(
        env="prod",
        app_base_url="https://app.vigilsite.com",
        session_hmac_key="K" * 40,
        csrf_secret="C" * 40,
        cf_origin_secret=cf_secret,
        resend_api_key="re_test_key_placeholder",
        founder_admin_emails="founder@vigilsite.com",
        dev_insecure_cookie=False,
        rate_limit_enabled=True,
    )
    app = create_app(
        prod_settings,
        tenant_repo=MemoryTenantRepository(),
        catalog_repo=catalog_repo,
        email_sender=MemoryEmailSender(),
        rate_limiter=SlidingWindowRateLimiter(enabled=True),
    )
    client = TestClient(app, base_url="https://app.vigilsite.com")
    anon_csrf = _extract_input_csrf(client.get("/connexion").text)

    # Attacker rotates spoofed CF-Connecting-IP without the origin secret; GFE rightmost XFF is
    # fixed at 198.51.100.9 so the 11th request hits 429 despite distinct CF-Connecting-IP values.
    for i in range(10):
        resp = client.post(
            "/connexion",
            headers={
                "CF-Connecting-IP": f"203.0.113.{i + 1}",
                "X-Forwarded-For": "10.0.0.1, 198.51.100.9",
            },
            data={"csrf_token": anon_csrf, "email": f"u{i}@corp-{i}.fr"},
        )
        assert resp.status_code == 200

    blocked = client.post(
        "/connexion",
        headers={
            "CF-Connecting-IP": "203.0.113.99",
            "X-Forwarded-For": "10.0.0.1, 198.51.100.9",
        },
        data={"csrf_token": anon_csrf, "email": "u10@corp-10.fr"},
    )
    assert blocked.status_code == 429

    # Legitimate request with verified Cloudflare origin secret uses its distinct CF-Connecting-IP.
    trusted = client.post(
        "/connexion",
        headers={
            "CF-Connecting-IP": "192.0.2.55",
            "X-VigilSite-Origin-Secret": cf_secret,
            "X-Forwarded-For": "10.0.0.1, 198.51.100.9",
        },
        data={"csrf_token": anon_csrf, "email": "legit@trusted-corp.fr"},
    )
    assert trusted.status_code == 200


def test_admin_subpages_keep_sync_timestamp_and_sidebar_badges(
    catalog_repo: SqliteCatalogRepository,
) -> None:
    """/admin/demandes and /admin/espaces render real catalog_meta and overview sidebar badges."""
    _, email_sender, _, _, client = _make_stack(
        catalog_repo,
        founder_admin_emails="founder@vigilsite.com",
        rate_limit_enabled=False,
    )
    _login_client(client, email_sender, "founder@vigilsite.com")

    for path in ("/admin", "/admin/demandes", "/admin/espaces"):
        resp = client.get(path)
        assert resp.status_code == 200
        assert "Base pré-indexée" not in resp.text


def test_prelaunch_allowed_login_domains_blocks_external_and_allows_vigilsite(
    catalog_repo: SqliteCatalogRepository,
) -> None:
    """When ALLOWED_LOGIN_DOMAINS=vigilsite.com, only @vigilsite.com can sign in."""
    settings = Settings(
        env="test",
        app_base_url=DEFAULT_TEST_BASE_URL,
        founder_admin_emails="lucien@vigilsite.com",
        allowed_login_domains="vigilsite.com",
        dev_insecure_cookie=True,
        rate_limit_enabled=False,
    )
    email_sender = MemoryEmailSender()
    app = create_app(
        settings,
        tenant_repo=MemoryTenantRepository(),
        catalog_repo=catalog_repo,
        email_sender=email_sender,
        rate_limiter=SlidingWindowRateLimiter(enabled=False),
    )
    client = TestClient(app, base_url=DEFAULT_TEST_BASE_URL)
    login_page = client.get("/connexion")
    assert login_page.headers["x-robots-tag"] == "noindex, nofollow"
    anon_csrf = _extract_input_csrf(login_page.text)

    # External corporate domain receives 403 without leaking allowed domain name or sending email.
    blocked = client.post(
        "/connexion",
        data={"csrf_token": anon_csrf, "email": "prospect@entreprise.fr"},
    )
    assert blocked.status_code == 403
    assert "pré-lancement" in blocked.text
    assert "@vigilsite.com" not in blocked.text
    assert "Indépendant sans domaine dédié" not in blocked.text
    assert len(email_sender.messages) == 0

    # @vigilsite.com completes sign-in and can reach both / and /admin.
    _login_client(client, email_sender, "lucien@vigilsite.com")
    assert client.get("/").status_code == 200
    assert client.get("/admin").status_code == 200


def test_watchlist_batch_add_api_auth_csrf_quota_and_tenant_isolation(
    catalog_repo: SqliteCatalogRepository,
    sample_sites: list[SiteSummary],
) -> None:
    """POST /api/watchlist/add-batch enforces auth, CSRF, schema, atomic quota, and isolation."""
    tenant_repo, email_sender, _, app, client_a = _make_stack(
        catalog_repo,
        rate_limit_enabled=False,
    )
    site_ids = [s.site_id for s in sample_sites[:6]]

    # 1. Unauthenticated request returns 401 JSON.
    unauth = client_a.post("/api/watchlist/add-batch", json={"site_ids": [site_ids[0]]})
    assert unauth.status_code == 401

    csrf_a = _login_client(client_a, email_sender, "alice@usine-batch-a.fr")

    # 2. Missing or invalid CSRF token fails closed with 403.
    no_csrf = client_a.post(
        "/api/watchlist/add-batch",
        json={"site_ids": [site_ids[0]]},
    )
    assert no_csrf.status_code == 403
    bad_csrf = client_a.post(
        "/api/watchlist/add-batch",
        headers={"X-CSRF-Token": "invalid-csrf-token"},
        json={"site_ids": [site_ids[0]]},
    )
    assert bad_csrf.status_code == 403

    # 3. Extra forbidden payload keys rejected (strict extra="forbid").
    extra_field = client_a.post(
        "/api/watchlist/add-batch",
        headers={"X-CSRF-Token": csrf_a},
        json={"site_ids": [site_ids[0]], "workspace_id": "ws_attacker"},
    )
    assert extra_field.status_code == 400

    # 4. Valid multi-select batch add on Free workspace (3 of 5 SIRET).
    resp_ok = client_a.post(
        "/api/watchlist/add-batch",
        headers={"X-CSRF-Token": csrf_a},
        json={"site_ids": site_ids[:3]},
    )
    assert resp_ok.status_code == 200
    assert resp_ok.json() == {"added_count": 3, "total_watched": 3, "siret_limit": 5}

    home_flash = client_a.get("/?flash=sites_added_batch")
    assert home_flash.status_code == 200
    assert "Établissements ajoutés à votre veille ICPE." in home_flash.text
    for sid in site_ids[:3]:
        assert sid in home_flash.text

    # 5. Re-submitting an existing site + 1 new site adds only the new site and emits QUOTA_80PCT.
    resp_mix = client_a.post(
        "/api/watchlist/add-batch",
        headers={"X-CSRF-Token": csrf_a},
        json={"site_ids": [site_ids[0], site_ids[3]]},
    )
    assert resp_mix.status_code == 200
    assert resp_mix.json() == {"added_count": 1, "total_watched": 4, "siret_limit": 5}
    assert len(tenant_repo.list_canary_requests(event_type="QUOTA_80PCT")) == 1

    # 6. Over-quota batch (2 new sites vs 1 remaining slot) returns 409 JSON with 0 partial writes.
    resp_over = client_a.post(
        "/api/watchlist/add-batch",
        headers={"X-CSRF-Token": csrf_a},
        json={"site_ids": [site_ids[4], site_ids[5]]},
    )
    assert resp_over.status_code == 409
    assert resp_over.json()["code"] == "QUOTA_EXCEEDED"
    assert resp_over.json()["limit"] == 5

    # 7. Unknown pre-indexed site_id returns 404 JSON without modifying watchlist.
    resp_missing = client_a.post(
        "/api/watchlist/add-batch",
        headers={"X-CSRF-Token": csrf_a},
        json={"site_ids": ["9999999999"]},
    )
    assert resp_missing.status_code == 404

    # 8. Cross-tenant isolation: Workspace B sees 0 of Workspace A's sites.
    client_b = TestClient(app, base_url=DEFAULT_TEST_BASE_URL)
    _login_client(client_b, email_sender, "bob@usine-batch-b.fr")
    home_b = client_b.get("/")
    assert home_b.status_code == 200
    assert "portfolio-empty-onboarding" in home_b.text
    assert site_ids[3] not in home_b.text
