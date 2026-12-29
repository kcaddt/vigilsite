"""Integration, security, CSP, XSS, CSRF, and lifecycle tests for ``/admin/outbound``."""

from __future__ import annotations

import re
from collections.abc import Iterator
from datetime import UTC, date, datetime, timedelta
from html.parser import HTMLParser
from pathlib import Path
from typing import Literal
from urllib.parse import parse_qs, urlsplit
from zoneinfo import ZoneInfo

import pytest
from fastapi.testclient import TestClient

from vigilsite.config import Settings
from vigilsite.outbound.cli import compute_account_id
from vigilsite.outbound.models import (
    LeadStatus,
    MxGatewayType,
    OutboundAccount,
    OutboundAngle,
    OutboundDraftBundle,
    OutboundLead,
    OutboundSignal,
    compute_lead_id,
)
from vigilsite.repositories.memory_tenant import MemoryTenantRepository
from vigilsite.repositories.outbound_repo import (
    FirestoreOutboundRepository,
    MemoryOutboundRepository,
)
from vigilsite.security.headers import STRICT_CSP
from vigilsite.security.rate_limit import SlidingWindowRateLimiter
from vigilsite.services.email_sender import MemoryEmailSender
from vigilsite.web.app import create_app

from .test_quotas_and_swaps import FakeCatalogRepository

DEFAULT_BASE_URL = "http://127.0.0.1:8000"
FOUNDER_EMAIL = "founder@vigilsite.com"
CORP_USER_EMAIL = "alice@assur-corp.fr"
PARIS_TZ = ZoneInfo("Europe/Paris")
XSS_PAYLOAD = "<script>alert(1)</script>"

INPUT_CSRF_RE = re.compile(r'name="csrf_token"\s+value="([^"]+)"')
META_CSRF_RE = re.compile(r'<meta\s+name="csrf-token"\s+content="([^"]+)"')


class _StrictHtmlAuditor(HTMLParser):
    """Inspect rendered HTML for inline scripts, styles, event handlers, and CSRF inputs."""

    def __init__(self) -> None:
        super().__init__()
        self.forbidden_scripts: list[dict[str, str | None]] = []
        self.style_tags = 0
        self.style_attrs: list[str] = []
        self.on_event_attrs: list[tuple[str, str]] = []
        self.unsafe_blank_links: list[str] = []
        self.post_forms_missing_csrf: list[str] = []
        self._in_post_form = False
        self._post_action = ""
        self._has_csrf = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = dict(attrs)
        if tag == "script":
            src = attr_map.get("src") or ""
            if not re.fullmatch(r"/static/portal\.js(?:\?v=[0-9a-f]{10})?", src):
                self.forbidden_scripts.append(attr_map)
        elif tag == "style":
            self.style_tags += 1

        for key, _val in attrs:
            lower = key.lower()
            if lower == "style":
                self.style_attrs.append(tag)
            if lower.startswith("on") and len(lower) > 2:
                self.on_event_attrs.append((tag, key))

        if tag == "a" and attr_map.get("target") == "_blank":
            rel_tokens = set((attr_map.get("rel") or "").split())
            if not {"noopener", "noreferrer"}.issubset(rel_tokens):
                self.unsafe_blank_links.append(attr_map.get("href") or "")

        if tag == "form" and (attr_map.get("method") or "get").lower() == "post":
            self._in_post_form = True
            self._post_action = attr_map.get("action") or ""
            self._has_csrf = False

        if self._in_post_form and tag == "input":
            if (attr_map.get("type") or "").lower() == "hidden" and attr_map.get(
                "name"
            ) == "csrf_token":
                self._has_csrf = True

    def handle_endtag(self, tag: str) -> None:
        if tag == "form" and self._in_post_form:
            if not self._has_csrf:
                self.post_forms_missing_csrf.append(self._post_action)
            self._in_post_form = False


def _make_settings(*, tenant_backend: Literal["memory", "firestore"] = "memory") -> Settings:
    """Build test Settings with dev insecure cookies and configured founder email."""
    return Settings(
        env="dev",
        app_base_url=DEFAULT_BASE_URL,
        tenant_backend=tenant_backend,
        email_backend="memory",
        session_hmac_key="s" * 48,
        csrf_secret="c" * 48,
        founder_admin_emails=FOUNDER_EMAIL,
        dev_insecure_cookie=True,
        rate_limit_enabled=False,
    )


def _extract_input_csrf(html: str) -> str:
    match = INPUT_CSRF_RE.search(html)
    assert match is not None, "Missing hidden csrf_token input"
    return match.group(1)


def _extract_meta_csrf(html: str) -> str:
    match = META_CSRF_RE.search(html)
    assert match is not None, "Missing meta csrf-token"
    return match.group(1)


def _login_user(client: TestClient, email_sender: MemoryEmailSender, email: str) -> str:
    """Authenticate a user via full Magic Link flow and return their session CSRF token."""
    get_resp = client.get("/connexion", follow_redirects=False)
    assert get_resp.status_code == 200
    anon_csrf = _extract_input_csrf(get_resp.text)

    post_resp = client.post(
        "/connexion",
        data={"csrf_token": anon_csrf, "email": email, "source": "", "next_action": ""},
        headers={"Origin": DEFAULT_BASE_URL},
        follow_redirects=False,
    )
    assert post_resp.status_code == 200, post_resp.text
    magic_emails = [m for m in email_sender.messages if m.kind == "magic_link"]
    assert magic_emails
    magic_url = magic_emails[-1].magic_link_url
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

    home_resp = client.get("/", follow_redirects=False)
    assert home_resp.status_code == 200
    return _extract_meta_csrf(home_resp.text)


def _make_sample_lead(
    *,
    site_id: str = "0007201587",
    act_date: date = date(2026, 12, 10),
    catalog_site_name: str = "CARTOL INDUSTRIE",
    dinum_legal_name: str | None = "HEULIEZ SAS",
    operator_mismatch: bool = True,
    angle: OutboundAngle = "ANGLE_C_SSP_DEMAND",
    status: LeadStatus = "NEW",
    mx_gateway: MxGatewayType = "MAILINBLACK",
    next_followup_date: date | None = None,
    sent_t1_at: datetime | None = None,
    top_nc_summary: str = "Absence de piézomètres aval conformes aux prescriptions PFAS.",
    notes: str = "",
    private_named_consultancies: tuple[str, ...] = ("Burgeap",),
    lint_passed: bool = True,
    lint_errors: tuple[str, ...] = (),
    mailto_url: str = "mailto:hse@cartol-industrie.fr?subject=ICPE&body=Bonjour",
    linkedin_search_url: str = "https://www.linkedin.com/search/results/people/?keywords=HSE",
) -> OutboundLead:
    """Create a realistic frozen OutboundLead fixture."""
    now = datetime(2026, 12, 29, 7, 50, tzinfo=UTC)
    lead_id = compute_lead_id(site_id, act_date)
    signal = OutboundSignal(
        site_id=site_id,
        siret="31963279000733",
        siren="319632790",
        catalog_site_name=catalog_site_name,
        dinum_legal_name=dinum_legal_name,
        operator_mismatch=operator_mismatch,
        open_establishments=0 if operator_mismatch else 4,
        company_domain="cartol-industrie.fr",
        municipality="Cerizay",
        department_code="79",
        regime="AUTORISATION",
        is_seveso=True,
        seveso_status="SEUIL_HAUT",
        is_ied=True,
        rubriques=("1510", "3260"),
        enforcement_kind="APMD",
        act_date=act_date,
        primary_pdf_url="https://www.georisques.gouv.fr/risques/installations/apmd-1.pdf",
        extra_act_urls=("https://www.georisques.gouv.fr/risques/installations/apmd-2.pdf",),
        primary_category="PFAS_HAZARDOUS_SUBSTANCES",
        deadline_date=date(2027, 3, 10),
        suspension_risk=True,
        nc_count=7,
        top_nc_summary=top_nc_summary,
        ai_summary="Synthèse OCR pré-extraite.",
        private_named_consultancies=private_named_consultancies,
        score=92,
        angle=angle,
    )
    drafts = OutboundDraftBundle(
        email_subject=f"Suivi ICPE Géorisques {catalog_site_name}",
        email_t1_body=(
            "Bonjour,\n\nUn arrêté préfectoral ICPE publié sur Géorisques en décembre 2026 "
            "vise le site de Cerizay avec échéance mars 2027."
        ),
        linkedin_dm_t1=(
            "Bonjour, En parallèle de mon poste, je suis les arrêtés ICPE publiés sur Géorisques "
            "en décembre 2026."
        ),
        followup_r1_body="Bonjour, petit suivi à J+4 avec accès au diagnostic ICPE.",
        breakup_body="Bonjour, je clôture mon suivi à J+10 sauf besoin de votre côté.",
        mailto_url=mailto_url,
        linkedin_search_url=linkedin_search_url,
        lint_passed=lint_passed,
        lint_errors=lint_errors,
    )
    return OutboundLead(
        lead_id=lead_id,
        period_key="2026-W53",
        signal=signal,
        drafts=drafts,
        mx_gateway=mx_gateway,
        recommended_channel=(
            "LINKEDIN_FIRST" if mx_gateway == "MAILINBLACK" else "EMAIL_OR_LINKEDIN"
        ),
        status=status,
        created_at=now,
        updated_at=now,
        sent_t1_at=sent_t1_at,
        next_followup_date=next_followup_date,
        notes=notes,
    )


@pytest.fixture
def outbound_env() -> Iterator[
    tuple[TestClient, MemoryTenantRepository, MemoryOutboundRepository, MemoryEmailSender]
]:
    """Build an isolated TestClient wired with MemoryOutboundRepository."""
    settings = _make_settings()
    tenant_repo = MemoryTenantRepository()
    outbound_repo = MemoryOutboundRepository()
    email_sender = MemoryEmailSender()
    catalog_repo = FakeCatalogRepository()
    app = create_app(
        settings=settings,
        tenant_repo=tenant_repo,
        catalog_repo=catalog_repo,
        outbound_repo=outbound_repo,
        email_sender=email_sender,
        rate_limiter=SlidingWindowRateLimiter(enabled=False),
    )
    with TestClient(app, base_url=DEFAULT_BASE_URL) as client:
        yield client, tenant_repo, outbound_repo, email_sender


def test_create_app_defaults_outbound_repo_by_backend() -> None:
    """create_app wires MemoryOutboundRepository or FirestoreOutboundRepository by backend."""
    mem_app = create_app(settings=_make_settings(tenant_backend="memory"))
    assert isinstance(mem_app.state.services.outbound_repo, MemoryOutboundRepository)

    fs_app = create_app(settings=_make_settings(tenant_backend="firestore"))
    assert isinstance(fs_app.state.services.outbound_repo, FirestoreOutboundRepository)


def test_unauthenticated_outbound_routes_redirect_to_connexion(
    outbound_env: tuple[
        TestClient, MemoryTenantRepository, MemoryOutboundRepository, MemoryEmailSender
    ],
) -> None:
    """All GET and POST /admin/outbound routes redirect unauthenticated callers to /connexion."""
    client, _tenant_repo, outbound_repo, _sender = outbound_env
    lead = outbound_repo.upsert_lead(_make_sample_lead())

    for method, path, data in (
        ("GET", "/admin/outbound", None),
        ("POST", f"/admin/outbound/{lead.lead_id}/status", {"new_status": "SENT_T1"}),
        ("POST", f"/admin/outbound/{lead.lead_id}/delete", {}),
        (
            "POST",
            "/admin/outbound/accounts",
            {
                "company_name": "Test SSP",
                "domain": "test-ssp.fr",
                "archetype": "SSP",
                "target_role": "Directeur SSP",
            },
        ),
    ):
        resp = client.request(method, path, data=data, follow_redirects=False)
        assert resp.status_code == 303
        assert resp.headers["location"].startswith("/connexion")


def test_non_founder_receives_403_on_all_outbound_routes(
    outbound_env: tuple[
        TestClient, MemoryTenantRepository, MemoryOutboundRepository, MemoryEmailSender
    ],
) -> None:
    """Authenticated non-founder corporate users receive 403 on GET and every POST route."""
    client, _tenant_repo, outbound_repo, email_sender = outbound_env
    lead = outbound_repo.upsert_lead(_make_sample_lead())
    csrf = _login_user(client, email_sender, CORP_USER_EMAIL)

    get_resp = client.get("/admin/outbound", follow_redirects=False)
    assert get_resp.status_code == 403

    for path, payload in (
        (f"/admin/outbound/{lead.lead_id}/status", {"csrf_token": csrf, "new_status": "SENT_T1"}),
        (f"/admin/outbound/{lead.lead_id}/delete", {"csrf_token": csrf}),
        (
            "/admin/outbound/accounts",
            {
                "csrf_token": csrf,
                "company_name": "Test SSP",
                "domain": "test-ssp.fr",
                "archetype": "SSP",
                "target_role": "Directeur SSP",
            },
        ),
    ):
        resp = client.post(
            path,
            data=payload,
            headers={"Origin": DEFAULT_BASE_URL},
            follow_redirects=False,
        )
        assert resp.status_code == 403

    # Verify lead was untouched.
    persisted = outbound_repo.get_lead(lead.lead_id)
    assert persisted is not None and persisted.status == "NEW"
    assert outbound_repo.list_accounts() == []


def test_founder_view_headers_strict_csp_and_full_lead_card_rendering(
    outbound_env: tuple[
        TestClient, MemoryTenantRepository, MemoryOutboundRepository, MemoryEmailSender
    ],
) -> None:
    """Founder gets 200 with strict security headers, zero inline script/style, and rich cards."""
    client, _tenant_repo, outbound_repo, email_sender = outbound_env
    lead = outbound_repo.upsert_lead(_make_sample_lead())
    _login_user(client, email_sender, FOUNDER_EMAIL)

    resp = client.get("/admin/outbound", follow_redirects=False)
    assert resp.status_code == 200
    assert resp.headers["x-robots-tag"] == "noindex, nofollow"
    assert resp.headers["cache-control"] == "no-store"
    assert resp.headers["content-security-policy"] == STRICT_CSP
    assert resp.headers["x-frame-options"] == "DENY"
    assert resp.headers["x-content-type-options"] == "nosniff"

    html = resp.text
    auditor = _StrictHtmlAuditor()
    auditor.feed(html)
    assert auditor.forbidden_scripts == []
    assert auditor.style_tags == 0
    assert auditor.style_attrs == []
    assert auditor.on_event_attrs == []
    assert auditor.unsafe_blank_links == []
    assert auditor.post_forms_missing_csrf == []

    # Verify sidebar link, mismatch warning, OCR fields, MX badge, linter, PDFs, internal badge.
    assert 'href="/admin/outbound"' in html
    assert "CARTOL INDUSTRIE" in html
    assert "HEULIEZ SAS" in html
    assert "Écart exploitant détecté" in html
    assert "Cerizay (79)" in html
    assert "Autorisation" in html
    assert "Seveso seuil haut" in html
    assert "IED" in html
    assert "Substances PFAS et produits dangereux" in html
    assert "10/03/2027" in html
    assert "7 NC" in html
    assert "piézomètres aval" in html
    assert "Mailinblack -&gt; LinkedIn prioritaire" in html
    assert "linter_v7 OK" in html
    assert "[INTERNE — NE PAS PUBLIER]" in html
    assert "Burgeap" in html
    assert "https://www.georisques.gouv.fr/risques/installations/apmd-1.pdf" in html
    assert "https://www.georisques.gouv.fr/risques/installations/apmd-2.pdf" in html
    assert f'data-copy-target="ob-subj-{lead.lead_id}"' in html
    assert f'data-copy-target="ob-email-{lead.lead_id}"' in html
    assert f'data-copy-target="ob-li-{lead.lead_id}"' in html
    assert f'data-copy-target="ob-r1-{lead.lead_id}"' in html
    assert f'data-copy-target="ob-breakup-{lead.lead_id}"' in html
    assert 'href="mailto:hse@cartol-industrie.fr?subject=ICPE&amp;body=Bonjour"' in html
    assert 'href="https://www.linkedin.com/search/results/people/?keywords=HSE"' in html


def test_unsafe_url_schemes_and_invalid_query_filters_are_rejected(
    outbound_env: tuple[
        TestClient, MemoryTenantRepository, MemoryOutboundRepository, MemoryEmailSender
    ],
) -> None:
    """Template drops non-mailto/https launcher links and invalid query params return 400."""
    client, _tenant_repo, outbound_repo, email_sender = outbound_env
    base = _make_sample_lead(
        site_id="0009990001",
        mailto_url="javascript:alert(1)",
        linkedin_search_url="javascript:alert(2)",
    )
    evil_signal = OutboundSignal.model_construct(
        **{**base.signal.model_dump(), "primary_pdf_url": "https://evil.example/phish.pdf"}
    )
    evil_lead = OutboundLead.model_construct(**{**base.model_dump(), "signal": evil_signal})
    outbound_repo.upsert_lead(evil_lead)
    _login_user(client, email_sender, FOUNDER_EMAIL)

    resp = client.get("/admin/outbound")
    assert resp.status_code == 200
    assert "javascript:alert" not in resp.text
    assert "https://evil.example/phish.pdf" not in resp.text

    for bad_query in ("?tab=evil", "?angle=UNKNOWN_ANGLE", "?status=HACKED"):
        bad_resp = client.get(f"/admin/outbound{bad_query}")
        assert bad_resp.status_code == 400


def test_xss_escaping_across_leads_notes_and_accounts(
    outbound_env: tuple[
        TestClient, MemoryTenantRepository, MemoryOutboundRepository, MemoryEmailSender
    ],
) -> None:
    """Untrusted script tags in site names, summaries, notes, and accounts are HTML-escaped."""
    client, _tenant_repo, outbound_repo, email_sender = outbound_env
    outbound_repo.upsert_lead(
        _make_sample_lead(
            site_id="0007209999",
            catalog_site_name=f"Usine {XSS_PAYLOAD}",
            dinum_legal_name=f"Holding {XSS_PAYLOAD}",
            top_nc_summary=f"NC {XSS_PAYLOAD}",
            notes=f"Note fondateur {XSS_PAYLOAD}",
            private_named_consultancies=(f"Cabinet {XSS_PAYLOAD}",),
        )
    )
    outbound_repo.upsert_account(
        OutboundAccount(
            account_id="acc-xss-test",
            company_name=f"Assureur {XSS_PAYLOAD}",
            domain="assureur-xss.fr",
            archetype="INSURANCE_BROKER",
            target_role=f"Directeur {XSS_PAYLOAD}",
            contact_name=f"Contact {XSS_PAYLOAD}",
            contact_email="contact@assureur-xss.fr",
            created_at=datetime(2026, 12, 29, 8, 0, tzinfo=UTC),
        )
    )
    # Even if an unvalidated non-LinkedIn URL existed in storage, template omits href!
    evil_acc = OutboundAccount.model_construct(
        account_id="acc-evil-li",
        company_name="Evil Link Corp",
        domain="evil-link.fr",
        archetype="SSP",
        target_role="Directeur",
        contact_name="Test",
        contact_email=None,
        contact_linkedin_url="javascript:alert(9)",
        mx_gateway="UNKNOWN",
        status="ACTIVE",
        last_contacted_at=None,
        created_at=datetime(2026, 12, 29, 8, 0, tzinfo=UTC),
    )
    outbound_repo.upsert_account(evil_acc)
    _login_user(client, email_sender, FOUNDER_EMAIL)

    leads_resp = client.get("/admin/outbound?tab=all")
    assert leads_resp.status_code == 200
    assert XSS_PAYLOAD not in leads_resp.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in leads_resp.text

    acc_resp = client.get("/admin/outbound?tab=accounts")
    assert acc_resp.status_code == 200
    assert XSS_PAYLOAD not in acc_resp.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in acc_resp.text
    assert "javascript:alert(9)" not in acc_resp.text


def test_csrf_enforced_on_all_three_outbound_post_endpoints(
    outbound_env: tuple[
        TestClient, MemoryTenantRepository, MemoryOutboundRepository, MemoryEmailSender
    ],
) -> None:
    """Missing CSRF token, invalid token, and cross-site Origin return 403 on all POST routes."""
    client, _tenant_repo, outbound_repo, email_sender = outbound_env
    lead = outbound_repo.upsert_lead(_make_sample_lead())
    valid_csrf = _login_user(client, email_sender, FOUNDER_EMAIL)

    endpoints: tuple[tuple[str, dict[str, str]], ...] = (
        (f"/admin/outbound/{lead.lead_id}/status", {"new_status": "SENT_T1"}),
        (f"/admin/outbound/{lead.lead_id}/delete", {}),
        (
            "/admin/outbound/accounts",
            {
                "company_name": "Cabinet SSP",
                "domain": "cabinet-ssp.fr",
                "archetype": "SSP",
                "target_role": "Directeur SSP",
            },
        ),
    )
    for path, base_payload in endpoints:
        # 1. Missing CSRF token
        r_missing = client.post(
            path,
            data=base_payload,
            headers={"Origin": DEFAULT_BASE_URL},
            follow_redirects=False,
        )
        assert r_missing.status_code == 403

        # 2. Tampered CSRF token
        r_bad_tok = client.post(
            path,
            data={**base_payload, "csrf_token": "0" * 64},
            headers={"Origin": DEFAULT_BASE_URL},
            follow_redirects=False,
        )
        assert r_bad_tok.status_code == 403

        # 3. Cross-site Origin even with valid CSRF token
        r_cross = client.post(
            path,
            data={**base_payload, "csrf_token": valid_csrf},
            headers={"Origin": "https://evil.example"},
            follow_redirects=False,
        )
        assert r_cross.status_code == 403

    assert outbound_repo.get_lead(lead.lead_id) is not None
    assert outbound_repo.list_accounts() == []


def test_status_lifecycle_followup_dates_notes_and_due_tab(
    outbound_env: tuple[
        TestClient, MemoryTenantRepository, MemoryOutboundRepository, MemoryEmailSender
    ],
) -> None:
    """Verify full lifecycle NEW -> SENT_T1 (+4d) -> SENT_R1 (+6d) -> CONVERTED (None)."""
    client, _tenant_repo, outbound_repo, email_sender = outbound_env
    lead = outbound_repo.upsert_lead(_make_sample_lead())
    csrf = _login_user(client, email_sender, FOUNDER_EMAIL)
    today_paris = datetime.now(PARIS_TZ).date()

    # 1. NEW -> SENT_T1 (+4 days) with notes sanitization & 500-char cap
    raw_note = "Premier contact\r\nenvoyé " + ("x" * 600)
    r_t1 = client.post(
        f"/admin/outbound/{lead.lead_id}/status",
        data={
            "csrf_token": csrf,
            "new_status": "SENT_T1",
            "notes": raw_note,
            "return_tab": "queue",
        },
        headers={"Origin": DEFAULT_BASE_URL},
        follow_redirects=False,
    )
    assert r_t1.status_code == 303
    assert r_t1.headers["location"] == "/admin/outbound?tab=queue&flash=outbound_status_updated"

    after_t1 = outbound_repo.get_lead(lead.lead_id)
    assert after_t1 is not None
    assert after_t1.status == "SENT_T1"
    assert after_t1.sent_t1_at is not None
    assert after_t1.next_followup_date == today_paris + timedelta(days=4)
    assert len(after_t1.notes) == 500
    assert "\r" not in after_t1.notes and "\n" not in after_t1.notes

    # 2. SENT_T1 -> SENT_R1 (+6 days), preserving sent_t1_at and existing notes
    r_r1 = client.post(
        f"/admin/outbound/{lead.lead_id}/status",
        data={"csrf_token": csrf, "new_status": "SENT_R1", "return_tab": "followups"},
        headers={"Origin": DEFAULT_BASE_URL},
        follow_redirects=False,
    )
    assert r_r1.status_code == 303
    assert r_r1.headers["location"] == "/admin/outbound?tab=followups&flash=outbound_status_updated"

    after_r1 = outbound_repo.get_lead(lead.lead_id)
    assert after_r1 is not None
    assert after_r1.status == "SENT_R1"
    assert after_r1.sent_t1_at == after_t1.sent_t1_at
    assert after_r1.sent_r1_at is not None
    assert after_r1.next_followup_date == today_paris + timedelta(days=6)
    assert after_r1.notes == after_t1.notes

    # 3. SENT_R1 -> CONVERTED clears next_followup_date
    r_conv = client.post(
        f"/admin/outbound/{lead.lead_id}/status",
        data={"csrf_token": csrf, "new_status": "CONVERTED", "return_tab": "invalid_tab"},
        headers={"Origin": DEFAULT_BASE_URL},
        follow_redirects=False,
    )
    assert r_conv.status_code == 303
    assert r_conv.headers["location"] == "/admin/outbound?flash=outbound_status_updated"

    after_conv = outbound_repo.get_lead(lead.lead_id)
    assert after_conv is not None
    assert after_conv.status == "CONVERTED"
    assert after_conv.next_followup_date is None

    # 4. Invalid status or bad lead_id returns 400; missing valid lead redirects with error flash
    r_bad_status = client.post(
        f"/admin/outbound/{lead.lead_id}/status",
        data={"csrf_token": csrf, "new_status": "NOT_A_STATUS"},
        headers={"Origin": DEFAULT_BASE_URL},
        follow_redirects=False,
    )
    assert r_bad_status.status_code == 400

    r_bad_id = client.post(
        "/admin/outbound/bad..id/status",
        data={"csrf_token": csrf, "new_status": "REPLIED"},
        headers={"Origin": DEFAULT_BASE_URL},
        follow_redirects=False,
    )
    assert r_bad_id.status_code == 400

    r_missing = client.post(
        "/admin/outbound/missing-lead-001/status",
        data={"csrf_token": csrf, "new_status": "REPLIED"},
        headers={"Origin": DEFAULT_BASE_URL},
        follow_redirects=False,
    )
    assert r_missing.status_code == 303
    assert r_missing.headers["location"] == "/admin/outbound?flash=outbound_action_error"

    # 5. Followups tab renders leads whose next_followup_date <= today_paris
    due_lead = _make_sample_lead(
        site_id="0007201588",
        catalog_site_name="SITE RELANCE DUE",
        status="SENT_T1",
        sent_t1_at=datetime(2026, 12, 20, 9, 0, tzinfo=UTC),
        next_followup_date=today_paris - timedelta(days=1),
    )
    outbound_repo.upsert_lead(due_lead)
    followups_resp = client.get("/admin/outbound?tab=followups")
    assert followups_resp.status_code == 200
    assert "SITE RELANCE DUE" in followups_resp.text
    assert "CARTOL INDUSTRIE" not in followups_resp.text


def test_rgpd_delete_and_curated_account_creation(
    outbound_env: tuple[
        TestClient, MemoryTenantRepository, MemoryOutboundRepository, MemoryEmailSender
    ],
) -> None:
    """Verify RGPD hard delete and deterministic curated target account creation/validation."""
    client, _tenant_repo, outbound_repo, email_sender = outbound_env
    lead = outbound_repo.upsert_lead(_make_sample_lead())
    csrf = _login_user(client, email_sender, FOUNDER_EMAIL)

    # 1. RGPD hard delete removes lead permanently
    del_resp = client.post(
        f"/admin/outbound/{lead.lead_id}/delete",
        data={"csrf_token": csrf, "return_tab": "all"},
        headers={"Origin": DEFAULT_BASE_URL},
        follow_redirects=False,
    )
    assert del_resp.status_code == 303
    assert del_resp.headers["location"] == "/admin/outbound?tab=all&flash=outbound_lead_deleted"
    assert outbound_repo.get_lead(lead.lead_id) is None

    # Second delete redirects gracefully with error flash
    del_again = client.post(
        f"/admin/outbound/{lead.lead_id}/delete",
        data={"csrf_token": csrf},
        headers={"Origin": DEFAULT_BASE_URL},
        follow_redirects=False,
    )
    assert del_again.status_code == 303
    assert del_again.headers["location"] == "/admin/outbound?flash=outbound_action_error"

    # 2. Create curated target account with optional Firestore-only contact fields
    acc_resp = client.post(
        "/admin/outbound/accounts",
        data={
            "csrf_token": csrf,
            "company_name": "Cabinet Horizon SSP",
            "domain": "HORIZON-SSP.FR",
            "archetype": "SSP",
            "target_role": "Directeur Technique SSP",
            "contact_name": "Camille Laurent",
            "contact_email": "Camille.Laurent@HORIZON-SSP.FR",
            "contact_linkedin_url": "https://www.linkedin.com/in/camille-laurent/",
        },
        headers={"Origin": DEFAULT_BASE_URL},
        follow_redirects=False,
    )
    assert acc_resp.status_code == 303
    assert (
        acc_resp.headers["location"] == "/admin/outbound?tab=accounts&flash=outbound_account_added"
    )

    accounts = outbound_repo.list_accounts()
    assert len(accounts) == 1
    assert accounts[0].domain == "horizon-ssp.fr"
    assert accounts[0].archetype == "SSP"
    assert accounts[0].contact_name == "Camille Laurent"
    assert accounts[0].contact_email == "camille.laurent@horizon-ssp.fr"
    assert accounts[0].contact_linkedin_url == "https://www.linkedin.com/in/camille-laurent/"
    first_id = accounts[0].account_id
    assert first_id == compute_account_id("horizon-ssp.fr")
    assert first_id.startswith("acct_")

    # Seed rotation metadata (as CLI seed-accounts + weekly pipeline do) and verify
    # editing via UI with blank optional contact fields preserves existing contact & metadata.
    seeded_created_at = datetime(2026, 11, 1, 8, 0, tzinfo=UTC)
    seeded_contacted_at = datetime(2026, 12, 20, 8, 0, tzinfo=UTC)
    outbound_repo.upsert_account(
        accounts[0].model_copy(
            update={
                "mx_gateway": "MAILINBLACK",
                "status": "PAUSED",
                "last_contacted_at": seeded_contacted_at,
                "created_at": seeded_created_at,
            }
        )
    )

    acc_resp_dup = client.post(
        "/admin/outbound/accounts",
        data={
            "csrf_token": csrf,
            "company_name": "Cabinet Horizon SSP Renamed",
            "domain": "horizon-ssp.fr.",
            "archetype": "ENV_LAW",
            "target_role": "Associé SSP",
            "contact_name": "",
            "contact_email": "",
            "contact_linkedin_url": "",
        },
        headers={"Origin": DEFAULT_BASE_URL},
        follow_redirects=False,
    )
    assert acc_resp_dup.status_code == 303
    accounts_after = outbound_repo.list_accounts()
    assert len(accounts_after) == 1
    assert accounts_after[0].account_id == first_id
    assert accounts_after[0].company_name == "Cabinet Horizon SSP Renamed"
    assert accounts_after[0].archetype == "ENV_LAW"
    assert accounts_after[0].target_role == "Associé SSP"
    assert accounts_after[0].contact_name == "Camille Laurent"
    assert accounts_after[0].contact_email == "camille.laurent@horizon-ssp.fr"
    assert accounts_after[0].contact_linkedin_url == "https://www.linkedin.com/in/camille-laurent/"
    assert accounts_after[0].mx_gateway == "MAILINBLACK"
    assert accounts_after[0].status == "PAUSED"
    assert accounts_after[0].last_contacted_at == seeded_contacted_at
    assert accounts_after[0].created_at == seeded_created_at

    # Accounts tab renders contact fields + safe LinkedIn link cleanly under strict CSP
    tab_resp = client.get("/admin/outbound?tab=accounts&flash=outbound_account_added")
    assert tab_resp.status_code == 200
    auditor = _StrictHtmlAuditor()
    auditor.feed(tab_resp.text)
    assert auditor.forbidden_scripts == []
    assert auditor.style_tags == 0
    assert auditor.style_attrs == []
    assert auditor.on_event_attrs == []
    assert auditor.unsafe_blank_links == []
    assert auditor.post_forms_missing_csrf == []
    assert "horizon-ssp.fr" in tab_resp.text
    assert "Associé SSP" in tab_resp.text
    assert "Camille Laurent" in tab_resp.text
    assert "camille.laurent@horizon-ssp.fr" in tab_resp.text
    assert 'href="https://www.linkedin.com/in/camille-laurent/"' in tab_resp.text
    assert "Compte cible enregistré dans la rotation outbound." in tab_resp.text

    # Invalid account form inputs (including invalid contact_email/URL/'@' in contact_name)
    for bad_data in (
        {
            "csrf_token": csrf,
            "company_name": "Evil",
            "domain": "https://evil.example/path",
            "archetype": "SSP",
            "target_role": "Dir",
        },
        {
            "csrf_token": csrf,
            "company_name": "Bad Arch",
            "domain": "good-domain.fr",
            "archetype": "UNKNOWN_TYPE",
            "target_role": "Dir",
        },
        {
            "csrf_token": csrf,
            "company_name": "   ",
            "domain": "good-domain.fr",
            "archetype": "SSP",
            "target_role": "Dir",
        },
        {
            "csrf_token": csrf,
            "company_name": "jean.dupont@horizon-ssp.fr",
            "domain": "pii-company.fr",
            "archetype": "SSP",
            "target_role": "Directeur SSP",
        },
        {
            "csrf_token": csrf,
            "company_name": "Cabinet Clean",
            "domain": "pii-role.fr",
            "archetype": "SSP",
            "target_role": "Directeur jean@pii-role.fr",
        },
        {
            "csrf_token": csrf,
            "company_name": "Cabinet Bad Contact Name",
            "domain": "bad-cname.fr",
            "archetype": "SSP",
            "target_role": "Directeur SSP",
            "contact_name": "jean@bad-cname.fr",
        },
        {
            "csrf_token": csrf,
            "company_name": "Cabinet Bad Email",
            "domain": "bad-cemail.fr",
            "archetype": "SSP",
            "target_role": "Directeur SSP",
            "contact_email": "not-an-email",
        },
        {
            "csrf_token": csrf,
            "company_name": "Cabinet CRLF Email",
            "domain": "crlf-cemail.fr",
            "archetype": "SSP",
            "target_role": "Directeur SSP",
            "contact_email": "jean@crlf-cemail.fr\r\nBcc:evil@x.fr",
        },
        {
            "csrf_token": csrf,
            "company_name": "Cabinet Bad LinkedIn JS",
            "domain": "bad-li-js.fr",
            "archetype": "SSP",
            "target_role": "Directeur SSP",
            "contact_linkedin_url": "javascript:alert(1)",
        },
        {
            "csrf_token": csrf,
            "company_name": "Cabinet Bad LinkedIn HTTP",
            "domain": "bad-li-http.fr",
            "archetype": "SSP",
            "target_role": "Directeur SSP",
            "contact_linkedin_url": "http://www.linkedin.com/in/jean",
        },
        {
            "csrf_token": csrf,
            "company_name": "Cabinet Bad LinkedIn Host",
            "domain": "bad-li-host.fr",
            "archetype": "SSP",
            "target_role": "Directeur SSP",
            "contact_linkedin_url": "https://evil.com/in/jean",
        },
    ):
        bad_resp = client.post(
            "/admin/outbound/accounts",
            data=bad_data,
            headers={"Origin": DEFAULT_BASE_URL},
            follow_redirects=False,
        )
        assert bad_resp.status_code == 303
        assert (
            bad_resp.headers["location"]
            == "/admin/outbound?tab=accounts&flash=outbound_action_error"
        )
    assert len(outbound_repo.list_accounts()) == 1


def test_outbound_template_static_csp_and_angle_filtering(
    outbound_env: tuple[
        TestClient, MemoryTenantRepository, MemoryOutboundRepository, MemoryEmailSender
    ],
) -> None:
    """Verify static template CSP hygiene and angle/status query filtering."""
    tpl_path = (
        Path(__file__).resolve().parents[2]
        / "src"
        / "vigilsite"
        / "web"
        / "templates"
        / "admin"
        / "outbound.html"
    )
    raw = tpl_path.read_text(encoding="utf-8")
    assert not re.search(r"\|\s*safe\b", raw)
    assert "<style" not in raw.lower()
    assert "<script" not in raw.lower()
    assert not re.search(r"\sstyle\s*=", raw, flags=re.IGNORECASE)
    assert not re.search(r"\son[a-z]+\s*=", raw, flags=re.IGNORECASE)

    client, _tenant_repo, outbound_repo, email_sender = outbound_env
    outbound_repo.upsert_lead(
        _make_sample_lead(
            site_id="0007200001",
            catalog_site_name="ALPHA MULTI SITE",
            angle="ANGLE_A_MULTI_SITE_HQ",
            status="NEW",
        )
    )
    outbound_repo.upsert_lead(
        _make_sample_lead(
            site_id="0007200002",
            catalog_site_name="BETA SSP SITE",
            angle="ANGLE_C_SSP_DEMAND",
            status="NEW",
        )
    )
    csrf = _login_user(client, email_sender, FOUNDER_EMAIL)

    filtered = client.get("/admin/outbound?tab=queue&angle=ANGLE_A_MULTI_SITE_HQ")
    assert filtered.status_code == 200
    assert "ALPHA MULTI SITE" in filtered.text
    assert "BETA SSP SITE" not in filtered.text

    # Transitioning back to NEW or terminal statuses clears next_followup_date.
    lead_id = compute_lead_id("0007200001", date(2026, 12, 10))
    for target_status in ("SENT_T1", "NEW", "SENT_T1", "DISMISSED"):
        resp = client.post(
            f"/admin/outbound/{lead_id}/status",
            data={"csrf_token": csrf, "new_status": target_status},
            headers={"Origin": DEFAULT_BASE_URL},
            follow_redirects=False,
        )
        assert resp.status_code == 303
        persisted = outbound_repo.get_lead(lead_id)
        assert persisted is not None and persisted.status == target_status
        if target_status in {"NEW", "DISMISSED"}:
            assert persisted.next_followup_date is None
        else:
            assert persisted.next_followup_date is not None
