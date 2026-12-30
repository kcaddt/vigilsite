"""Static CSP, XSS, auto-escaping, PII, and French-copy checks for portal frontend."""

from __future__ import annotations

import json
import re
import secrets
from datetime import UTC, date, datetime
from html.parser import HTMLParser
from pathlib import Path

import pytest
from jinja2 import Environment, FileSystemLoader, select_autoescape

from vigilsite.domain.models import (
    AuthenticatedContext,
    CanaryRequest,
    CatalogMeta,
    DeadlineEntry,
    NonConformity,
    RubriqueDetail,
    SessionRecord,
    SiteDossier,
    SiteStats,
    SiteSummary,
    TimelineEvent,
    User,
    Workspace,
    WorkspaceMember,
)
from vigilsite.domain.tiers import TIER_ORDER, TIER_SPECS
from vigilsite.services.admin_service import AdminOverview, AdminWorkspaceSummary
from vigilsite.services.digest_service import DigestPreview, DigestSettingsView
from vigilsite.services.portfolio_service import PortfolioKpis, PortfolioView, SwapStatus
from vigilsite.services.telemetry_service import (
    EventCountRow,
    FunnelStep,
    UsageSummary,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
TEMPLATES_DIR = REPO_ROOT / "src" / "vigilsite" / "web" / "templates"
STATIC_DIR = REPO_ROOT / "src" / "vigilsite" / "static"

EXPECTED_TEMPLATES = (
    "base.html",
    "auth.html",
    "portfolio.html",
    "dossier.html",
    "deadlines.html",
    "digest.html",
    "connectors.html",
    "members.html",
    "extension.html",
    "error.html",
    "admin/base_admin.html",
    "admin/overview.html",
    "admin/requests.html",
    "admin/workspaces.html",
    "admin/usage.html",
)

EXTERNAL_CDN_PATTERNS = (
    "tailwindcss",
    "fonts.googleapis.com",
    "fonts.gstatic.com",
    "unpkg.com",
    "cdnjs.cloudflare.com",
    "cdn.jsdelivr.net",
    "www.gstatic.com",
)

FORBIDDEN_JS_TOKENS = (
    "inner" + "HTML",
    "outer" + "HTML",
    "insertAdjacent" + "HTML",
    "document." + "write",
    "ev" + "al(",
    "new " + "Function",
    "al" + "ert(",
    "con" + "firm(",
    "pro" + "mpt(",
)

XSS_CANARY = '<script>alert("xss")</script><img src=x onerror=alert(1)>'
SHA256_SAMPLE = "a" * 64


class _VisibleTextExtractor(HTMLParser):
    """Collect visible prose outside script/style/pre/code blocks."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self._skip_depth = 0
        self.chunks: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in {"script", "style", "pre", "code"}:
            self._skip_depth += 1

    def handle_endtag(self, tag: str) -> None:
        if tag in {"script", "style", "pre", "code"} and self._skip_depth > 0:
            self._skip_depth -= 1

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0:
            self.chunks.append(data)


class _TagAuditor(HTMLParser):
    """Inspect rendered HTML tags for CSP violations, CSRF tokens, and safe links."""

    def __init__(self) -> None:
        super().__init__()
        self.inline_scripts: list[dict[str, str | None]] = []
        self.style_tags: int = 0
        self.style_attrs: list[str] = []
        self.on_event_attrs: list[tuple[str, str]] = []
        self.unsafe_blank_links: list[str] = []
        self.post_forms_missing_csrf: list[str] = []
        self._in_post_form = False
        self._post_form_action = ""
        self._post_form_has_csrf = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = dict(attrs)
        if tag == "script":
            src = attr_map.get("src") or ""
            if not re.fullmatch(r"/static/portal\.js(?:\?v=[0-9a-f]{10})?", src):
                self.inline_scripts.append(attr_map)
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
            self._post_form_action = attr_map.get("action") or ""
            self._post_form_has_csrf = False

        if self._in_post_form and tag == "input":
            if (attr_map.get("type") or "").lower() == "hidden" and attr_map.get(
                "name"
            ) == "csrf_token":
                self._post_form_has_csrf = True

    def handle_endtag(self, tag: str) -> None:
        if tag == "form" and self._in_post_form:
            if not self._post_form_has_csrf:
                self.post_forms_missing_csrf.append(self._post_form_action)
            self._in_post_form = False


def _jinja_env() -> Environment:
    """Create a strict auto-escaping Jinja2 environment mirroring FastAPI config."""
    return Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=select_autoescape(enabled_extensions=("html", "xml"), default_for_string=True),
    )


def _sample_context(*, is_paid: bool = False, xss: bool = False) -> dict[str, object]:
    """Build realistic domain fixtures covering all templates."""
    now = datetime(2026, 12, 27, 8, 30, tzinfo=UTC)
    label_suffix = f" {XSS_CANARY}" if xss else ""

    user = User(
        user_id="usr_1",
        email_canonical="alice.secret@cabinet-ssp-demo.fr",
        email_masked="a***@cabinet-ssp-demo.fr",
        domain="cabinet-ssp-demo.fr",
        created_at=now,
        last_login_at=now,
    )
    workspace = Workspace(
        workspace_id="ws_1",
        name=f"Cabinet SSP Demo{label_suffix}",
        domain="cabinet-ssp-demo.fr",
        tier="portfolio" if is_paid else "free",
        siret_limit=100 if is_paid else 5,
        member_limit=5 if is_paid else 1,
        status="active",
        digest_enabled=True,
        digest_freq="weekly",
        gate_j90_qualified=is_paid,
        internal_note=f"Note interne{label_suffix}",
        created_at=now,
        updated_at=now,
    )
    session = SessionRecord(
        session_id_hash=SHA256_SAMPLE,
        user_id=user.user_id,
        workspace_id=workspace.workspace_id,
        csrf_secret=secrets.token_urlsafe(16),
        created_at=now,
        expires_at=datetime(2027, 1, 10, 8, 30, tzinfo=UTC),
    )
    ctx = AuthenticatedContext(
        user=user,
        workspace=workspace,
        session=session,
        is_founder_admin=True,
    )
    site = SiteSummary(
        site_id="0005205103",
        siret="31963279000733",
        siren="319632790",
        name=f"ARKEMA Lacq{label_suffix}",
        city=f"Lacq{label_suffix}",
        dept="64",
        regime="Autorisation",
        seveso="Seveso seuil haut",
        is_ied=True,
        dreal="DREAL Nouvelle-Aquitaine",
        act_date=date(2026, 11, 17),
        status_code="OPEN",
        status_label="APMD en cours",
        deadline_date=date(2026, 12, 31),
        suspension_risk=True,
        primary_category="FIRE_SAFETY_SPRINKLER",
        pdf_url="https://www.georisques.gouv.fr/risques/installations/apmd.pdf",
        pdf_pages=6,
        is_scanned=True,
    )
    dossier = SiteDossier(
        **site.model_dump(),
        address="Route départementale 817",
        postal_code="64170",
        ai_summary=f"Historique DREAL synthétisé{label_suffix}",
        georisques_date_maj=date(2026, 12, 20),
        stats=SiteStats(inspections_total=12, acts_total=15, apmd_total=2, lifting_total=1),
        rubriques=(
            RubriqueDetail(
                code="1510",
                alinea="1",
                nature=f"Entrepôts couverts{label_suffix}",
                regime="Autorisation",
                quantity=50000.0,
                unit="m3",
            ),
        ),
        non_conformities=(
            NonConformity(
                category="Sécurité incendie",
                severity="CRITICAL",
                summary=f"Absence d'attestation APSAD N12{label_suffix}",
                compliance_deadline_date=date(2026, 12, 31),
                referenced_article="Art. 4.2 AP 2019",
                source_pdf_page=3,
            ),
        ),
        timeline=(
            TimelineEvent(
                date=date(2026, 11, 17),
                act_type="APMD",
                title=f"Arrêté de mise en demeure{label_suffix}",
                source_pdf_url="https://www.georisques.gouv.fr/risques/installations/apmd.pdf",
                summary=f"Prescription incendie{label_suffix}",
                source_pdf_page=3,
            ),
        ),
    )
    kpis = PortfolioKpis(
        total_watched=1,
        active_apmd=1,
        overdue=0,
        open=1,
        sanctioned=0,
        critical_30d=1,
        suspension_risk=1,
        lifted=0,
        clear=0,
    )
    swap_status = SwapStatus(
        swaps_used_30d=1,
        swap_limit_30d=50 if is_paid else 2,
        swaps_remaining_30d=49 if is_paid else 1,
        typo_grace_available=True,
        typo_grace_used_30d=0,
    )
    portfolio = PortfolioView(
        workspace_id=workspace.workspace_id,
        items=(site,),
        kpis=kpis,
        dept_counts={"64": 1},
        total_filtered=1,
        page=1,
        page_size=25,
        total_pages=1,
        query="",
        status_filter="ALL",
        dept_filter="ALL",
        sort_by="URGENCY",
        siret_limit=workspace.siret_limit,
        remaining_quota=workspace.siret_limit - 1,
        swap_status=swap_status,
    )
    deadline = DeadlineEntry(
        site_id=site.site_id,
        siret=site.siret,
        site_name=site.name,
        city=site.city,
        dept=site.dept,
        status_code="OPEN",
        status_label="APMD en cours",
        act_date=site.act_date,
        deadline_date=date(2026, 12, 31),
        days_remaining=4,
        is_overdue=False,
        suspension_risk=True,
        primary_category="Sécurité incendie",
        summary=f"Mise en conformité détecteurs{label_suffix}",
        pdf_url=site.pdf_url,
        source_pdf_page=3,
    )
    digest_view = DigestSettingsView(
        workspace_id=workspace.workspace_id,
        digest_enabled=True,
        digest_freq="weekly",
        daily_allowed=is_paid,
        recipient_masked_emails=(user.email_masked,),
        preview=DigestPreview(
            subject_fr=f"[VigilSite] Synthèse hebdomadaire{label_suffix}",
            total_watched=1,
            active_sites_count=1,
            overdue_count=0,
            urgent_30d_count=1,
            suspension_risk_count=1,
            highlighted_sites=(site,),
            upcoming_deadlines=(deadline,),
            remaining_active_count=0,
            remaining_lifted_count=0,
            remaining_clear_count=0,
        ),
    )
    member = WorkspaceMember(
        workspace_id=workspace.workspace_id,
        user_id=user.user_id,
        email_canonical=user.email_canonical,
        email_masked=user.email_masked,
        added_at=now,
    )
    req = CanaryRequest(
        request_id="req_1",
        workspace_id=workspace.workspace_id,
        user_email=user.email_canonical,
        user_masked_email=user.email_masked,
        event_type="UPGRADE_REQUEST",
        status="new",
        payload_summary=f"Demande extension Portefeuille{label_suffix}",
        suggested_tier="portfolio",
        created_at=now,
    )
    ws_summary = AdminWorkspaceSummary(
        workspace=workspace,
        watched_count=1,
        member_count=1,
        member_emails=(user.email_canonical,),
        masked_member_emails=(user.email_masked,),
    )
    overview = AdminOverview(
        total_workspaces=1,
        active_workspaces=1,
        suspended_workspaces=0,
        paid_workspaces=1 if is_paid else 0,
        total_authorized_members=1,
        total_watched_sirets=1,
        pending_requests_count=1,
        gate_j90_qualified_count=1 if is_paid else 0,
        estimated_mrr_eur_ht=150 if is_paid else 0,
        pending_requests=(req,),
        recent_workspaces=(ws_summary,),
    )
    catalog_meta = CatalogMeta(synced_at=now, synced_at_raw="27/12/2026", source_count=250)
    usage_summary = UsageSummary(
        window_days=30,
        include_founder=False,
        total_events=12,
        successful_logins=3,
        active_workspaces=2,
        core_actions=6,
        conversion_signals=2,
        freemail_blocks=1,
        quota_hits=1,
        swap_cap_hits=0,
        founder_events_excluded=4,
        funnel_steps=(
            FunnelStep(key="logged_in", label="Connectés", workspaces_count=2, share_pct=100),
            FunnelStep(
                key="site_added",
                label="1er SIRET ajouté",
                workspaces_count=2,
                share_pct=100,
            ),
        ),
        top_events=(EventCountRow(key="dossier_viewed", label="Fiche DREAL consultée", count=4),),
        top_sources=(EventCountRow(key="home_hero", label="home_hero", count=2),),
        top_reasons=(EventCountRow(key="quota", label="quota", count=1),),
    )

    return {
        "ctx": ctx,
        "csrf_token": "tok_csrf_123",
        "anon_csrf_token": "anon_csrf_123",
        "active_nav": "portfolio",
        "active_admin_nav": "overview",
        "status_filter": "ALL",
        "dept_filter": "ALL",
        "sort_by": "URGENCY",
        "query": "",
        "horizon": "ALL",
        "available_depts": ["64"],
        "page_title": "Portefeuille",
        "page_subtitle": "Veille continue ICPE",
        "kpis": kpis,
        "swap_status": swap_status,
        "members_count": 1,
        "catalog_meta": catalog_meta,
        "flash_message": None,
        "flash_tone": "info",
        "tiers": TIER_SPECS,
        "tier_order": TIER_ORDER,
        "portfolio": portfolio,
        "quick_suggestions": [site],
        "dossier": dossier,
        "is_watched": True,
        "eligible_for_typo_grace": True,
        "deadlines": [deadline],
        "digest_view": digest_view,
        "api_preview_json": json.dumps({"site": site.name}, ensure_ascii=False, indent=2),
        "members": [member],
        "context_reason": "quota",
        "recommended_tier": "portfolio",
        "overview": overview,
        "usage_summary": usage_summary,
        "days": 30,
        "include_founder": False,
        "requests": [req],
        "type_filter": "ALL",
        "workspaces": [ws_summary],
        "segment": "ALL",
        "auth_step": "login",
        "email_value": "",
        "email_error": f"Messagerie personnelle refusée{label_suffix}" if xss else None,
        "show_independent_fallback": True,
        "context_banner": None,
        "context_tone": "info",
        "sent_email_masked": user.email_masked,
        "domain_cap_host": "cabinet-ssp-demo.fr",
        "suspended_email_masked": user.email_masked,
        "verify_token": "verify_tok_123",
        "verify_email_masked": user.email_masked,
        "error_code": 404,
        "error_title": "Établissement introuvable",
        "error_desc": "Aucun dossier correspondant.",
        "error_cta_label": "Retour au portefeuille",
        "error_cta_href": "/",
    }


def test_all_expected_frontend_files_exist() -> None:
    """Ensure every locked template and static asset file exists."""
    assert (STATIC_DIR / "portal.css").is_file()
    assert (STATIC_DIR / "portal.js").is_file()
    assert (STATIC_DIR / "favicon.svg").is_file()
    assert (STATIC_DIR / "modele_siret_vigilsite.csv").is_file()
    for rel_path in EXPECTED_TEMPLATES:
        assert (TEMPLATES_DIR / rel_path).is_file(), f"Missing template: {rel_path}"


@pytest.mark.parametrize("rel_path", EXPECTED_TEMPLATES)
def test_templates_static_csp_and_jinja_hygiene(rel_path: str) -> None:
    """Scan raw Jinja2 templates for CSP violations, |safe, CDNs, and inline handlers."""
    raw = (TEMPLATES_DIR / rel_path).read_text(encoding="utf-8")

    # Zero Jinja2 |safe filter.
    assert not re.search(r"\|\s*safe\b", raw), f"Forbidden |safe filter in {rel_path}"

    # Zero inline <style> or <script> blocks (only external /static/portal.js allowed).
    assert "<style" not in raw.lower(), f"Forbidden <style> tag in {rel_path}"
    for script_tag in re.findall(r"<script\b[^>]*>", raw, flags=re.IGNORECASE):
        assert (
            'src="/static/portal.js"' in script_tag
            or 'src="/static/portal.js{% if static_js_v %}?v={{ static_js_v }}{% endif %}"'
            in script_tag
        ), f"Forbidden script tag in {rel_path}"

    # Zero inline style="..." attributes or on*= handlers.
    assert not re.search(r"\sstyle\s*=", raw, flags=re.IGNORECASE), (
        f"Forbidden inline style attribute in {rel_path}"
    )
    assert not re.search(r"\son[a-z]+\s*=", raw, flags=re.IGNORECASE), (
        f"Forbidden inline event handler in {rel_path}"
    )

    # Zero external CDN URLs.
    lower_raw = raw.lower()
    for cdn in EXTERNAL_CDN_PATTERNS:
        assert cdn not in lower_raw, f"Forbidden external CDN '{cdn}' in {rel_path}"

    # Zero prohibited compliance certifications ("Conforme" / "conforme" outside safe harbor).
    cleaned_safe_harbor = re.sub(
        r"(mise en conformité|attestation de conformité)",
        "",
        raw,
        flags=re.IGNORECASE,
    )
    assert not re.search(r"\bconforme\b", cleaned_safe_harbor, flags=re.IGNORECASE), (
        f"Forbidden compliance certification wording in {rel_path}"
    )

    # Template must parse cleanly under strict autoescape.
    env = _jinja_env()
    env.parse(raw)


def test_extension_template_has_zero_fixed_500_eur_pilot() -> None:
    """Confirm extension.html contains no standalone 500 EUR pilot pricing (excluding 1 500 EUR)."""
    raw = (TEMPLATES_DIR / "extension.html").read_text(encoding="utf-8")
    assert not re.search(r"(?<!\d)(?<!\d )(?<!\d\u00a0)500\s*(?:€|EUR)", raw)


def test_portal_js_strict_dom_api_and_line_budget() -> None:
    """Verify portal.js uses strict DOM API only, stays under 800 lines, with zero inline styles."""
    js_path = STATIC_DIR / "portal.js"
    js_text = js_path.read_text(encoding="utf-8")
    lines = js_text.splitlines()
    assert len(lines) < 800, f"portal.js has {len(lines)} lines (limit < 800)"

    for token in FORBIDDEN_JS_TOKENS:
        assert token not in js_text, f"Forbidden token '{token}' found in portal.js"

    # Zero inline style mutations in JS for strict CSP hygiene.
    assert ".style." not in js_text
    assert 'setAttribute("style"' not in js_text
    assert "setAttribute('style'" not in js_text

    # Zero ampersands in French prose strings inside portal.js.
    for literal in re.findall(r'"([^"\\]*)"', js_text):
        if not literal.startswith("http") and "&" in literal:
            pytest.fail(f"Unexpected ampersand in portal.js string literal: {literal!r}")


def test_portal_css_has_zero_external_cdns_or_imports() -> None:
    """Verify portal.css is 100% self-hosted with zero external CDN URLs."""
    css_text = (STATIC_DIR / "portal.css").read_text(encoding="utf-8").lower()
    assert "@import" not in css_text
    assert "http://" not in css_text
    assert "https://" not in css_text
    for cdn in EXTERNAL_CDN_PATTERNS:
        assert cdn not in css_text


@pytest.mark.parametrize(
    ("template_name", "extra_ctx"),
    [
        ("auth.html", {"auth_step": "login"}),
        ("auth.html", {"auth_step": "sent"}),
        ("auth.html", {"auth_step": "verify"}),
        ("auth.html", {"auth_step": "expired"}),
        ("auth.html", {"auth_step": "domain_cap"}),
        ("auth.html", {"auth_step": "suspended"}),
        ("error.html", {}),
        ("portfolio.html", {}),
        ("portfolio.html", {"is_paid": True}),
        ("dossier.html", {}),
        ("deadlines.html", {}),
        ("digest.html", {}),
        ("connectors.html", {}),
        ("members.html", {}),
        ("members.html", {"is_paid": True}),
        ("extension.html", {}),
        ("admin/overview.html", {}),
        ("admin/requests.html", {}),
        ("admin/workspaces.html", {}),
        ("admin/usage.html", {}),
    ],
)
def test_rendered_templates_escape_xss_hide_raw_pii_and_have_zero_ampersands(
    template_name: str,
    extra_ctx: dict[str, object],
) -> None:
    """Render every template with XSS canaries and verify escaping, CSRF, links, PII, and copy."""
    env = _jinja_env()
    is_paid = bool(extra_ctx.get("is_paid", False))
    context = _sample_context(is_paid=is_paid, xss=True)
    context.update({k: v for k, v in extra_ctx.items() if k != "is_paid"})

    html = env.get_template(template_name).render(**context)

    # XSS canary must NEVER appear unescaped.
    assert XSS_CANARY not in html, f"Unescaped XSS canary in {template_name}"
    assert "<script>alert(" not in html

    # Unauthenticated pages must NEVER leak raw canonical emails; authenticated portal
    # sidebar and founder /admin views intentionally display clear corporate emails.
    if template_name in {"auth.html", "error.html"}:
        assert "alice.secret@cabinet-ssp-demo.fr" not in html, (
            f"Raw PII email leaked on unauthenticated {template_name}"
        )
    else:
        assert "alice.secret@cabinet-ssp-demo.fr" in html, (
            f"Expected clear email in authenticated/admin {template_name}"
        )

    # Inspect rendered DOM tags for CSP, CSRF tokens on POST forms, and safe target=_blank links.
    auditor = _TagAuditor()
    auditor.feed(html)
    assert auditor.inline_scripts == [], f"Inline/external scripts in {template_name}"
    assert auditor.style_tags == 0, f"<style> tag in {template_name}"
    assert auditor.style_attrs == [], (
        f"Inline style= attrs in {template_name}: {auditor.style_attrs}"
    )
    assert auditor.on_event_attrs == [], f"Inline on*= attrs in {template_name}"
    assert auditor.unsafe_blank_links == [], f"Unsafe target=_blank in {template_name}"
    assert auditor.post_forms_missing_csrf == [], (
        f"POST form missing csrf_token in {template_name}: {auditor.post_forms_missing_csrf}"
    )

    # Zero raw ampersands in visible French UI prose.
    text_parser = _VisibleTextExtractor()
    text_parser.feed(html)
    visible_text = " ".join(text_parser.chunks)
    assert "&" not in visible_text, f"Raw ampersand found in visible text of {template_name}"


def test_empty_onboarding_and_swap_blocked_states_render_cleanly() -> None:
    """Verify 0/5 onboarding portfolio and Free swap-cap blocked dossier views render cleanly."""
    env = _jinja_env()
    ctx_empty = _sample_context(is_paid=False, xss=False)
    ctx_empty["kpis"] = PortfolioKpis(
        total_watched=0,
        active_apmd=0,
        overdue=0,
        open=0,
        sanctioned=0,
        critical_30d=0,
        suspension_risk=0,
        lifted=0,
        clear=0,
    )
    html_empty = env.get_template("portfolio.html").render(**ctx_empty)
    assert "portfolio-empty-onboarding" in html_empty
    assert "/onboarding/team-request" in html_empty
    assert 'id="catalog-selected-tray"' in html_empty
    assert 'id="catalog-batch-add-btn"' in html_empty
    assert 'id="onboarding-selected-tray"' in html_empty
    assert 'id="onboarding-batch-add-btn"' in html_empty
    assert "data-onboarding-ssr-row" in html_empty

    ctx_blocked = _sample_context(is_paid=False, xss=False)
    ctx_blocked["eligible_for_typo_grace"] = False
    ctx_blocked["swap_status"] = SwapStatus(
        swaps_used_30d=2,
        swap_limit_30d=2,
        swaps_remaining_30d=0,
        typo_grace_available=False,
        typo_grace_used_30d=1,
    )
    html_dossier = env.get_template("dossier.html").render(**ctx_blocked)
    assert "Voir Essentiel" in html_dossier
    assert "/offres?reason=swap_cap" in html_dossier


def test_dossier_and_deadlines_refuse_non_georisques_pdf_urls() -> None:
    """Verify templates refuse rendering PDF links outside https://www.georisques.gouv.fr/."""
    env = _jinja_env()
    context = _sample_context(is_paid=False, xss=False)
    evil_url = "https://evil.example/fake.pdf"
    dossier = context["dossier"]
    assert isinstance(dossier, SiteDossier)
    # Bypass Pydantic validator using model_construct to test template defense-in-depth.
    evil_dossier = SiteDossier.model_construct(**{**dossier.model_dump(), "pdf_url": evil_url})
    context["dossier"] = evil_dossier

    rendered_dossier = env.get_template("dossier.html").render(**context)
    assert evil_url not in rendered_dossier

    deadlines_obj = context["deadlines"]
    assert isinstance(deadlines_obj, list) and len(deadlines_obj) == 1
    deadline = deadlines_obj[0]
    assert isinstance(deadline, DeadlineEntry)
    evil_deadline = DeadlineEntry.model_construct(**{**deadline.model_dump(), "pdf_url": evil_url})
    context["deadlines"] = [evil_deadline]
    rendered_deadlines = env.get_template("deadlines.html").render(**context)
    assert evil_url not in rendered_deadlines


def test_french_enum_localization_and_ui_polish() -> None:
    """Verify raw enum codes map cleanly to French and UI spacing/alignment fixes hold."""
    env = _jinja_env()
    context = _sample_context(is_paid=False, xss=False)

    raw_site = SiteSummary(
        site_id="0005209999",
        siret="31963279000733",
        siren="319632790",
        name="SITE TEST ENUM",
        city="Dunkerque",
        dept="59",
        regime="AUTORISATION",
        seveso="NON_SEVESO",
        is_ied=True,
        dreal="DREAL Hauts-de-France",
        act_date=date(2026, 11, 17),
        status_code="OPEN",
        status_label="APMD en cours",
        deadline_date=date(2026, 12, 31),
        suspension_risk=False,
        primary_category="PFAS_HAZARDOUS_SUBSTANCES",
        pdf_url="https://www.georisques.gouv.fr/risques/installations/apmd.pdf",
    )
    raw_dossier = SiteDossier(
        **raw_site.model_dump(),
        stats=SiteStats(inspections_total=3, acts_total=2, apmd_total=1, lifting_total=0),
        non_conformities=(
            NonConformity(
                category="NOISE_NUISANCE",
                severity="MAJOR",
                summary="Niveaux sonores en limite de propriété.",
                source_pdf_page=2,
            ),
        ),
        timeline=(
            TimelineEvent(
                date=date(2026, 11, 17),
                act_type="APMD_FORMAL_NOTICE",
                title="Arrêté préfectoral",
            ),
        ),
    )
    raw_deadline = DeadlineEntry(
        site_id=raw_site.site_id,
        siret=raw_site.siret,
        site_name=raw_site.name,
        city=raw_site.city,
        dept=raw_site.dept,
        status_code="OPEN",
        status_label="APMD en cours",
        act_date=raw_site.act_date,
        deadline_date=date(2026, 12, 31),
        days_remaining=4,
        is_overdue=False,
        primary_category="FIRE_SAFETY_SPRINKLER",
        summary="Contrôle incendie.",
        pdf_url=raw_site.pdf_url,
        source_pdf_page=2,
    )

    portfolio_obj = context["portfolio"]
    assert isinstance(portfolio_obj, PortfolioView)
    context["portfolio"] = portfolio_obj.model_copy(update={"items": (raw_site,)})
    context["dossier"] = raw_dossier
    context["deadlines"] = [raw_deadline]

    portfolio_html = env.get_template("portfolio.html").render(**context)
    assert "PFAS_HAZARDOUS_SUBSTANCES" not in portfolio_html
    assert "Substances PFAS et produits dangereux" in portfolio_html
    assert '<span>+</span><span class="vs-sm-inline">Ajouter un SIRET</span>' in portfolio_html

    dossier_html = env.get_template("dossier.html").render(**context)
    for forbidden_raw in ("NON_SEVESO", "NOISE_NUISANCE", "MAJOR", "APMD_FORMAL_NOTICE"):
        assert forbidden_raw not in dossier_html
    assert "Bruit et nuisances sonores" in dossier_html
    assert "Majeure" in dossier_html

    seveso_dossier = raw_dossier.model_copy(update={"seveso": "SEUIL_HAUT"})
    context["dossier"] = seveso_dossier
    seveso_html = env.get_template("dossier.html").render(**context)
    assert "SEUIL_HAUT" not in seveso_html
    assert "Seveso seuil haut" in seveso_html

    deadlines_html = env.get_template("deadlines.html").render(**context)
    assert "FIRE_SAFETY_SPRINKLER" not in deadlines_html
    assert "Sécurité incendie et extinction" in deadlines_html

    ws_html = env.get_template("admin/workspaces.html").render(**context)
    assert "vs-check-row" in ws_html


def test_portal_ui_polish_and_toolbar_regressions() -> None:
    """Lock in table vertical centering, custom select chevron, toolbar layout, and copy."""
    css_text = (STATIC_DIR / "portal.css").read_text(encoding="utf-8")
    js_text = (STATIC_DIR / "portal.js").read_text(encoding="utf-8")
    chevron_path = STATIC_DIR / "chevron-down.svg"

    assert chevron_path.is_file()
    assert 'url("/static/chevron-down.svg")' in css_text
    assert "padding-right: 34px;" in css_text
    assert "padding: 6px 34px 6px 10px;" in css_text
    assert "vertical-align: middle;" in css_text
    assert "vertical-align: top;" not in css_text

    # Short modal/digest badges match portfolio/dossier wording while preserving tooltip detail.
    assert (
        'if (code === "OVERDUE") badge = el("span", "vs-badge vs-badge-crit", "Échéance dépassée");'
        in js_text
    )
    assert "if (site.status_label) badge.title = site.status_label;" in js_text

    members_raw = (TEMPLATES_DIR / "members.html").read_text(encoding="utf-8")
    assert "En v1," not in members_raw
    assert "Les ajouts et retraits d'accès sont vérifiés manuellement" in members_raw

    base_raw = (TEMPLATES_DIR / "base.html").read_text(encoding="utf-8")
    assert "zéro OCR à la demande" not in base_raw

    for rel in ("deadlines.html", "admin/requests.html", "admin/workspaces.html"):
        raw = (TEMPLATES_DIR / rel).read_text(encoding="utf-8")
        assert "vs-toolbar-controls" in raw


def test_prelaunch_remediation_portal_ui_contracts() -> None:
    """Lock in all v1 pre-launch remediation UI contracts across templates, CSS, and JS."""
    env = _jinja_env()

    # 1. Favicon & sample CSV asset contracts.
    for shell_tpl in ("base.html", "auth.html", "error.html", "admin/base_admin.html"):
        raw_shell = (TEMPLATES_DIR / shell_tpl).read_text(encoding="utf-8")
        assert '<link rel="icon" type="image/svg+xml" href="/static/favicon.svg">' in raw_shell
    sample_csv = (STATIC_DIR / "modele_siret_vigilsite.csv").read_text(encoding="utf-8")
    assert sample_csv.splitlines()[0] == "siret;libelle"
    assert len(sample_csv.splitlines()) == 4

    # 2. auth.html legal URLs, independent modal, source input, resend & verify back link.
    auth_login_ctx = _sample_context(is_paid=False, xss=False)
    auth_login_ctx.update(
        {
            "auth_step": "login",
            "auth_source": "home_hero",
            "email_error": "Refusé",
            "show_independent_fallback": True,
        }
    )
    auth_login_html = env.get_template("auth.html").render(**auth_login_ctx)
    assert "https://vigilsite.com/conditions" in auth_login_html
    assert "https://vigilsite.com/confidentialite" in auth_login_html
    assert "confidentialite.html" not in auth_login_html
    assert "from=independent-access" not in auth_login_html
    assert 'data-open-indep-modal="true"' in auth_login_html
    assert 'id="indep-access-modal"' in auth_login_html
    assert 'action="/connexion/demande-independant"' in auth_login_html
    assert '<input type="hidden" name="source" value="home_hero">' in auth_login_html

    auth_sent_ctx = _sample_context(is_paid=False, xss=False)
    auth_sent_ctx.update(
        {
            "auth_step": "sent",
            "sent_email_raw": "user@corp.fr",
            "auth_source": "home_hero",
        }
    )
    auth_sent_html = env.get_template("auth.html").render(**auth_sent_ctx)
    assert "Renvoyer un lien" in auth_sent_html
    assert 'name="email" value="user@corp.fr"' in auth_sent_html

    auth_verify_ctx = _sample_context(is_paid=False, xss=False)
    auth_verify_ctx["auth_step"] = "verify"
    assert "← Retour à la connexion" in env.get_template("auth.html").render(**auth_verify_ctx)

    # 3. base.html: Free diagnostic modal, Paid 100% quota banner, Connecteurs badge, outage copy.
    free_ctx = _sample_context(is_paid=False, xss=False)
    free_ctx["catalog_meta"] = CatalogMeta(
        synced_at=datetime(2026, 12, 27, 8, 30, tzinfo=UTC),
        georisques_upstream_ok=False,
    )
    free_html = env.get_template("portfolio.html").render(**free_ctx)
    assert 'id="sidebar-diagnostic-link"' in free_html
    assert 'href="/diagnostic"' in free_html
    assert 'id="free-csv-diagnostic-modal"' not in free_html
    assert "Diagnostic parc" in free_html
    assert "arrêtés de mise en demeure récents (≥ 2025) archivés restent accessibles" in free_html
    assert "vs-inline-xl-only" in free_html
    assert 'data-auto-submit="true"' in free_html

    paid_ctx = _sample_context(is_paid=True, xss=False)
    paid_ctx["kpis"] = PortfolioKpis(
        total_watched=100,
        active_apmd=1,
        overdue=0,
        open=1,
        sanctioned=0,
        critical_30d=1,
        suspension_risk=1,
        lifted=0,
        clear=99,
    )
    paid_html = env.get_template("portfolio.html").render(**paid_ctx)
    assert "Augmenter la capacité →" in paid_html
    assert "Sur cadrage" in paid_html
    assert ">Actif<" not in paid_html
    assert 'id="sidebar-diagnostic-link"' in paid_html
    assert 'id="free-csv-diagnostic-modal"' not in paid_html
    assert 'id="batch-csv-modal"' in paid_html
    assert "Diagnostic parc" in paid_html
    assert "/static/modele_siret_vigilsite.csv" in paid_html

    # Dedicated diagnostic.html renders cleanly with strict CSP (zero style= inline).
    diag_ctx = _sample_context(is_paid=False, xss=False)
    diag_ctx.update(
        {
            "active_nav": "diagnostic",
            "diagnostic_runs": [],
            "selected_diag": None,
            "remaining_runs_24h": 5,
            "daily_diagnostic_limit": 5,
        }
    )
    diag_html = env.get_template("diagnostic.html").render(**diag_ctx)
    assert 'id="diag-upload-card"' in diag_html
    assert "Les SIRET ne sont pas stockés" in diag_html
    assert "style=" not in diag_html

    # Paid empty onboarding omits Free wording and offers batch CSV import.
    paid_empty_ctx = _sample_context(is_paid=True, xss=False)
    paid_empty_ctx["kpis"] = PortfolioKpis(
        total_watched=0,
        active_apmd=0,
        overdue=0,
        open=0,
        sanctioned=0,
        critical_30d=0,
        suspension_risk=0,
        lifted=0,
        clear=0,
    )
    paid_empty_html = env.get_template("portfolio.html").render(**paid_empty_ctx)
    assert "Votre espace gratuit" not in paid_empty_html
    assert 'data-open-csv-modal="true"' in paid_empty_html

    # 4. dossier.html: return_to, pdf_mirror_enabled, deterministic heading, empty states, quantity.
    dossier_ctx = _sample_context(is_paid=False, xss=False)
    base_dossier = dossier_ctx["dossier"]
    assert isinstance(base_dossier, SiteDossier)
    dossier_ctx["return_to"] = "/echeances"
    dossier_ctx["pdf_mirror_enabled"] = False
    dossier_ctx["dossier"] = base_dossier.model_copy(
        update={
            "pdf_doc_id": "0123456789abcdef01234567",
            "ai_summary_model": "deterministic",
            "rubriques": (
                RubriqueDetail(
                    code="1510",
                    alinea="1",
                    nature="Entrepôts",
                    regime="Autorisation",
                    quantity=153500.0,
                    unit="m3",
                ),
            ),
        }
    )
    dossier_html = env.get_template("dossier.html").render(**dossier_ctx)
    assert 'href="/echeances"' in dossier_html
    assert "/dossier/0005205103/pdf/0123456789abcdef01234567" not in dossier_html
    assert "Résumé de veille" in dossier_html
    assert "Synthèse IA" not in dossier_html
    assert "153500 m3" in dossier_html
    assert "153500.0" not in dossier_html
    assert "Fiche Géorisques (AIOT) ↗" in dossier_html
    assert (
        "https://www.georisques.gouv.fr/risques/installations/donnees/details/0005205103"
        in dossier_html
    )

    # Empty non_conformities on OPEN site must NOT display green "Aucune mise en demeure publiée".
    open_no_nc_ctx = _sample_context(is_paid=False, xss=False)
    open_no_nc_ctx["dossier"] = base_dossier.model_copy(
        update={
            "status_code": "OPEN",
            "non_conformities": (),
            "pdf_url": None,
            "pdf_doc_id": None,
            "ai_summary_model": "gemini-2.5-flash",
        }
    )
    open_no_nc_html = env.get_template("dossier.html").render(**open_no_nc_ctx)
    assert "Synthèse IA" in open_no_nc_html
    assert "Aucune mise en demeure publiée" not in open_no_nc_html
    assert "Mise en demeure publiée sans extraction détaillée" in open_no_nc_html
    assert "Format source" not in open_no_nc_html

    # 5. extension.html: Essentiel 75€/900€ (90€ monthly), pilot_60d, zero Parquet, inline error.
    ext_ctx = _sample_context(is_paid=False, xss=False)
    ext_ctx.update(
        {
            "recommended_tier": "essentiel",
            "form_error": "Ne saisissez pas de SIRET.",
            "form_values": {
                "tier": "pilot_60d",
                "billing": "monthly",
                "context_note": "Test pilote",
            },
        }
    )
    ext_html = env.get_template("extension.html").render(**ext_ctx)
    assert "75 € HT" in ext_html
    assert "900 € HT / an" in ext_html
    assert "180 € économisés" in ext_html
    assert "3,00 € / SIRET / mois" in ext_html
    assert "125 € HT" not in ext_html
    assert "1 500 € HT" not in ext_html
    assert "Parquet" not in ext_html
    assert "CSV / JSON" in ext_html
    assert 'value="pilot_60d"' in ext_html
    assert "Cadrer un pilote 60 jours →" in ext_html
    assert "Activé sur cadrage" in ext_html
    assert "Ne saisissez pas de SIRET." in ext_html
    assert "Test pilote" in ext_html
    assert "N'indiquez pas de numéro SIRET dans ce champ." in ext_html
    assert "≥ 2025" in ext_html

    # 6. digest.html, connectors.html, members.html.
    digest_ctx = _sample_context(is_paid=False, xss=False)
    digest_view_obj = digest_ctx["digest_view"]
    assert isinstance(digest_view_obj, DigestSettingsView)
    digest_ctx["digest_view"] = digest_view_obj.model_copy(
        update={
            "preview": digest_view_obj.preview.model_copy(
                update={"total_watched": 3, "highlighted_sites": ()}
            )
        }
    )
    digest_html = env.get_template("digest.html").render(**digest_ctx)
    assert "noreply@auth.vigilsite.com" in digest_html
    assert "veille@vigilsite.com" not in digest_html
    assert 'id="digest-enabled-label"' in digest_html
    assert "Aucune mise en demeure ouverte sur vos 3 établissements suivis" in digest_html

    conn_ctx = _sample_context(is_paid=False, xss=False)
    conn_ctx.update({"form_error": "Erreur test", "form_values": {"tool_note": "Teams HSE"}})
    conn_html = env.get_template("connectors.html").render(**conn_ctx)
    assert "Canary" not in conn_html
    assert "GET /v1/sites/{siret}" in conn_html
    assert "Erreur test" in conn_html
    assert "Teams HSE" in conn_html

    members_html = env.get_template("members.html").render(**_sample_context(is_paid=False))
    assert "vs-input-compact" in members_html

    # 7. Admin templates.
    ov_ctx = _sample_context(is_paid=False, xss=False)
    ov_ctx["catalog_meta"] = CatalogMeta(georisques_upstream_ok=False)
    ov_html = env.get_template("admin/overview.html").render(**ov_ctx)
    assert "Synchro Géorisques en alerte" in ov_html
    assert "≥ 900 € HT/an ou ≥ 90 € HT/mois" in ov_html

    req_html = env.get_template("admin/requests.html").render(**_sample_context(is_paid=False))
    assert "TEAM_ONBOARDING_REQUEST" in req_html
    assert "WORKSPACE_CLOSE_REQUEST" in req_html
    assert 'name="return_status"' in req_html
    assert 'name="return_event_type"' in req_html

    ws_html = env.get_template("admin/workspaces.html").render(**_sample_context(is_paid=False))
    assert 'data-ws-members-lines="alice.secret@cabinet-ssp-demo.fr"' in ws_html
    assert "≥ 900 € HT/an ou ≥ 90 € HT/mois" in ws_html

    # 8. portal.js contracts.
    js_text = (STATIC_DIR / "portal.js").read_text(encoding="utf-8")
    assert "hit.status_masked" in js_text
    assert "/api/csv/diagnostic" in js_text
    assert "pilot_60d" in js_text
    assert "75 € HT" in js_text
    assert "900 € HT" in js_text
    assert "3,60 € / SIRET / mois" in js_text
    assert "data-ws-members-lines" in js_text
    assert "data-auto-submit" in js_text
