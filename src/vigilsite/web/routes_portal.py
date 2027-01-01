"""Authenticated workspace-scoped portal HTML, export, and search routes.

Every handler resolves ``workspace_id`` strictly from ``AuthenticatedContext``
(never from query strings or form fields), enforces CSRF on every ``POST``,
rejects open redirects on ``next_url``, and serves strictly pre-indexed ICPE
catalog records with zero live OCR.
"""

from __future__ import annotations

import json
import logging
import re
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Final, Literal, cast
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Depends, Form, Query, Request, Response
from fastapi.responses import JSONResponse, RedirectResponse
from pydantic import BaseModel, ConfigDict, Field

from vigilsite.domain.models import (
    AuthenticatedContext,
    DiagnosticRunRecord,
    DigestFrequency,
    ProductEventReason,
)
from vigilsite.domain.tiers import TIER_ORDER, TIER_SPECS, TierCode
from vigilsite.exceptions import (
    ForbiddenError,
    NotFoundError,
    QuotaExceededError,
    SwapCapExceededError,
    ValidationError,
    VigilSiteError,
)
from vigilsite.repositories.sqlite_catalog import read_pdf_from_gcs
from vigilsite.services.portfolio_service import MAX_MODAL_BATCH_ADD_SITES
from vigilsite.web.dependencies import (
    build_portal_context,
    clear_session_cookie,
    enforce_api_rate_limit,
    get_catalog_repo,
    get_csv_import_service,
    get_digest_service,
    get_portfolio_service,
    get_services,
    require_authenticated_member,
    require_csrf,
    resolve_flash_message,
)

logger = logging.getLogger(__name__)

router = APIRouter(tags=["portal"])

SAFE_NEXT_URL_PATTERN: Final[re.Pattern[str]] = re.compile(r"^/[A-Za-z0-9/_-]*$")
MAX_NEXT_URL_LENGTH: Final[int] = 128

_ALLOWED_EXTENSION_REASONS: Final[frozenset[str]] = frozenset(
    {
        "",
        "quota",
        "swap_cap",
        "csv_batch",
        "daily_digest",
        "daily_alerts",
        "connectors",
        "members",
        "domain_cap",
        "oem",
    }
)
_ALLOWED_BILLING_PERIODS: Final[frozenset[str]] = frozenset({"annual", "monthly"})
_ALLOWED_DIGEST_FREQS: Final[frozenset[str]] = frozenset({"weekly", "daily"})
_ALLOWED_MEMBER_ACTIONS: Final[frozenset[str]] = frozenset(
    {"add", "remove", "replace", "other", ""}
)

# Static read-only JSON schema preview for `/connecteurs` aligned with
# `sample/sandbox/schemas/openapi.json` (never exposes real customer SIRET lists
# or live API keys pre-GO_GRADUATE).
_STATIC_API_PREVIEW_JSON: Final[str] = json.dumps(
    {
        "endpoint": "GET /v1/sites/{siret}",
        "data": {
            "country_code": "FR",
            "regime_framework": "FR_ICPE",
            "site_id": "0009900001",
            "siret": "99999999900014",
            "siren": "999999999",
            "establishment_name": "EXEMPLE LOGISTIQUE NORD SAS",
            "location": {
                "municipality": "Lille",
                "department": "59",
            },
            "classification": {
                "regime": "AUTORISATION",
                "seveso_status": "NON_SEVESO",
                "is_ied": False,
                "rubriques": ["1510", "2925"],
            },
            "act_type": "APMD_FORMAL_NOTICE",
            "act_date": "2026-10-15",
            "enforcement_status": {
                "code": "OPEN",
                "label_fr": "En cours (sans levée publiée)",
                "earliest_deadline_date": "2027-01-15",
            },
            "financial_exposure": {
                "suspension_risk": True,
            },
            "non_conformities": [
                {
                    "category": "FIRE_SAFETY_SPRINKLER",
                    "severity": "MAJOR",
                    "compliance_deadline_date": "2027-01-15",
                    "source_pdf_page": 2,
                }
            ],
            "source_pdf_url": (
                "https://www.georisques.gouv.fr/webappReport/ws/installations/document/"
                "EXEMPLE_PDF_DOCUMENT_ID#page=2"
            ),
        },
        "meta": {
            "api_version": "v1",
            "schema_url": (
                "https://vigilsite.com/schemas/v1/industrial-regulatory-act.schema.json"
            ),
            "source_attribution": (
                "Données publiques MTE / DREAL et DINUM (Licence Ouverte Etalab v2.0)"
            ),
            "disclaimer": (
                "Synthèse automatisée à titre indicatif : seul l'arrêté PDF officiel "
                "publié sur georisques.gouv.fr fait foi."
            ),
        },
    },
    ensure_ascii=False,
    indent=2,
)


def _resolve_safe_next_url(raw_next: str | None) -> str:
    """Validate an optional redirect target strictly as a safe relative path.

    Blocks protocol-relative URLs (``//evil.com``), full URLs, backslashes,
    path traversal (``..``), control chars, and auth routes.

    Args:
        raw_next: Untrusted ``next_url`` form parameter.

    Returns:
        Validated relative path starting with ``/``, defaulting to ``"/"``.
    """
    if not raw_next:
        return "/"
    cleaned = raw_next.strip()
    if (
        not cleaned
        or len(cleaned) > MAX_NEXT_URL_LENGTH
        or cleaned.startswith("//")
        or "//" in cleaned
        or ".." in cleaned
        or cleaned.startswith("/auth/")
        or SAFE_NEXT_URL_PATTERN.fullmatch(cleaned) is None
    ):
        return "/"
    return cleaned


def _clean_form_text(value: str, *, max_length: int) -> str:
    """Strip CR/LF and control characters from free-text form fields."""
    if "\x00" in value:
        raise ValidationError("Invalid control character in form input.")
    collapsed = value.replace("\r", " ").replace("\n", " ").strip()
    if len(collapsed) > max_length:
        return collapsed[:max_length].rstrip()
    return collapsed


def _notify_founders_canary(
    request: Request,
    ctx: AuthenticatedContext,
    *,
    event_type: str,
    summary: str,
) -> None:
    """Send a best-effort founder Canary email alert (never blocks user flows)."""
    services = get_services(request)
    founders = services.settings.founder_admin_email_set
    if not founders:
        return
    try:
        services.email_sender.send_canary_alert(
            to_emails=founders,
            event_type=event_type,
            workspace_name=ctx.workspace.name,
            summary=f"{summary} (Demandeur : {ctx.user.email_canonical})",
        )
    except VigilSiteError as exc:
        logger.warning("Founder Canary alert %s delivery failed (%s).", event_type, exc.error_code)


def _select_recommended_tier(
    *,
    current_tier: TierCode,
    reason: str,
    requested_tier: str,
) -> TierCode | Literal["pilot_60d"]:
    """Select the highlighted Scenario R tier on ``/offres`` (anchor: ``portfolio``)."""
    cleaned_tier = requested_tier.strip().lower()
    if cleaned_tier == "pilot_60d":
        return "pilot_60d"
    if cleaned_tier in TIER_SPECS and cleaned_tier != "free":
        return cast(TierCode, cleaned_tier)
    if reason == "oem":
        return "oem"
    if reason == "connectors":
        return "enterprise"
    if current_tier == "portfolio":
        return "enterprise"
    if current_tier in {"enterprise", "oem"}:
        return "oem"
    return "portfolio"


def _format_canary_validation_error(exc: ValidationError) -> str:
    """Return a clear French inline validation message for commercial request forms."""
    raw = str(exc)
    if "SIRET" in raw:
        return (
            "Pour préserver la confidentialité de vos établissements, n'indiquez pas de "
            "numéro SIRET à 14 chiffres dans ce formulaire."
        )
    if "null bytes" in raw.lower() or "control character" in raw.lower():
        return "Votre saisie contient des caractères non pris en charge. Vérifiez le texte."
    if "payload_summary" in raw:
        return "Votre message dépasse la longueur maximale autorisée."
    return raw


@router.get("/")
async def get_portfolio(
    request: Request,
    ctx: Annotated[AuthenticatedContext, Depends(require_authenticated_member)],
    q: Annotated[str, Query()] = "",
    status: Annotated[str, Query()] = "ALL",
    dept: Annotated[str, Query()] = "ALL",
    sort: Annotated[str, Query()] = "URGENCY",
    page: Annotated[int, Query(ge=1)] = 1,
    flash: Annotated[str | None, Query()] = None,
    open: Annotated[str | None, Query()] = None,
) -> Response:
    """Render the workspace-scoped ICPE portfolio or 0-SIRET onboarding flow."""
    if (open or "").strip().lower() == "diagnostic":
        return RedirectResponse(url="/diagnostic", status_code=303)

    services = get_services(request)
    portfolio_service = get_portfolio_service(request)
    catalog_repo = get_catalog_repo(request)

    portfolio = portfolio_service.get_portfolio_view(
        ctx,
        query=q,
        status_filter=status,
        dept_filter=dept,
        sort_by=sort,
        page=page,
    )
    quick_suggestions = (
        tuple(catalog_repo.search_sites("", limit=3)) if portfolio.kpis.total_watched == 0 else ()
    )
    flash_msg, flash_tone = resolve_flash_message(flash)

    context = build_portal_context(
        request,
        ctx,
        active_nav="portfolio",
        page_title="Portefeuille ICPE",
        page_subtitle="Suivi des arrêtés de mise en demeure et échéances de votre espace",
        status_filter=portfolio.status_filter,
        flash_message=flash_msg,
        flash_tone=flash_tone,
        portfolio_view=portfolio,
    )
    context.update(
        {
            "portfolio": portfolio,
            "query": portfolio.query,
            "status_filter": portfolio.status_filter,
            "dept_filter": portfolio.dept_filter,
            "sort_by": portfolio.sort_by,
            "quick_suggestions": quick_suggestions,
        }
    )
    return services.templates.TemplateResponse(
        request=request,
        name="portfolio.html",
        context=context,
    )


@router.get("/api/catalog/search")
async def api_catalog_search(
    request: Request,
    ctx: Annotated[AuthenticatedContext, Depends(require_authenticated_member)],
    q: Annotated[str, Query()] = "",
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
) -> JSONResponse:
    """Search the read-only pre-indexed ICPE catalog for the caller's workspace."""
    enforce_api_rate_limit(
        request,
        scope="api:catalog_search",
        subject=ctx.user.user_id,
        limit=120,
        window_seconds=60,
    )
    portfolio_service = get_portfolio_service(request)
    result = portfolio_service.search_catalog_for_workspace(ctx, q, limit=limit)
    if q.strip():
        get_services(request).telemetry_service.record(
            event_name="catalog_searched",
            route_template="/api/catalog/search",
            workspace_id=ctx.workspace.workspace_id,
            tier=ctx.workspace.tier,
            is_founder=ctx.is_founder_admin,
            count=len(result.results),
        )
    return JSONResponse(result.model_dump(mode="json"))


class WatchlistBatchAddPayload(BaseModel):
    """Strict JSON payload for atomic multi-select catalog watchlist addition."""

    model_config = ConfigDict(extra="forbid")

    site_ids: list[str] = Field(min_length=1, max_length=MAX_MODAL_BATCH_ADD_SITES)


@router.post("/api/watchlist/add-batch", dependencies=[Depends(require_csrf)])
async def api_watchlist_add_batch(
    request: Request,
    payload: WatchlistBatchAddPayload,
    ctx: Annotated[AuthenticatedContext, Depends(require_authenticated_member)],
) -> JSONResponse:
    """Atomically add multiple selected pre-indexed ICPE sites to the workspace."""
    enforce_api_rate_limit(
        request,
        scope="mutation:watchlist_add_batch",
        subject=ctx.workspace.workspace_id,
        limit=30,
        window_seconds=60,
    )
    portfolio_service = get_portfolio_service(request)
    telemetry = get_services(request).telemetry_service
    try:
        added_entries, total_watched = portfolio_service.add_sites_batch(
            ctx,
            payload.site_ids,
        )
    except QuotaExceededError:
        telemetry.record(
            event_name="quota_limit_hit",
            route_template="/api/watchlist/add-batch",
            workspace_id=ctx.workspace.workspace_id,
            tier=ctx.workspace.tier,
            is_founder=ctx.is_founder_admin,
            reason="quota",
        )
        raise
    telemetry.record(
        event_name="site_added",
        route_template="/api/watchlist/add-batch",
        workspace_id=ctx.workspace.workspace_id,
        tier=ctx.workspace.tier,
        is_founder=ctx.is_founder_admin,
        reason="batch",
        count=len(added_entries),
    )
    return JSONResponse(
        {
            "added_count": len(added_entries),
            "total_watched": total_watched,
            "siret_limit": ctx.workspace.siret_limit,
        }
    )


@router.post("/watchlist/add", dependencies=[Depends(require_csrf)])
async def post_watchlist_add(
    request: Request,
    ctx: Annotated[AuthenticatedContext, Depends(require_authenticated_member)],
    site_id: Annotated[str, Form()],
    next_url: Annotated[str | None, Form()] = None,
) -> Response:
    """Add a pre-indexed ICPE site to the authenticated workspace's watchlist."""
    enforce_api_rate_limit(
        request,
        scope="mutation:watchlist_add",
        subject=ctx.workspace.workspace_id,
        limit=60,
        window_seconds=60,
    )
    portfolio_service = get_portfolio_service(request)
    telemetry = get_services(request).telemetry_service
    safe_next = _resolve_safe_next_url(next_url)

    try:
        portfolio_service.add_site(ctx, site_id)
    except QuotaExceededError:
        telemetry.record(
            event_name="quota_limit_hit",
            route_template="/watchlist/add",
            workspace_id=ctx.workspace.workspace_id,
            tier=ctx.workspace.tier,
            is_founder=ctx.is_founder_admin,
            reason="quota",
        )
        return RedirectResponse(url="/offres?reason=quota", status_code=303)

    telemetry.record(
        event_name="site_added",
        route_template="/watchlist/add",
        workspace_id=ctx.workspace.workspace_id,
        tier=ctx.workspace.tier,
        is_founder=ctx.is_founder_admin,
        reason="single",
        count=1,
    )
    return RedirectResponse(url=f"{safe_next}?flash=site_added", status_code=303)


@router.post("/watchlist/remove", dependencies=[Depends(require_csrf)])
async def post_watchlist_remove(
    request: Request,
    ctx: Annotated[AuthenticatedContext, Depends(require_authenticated_member)],
    site_id: Annotated[str, Form()],
) -> Response:
    """Remove a watched site from the caller's workspace enforcing swap caps."""
    enforce_api_rate_limit(
        request,
        scope="mutation:watchlist_remove",
        subject=ctx.workspace.workspace_id,
        limit=30,
        window_seconds=60,
    )
    portfolio_service = get_portfolio_service(request)
    telemetry = get_services(request).telemetry_service
    try:
        swap_event = portfolio_service.remove_site(ctx, site_id)
    except SwapCapExceededError:
        telemetry.record(
            event_name="swap_cap_hit",
            route_template="/watchlist/remove",
            workspace_id=ctx.workspace.workspace_id,
            tier=ctx.workspace.tier,
            is_founder=ctx.is_founder_admin,
            reason="swap_cap",
        )
        return RedirectResponse(url="/offres?reason=swap_cap", status_code=303)

    telemetry.record(
        event_name="site_removed",
        route_template="/watchlist/remove",
        workspace_id=ctx.workspace.workspace_id,
        tier=ctx.workspace.tier,
        is_founder=ctx.is_founder_admin,
        reason="typo_grace" if swap_event.is_typo_grace else "single",
        count=1,
    )
    flash_key = "site_removed_grace" if swap_event.is_typo_grace else "site_removed"
    return RedirectResponse(url=f"/?flash={flash_key}", status_code=303)


@router.get("/dossier/{site_id}")
async def get_site_dossier(
    request: Request,
    site_id: str,
    ctx: Annotated[AuthenticatedContext, Depends(require_authenticated_member)],
    flash: Annotated[str | None, Query()] = None,
    return_to: Annotated[str | None, Query()] = None,
) -> Response:
    """Render the full-page DREAL establishment dossier strictly for watched sites."""
    services = get_services(request)
    portfolio_service = get_portfolio_service(request)

    dossier, is_watched, eligible_for_typo_grace = portfolio_service.get_site_dossier(ctx, site_id)
    if not is_watched:
        # P0-7: prevent Free-tier 5-SIRET bypass via direct /dossier/{site_id} URL access.
        return RedirectResponse(url="/?flash=dossier_watch_required", status_code=303)

    services.telemetry_service.record(
        event_name="dossier_viewed",
        route_template="/dossier/{site_id}",
        workspace_id=ctx.workspace.workspace_id,
        tier=ctx.workspace.tier,
        is_founder=ctx.is_founder_admin,
    )
    safe_return_to = _resolve_safe_next_url(return_to)
    flash_msg, flash_tone = resolve_flash_message(flash)

    subtitle_loc = f"{dossier.city} ({dossier.dept})" if dossier.city else dossier.dept
    context = build_portal_context(
        request,
        ctx,
        active_nav="portfolio",
        page_title=dossier.name,
        page_subtitle=f"Fiche DREAL · {subtitle_loc}" if subtitle_loc else "Fiche DREAL",
        flash_message=flash_msg,
        flash_tone=flash_tone,
    )
    context.update(
        {
            "dossier": dossier,
            "is_watched": is_watched,
            "eligible_for_typo_grace": eligible_for_typo_grace,
            "return_to": safe_return_to,
        }
    )
    return services.templates.TemplateResponse(
        request=request,
        name="dossier.html",
        context=context,
    )


@router.get("/dossier/{site_id}/pdf/{doc_id}")
async def get_mirrored_pdf(
    request: Request,
    site_id: str,
    doc_id: str,
    ctx: Annotated[AuthenticatedContext, Depends(require_authenticated_member)],
) -> Response:
    """Stream an authenticated, private-GCS mirrored official Géorisques PDF.

    Requires ``site_id`` to be watched in the caller's workspace (P0-7) BEFORE
    resolving SQLite paths or reading GCS, enforces workspace-scoped rate
    limiting (30 PDFs / 15 min), and resolves the immutable GCS object strictly
    from the read-only SQLite dossier so user inputs can never traverse paths.
    """
    services = get_services(request)
    if not services.settings.pdf_mirror_enabled:
        raise NotFoundError("Mirrored PDF archive is disabled.")

    # P0-7: verify watchlist membership before touching catalog PDF metadata or GCS.
    if services.tenant_repo.get_watchlist_entry(ctx.workspace.workspace_id, site_id) is None:
        raise ForbiddenError(
            "Ajoutez cet établissement à votre portefeuille pour accéder à l'arrêté PDF."
        )

    enforce_api_rate_limit(
        request,
        scope="pdf:mirror",
        subject=ctx.workspace.workspace_id,
        limit=30,
        window_seconds=900,
    )

    catalog_repo = get_catalog_repo(request)
    resolved = catalog_repo.resolve_site_pdf(site_id, doc_id)
    if resolved is None:
        raise NotFoundError("Mirrored PDF not found for this establishment.")

    gcs_object, safe_filename = resolved
    pdf_bytes = read_pdf_from_gcs(
        services.settings.catalog_gcs_bucket,
        gcs_object,
        storage_client=services.pdf_storage_client,
    )
    services.telemetry_service.record(
        event_name="pdf_opened",
        route_template="/dossier/{site_id}/pdf/{doc_id}",
        workspace_id=ctx.workspace.workspace_id,
        tier=ctx.workspace.tier,
        is_founder=ctx.is_founder_admin,
    )

    # TODO(security): Serving inline (rather than Content-Disposition: attachment)
    # is required to preserve browser #page=N legal citation deep-links. Risk is
    # bounded because payloads are strictly read-only French government PDFs
    # fetched from georisques.gouv.fr, validated for %PDF- magic bytes and <= 15 MiB,
    # authenticated, rate-limited, and served with X-Content-Type-Options: nosniff,
    # X-Frame-Options: DENY, X-Robots-Tag: noindex, and strict PDF CSP.
    # CDR active-content stripping / malware scanning deferred post-GO_GRADUATE.
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'inline; filename="{safe_filename}"',
            "Cache-Control": "private, max-age=3600",
        },
    )


@router.get("/echeances")
async def get_deadlines(
    request: Request,
    ctx: Annotated[AuthenticatedContext, Depends(require_authenticated_member)],
    horizon: Annotated[str, Query()] = "ALL",
    dept: Annotated[str, Query()] = "ALL",
    q: Annotated[str, Query()] = "",
    flash: Annotated[str | None, Query()] = None,
) -> Response:
    """Render compliance deadlines scoped strictly to the caller's workspace."""
    services = get_services(request)
    portfolio_service = get_portfolio_service(request)

    deadlines = portfolio_service.list_deadlines(ctx, horizon=horizon, dept=dept, query=q)
    all_deadlines = portfolio_service.list_deadlines(ctx, horizon="ALL", dept="ALL", query="")
    available_depts = sorted({entry.dept.strip().upper() for entry in all_deadlines if entry.dept})

    normalized_horizon = horizon.strip().upper() or "ALL"
    normalized_dept = dept.strip().upper() or "ALL"
    flash_msg, flash_tone = resolve_flash_message(flash)

    context = build_portal_context(
        request,
        ctx,
        active_nav="deadlines",
        page_title="Échéances réglementaires",
        page_subtitle="Calendrier des prescriptions issues des arrêtés de mise en demeure",
        flash_message=flash_msg,
        flash_tone=flash_tone,
    )
    context.update(
        {
            "deadlines": deadlines,
            "horizon": normalized_horizon,
            "dept_filter": normalized_dept,
            "query": q.strip(),
            "available_depts": available_depts,
        }
    )
    return services.templates.TemplateResponse(
        request=request,
        name="deadlines.html",
        context=context,
    )


@router.get("/exports/sites.csv")
async def export_sites_csv(
    request: Request,
    ctx: Annotated[AuthenticatedContext, Depends(require_authenticated_member)],
    q: Annotated[str, Query()] = "",
    status: Annotated[str, Query()] = "ALL",
    dept: Annotated[str, Query()] = "ALL",
    sort: Annotated[str, Query()] = "URGENCY",
) -> Response:
    """Download the caller workspace's filtered portfolio as formula-safe CSV."""
    enforce_api_rate_limit(
        request,
        scope="export:sites_csv",
        subject=ctx.user.user_id,
        limit=60,
        window_seconds=60,
    )
    portfolio_service = get_portfolio_service(request)
    csv_text = portfolio_service.export_portfolio_csv(
        ctx,
        query=q,
        status_filter=status,
        dept_filter=dept,
        sort_by=sort,
    )
    get_services(request).telemetry_service.record(
        event_name="csv_exported",
        route_template="/exports/sites.csv",
        workspace_id=ctx.workspace.workspace_id,
        tier=ctx.workspace.tier,
        is_founder=ctx.is_founder_admin,
        reason="sites",
        count=max(0, len(csv_text.splitlines()) - 1),
    )
    return Response(
        content=csv_text,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="vigilsite_sites.csv"'},
    )


@router.get("/exports/echeances.csv")
async def export_deadlines_csv(
    request: Request,
    ctx: Annotated[AuthenticatedContext, Depends(require_authenticated_member)],
    horizon: Annotated[str, Query()] = "ALL",
    dept: Annotated[str, Query()] = "ALL",
    q: Annotated[str, Query()] = "",
) -> Response:
    """Download the caller workspace's filtered deadlines as formula-safe CSV."""
    enforce_api_rate_limit(
        request,
        scope="export:deadlines_csv",
        subject=ctx.user.user_id,
        limit=60,
        window_seconds=60,
    )
    portfolio_service = get_portfolio_service(request)
    csv_text = portfolio_service.export_deadlines_csv(
        ctx,
        horizon=horizon,
        dept=dept,
        query=q,
    )
    get_services(request).telemetry_service.record(
        event_name="csv_exported",
        route_template="/exports/echeances.csv",
        workspace_id=ctx.workspace.workspace_id,
        tier=ctx.workspace.tier,
        is_founder=ctx.is_founder_admin,
        reason="deadlines",
        count=max(0, len(csv_text.splitlines()) - 1),
    )
    return Response(
        content=csv_text,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="vigilsite_echeances.csv"'},
    )


@router.post("/onboarding/team-request", dependencies=[Depends(require_csrf)])
async def post_onboarding_team_request(
    request: Request,
    ctx: Annotated[AuthenticatedContext, Depends(require_authenticated_member)],
    emails: Annotated[str, Form()] = "",
) -> Response:
    """Record an optional Step 2 onboarding team-workspace request."""
    enforce_api_rate_limit(
        request,
        scope="canary_submit",
        subject=ctx.workspace.workspace_id,
        limit=5,
        window_seconds=900,
    )
    portfolio_service = get_portfolio_service(request)
    cleaned_emails = _clean_form_text(emails, max_length=1000)
    if not cleaned_emails:
        raise ValidationError("Indiquez au moins une adresse email professionnelle.")

    summary = f"Demande d'espace partagé (onboarding) — contacts : {cleaned_emails}"
    portfolio_service.submit_canary_request(
        ctx,
        event_type="TEAM_ONBOARDING_REQUEST",
        payload_summary=summary,
        suggested_tier="essentiel",
    )
    _notify_founders_canary(
        request,
        ctx,
        event_type="TEAM_ONBOARDING_REQUEST",
        summary=summary,
    )
    return RedirectResponse(url="/?flash=team_req_ok", status_code=303)


@router.get("/alertes")
async def get_alerts(
    request: Request,
    ctx: Annotated[AuthenticatedContext, Depends(require_authenticated_member)],
    flash: Annotated[str | None, Query()] = None,
) -> Response:
    """Render workspace email digest settings and preview."""
    services = get_services(request)
    digest_service = get_digest_service(request)
    digest_view = digest_service.get_digest_settings(ctx)
    flash_msg, flash_tone = resolve_flash_message(flash)

    context = build_portal_context(
        request,
        ctx,
        active_nav="digest",
        page_title="Alertes email",
        page_subtitle="Synthèse périodique des arrêtés et échéances de votre espace",
        flash_message=flash_msg,
        flash_tone=flash_tone,
    )
    context["digest_view"] = digest_view
    return services.templates.TemplateResponse(
        request=request,
        name="digest.html",
        context=context,
    )


@router.post("/alertes", dependencies=[Depends(require_csrf)])
async def post_alerts(
    request: Request,
    ctx: Annotated[AuthenticatedContext, Depends(require_authenticated_member)],
    digest_enabled: Annotated[str, Form()] = "false",
    digest_freq: Annotated[str, Form()] = "weekly",
) -> Response:
    """Update workspace email digest activation and frequency."""
    enforce_api_rate_limit(
        request,
        scope="mutation:digest_update",
        subject=ctx.workspace.workspace_id,
        limit=20,
        window_seconds=300,
    )
    digest_service = get_digest_service(request)
    enabled = digest_enabled.strip().lower() in {"true", "1", "on", "yes"}
    freq_clean = digest_freq.strip().lower()
    if freq_clean not in _ALLOWED_DIGEST_FREQS:
        raise ValidationError("Fréquence d'alerte invalide.")

    digest_service.update_digest_preferences(
        ctx,
        digest_enabled=enabled,
        digest_freq=cast(DigestFrequency, freq_clean),
    )
    digest_reason: ProductEventReason = (
        "paused" if not enabled else ("daily" if freq_clean == "daily" else "weekly")
    )
    get_services(request).telemetry_service.record(
        event_name="digest_settings_updated",
        route_template="/alertes",
        workspace_id=ctx.workspace.workspace_id,
        tier=ctx.workspace.tier,
        is_founder=ctx.is_founder_admin,
        reason=digest_reason,
    )
    return RedirectResponse(url="/alertes?flash=digest_saved", status_code=303)


@router.get("/connecteurs")
async def get_connectors(
    request: Request,
    ctx: Annotated[AuthenticatedContext, Depends(require_authenticated_member)],
    flash: Annotated[str | None, Query()] = None,
) -> Response:
    """Render the gated Connectors and read-only JSON schema preview page."""
    services = get_services(request)
    flash_msg, flash_tone = resolve_flash_message(flash)

    context = build_portal_context(
        request,
        ctx,
        active_nav="connectors",
        page_title="Connecter vos outils",
        page_subtitle="Alertes Teams / Slack, flux CRM / EHS et accès API / MCP sur cadrage",
        flash_message=flash_msg,
        flash_tone=flash_tone,
    )
    context["api_preview_json"] = _STATIC_API_PREVIEW_JSON
    context["form_error"] = None
    context["form_values"] = {}
    services.telemetry_service.record(
        event_name="connectors_viewed",
        route_template="/connecteurs",
        workspace_id=ctx.workspace.workspace_id,
        tier=ctx.workspace.tier,
        is_founder=ctx.is_founder_admin,
        reason="connectors",
    )
    return services.templates.TemplateResponse(
        request=request,
        name="connectors.html",
        context=context,
    )


@router.post("/connecteurs", dependencies=[Depends(require_csrf)])
async def post_connectors(
    request: Request,
    ctx: Annotated[AuthenticatedContext, Depends(require_authenticated_member)],
    mode: Annotated[str, Form()] = "",
    volume: Annotated[str, Form()] = "",
    tool_note: Annotated[str, Form()] = "",
) -> Response:
    """Record a commercial API / Webhook / Connector extension request."""
    enforce_api_rate_limit(
        request,
        scope="canary_submit",
        subject=ctx.workspace.workspace_id,
        limit=5,
        window_seconds=900,
    )
    services = get_services(request)
    portfolio_service = get_portfolio_service(request)
    form_values = {
        "mode": mode.strip(),
        "volume": volume.strip(),
        "tool_note": tool_note,
    }

    try:
        clean_mode = _clean_form_text(mode, max_length=120) or "Non précisé"
        clean_volume = _clean_form_text(volume, max_length=120) or "Non précisé"
        clean_note = _clean_form_text(tool_note, max_length=1200)

        summary = f"Connecteurs — Mode : {clean_mode} · Volume : {clean_volume}"
        if clean_note:
            summary = f"{summary} · Besoin : {clean_note}"

        lowered = f"{clean_mode} {clean_volume}".lower()
        suggested: TierCode = "enterprise"
        if "oem" in lowered or "500+" in lowered:
            suggested = "oem"
        elif "teams" in lowered or "slack" in lowered:
            suggested = "portfolio"

        portfolio_service.submit_canary_request(
            ctx,
            event_type="API_ACCESS_REQUEST",
            payload_summary=summary,
            suggested_tier=suggested,
        )
    except ValidationError as exc:
        context = build_portal_context(
            request,
            ctx,
            active_nav="connectors",
            page_title="Connecter vos outils",
            page_subtitle="Alertes Teams / Slack, flux CRM / EHS et accès API / MCP sur cadrage",
        )
        context["api_preview_json"] = _STATIC_API_PREVIEW_JSON
        context["form_error"] = _format_canary_validation_error(exc)
        context["form_values"] = form_values
        return services.templates.TemplateResponse(
            request=request,
            name="connectors.html",
            context=context,
            status_code=400,
        )

    _notify_founders_canary(
        request,
        ctx,
        event_type="API_ACCESS_REQUEST",
        summary=summary,
    )
    services.telemetry_service.record(
        event_name="upgrade_request_submitted",
        route_template="/connecteurs",
        workspace_id=ctx.workspace.workspace_id,
        tier=ctx.workspace.tier,
        is_founder=ctx.is_founder_admin,
        reason="oem" if suggested == "oem" else "api",
    )
    return RedirectResponse(url="/connecteurs?flash=connector_req_ok", status_code=303)


@router.get("/membres")
async def get_members(
    request: Request,
    ctx: Annotated[AuthenticatedContext, Depends(require_authenticated_member)],
    flash: Annotated[str | None, Query()] = None,
) -> Response:
    """Render authorized workspace members, team requests, and RGPD controls."""
    services = get_services(request)
    members = services.tenant_repo.list_workspace_members(ctx.workspace.workspace_id)
    flash_msg, flash_tone = resolve_flash_message(flash)

    context = build_portal_context(
        request,
        ctx,
        active_nav="members",
        page_title="Membres et espace",
        page_subtitle="Accès nominatifs autorisés sur votre espace isolé",
        flash_message=flash_msg,
        flash_tone=flash_tone,
    )
    context["members"] = members
    return services.templates.TemplateResponse(
        request=request,
        name="members.html",
        context=context,
    )


@router.post("/membres/demande", dependencies=[Depends(require_csrf)])
async def post_members_request(
    request: Request,
    ctx: Annotated[AuthenticatedContext, Depends(require_authenticated_member)],
    action_type: Annotated[str, Form()] = "",
    emails: Annotated[str, Form()] = "",
    note: Annotated[str, Form()] = "",
) -> Response:
    """Record a team member addition, removal, or replacement request."""
    if not ctx.workspace.is_paid:
        raise ForbiddenError("La gestion multi-membres est réservée aux espaces payants.")
    enforce_api_rate_limit(
        request,
        scope="canary_submit",
        subject=ctx.workspace.workspace_id,
        limit=5,
        window_seconds=900,
    )
    portfolio_service = get_portfolio_service(request)
    clean_action = _clean_form_text(action_type, max_length=64).lower()
    if clean_action not in _ALLOWED_MEMBER_ACTIONS:
        clean_action = "other"
    clean_emails = _clean_form_text(emails, max_length=800)
    clean_note = _clean_form_text(note, max_length=800)
    if not clean_emails and not clean_note:
        raise ValidationError("Précisez les adresses email ou le motif de votre demande.")

    summary = f"Gestion membres ({clean_action or 'demande'})"
    if clean_emails:
        summary = f"{summary} — Emails : {clean_emails}"
    if clean_note:
        summary = f"{summary} — Note : {clean_note}"

    portfolio_service.submit_canary_request(
        ctx,
        event_type="TEAM_MEMBERS_REQUEST",
        payload_summary=summary,
    )
    _notify_founders_canary(
        request,
        ctx,
        event_type="TEAM_MEMBERS_REQUEST",
        summary=summary,
    )
    return RedirectResponse(url="/membres?flash=members_req_ok", status_code=303)


@router.post("/membres/cloture", dependencies=[Depends(require_csrf)])
async def post_workspace_close_request(
    request: Request,
    ctx: Annotated[AuthenticatedContext, Depends(require_authenticated_member)],
) -> Response:
    """Record a verified manual workspace closure request for shared/paid spaces."""
    if not ctx.workspace.is_paid:
        raise ForbiddenError(
            "La demande de clôture vérifiée est réservée aux espaces partagés payants."
        )
    enforce_api_rate_limit(
        request,
        scope="canary_submit",
        subject=ctx.workspace.workspace_id,
        limit=5,
        window_seconds=900,
    )
    portfolio_service = get_portfolio_service(request)
    summary = (
        f"Demande de clôture vérifiée de l'espace '{ctx.workspace.name}' "
        f"(palier : {ctx.workspace.tier})."
    )
    portfolio_service.submit_canary_request(
        ctx,
        event_type="WORKSPACE_CLOSE_REQUEST",
        payload_summary=summary,
    )
    _notify_founders_canary(
        request,
        ctx,
        event_type="WORKSPACE_CLOSE_REQUEST",
        summary=summary,
    )
    return RedirectResponse(url="/membres?flash=close_req_ok", status_code=303)


@router.post("/membres/supprimer-espace", dependencies=[Depends(require_csrf)])
async def post_delete_free_workspace(
    request: Request,
    ctx: Annotated[AuthenticatedContext, Depends(require_authenticated_member)],
    confirm_text: Annotated[str, Form()] = "",
) -> Response:
    """Self-serve RGPD deletion strictly restricted to Free workspaces (``SUPPRIMER``)."""
    enforce_api_rate_limit(
        request,
        scope="mutation:rgpd_delete",
        subject=ctx.workspace.workspace_id,
        limit=5,
        window_seconds=900,
    )
    services = get_services(request)
    portfolio_service = get_portfolio_service(request)

    try:
        portfolio_service.delete_own_free_workspace(ctx, confirm_text=confirm_text)
    except ValidationError:
        members = services.tenant_repo.list_workspace_members(ctx.workspace.workspace_id)
        flash_msg, flash_tone = resolve_flash_message("rgpd_confirm_invalid")
        context = build_portal_context(
            request,
            ctx,
            active_nav="members",
            page_title="Membres et espace",
            page_subtitle="Accès nominatifs autorisés sur votre espace isolé",
            flash_message=flash_msg,
            flash_tone=flash_tone,
        )
        context["members"] = members
        return services.templates.TemplateResponse(
            request=request,
            name="members.html",
            context=context,
            status_code=400,
        )

    response = RedirectResponse(url="/connexion?notice=deleted_rgpd", status_code=303)
    clear_session_cookie(response, services.settings)
    return response


@router.get("/offres")
async def get_extension(
    request: Request,
    ctx: Annotated[AuthenticatedContext, Depends(require_authenticated_member)],
    reason: Annotated[str, Query()] = "",
    tier: Annotated[str, Query()] = "",
    flash: Annotated[str | None, Query()] = None,
) -> Response:
    """Render the Scenario R extension and pilot request page (zero online billing)."""
    services = get_services(request)
    clean_reason = reason.strip().lower()
    if clean_reason not in _ALLOWED_EXTENSION_REASONS:
        clean_reason = ""

    recommended_tier = _select_recommended_tier(
        current_tier=ctx.workspace.tier,
        reason=clean_reason,
        requested_tier=tier,
    )
    flash_msg, flash_tone = resolve_flash_message(flash)

    context = build_portal_context(
        request,
        ctx,
        active_nav="extension",
        page_title="Extension et tarifs",
        page_subtitle="Capacité SIRET, alertes J+1, import CSV en lot et intégrations",
        flash_message=flash_msg,
        flash_tone=flash_tone,
    )
    context.update(
        {
            "context_reason": clean_reason,
            "recommended_tier": recommended_tier,
            "form_error": None,
            "form_values": {},
        }
    )
    ext_reason = cast(ProductEventReason, clean_reason) if clean_reason else None
    services.telemetry_service.record(
        event_name="extension_viewed",
        route_template="/offres",
        workspace_id=ctx.workspace.workspace_id,
        tier=ctx.workspace.tier,
        is_founder=ctx.is_founder_admin,
        reason=ext_reason,
    )
    return services.templates.TemplateResponse(
        request=request,
        name="extension.html",
        context=context,
    )


@router.post("/offres", dependencies=[Depends(require_csrf)])
async def post_extension(
    request: Request,
    ctx: Annotated[AuthenticatedContext, Depends(require_authenticated_member)],
    tier: Annotated[str, Form()] = "portfolio",
    volume: Annotated[str, Form()] = "",
    need: Annotated[str, Form()] = "",
    billing: Annotated[str, Form()] = "annual",
    context_note: Annotated[str, Form()] = "",
) -> Response:
    """Record a commercial extension or 60-day pilot request (no online checkout)."""
    enforce_api_rate_limit(
        request,
        scope="canary_submit",
        subject=ctx.workspace.workspace_id,
        limit=5,
        window_seconds=900,
    )
    services = get_services(request)
    portfolio_service = get_portfolio_service(request)

    tier_clean = tier.strip().lower()
    billing_clean = billing.strip().lower()
    if billing_clean not in _ALLOWED_BILLING_PERIODS:
        billing_clean = "annual"

    form_values = {
        "tier": tier_clean,
        "volume": volume.strip(),
        "need": need.strip(),
        "billing": billing_clean,
        "context_note": context_note,
    }

    try:
        clean_volume = _clean_form_text(volume, max_length=120) or "Non précisé"
        clean_need = _clean_form_text(need, max_length=160) or "Extension de veille"
        clean_note = _clean_form_text(context_note, max_length=1000)

        if tier_clean == "pilot_60d":
            suggested_tier: TierCode = "portfolio"
            summary = (
                f"Demande de pilote dédié 60 jours ({billing_clean}) "
                f"· Volume : {clean_volume} · Besoin : {clean_need}"
            )
        else:
            if tier_clean not in TIER_SPECS or tier_clean == "free":
                raise ValidationError("Palier d'extension invalide.")
            selected_tier = cast(TierCode, tier_clean)
            if ctx.workspace.is_paid and TIER_ORDER.index(selected_tier) < TIER_ORDER.index(
                ctx.workspace.tier
            ):
                raise ValidationError(
                    "Votre espace dispose déjà d'un palier supérieur. Choisissez un palier "
                    "supérieur, un pilote dédié ou contactez-nous pour ajuster votre abonnement."
                )
            suggested_tier = selected_tier
            summary = (
                f"Demande d'extension — Palier : {selected_tier} ({billing_clean}) "
                f"· Volume : {clean_volume} · Besoin : {clean_need}"
            )

        if clean_note:
            summary = f"{summary} · Contexte : {clean_note}"

        portfolio_service.submit_canary_request(
            ctx,
            event_type="UPGRADE_REQUEST",
            payload_summary=summary,
            suggested_tier=suggested_tier,
        )
    except ValidationError as exc:
        recommended = _select_recommended_tier(
            current_tier=ctx.workspace.tier,
            reason="",
            requested_tier=tier_clean if tier_clean != "pilot_60d" else "",
        )
        context = build_portal_context(
            request,
            ctx,
            active_nav="extension",
            page_title="Extension et tarifs",
            page_subtitle="Capacité SIRET, alertes J+1, import CSV en lot et intégrations",
        )
        context.update(
            {
                "context_reason": "",
                "recommended_tier": recommended,
                "form_error": _format_canary_validation_error(exc),
                "form_values": form_values,
            }
        )
        return services.templates.TemplateResponse(
            request=request,
            name="extension.html",
            context=context,
            status_code=400,
        )

    _notify_founders_canary(
        request,
        ctx,
        event_type="UPGRADE_REQUEST",
        summary=summary,
    )
    submit_reason: ProductEventReason | None = (
        "pilot_60d" if tier_clean == "pilot_60d" else ("oem" if suggested_tier == "oem" else None)
    )
    services.telemetry_service.record(
        event_name="upgrade_request_submitted",
        route_template="/offres",
        workspace_id=ctx.workspace.workspace_id,
        tier=ctx.workspace.tier,
        is_founder=ctx.is_founder_admin,
        reason=submit_reason,
    )
    return RedirectResponse(url="/offres?flash=upgrade_req_ok", status_code=303)


_PARIS_TZ: Final[ZoneInfo] = ZoneInfo("Europe/Paris")
_DIAGNOSTIC_DAILY_LIMIT: Final[int] = 5


def _format_pct_fr(part: int | None, total: int) -> str:
    """Format a French percentage string (e.g. ``11,4 %``) safely."""
    if part is None or total <= 0:
        return "0 %"
    pct_val = (part * 100.0) / total
    return f"{pct_val:.1f}".replace(".", ",") + " %"


def _format_paris_stamp(dt: datetime) -> str:
    """Format a UTC datetime into ``DD/MM/YYYY · HHhMM`` in Europe/Paris."""
    local_dt = dt.astimezone(_PARIS_TZ)
    return local_dt.strftime("%d/%m/%Y · %Hh%M")


def _compute_direct_icpe_sirets(run: DiagnosticRunRecord) -> int:
    """Count unique valid input SIRETs that matched an ICPE establishment directly.

    Every unique valid SIRET in ``_parse_and_diagnose`` falls into exactly one
    disjoint bucket: direct ICPE match, HQ SIREN fallback, or unknown. Deriving
    the direct count from persisted run fields guarantees backward compatibility
    with existing Firestore snapshots without any schema migration.
    """
    return max(0, run.valid_sirets_count - run.hq_siren_detected_count - run.unknown_count)


def _compute_coverage_segments(run: DiagnosticRunRecord) -> dict[str, int]:
    """Compute non-overlapping SVG bar offsets (0..100) from disjoint input buckets."""
    direct_hits = _compute_direct_icpe_sirets(run)
    hq_hits = max(0, run.hq_siren_detected_count)
    unknown_hits = max(0, run.unknown_count)
    invalid_hits = max(0, run.invalid_count)
    denom = direct_hits + hq_hits + unknown_hits + invalid_hits
    if denom <= 0:
        return {
            "x_icpe": 0,
            "w_icpe": 0,
            "x_hq": 0,
            "w_hq": 0,
            "x_unk": 0,
            "w_unk": 0,
            "x_inv": 0,
            "w_inv": 0,
        }

    raw_counts = [direct_hits, hq_hits, unknown_hits, invalid_hits]
    widths = [round((count * 100) / denom) if count > 0 else 0 for count in raw_counts]
    for idx, count in enumerate(raw_counts):
        if count > 0 and widths[idx] < 2:
            widths[idx] = 2

    # Rebalance rounding drift against the largest segment so sum(widths) == 100
    # while preserving a 2% minimum sliver for every non-zero input bucket.
    drift = sum(widths) - 100
    if drift != 0:
        order = sorted(range(4), key=lambda i: widths[i], reverse=True)
        for idx in order:
            if drift == 0:
                break
            if drift > 0:
                min_w = 2 if raw_counts[idx] > 0 else 0
                take = min(drift, max(0, widths[idx] - min_w))
                widths[idx] -= take
                drift -= take
            else:
                widths[idx] -= drift
                drift = 0

    w_icpe, w_hq, w_unk, w_inv = widths
    return {
        "x_icpe": 0,
        "w_icpe": w_icpe,
        "x_hq": w_icpe,
        "w_hq": w_hq,
        "x_unk": w_icpe + w_hq,
        "w_unk": w_unk,
        "x_inv": w_icpe + w_hq + w_unk,
        "w_inv": w_inv,
    }


@router.get("/diagnostic")
async def get_diagnostic_page(
    request: Request,
    ctx: Annotated[AuthenticatedContext, Depends(require_authenticated_member)],
    run: Annotated[str | None, Query()] = None,
    flash: Annotated[str | None, Query()] = None,
) -> Response:
    """Render the dedicated workspace-scoped portfolio diagnostic & history page."""
    services = get_services(request)
    csv_service = get_csv_import_service(request)
    runs = csv_service.list_diagnostic_runs(ctx, limit=50)

    selected_run: DiagnosticRunRecord | None = None
    if run:
        selected_run = csv_service.get_diagnostic_run(ctx, run)
    if selected_run is None and runs:
        selected_run = runs[0]

    now_utc = datetime.now(UTC)
    cutoff_24h = now_utc - timedelta(hours=24)
    runs_last_24h = sum(1 for item in runs if item.created_at >= cutoff_24h)
    remaining_runs_24h = max(0, _DIAGNOSTIC_DAILY_LIMIT - runs_last_24h)

    run_rows = [
        {
            "run": item,
            "created_fr": _format_paris_stamp(item.created_at),
            "apmd_pct": _format_pct_fr(item.apmd_active_count, item.matched_icpe_count),
            "is_selected": selected_run is not None and item.run_id == selected_run.run_id,
        }
        for item in runs
    ]

    selected_view: dict[str, Any] | None = None
    if selected_run is not None:
        direct_icpe_sirets = _compute_direct_icpe_sirets(selected_run)
        covered_sirets = min(
            selected_run.valid_sirets_count,
            direct_icpe_sirets + max(0, selected_run.hq_siren_detected_count),
        )
        expanded_via_siren_sites = (
            max(0, selected_run.matched_icpe_count - direct_icpe_sirets)
            if selected_run.hq_siren_detected_count > 0
            else 0
        )
        selected_view = {
            "run": selected_run,
            "created_fr": _format_paris_stamp(selected_run.created_at),
            "is_stale": (now_utc - selected_run.created_at) >= timedelta(hours=24),
            "direct_icpe_sirets": direct_icpe_sirets,
            "covered_sirets_count": covered_sirets,
            "expanded_via_siren_sites": expanded_via_siren_sites,
            "matched_pct": _format_pct_fr(
                covered_sirets,
                selected_run.valid_sirets_count,
            ),
            "apmd_pct": _format_pct_fr(
                selected_run.apmd_active_count,
                selected_run.matched_icpe_count,
            ),
            "overdue_pct": _format_pct_fr(
                selected_run.overdue_count,
                selected_run.matched_icpe_count,
            ),
            "suspension_pct": _format_pct_fr(
                selected_run.suspension_risk_count,
                selected_run.matched_icpe_count,
            ),
            "lifted_pct": _format_pct_fr(
                selected_run.lifted_count,
                selected_run.matched_icpe_count,
            ),
            "bar": _compute_coverage_segments(selected_run),
        }

    flash_msg, flash_tone = resolve_flash_message(flash)
    context = build_portal_context(
        request,
        ctx,
        active_nav="diagnostic",
        page_title="Diagnostic parc",
        page_subtitle=(
            "Mesurez l'exposition ICPE d'une liste jusqu'à 5 000 SIRET "
            "sans consommer votre quota de veille"
        ),
        flash_message=flash_msg,
        flash_tone=flash_tone,
    )
    context.update(
        {
            "diagnostic_runs": run_rows,
            "selected_diag": selected_view,
            "remaining_runs_24h": remaining_runs_24h,
            "daily_diagnostic_limit": _DIAGNOSTIC_DAILY_LIMIT,
        }
    )
    return services.templates.TemplateResponse(
        request=request,
        name="diagnostic.html",
        context=context,
    )


@router.post("/diagnostic/{run_id}/supprimer")
async def post_delete_diagnostic_run(
    run_id: str,
    request: Request,
    ctx: Annotated[AuthenticatedContext, Depends(require_authenticated_member)],
    _csrf: Annotated[None, Depends(require_csrf)],
) -> Response:
    """Delete one persisted diagnostic snapshot strictly owned by caller's workspace."""
    csv_service = get_csv_import_service(request)
    csv_service.delete_diagnostic_run(ctx, run_id)
    return RedirectResponse(url="/diagnostic?flash=diag_deleted", status_code=303)
