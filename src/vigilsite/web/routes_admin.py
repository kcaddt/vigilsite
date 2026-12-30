"""Founder-only Canary administration routes (``/admin``).

Protected strictly by ``require_founder_admin`` (fail-closed when
``FOUNDER_ADMIN_EMAILS`` is empty) and ``require_csrf`` on all ``POST``
endpoints. Never queries or renders tenant SIRET watchlists.
"""

from __future__ import annotations

import re
from typing import Annotated, Final, cast
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Form, Query, Request, Response
from fastapi.responses import RedirectResponse

from vigilsite.domain.models import (
    AuthenticatedContext,
    CanaryEventType,
    CanaryRequestStatus,
    CatalogMeta,
    WorkspaceStatus,
)
from vigilsite.domain.tiers import TIER_ORDER, TIER_SPECS
from vigilsite.exceptions import ValidationError
from vigilsite.security.csrf import generate_csrf_token
from vigilsite.services.admin_service import (
    ALLOWED_CANARY_STATUSES,
    ALLOWED_CANARY_TYPES,
    ALLOWED_WORKSPACE_STATUSES,
)
from vigilsite.services.telemetry_service import ALLOWED_USAGE_WINDOW_DAYS
from vigilsite.web.dependencies import (
    get_services,
    require_csrf,
    require_founder_admin,
    resolve_flash_message,
)

router = APIRouter(prefix="/admin", tags=["admin"])

_EMAIL_SPLIT_RE: Final[re.Pattern[str]] = re.compile(r"[\r\n,;]+")


def _parse_bool_flag(raw: str) -> bool:
    """Parse an HTML checkbox/radio string into a boolean."""
    return raw.strip().lower() in {"true", "1", "on", "yes"}


def _parse_member_emails_field(raw: str) -> list[str] | None:
    """Split newline/comma/semicolon-separated emails, or return ``None`` if empty."""
    cleaned = raw.strip()
    if not cleaned:
        return None
    parts = [part.strip() for part in _EMAIL_SPLIT_RE.split(cleaned) if part.strip()]
    return parts if parts else None


@router.get("")
@router.get("/")
async def get_admin_overview(
    request: Request,
    ctx: Annotated[AuthenticatedContext, Depends(require_founder_admin)],
    flash: Annotated[str | None, Query()] = None,
) -> Response:
    """Render the Founder Canary admin overview (aggregate KPIs only)."""
    services = get_services(request)
    overview = services.admin_service.get_overview(ctx)
    catalog_meta = (
        services.catalog_repo.get_meta() if services.catalog_repo is not None else CatalogMeta()
    )
    csrf_token = generate_csrf_token(ctx.session.csrf_secret, services.settings.csrf_secret)
    flash_msg, flash_tone = resolve_flash_message(flash)

    return services.templates.TemplateResponse(
        request=request,
        name="admin/overview.html",
        context={
            "ctx": ctx,
            "csrf_token": csrf_token,
            "active_admin_nav": "overview",
            "page_title": "Administration Canary — VigilSite",
            "overview": overview,
            "catalog_meta": catalog_meta,
            "flash_message": flash_msg,
            "flash_tone": flash_tone,
        },
    )


@router.get("/demandes")
async def get_admin_requests(
    request: Request,
    ctx: Annotated[AuthenticatedContext, Depends(require_founder_admin)],
    status: Annotated[str, Query()] = "",
    event_type: Annotated[str, Query()] = "",
    flash: Annotated[str | None, Query()] = None,
) -> Response:
    """Render filterable Canary signals and commercial extension requests."""
    services = get_services(request)

    raw_status = status.strip().lower()
    status_filter: CanaryRequestStatus | None = None
    if raw_status and raw_status != "all":
        if raw_status not in ALLOWED_CANARY_STATUSES:
            raise ValidationError("Filtre de statut invalide.")
        status_filter = cast(CanaryRequestStatus, raw_status)

    raw_type = event_type.strip().upper()
    type_filter: CanaryEventType | None = None
    if raw_type and raw_type != "ALL":
        if raw_type not in ALLOWED_CANARY_TYPES:
            raise ValidationError("Filtre de type de demande invalide.")
        type_filter = cast(CanaryEventType, raw_type)

    requests_list = services.admin_service.list_requests(
        ctx,
        status=status_filter,
        event_type=type_filter,
    )
    overview = services.admin_service.get_overview(ctx)
    catalog_meta = (
        services.catalog_repo.get_meta() if services.catalog_repo is not None else CatalogMeta()
    )
    csrf_token = generate_csrf_token(ctx.session.csrf_secret, services.settings.csrf_secret)
    flash_msg, flash_tone = resolve_flash_message(flash)

    return services.templates.TemplateResponse(
        request=request,
        name="admin/requests.html",
        context={
            "ctx": ctx,
            "csrf_token": csrf_token,
            "active_admin_nav": "requests",
            "page_title": "Demandes Canary — Administration",
            "overview": overview,
            "catalog_meta": catalog_meta,
            "requests": requests_list,
            "status_filter": status_filter or "ALL",
            "type_filter": type_filter or "ALL",
            "flash_message": flash_msg,
            "flash_tone": flash_tone,
        },
    )


@router.post("/demandes/{request_id}/statut", dependencies=[Depends(require_csrf)])
async def post_admin_request_status(
    request: Request,
    request_id: str,
    ctx: Annotated[AuthenticatedContext, Depends(require_founder_admin)],
    status: Annotated[str, Form()],
    return_status: Annotated[str, Form()] = "",
    return_event_type: Annotated[str, Form()] = "",
) -> Response:
    """Update a Canary request workflow status (``new`` / ``done``) preserving filters."""
    services = get_services(request)
    cleaned_status = status.strip().lower()
    if cleaned_status not in ALLOWED_CANARY_STATUSES:
        raise ValidationError("Statut de demande invalide.")

    services.admin_service.mark_request_status(
        ctx,
        request_id,
        status=cast(CanaryRequestStatus, cleaned_status),
    )

    params: list[tuple[str, str]] = []
    raw_ret_status = (
        (return_status or request.query_params.get("return_status", "")).strip().lower()
    )
    if raw_ret_status in ALLOWED_CANARY_STATUSES or raw_ret_status == "all":
        params.append(("status", raw_ret_status))

    raw_ret_type = (
        (return_event_type or request.query_params.get("return_event_type", "")).strip().upper()
    )
    if raw_ret_type in ALLOWED_CANARY_TYPES:
        params.append(("event_type", raw_ret_type))

    params.append(("flash", "req_updated"))
    return RedirectResponse(url=f"/admin/demandes?{urlencode(params)}", status_code=303)


@router.post("/demandes/{request_id}/approuver-independant", dependencies=[Depends(require_csrf)])
async def post_admin_approve_independent(
    request: Request,
    request_id: str,
    ctx: Annotated[AuthenticatedContext, Depends(require_founder_admin)],
    return_status: Annotated[str, Form()] = "",
    return_event_type: Annotated[str, Form()] = "",
) -> Response:
    """Approve an independent access request and provision a 5-SIRET free space."""
    services = get_services(request)
    services.admin_service.approve_independent_request(ctx, request_id)

    params: list[tuple[str, str]] = []
    raw_ret_status = return_status.strip().lower()
    if raw_ret_status in ALLOWED_CANARY_STATUSES or raw_ret_status == "all":
        params.append(("status", raw_ret_status))

    raw_ret_type = return_event_type.strip().upper()
    if raw_ret_type in ALLOWED_CANARY_TYPES:
        params.append(("event_type", raw_ret_type))

    params.append(("flash", "indep_approved"))
    return RedirectResponse(url=f"/admin/demandes?{urlencode(params)}", status_code=303)


@router.get("/espaces")
async def get_admin_workspaces(
    request: Request,
    ctx: Annotated[AuthenticatedContext, Depends(require_founder_admin)],
    q: Annotated[str, Query()] = "",
    segment: Annotated[str, Query()] = "ALL",
    flash: Annotated[str | None, Query()] = None,
) -> Response:
    """Render workspace summaries with aggregate counts and masked emails only."""
    services = get_services(request)
    cleaned_segment = segment.strip().upper() or "ALL"
    workspaces = services.admin_service.list_workspaces_summary(
        ctx,
        query=q,
        segment=cleaned_segment,
    )
    overview = services.admin_service.get_overview(ctx)
    catalog_meta = (
        services.catalog_repo.get_meta() if services.catalog_repo is not None else CatalogMeta()
    )
    csrf_token = generate_csrf_token(ctx.session.csrf_secret, services.settings.csrf_secret)
    flash_msg, flash_tone = resolve_flash_message(flash)

    return services.templates.TemplateResponse(
        request=request,
        name="admin/workspaces.html",
        context={
            "ctx": ctx,
            "csrf_token": csrf_token,
            "active_admin_nav": "workspaces",
            "page_title": "Espaces clients — Administration",
            "overview": overview,
            "catalog_meta": catalog_meta,
            "workspaces": workspaces,
            "query": q.strip(),
            "segment": cleaned_segment,
            "tiers": TIER_SPECS,
            "tier_order": TIER_ORDER,
            "flash_message": flash_msg,
            "flash_tone": flash_tone,
        },
    )


@router.post("/espaces/{workspace_id}", dependencies=[Depends(require_csrf)])
async def post_admin_update_workspace(
    request: Request,
    workspace_id: str,
    ctx: Annotated[AuthenticatedContext, Depends(require_founder_admin)],
    tier: Annotated[str, Form()],
    siret_limit: Annotated[int, Form(ge=1)],
    member_limit: Annotated[int, Form(ge=1)],
    status: Annotated[str, Form()],
    gate_j90_qualified: Annotated[str, Form()] = "false",
    internal_note: Annotated[str, Form()] = "",
    member_emails: Annotated[str, Form()] = "",
) -> Response:
    """Update a workspace's tier, limits, status, Day-90 gate, and members."""
    services = get_services(request)

    try:
        tier_clean = tier.strip().lower()
        if tier_clean not in TIER_SPECS:
            raise ValidationError("Palier commercial invalide.")
        status_clean = status.strip().lower()
        if status_clean not in ALLOWED_WORKSPACE_STATUSES:
            raise ValidationError("Statut d'espace invalide.")

        services.admin_service.update_workspace(
            ctx,
            workspace_id,
            tier=tier_clean,
            siret_limit=siret_limit,
            member_limit=member_limit,
            status=cast(WorkspaceStatus, status_clean),
            gate_j90_qualified=_parse_bool_flag(gate_j90_qualified),
            internal_note=internal_note,
            member_emails=_parse_member_emails_field(member_emails),
        )
    except ValidationError:
        return RedirectResponse(url="/admin/espaces?flash=ws_update_error", status_code=303)

    return RedirectResponse(url="/admin/espaces?flash=ws_updated", status_code=303)


@router.get("/usage")
async def get_admin_usage(
    request: Request,
    ctx: Annotated[AuthenticatedContext, Depends(require_founder_admin)],
    days: Annotated[int, Query()] = 30,
    include_founder: Annotated[str, Query()] = "0",
    flash: Annotated[str | None, Query()] = None,
) -> Response:
    """Render first-party server-side product telemetry and activation funnel."""
    if days not in ALLOWED_USAGE_WINDOW_DAYS:
        raise ValidationError(
            "Fenêtre d'analyse invalide (valeurs autorisées : 7, 30 ou 90 jours)."
        )

    services = get_services(request)
    include_founder_flag = _parse_bool_flag(include_founder)
    overview = services.admin_service.get_overview(ctx)
    usage_summary = services.telemetry_service.get_usage_summary(
        window_days=days,
        include_founder=include_founder_flag,
    )
    catalog_meta = (
        services.catalog_repo.get_meta() if services.catalog_repo is not None else CatalogMeta()
    )
    csrf_token = generate_csrf_token(ctx.session.csrf_secret, services.settings.csrf_secret)
    flash_msg, flash_tone = resolve_flash_message(flash)

    return services.templates.TemplateResponse(
        request=request,
        name="admin/usage.html",
        context={
            "ctx": ctx,
            "csrf_token": csrf_token,
            "active_admin_nav": "usage",
            "page_title": "Usage produit — Administration",
            "overview": overview,
            "usage_summary": usage_summary,
            "days": days,
            "include_founder": include_founder_flag,
            "catalog_meta": catalog_meta,
            "flash_message": flash_msg,
            "flash_tone": flash_tone,
        },
    )
