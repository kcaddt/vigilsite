"""Founder-only outbound cockpit routes (``/admin/outbound``).

Protected strictly by ``require_founder_admin`` on every endpoint and
``require_csrf`` on every ``POST`` mutation. Never reads or exposes client
workspace SIRET watchlists.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import Annotated, Final, cast
from urllib.parse import urlencode
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Depends, Form, Query, Request, Response
from fastapi.responses import RedirectResponse
from pydantic import ValidationError as PydanticValidationError

from vigilsite.domain.models import AuthenticatedContext, CatalogMeta
from vigilsite.exceptions import ValidationError
from vigilsite.outbound.cli import compute_account_id
from vigilsite.outbound.models import (
    AccountArchetype,
    LeadStatus,
    OutboundAccount,
    OutboundAngle,
    OutboundLead,
    is_safe_linkedin_url,
)
from vigilsite.repositories.outbound_repo import (
    TERMINAL_LEAD_STATUSES,
    VALID_LEAD_STATUSES,
)
from vigilsite.security.csrf import generate_csrf_token
from vigilsite.web.dependencies import (
    get_services,
    require_csrf,
    require_founder_admin,
    resolve_flash_message,
)

router = APIRouter(prefix="/admin/outbound", tags=["admin-outbound"])

PARIS_TZ: Final[ZoneInfo] = ZoneInfo("Europe/Paris")
MAX_NOTES_LENGTH: Final[int] = 500
CONTROL_CHARS_RE: Final[re.Pattern[str]] = re.compile(r"[\x00-\x1f\x7f]+")

ALLOWED_TABS: Final[frozenset[str]] = frozenset({"queue", "followups", "all", "accounts"})
ALLOWED_ANGLES: Final[frozenset[str]] = frozenset(
    {
        "ANGLE_A_MULTI_SITE_HQ",
        "ANGLE_B_REIT_INSURANCE_1510",
        "ANGLE_B_INSURANCE_LAW_IED",
        "ANGLE_C_SSP_DEMAND",
        "WATCHLIST_OTHER",
    }
)
ALLOWED_ARCHETYPES: Final[frozenset[str]] = frozenset(
    {
        "SSP",
        "INSURANCE_BROKER",
        "REIT_LOGISTICS",
        "EHS_ESG_SAAS",
        "ENV_LAW",
        "OTHER",
    }
)
SENT_WORKFLOW_STATUSES: Final[frozenset[str]] = frozenset(
    {"SENT_T1", "FOLLOWUP_DUE", "SENT_R1", "BREAKUP_DUE", "REPLIED", "CONVERTED"}
)
POSITIVE_OUTCOME_STATUSES: Final[frozenset[str]] = frozenset({"REPLIED", "CONVERTED"})


@dataclass(frozen=True)
class OutboundKpis:
    """Aggregate founder cockpit KPIs for ``/admin/outbound``."""

    queue_count: int
    followups_due_count: int
    sent_count: int
    replied_converted_count: int
    accounts_count: int
    active_accounts_count: int


def _today_paris() -> date:
    """Return the current calendar date in ``Europe/Paris``."""
    return datetime.now(PARIS_TZ).date()


def _sanitize_text(raw: str, *, max_length: int) -> str:
    """Strip ASCII control characters, trim whitespace, and enforce length cap."""
    cleaned = CONTROL_CHARS_RE.sub(" ", raw).strip()
    return cleaned[:max_length]


def _resolve_optional_contact_input(raw: str, existing: str | None) -> str | None:
    """Keep existing value on blank input; pass control chars through to fail closed."""
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        return raw
    cleaned = raw.strip(" ")
    if not cleaned:
        return existing
    return cleaned


def _build_outbound_redirect(
    *,
    flash_code: str,
    tab: str | None = None,
) -> RedirectResponse:
    """Build a safe ``303`` redirect to ``/admin/outbound`` with allow-listed params."""
    params: list[tuple[str, str]] = []
    cleaned_tab = (tab or "").strip().lower()
    if cleaned_tab in ALLOWED_TABS:
        params.append(("tab", cleaned_tab))
    params.append(("flash", flash_code))
    return RedirectResponse(url=f"/admin/outbound?{urlencode(params)}", status_code=303)


def _compute_followup_schedule(
    new_status: LeadStatus,
    *,
    today_paris: date,
    now_utc: datetime,
) -> tuple[datetime | None, datetime | None, date | None]:
    """Compute ``(sent_t1_at, sent_r1_at, next_followup_date)`` for a status change.

    Args:
        new_status: Target validated ``LeadStatus``.
        today_paris: Reference ``Europe/Paris`` calendar date.
        now_utc: Current UTC timestamp.

    Returns:
        Tuple of ``(sent_t1_at, sent_r1_at, next_followup_date)``.
    """
    if new_status == "SENT_T1":
        return now_utc, None, today_paris + timedelta(days=4)
    if new_status == "SENT_R1":
        return None, now_utc, today_paris + timedelta(days=6)
    if new_status in {"FOLLOWUP_DUE", "BREAKUP_DUE"}:
        return None, None, today_paris
    if new_status in TERMINAL_LEAD_STATUSES or new_status == "NEW":
        return None, None, None
    return None, None, None


def _filter_leads(
    leads: list[OutboundLead],
    *,
    angle_filter: OutboundAngle | None,
    status_filter: LeadStatus | None,
) -> list[OutboundLead]:
    """Filter an ordered lead list by optional angle and status."""
    return [
        lead
        for lead in leads
        if (angle_filter is None or lead.signal.angle == angle_filter)
        and (status_filter is None or lead.status == status_filter)
    ]


@router.get("")
@router.get("/")
async def get_admin_outbound(
    request: Request,
    ctx: Annotated[AuthenticatedContext, Depends(require_founder_admin)],
    tab: Annotated[str, Query()] = "queue",
    angle: Annotated[str, Query()] = "",
    status: Annotated[str, Query()] = "",
    flash: Annotated[str | None, Query()] = None,
) -> Response:
    """Render the founder outbound cockpit with leads, follow-ups, and target accounts."""
    services = get_services(request)

    cleaned_tab = tab.strip().lower() or "queue"
    if cleaned_tab not in ALLOWED_TABS:
        raise ValidationError("Onglet outbound invalide.")

    raw_angle = angle.strip().upper()
    angle_filter: OutboundAngle | None = None
    if raw_angle and raw_angle != "ALL":
        if raw_angle not in ALLOWED_ANGLES:
            raise ValidationError("Filtre d'angle outbound invalide.")
        angle_filter = cast(OutboundAngle, raw_angle)

    raw_status = status.strip().upper()
    status_filter: LeadStatus | None = None
    if raw_status and raw_status != "ALL":
        if raw_status not in VALID_LEAD_STATUSES:
            raise ValidationError("Filtre de statut outbound invalide.")
        status_filter = cast(LeadStatus, raw_status)

    today_paris = _today_paris()
    all_leads = services.outbound_repo.list_leads(limit=500)
    due_followups = services.outbound_repo.list_due_followups(today_paris)
    accounts = services.outbound_repo.list_accounts(limit=500)

    queue_leads = [lead for lead in all_leads if lead.status == "NEW"]
    sent_count = sum(
        1
        for lead in all_leads
        if lead.sent_t1_at is not None or lead.status in SENT_WORKFLOW_STATUSES
    )
    replied_converted_count = sum(
        1 for lead in all_leads if lead.status in POSITIVE_OUTCOME_STATUSES
    )
    active_accounts_count = sum(1 for acc in accounts if acc.status == "ACTIVE")

    kpis = OutboundKpis(
        queue_count=len(queue_leads),
        followups_due_count=len(due_followups),
        sent_count=sent_count,
        replied_converted_count=replied_converted_count,
        accounts_count=len(accounts),
        active_accounts_count=active_accounts_count,
    )

    if cleaned_tab == "queue":
        effective_status: LeadStatus = status_filter if status_filter is not None else "NEW"
        displayed_leads = _filter_leads(
            all_leads,
            angle_filter=angle_filter,
            status_filter=effective_status,
        )
    elif cleaned_tab == "followups":
        displayed_leads = _filter_leads(
            due_followups,
            angle_filter=angle_filter,
            status_filter=status_filter,
        )
    elif cleaned_tab == "all":
        displayed_leads = _filter_leads(
            all_leads,
            angle_filter=angle_filter,
            status_filter=status_filter,
        )
    else:
        displayed_leads = []

    overview = services.admin_service.get_overview(ctx)
    catalog_meta = (
        services.catalog_repo.get_meta() if services.catalog_repo is not None else CatalogMeta()
    )
    csrf_token = generate_csrf_token(ctx.session.csrf_secret, services.settings.csrf_secret)
    flash_msg, flash_tone = resolve_flash_message(flash)
    safe_account_linkedin_urls = {
        acc.account_id: acc.contact_linkedin_url
        for acc in accounts
        if acc.contact_linkedin_url is not None and is_safe_linkedin_url(acc.contact_linkedin_url)
    }

    return services.templates.TemplateResponse(
        request=request,
        name="admin/outbound.html",
        context={
            "ctx": ctx,
            "csrf_token": csrf_token,
            "active_admin_nav": "outbound",
            "page_title": "Outbound — Administration",
            "overview": overview,
            "catalog_meta": catalog_meta,
            "outbound_queue_count": kpis.queue_count,
            "kpis": kpis,
            "active_tab": cleaned_tab,
            "angle_filter": angle_filter or "ALL",
            "status_filter": status_filter or "ALL",
            "leads": displayed_leads,
            "outbound_accounts": accounts,
            "safe_account_linkedin_urls": safe_account_linkedin_urls,
            "today_paris": today_paris,
            "flash_message": flash_msg,
            "flash_tone": flash_tone,
        },
    )


@router.post("/{lead_id}/status", dependencies=[Depends(require_csrf)])
async def post_admin_outbound_status(
    request: Request,
    lead_id: str,
    ctx: Annotated[AuthenticatedContext, Depends(require_founder_admin)],
    new_status: Annotated[str, Form()],
    notes: Annotated[str | None, Form()] = None,
    return_tab: Annotated[str, Form()] = "",
    tab: Annotated[str, Form()] = "",
) -> Response:
    """Transition an outbound lead status and auto-compute its follow-up date."""
    _ = ctx
    services = get_services(request)

    cleaned_status = new_status.strip().upper()
    if cleaned_status not in VALID_LEAD_STATUSES:
        raise ValidationError("Statut de lead outbound invalide.")
    typed_status = cast(LeadStatus, cleaned_status)

    now_utc = datetime.now(UTC)
    today_paris = _today_paris()
    sent_t1_at, sent_r1_at, next_followup_date = _compute_followup_schedule(
        typed_status,
        today_paris=today_paris,
        now_utc=now_utc,
    )
    sanitized_notes = (
        _sanitize_text(notes, max_length=MAX_NOTES_LENGTH) if notes is not None else None
    )

    updated = services.outbound_repo.update_lead_status(
        lead_id,
        typed_status,
        now=now_utc,
        sent_t1_at=sent_t1_at,
        sent_r1_at=sent_r1_at,
        next_followup_date=next_followup_date,
        notes=sanitized_notes,
    )
    preserved_tab = return_tab or tab
    if updated is None:
        return _build_outbound_redirect(flash_code="outbound_action_error", tab=preserved_tab)

    return _build_outbound_redirect(flash_code="outbound_status_updated", tab=preserved_tab)


@router.post("/{lead_id}/delete", dependencies=[Depends(require_csrf)])
async def post_admin_outbound_delete(
    request: Request,
    lead_id: str,
    ctx: Annotated[AuthenticatedContext, Depends(require_founder_admin)],
    return_tab: Annotated[str, Form()] = "",
    tab: Annotated[str, Form()] = "",
) -> Response:
    """Permanently hard-delete an outbound lead record for RGPD hygiene."""
    _ = ctx
    services = get_services(request)
    deleted = services.outbound_repo.delete_lead(lead_id)
    preserved_tab = return_tab or tab
    flash_code = "outbound_lead_deleted" if deleted else "outbound_action_error"
    return _build_outbound_redirect(flash_code=flash_code, tab=preserved_tab)


@router.post("/accounts", dependencies=[Depends(require_csrf)])
async def post_admin_outbound_accounts(
    request: Request,
    ctx: Annotated[AuthenticatedContext, Depends(require_founder_admin)],
    company_name: Annotated[str, Form()] = "",
    domain: Annotated[str, Form()] = "",
    archetype: Annotated[str, Form()] = "",
    target_role: Annotated[str, Form()] = "",
    contact_name: Annotated[str, Form()] = "",
    contact_email: Annotated[str, Form()] = "",
    contact_linkedin_url: Annotated[str, Form()] = "",
) -> Response:
    """Validate and upsert a curated corporate target account for weekly rotation."""
    _ = ctx
    services = get_services(request)

    clean_name = _sanitize_text(company_name, max_length=250)
    clean_domain = domain.strip().lower().rstrip(".")
    clean_archetype = archetype.strip().upper()
    clean_role = _sanitize_text(target_role, max_length=200)

    if (
        not clean_name
        or not clean_domain
        or not clean_role
        or clean_archetype not in ALLOWED_ARCHETYPES
        or any("@" in field for field in (clean_name, clean_domain, clean_role))
    ):
        return _build_outbound_redirect(flash_code="outbound_action_error", tab="accounts")

    try:
        account_id = compute_account_id(clean_domain)
        existing_accounts = services.outbound_repo.list_accounts(limit=2_000)
        existing = next(
            (acc for acc in existing_accounts if acc.account_id == account_id),
            None,
        )
        resolved_contact_name = _resolve_optional_contact_input(
            contact_name,
            existing.contact_name if existing is not None else None,
        )
        resolved_contact_email = _resolve_optional_contact_input(
            contact_email,
            existing.contact_email if existing is not None else None,
        )
        resolved_contact_linkedin = _resolve_optional_contact_input(
            contact_linkedin_url,
            existing.contact_linkedin_url if existing is not None else None,
        )
        account = OutboundAccount(
            account_id=account_id,
            company_name=clean_name,
            domain=clean_domain,
            archetype=cast(AccountArchetype, clean_archetype),
            target_role=clean_role,
            contact_name=resolved_contact_name,
            contact_email=resolved_contact_email,
            contact_linkedin_url=resolved_contact_linkedin,
            mx_gateway=existing.mx_gateway if existing is not None else "UNKNOWN",
            status=existing.status if existing is not None else "ACTIVE",
            last_contacted_at=existing.last_contacted_at if existing is not None else None,
            created_at=existing.created_at if existing is not None else datetime.now(UTC),
        )
        services.outbound_repo.upsert_account(account)
    except (PydanticValidationError, ValidationError):
        return _build_outbound_redirect(flash_code="outbound_action_error", tab="accounts")

    return _build_outbound_redirect(flash_code="outbound_account_added", tab="accounts")
