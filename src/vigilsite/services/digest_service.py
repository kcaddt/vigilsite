"""Workspace-scoped email digest preferences and preview service.

Derives ``workspace_id`` strictly from ``AuthenticatedContext``, exposes only
masked recipient email addresses, enforces tier gating on daily digests, and
builds digest previews exclusively from the workspace's own watched sites.
"""

from __future__ import annotations

from datetime import UTC, date, datetime
from typing import Final

from pydantic import BaseModel, ConfigDict, Field

from vigilsite.domain.models import (
    AuthenticatedContext,
    DeadlineEntry,
    DigestFrequency,
    SiteSummary,
    Workspace,
    WorkspaceMember,
)
from vigilsite.domain.tiers import get_tier_spec
from vigilsite.exceptions import (
    ForbiddenError,
    NotFoundError,
    ValidationError,
    WorkspaceSuspendedError,
)
from vigilsite.repositories.interfaces import CatalogRepository, TenantRepository
from vigilsite.services.portfolio_service import ACTIVE_ENFORCEMENT_STATUSES, _sort_sites

ALLOWED_DIGEST_FREQUENCIES: Final[frozenset[str]] = frozenset({"weekly", "daily"})
MAX_NON_CRITICAL_PREVIEW_SITES: Final[int] = 5


class DigestPreview(BaseModel):
    """Workspace-scoped email alert digest preview payload."""

    model_config = ConfigDict(frozen=True)

    subject_fr: str
    total_watched: int = Field(ge=0)
    active_sites_count: int = Field(ge=0)
    overdue_count: int = Field(ge=0)
    urgent_30d_count: int = Field(ge=0)
    suspension_risk_count: int = Field(ge=0)
    highlighted_sites: tuple[SiteSummary, ...]
    upcoming_deadlines: tuple[DeadlineEntry, ...]
    remaining_active_count: int = Field(ge=0)
    remaining_lifted_count: int = Field(ge=0)
    remaining_clear_count: int = Field(ge=0)


class DigestSettingsView(BaseModel):
    """Current email digest configuration, masked recipients, and preview data."""

    model_config = ConfigDict(frozen=True)

    workspace_id: str
    digest_enabled: bool
    digest_freq: DigestFrequency
    daily_allowed: bool
    recipient_masked_emails: tuple[str, ...]
    preview: DigestPreview


def _utc_now(now: datetime | None) -> datetime:
    """Return a timezone-aware UTC timestamp."""
    if now is None:
        return datetime.now(UTC)
    if now.tzinfo is None:
        return now.replace(tzinfo=UTC)
    return now.astimezone(UTC)


def _select_highlighted_sites(
    *,
    is_paid: bool,
    watched_sites: list[SiteSummary],
    active_sites: list[SiteSummary],
    lifted_sites: list[SiteSummary],
    ref_date: date,
) -> list[SiteSummary]:
    """Select digest sites while never dropping overdue, <= 30d, or suspension risks."""
    if is_paid or len(watched_sites) > 10:
        critical_must_show = [
            site
            for site in active_sites
            if site.status_code in {"OVERDUE", "SANCTIONED"}
            or site.suspension_risk
            or (site.deadline_date is not None and (site.deadline_date - ref_date).days <= 30)
        ]
        critical_ids = {site.site_id for site in critical_must_show}
        if len(critical_must_show) >= MAX_NON_CRITICAL_PREVIEW_SITES:
            return critical_must_show
        fill_count = MAX_NON_CRITICAL_PREVIEW_SITES - len(critical_must_show)
        non_critical = [site for site in active_sites if site.site_id not in critical_ids]
        return critical_must_show + non_critical[:fill_count]

    recent_lifted = [
        site
        for site in lifted_sites
        if site.act_date is not None and (ref_date - site.act_date).days <= 30
    ]
    return active_sites + recent_lifted


def _build_subject_fr(
    *,
    digest_enabled: bool,
    digest_freq: DigestFrequency,
    urgent_30d_count: int,
    suspension_risk_count: int,
    total_watched: int,
) -> str:
    """Build the French email digest subject line matching the approved portal UX."""
    if not digest_enabled:
        return "[Envois en pause] Alertes email temporairement désactivées"
    prefix = (
        "[VigilSite] Alerte quotidienne J+1 ICPE : "
        if digest_freq == "daily"
        else "[VigilSite] Synthèse hebdomadaire ICPE : "
    )
    crit_word = "échéances critiques" if urgent_30d_count > 1 else "échéance critique"
    susp_part = ""
    if suspension_risk_count > 0:
        susp_word = "suspensions" if suspension_risk_count > 1 else "suspension"
        susp_part = f" · {suspension_risk_count} {susp_word} L.171-8 II"
    return f"{prefix}{urgent_30d_count} {crit_word}{susp_part} ({total_watched} sites suivis)"


class DigestService:
    """Service managing email digest preferences and workspace-scoped previews."""

    def __init__(
        self,
        tenant_repo: TenantRepository,
        catalog_repo: CatalogRepository,
    ) -> None:
        """Initialize the digest service.

        Args:
            tenant_repo: Multi-tenant transactional state repository.
            catalog_repo: Read-only pre-indexed ICPE catalog repository.
        """
        self._tenant_repo = tenant_repo
        self._catalog_repo = catalog_repo

    def _build_digest_bundle(
        self,
        workspace: Workspace,
        *,
        reference_date: date | None = None,
    ) -> tuple[DigestPreview, list[WorkspaceMember]]:
        """Build urgency-sorted digest preview and authorized member list for ``workspace``."""
        ref_date = reference_date or datetime.now(UTC).date()
        workspace_id = workspace.workspace_id
        members = self._tenant_repo.list_workspace_members(workspace_id)

        watchlist_entries = self._tenant_repo.list_watchlist(workspace_id)
        site_ids = [entry.site_id for entry in watchlist_entries]
        watched_sites = self._catalog_repo.get_sites_by_ids(site_ids) if site_ids else []
        deadlines = (
            self._catalog_repo.list_deadlines_for_sites(site_ids, reference_date=ref_date)
            if site_ids
            else []
        )

        # Sort active and lifted sites by urgency so critical risks always surface first.
        active_sites = _sort_sites(
            [s for s in watched_sites if s.status_code in ACTIVE_ENFORCEMENT_STATUSES],
            "URGENCY",
        )
        lifted_sites = _sort_sites(
            [s for s in watched_sites if s.status_code == "LIFTED"],
            "URGENCY",
        )
        clear_sites = [s for s in watched_sites if s.status_code == "NONE"]

        overdue_count = sum(1 for s in active_sites if s.status_code == "OVERDUE")
        urgent_30d_count = sum(
            1
            for s in active_sites
            if s.deadline_date is not None and (s.deadline_date - ref_date).days <= 30
        )
        suspension_count = sum(1 for s in active_sites if s.suspension_risk)

        highlighted = _sort_sites(
            _select_highlighted_sites(
                is_paid=workspace.is_paid,
                watched_sites=watched_sites,
                active_sites=active_sites,
                lifted_sites=lifted_sites,
                ref_date=ref_date,
            ),
            "URGENCY",
        )
        highlighted_ids = {s.site_id for s in highlighted}

        preview = DigestPreview(
            subject_fr=_build_subject_fr(
                digest_enabled=workspace.digest_enabled,
                digest_freq=workspace.digest_freq,
                urgent_30d_count=urgent_30d_count,
                suspension_risk_count=suspension_count,
                total_watched=len(watched_sites),
            ),
            total_watched=len(watched_sites),
            active_sites_count=len(active_sites),
            overdue_count=overdue_count,
            urgent_30d_count=urgent_30d_count,
            suspension_risk_count=suspension_count,
            highlighted_sites=tuple(highlighted),
            upcoming_deadlines=tuple(deadlines),
            remaining_active_count=sum(1 for s in active_sites if s.site_id not in highlighted_ids),
            remaining_lifted_count=sum(1 for s in lifted_sites if s.site_id not in highlighted_ids),
            remaining_clear_count=len(clear_sites),
        )
        return preview, members

    def build_digest_for_workspace(
        self,
        workspace: Workspace,
        *,
        reference_date: date | None = None,
    ) -> tuple[DigestPreview, tuple[str, ...]]:
        """Build urgency-sorted digest preview and canonical recipient emails for dispatch.

        Reusable by both the scheduled digest dispatcher (which needs canonical
        recipient addresses to deliver emails) and internal preview builders.

        Args:
            workspace: Target workspace entity.
            reference_date: Optional UTC/Paris reference date for urgency calculations.

        Returns:
            Tuple of ``(digest_preview, canonical_recipient_emails)``.
        """
        preview, members = self._build_digest_bundle(workspace, reference_date=reference_date)
        canonical_recipients = tuple(member.email_canonical for member in members)
        return preview, canonical_recipients

    def get_digest_settings(
        self,
        ctx: AuthenticatedContext,
        *,
        reference_date: date | None = None,
    ) -> DigestSettingsView:
        """Return digest configuration, masked recipients, and preview for caller's workspace.

        Args:
            ctx: Server-verified authenticated caller context.
            reference_date: Optional UTC reference date for 30-day urgency window.

        Returns:
            ``DigestSettingsView`` containing strictly masked member emails and
            preview data for ``ctx.workspace.workspace_id`` only.

        Raises:
            WorkspaceSuspendedError: If the workspace is suspended.
            NotFoundError: If the workspace record no longer exists.
        """
        if not ctx.workspace.is_active:
            raise WorkspaceSuspendedError(ctx.workspace.workspace_id)

        workspace_id = ctx.workspace.workspace_id
        workspace = self._tenant_repo.get_workspace(workspace_id)
        if workspace is None:
            msg = f"Workspace '{workspace_id}' not found."
            raise NotFoundError(msg)
        if not workspace.is_active:
            raise WorkspaceSuspendedError(workspace_id)

        tier_spec = get_tier_spec(workspace.tier)
        preview, members = self._build_digest_bundle(workspace, reference_date=reference_date)
        masked_recipients = tuple(member.email_masked for member in members)

        return DigestSettingsView(
            workspace_id=workspace_id,
            digest_enabled=workspace.digest_enabled,
            digest_freq=workspace.digest_freq,
            daily_allowed=tier_spec.daily_digest_allowed,
            recipient_masked_emails=masked_recipients,
            preview=preview,
        )

    def update_digest_preferences(
        self,
        ctx: AuthenticatedContext,
        *,
        digest_enabled: bool,
        digest_freq: DigestFrequency,
        now: datetime | None = None,
    ) -> Workspace:
        """Update email digest activation and frequency strictly for caller's workspace.

        Args:
            ctx: Server-verified authenticated caller context.
            digest_enabled: Whether scheduled email alerts are enabled.
            digest_freq: ``"weekly"`` or ``"daily"`` (daily restricted to paid tiers).
            now: Optional UTC timestamp.

        Returns:
            Updated ``Workspace`` record.

        Raises:
            WorkspaceSuspendedError: If the caller's workspace is suspended.
            ValidationError: If ``digest_freq`` is not ``"weekly"`` or ``"daily"``.
            ForbiddenError: If a free workspace requests ``"daily"`` frequency.
        """
        if not ctx.workspace.is_active:
            raise WorkspaceSuspendedError(ctx.workspace.workspace_id)
        if digest_freq not in ALLOWED_DIGEST_FREQUENCIES:
            msg = f"Unsupported digest frequency: '{digest_freq}'."
            raise ValidationError(msg)

        tier_spec = get_tier_spec(ctx.workspace.tier)
        if digest_freq == "daily" and not tier_spec.daily_digest_allowed:
            msg = "Daily email digests are available exclusively on paid workspaces."
            raise ForbiddenError(msg)

        return self._tenant_repo.update_workspace_digest(
            ctx.workspace.workspace_id,
            digest_enabled=digest_enabled,
            digest_freq=digest_freq,
            now=_utc_now(now),
        )
