"""Founder-only admin service with fail-closed guards and zero customer SIRET exposure.

Every public method verifies BOTH ``ctx.is_founder_admin`` and
``settings.is_founder_admin(ctx.user.email_canonical)`` before touching state.
This service intentionally takes no ``CatalogRepository`` dependency and never
calls ``list_watchlist`` or ``get_watchlist_entry`` so customer SIRET lists are
structurally isolated from the ``/admin`` console.
"""

from __future__ import annotations

import secrets
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Final

from pydantic import BaseModel, ConfigDict, Field

from vigilsite.config import Settings
from vigilsite.domain.models import (
    AuditLogEntry,
    AuthenticatedContext,
    CanaryEventType,
    CanaryRequest,
    CanaryRequestStatus,
    MemberSpec,
    User,
    Workspace,
    WorkspaceMember,
    WorkspaceStatus,
)
from vigilsite.domain.tiers import (
    GATE_J90_TARGET_COUNT,
    QUOTA_ALERT_THRESHOLD_RATIO,
    TierCode,
    get_tier_spec,
)
from vigilsite.exceptions import (
    BlockedEmailDomainError,
    ForbiddenError,
    NotFoundError,
    ValidationError,
)
from vigilsite.repositories.interfaces import TenantRepository
from vigilsite.security.email_policy import (
    normalize_and_validate_corporate_email,
    normalize_and_validate_independent_email,
)

ALLOWED_ADMIN_SEGMENTS: Final[frozenset[str]] = frozenset(
    {"ALL", "FREE", "PAID", "QUOTA_80", "SUSPENDED", "GATE_J90"}
)
ALLOWED_CANARY_STATUSES: Final[frozenset[str]] = frozenset({"new", "done"})
ALLOWED_CANARY_TYPES: Final[frozenset[str]] = frozenset(
    {
        "UPGRADE_REQUEST",
        "API_ACCESS_REQUEST",
        "TEAM_MEMBERS_REQUEST",
        "TEAM_ONBOARDING_REQUEST",
        "WORKSPACE_CLOSE_REQUEST",
        "INDEPENDENT_ACCESS_REQUEST",
        "QUOTA_80PCT",
        "SIGNUP_PRO",
    }
)
ALLOWED_WORKSPACE_STATUSES: Final[frozenset[str]] = frozenset({"active", "suspended"})

_MAX_QUERY_LENGTH: Final[int] = 200
_MAX_NOTE_LENGTH: Final[int] = 1000
_MAX_ID_LENGTH: Final[int] = 128
_RECENT_WORKSPACES_LIMIT: Final[int] = 5


class AdminWorkspaceSummary(BaseModel):
    """Aggregate workspace metadata for ``/admin`` (never includes customer SIRET lists)."""

    model_config = ConfigDict(frozen=True)

    workspace: Workspace
    watched_count: int = Field(ge=0)
    member_count: int = Field(ge=0)
    member_emails: tuple[str, ...] = ()
    masked_member_emails: tuple[str, ...] = ()


class AdminOverview(BaseModel):
    """Top-level Canary KPIs and recent activity snapshot for ``/admin``."""

    model_config = ConfigDict(frozen=True)

    total_workspaces: int = Field(ge=0)
    active_workspaces: int = Field(ge=0)
    suspended_workspaces: int = Field(ge=0)
    paid_workspaces: int = Field(ge=0)
    total_authorized_members: int = Field(ge=0)
    total_watched_sirets: int = Field(ge=0)
    pending_requests_count: int = Field(ge=0)
    gate_j90_qualified_count: int = Field(ge=0)
    gate_j90_target: int = GATE_J90_TARGET_COUNT
    estimated_mrr_eur_ht: int = Field(ge=0)
    pending_requests: tuple[CanaryRequest, ...]
    recent_workspaces: tuple[AdminWorkspaceSummary, ...]


def _utc_now(now: datetime | None) -> datetime:
    """Return a timezone-aware UTC timestamp."""
    if now is None:
        return datetime.now(UTC)
    if now.tzinfo is None:
        return now.replace(tzinfo=UTC)
    return now.astimezone(UTC)


def _parse_corporate_member_specs(
    member_emails: Sequence[str],
    *,
    member_limit: int,
    approved_independent_emails: frozenset[str] = frozenset(),
) -> list[MemberSpec]:
    """Validate and deduplicate member emails via the shared email policy.

    Delegates syntax, control-character, freemail, disposable, and subdomain
    checks to ``vigilsite.security.email_policy``. Only emails explicitly
    pre-approved as independent accounts (``approved_independent_emails``) may
    retain a consumer freemail address when editing their workspace.

    Args:
        member_emails: Candidate email addresses provided by the founder admin.
        member_limit: Maximum authorized members allowed for the workspace.
        approved_independent_emails: Lowercase emails already holding
            ``User.freemail_approved=True`` in this workspace.

    Returns:
        Ordered list of validated ``MemberSpec`` entries.

    Raises:
        ValidationError: If any email is malformed, duplicated, non-corporate,
            or if the list size falls outside ``[1, member_limit]``.
    """
    if not member_emails:
        msg = "At least one corporate member email is required."
        raise ValidationError(msg)
    if len(member_emails) > member_limit:
        msg = (
            f"Member count ({len(member_emails)}) exceeds workspace member_limit ({member_limit})."
        )
        raise ValidationError(msg)

    specs: list[MemberSpec] = []
    seen: set[str] = set()
    for raw_email in member_emails:
        try:
            canonical, masked, domain = normalize_and_validate_corporate_email(raw_email)
        except BlockedEmailDomainError as exc:
            if exc.kind == "freemail":
                cand_canonical, cand_masked, cand_domain = normalize_and_validate_independent_email(
                    raw_email
                )
                if cand_canonical in approved_independent_emails:
                    canonical, masked, domain = cand_canonical, cand_masked, cand_domain
                else:
                    raise ValidationError(str(exc)) from exc
            else:
                raise ValidationError(str(exc)) from exc

        if canonical in seen:
            msg = "Duplicate member email addresses are not allowed."
            raise ValidationError(msg)
        seen.add(canonical)

        specs.append(
            MemberSpec(
                email_canonical=canonical,
                email_masked=masked,
                domain=domain,
            )
        )

    return specs


class AdminService:
    """Founder-only operational administration service (zero tenant SIRET access)."""

    def __init__(
        self,
        tenant_repo: TenantRepository,
        settings: Settings,
    ) -> None:
        """Initialize the admin service without any catalog repository access.

        Args:
            tenant_repo: Multi-tenant state repository.
            settings: Application settings carrying the founder email allowlist.
        """
        self._tenant_repo = tenant_repo
        self._settings = settings

    def _require_founder(self, ctx: AuthenticatedContext) -> None:
        """Fail-closed double authorization guard for all founder admin methods.

        Args:
            ctx: Server-verified authenticated caller context.

        Raises:
            ForbiddenError: If ``ctx.is_founder_admin`` is False or the caller's
                canonical email is not explicitly allowlisted in ``settings``.
        """
        if not (ctx.is_founder_admin and self._settings.is_founder_admin(ctx.user.email_canonical)):
            msg = "Founder administrator authorization required."
            raise ForbiddenError(msg)

    def get_overview(self, ctx: AuthenticatedContext) -> AdminOverview:
        """Compute Canary dashboard KPIs, pending signals, and recent workspace snapshots.

        Args:
            ctx: Authenticated founder context.

        Returns:
            ``AdminOverview`` containing strictly aggregate counts and masked emails.

        Raises:
            ForbiddenError: If the caller is not an authorized founder admin.
        """
        self._require_founder(ctx)
        all_summaries = self._build_workspace_summaries()
        raw_pending = self._tenant_repo.list_canary_requests(status="new")
        pending_requests = self._enrich_requests_with_emails(raw_pending, summaries=all_summaries)

        active_summaries = [s for s in all_summaries if s.workspace.is_active]
        suspended_count = len(all_summaries) - len(active_summaries)
        paid_count = sum(1 for s in active_summaries if s.workspace.is_paid)
        total_members = sum(s.member_count for s in active_summaries)
        total_watched = sum(s.watched_count for s in all_summaries)
        gate_count = sum(1 for s in active_summaries if s.workspace.gate_j90_qualified)
        estimated_mrr = sum(
            get_tier_spec(s.workspace.tier).annual_monthly_equiv_eur_ht for s in active_summaries
        )

        recent = sorted(
            active_summaries,
            key=lambda s: (s.workspace.updated_at, s.workspace.created_at),
            reverse=True,
        )[:_RECENT_WORKSPACES_LIMIT]

        return AdminOverview(
            total_workspaces=len(all_summaries),
            active_workspaces=len(active_summaries),
            suspended_workspaces=suspended_count,
            paid_workspaces=paid_count,
            total_authorized_members=total_members,
            total_watched_sirets=total_watched,
            pending_requests_count=len(pending_requests),
            gate_j90_qualified_count=gate_count,
            gate_j90_target=GATE_J90_TARGET_COUNT,
            estimated_mrr_eur_ht=estimated_mrr,
            pending_requests=tuple(pending_requests),
            recent_workspaces=tuple(recent),
        )

    def list_requests(
        self,
        ctx: AuthenticatedContext,
        *,
        status: CanaryRequestStatus | None = None,
        event_type: CanaryEventType | None = None,
    ) -> list[CanaryRequest]:
        """List Canary signals and commercial requests with optional filters.

        Args:
            ctx: Authenticated founder context.
            status: Optional ``"new"`` or ``"done"`` filter.
            event_type: Optional Canary event category filter.

        Returns:
            Matching ``CanaryRequest`` list ordered newest-first.

        Raises:
            ForbiddenError: If the caller is not an authorized founder admin.
            ValidationError: If ``status`` or ``event_type`` is invalid.
        """
        self._require_founder(ctx)
        if status is not None and status not in ALLOWED_CANARY_STATUSES:
            msg = f"Unsupported Canary request status filter: '{status}'."
            raise ValidationError(msg)
        if event_type is not None and event_type not in ALLOWED_CANARY_TYPES:
            msg = f"Unsupported Canary event type filter: '{event_type}'."
            raise ValidationError(msg)
        raw_requests = self._tenant_repo.list_canary_requests(status=status, event_type=event_type)
        return self._enrich_requests_with_emails(raw_requests)

    def mark_request_status(
        self,
        ctx: AuthenticatedContext,
        request_id: str,
        *,
        status: CanaryRequestStatus,
        now: datetime | None = None,
    ) -> CanaryRequest:
        """Mark a Canary request as ``"done"`` or reopen it as ``"new"`` with audit logging.

        Args:
            ctx: Authenticated founder context.
            request_id: Target Canary request identifier.
            status: New workflow status (``"new"`` or ``"done"``).
            now: Optional UTC timestamp.

        Returns:
            Updated ``CanaryRequest``.

        Raises:
            ForbiddenError: If the caller is not an authorized founder admin.
            ValidationError: If ``request_id`` or ``status`` is invalid.
            NotFoundError: If ``request_id`` does not exist.
        """
        self._require_founder(ctx)
        cleaned_id = request_id.strip()
        if not cleaned_id or len(cleaned_id) > _MAX_ID_LENGTH:
            msg = "Invalid request_id."
            raise ValidationError(msg)
        if status not in ALLOWED_CANARY_STATUSES:
            msg = f"Unsupported Canary request status: '{status}'."
            raise ValidationError(msg)

        now_utc = _utc_now(now)
        updated = self._tenant_repo.update_canary_request_status(
            cleaned_id,
            status=status,
            now=now_utc,
        )
        audit = AuditLogEntry(
            entry_id=f"aud-{secrets.token_hex(8)}",
            actor_user_id=ctx.user.user_id,
            actor_masked_email=ctx.user.email_masked,
            workspace_id=updated.workspace_id,
            action="ADMIN_UPDATE_CANARY_REQUEST",
            summary=f"Updated Canary request {cleaned_id} ({updated.event_type}) to '{status}'.",
            created_at=now_utc,
        )
        self._tenant_repo.append_audit_log(audit)
        return updated

    def approve_independent_request(
        self,
        ctx: AuthenticatedContext,
        request_id: str,
        *,
        now: datetime | None = None,
    ) -> tuple[CanaryRequest, Workspace, User, bool]:
        """Approve an independent access request, provisioning a free space and email override.

        Args:
            ctx: Authenticated founder context.
            request_id: Target ``INDEPENDENT_ACCESS_REQUEST`` identifier.
            now: Optional UTC timestamp.

        Returns:
            Tuple of ``(updated_request, workspace, user, created_new_workspace)``.

        Raises:
            ForbiddenError: If the caller is not an authorized founder admin.
            ValidationError: If the request is malformed or not an independent request.
            NotFoundError: If ``request_id`` does not exist.
        """
        self._require_founder(ctx)
        cleaned_id = request_id.strip()
        if not cleaned_id or len(cleaned_id) > _MAX_ID_LENGTH:
            msg = "Invalid request_id."
            raise ValidationError(msg)

        req = self._tenant_repo.get_canary_request(cleaned_id)
        if req is None:
            raise NotFoundError("Canary request not found.")
        if req.event_type != "INDEPENDENT_ACCESS_REQUEST":
            msg = "Only INDEPENDENT_ACCESS_REQUEST records can be approved via this action."
            raise ValidationError(msg)
        if not req.user_email:
            msg = "Independent access request is missing a valid canonical email."
            raise ValidationError(msg)

        try:
            email_canonical, email_masked, domain = normalize_and_validate_independent_email(
                req.user_email
            )
        except BlockedEmailDomainError as exc:
            raise ValidationError(str(exc)) from exc

        ws_name = (req.requested_workspace_name or "").strip() or f"Espace {email_canonical}"
        now_utc = _utc_now(now)
        updated_req, workspace, user, created = self._tenant_repo.admin_approve_independent_request(
            cleaned_id,
            workspace_name=ws_name,
            email_canonical=email_canonical,
            email_masked=email_masked,
            domain=domain,
            now=now_utc,
        )

        audit = AuditLogEntry(
            entry_id=f"aud-{secrets.token_hex(8)}",
            actor_user_id=ctx.user.user_id,
            actor_masked_email=ctx.user.email_masked,
            workspace_id=workspace.workspace_id,
            action="ADMIN_APPROVE_INDEPENDENT_ACCESS",
            summary=(
                f"Approved independent access request {cleaned_id} for {email_masked} "
                f"(workspace_id={workspace.workspace_id}, created={created})."
            ),
            created_at=now_utc,
        )
        self._tenant_repo.append_audit_log(audit)
        return updated_req, workspace, user, created

    def list_workspaces_summary(
        self,
        ctx: AuthenticatedContext,
        *,
        query: str = "",
        segment: str = "ALL",
    ) -> list[AdminWorkspaceSummary]:
        """List filtered workspace summaries with aggregate counts and masked emails only.

        Args:
            ctx: Authenticated founder context.
            query: Optional substring filter across name, domain, note, and masked emails.
            segment: Allow-listed segment filter (``ALL``, ``FREE``, ``PAID``,
                ``QUOTA_80``, ``SUSPENDED``, ``GATE_J90``).

        Returns:
            List of ``AdminWorkspaceSummary`` records containing zero SIRET data.

        Raises:
            ForbiddenError: If the caller is not an authorized founder admin.
            ValidationError: If ``segment`` or ``query`` fails validation.
        """
        self._require_founder(ctx)
        if "\x00" in query:
            msg = "Search query must not contain null bytes."
            raise ValidationError(msg)
        cleaned_query = query.strip()
        if len(cleaned_query) > _MAX_QUERY_LENGTH:
            msg = f"Search query exceeds maximum length of {_MAX_QUERY_LENGTH} characters."
            raise ValidationError(msg)

        normalized_segment = segment.strip().upper() or "ALL"
        if normalized_segment not in ALLOWED_ADMIN_SEGMENTS:
            msg = f"Unsupported admin workspace segment: '{segment}'."
            raise ValidationError(msg)

        summaries = self._build_workspace_summaries()
        filtered: list[AdminWorkspaceSummary] = []
        q_lower = cleaned_query.casefold()

        for item in summaries:
            ws = item.workspace
            if not self._matches_segment(item, segment=normalized_segment):
                continue
            if q_lower:
                haystack = " ".join(
                    (
                        ws.workspace_id,
                        ws.name,
                        ws.domain,
                        ws.internal_note,
                        " ".join(item.member_emails),
                        " ".join(item.masked_member_emails),
                    )
                ).casefold()
                if q_lower not in haystack:
                    continue
            filtered.append(item)

        filtered.sort(key=lambda s: (s.workspace.updated_at, s.workspace.created_at), reverse=True)
        return filtered

    def update_workspace(
        self,
        ctx: AuthenticatedContext,
        workspace_id: str,
        *,
        tier: TierCode,
        siret_limit: int,
        member_limit: int,
        status: WorkspaceStatus,
        gate_j90_qualified: bool,
        internal_note: str,
        member_emails: Sequence[str] | None = None,
        now: datetime | None = None,
    ) -> tuple[Workspace, list[WorkspaceMember], int]:
        """Provision or suspend a workspace, replace authorized members, and log audit trail.

        Dropping members or suspending a workspace immediately revokes the
        corresponding active sessions inside ``TenantRepository.admin_update_workspace``.

        Args:
            ctx: Authenticated founder context.
            workspace_id: Target workspace identifier.
            tier: Updated Scenario R tier code.
            siret_limit: Updated maximum watched SIRET count (``>= 1``).
            member_limit: Updated maximum authorized members (``>= 1``).
            status: ``"active"`` or ``"suspended"``.
            gate_j90_qualified: Whether this workspace counts toward the Day-90 gate.
            internal_note: Operational note (max 1000 chars, no null bytes).
            member_emails: Optional full replacement list of corporate emails.
            now: Optional UTC timestamp.

        Returns:
            Tuple of ``(updated_workspace, updated_members, revoked_sessions_count)``.

        Raises:
            ForbiddenError: If the caller is not an authorized founder admin.
            ValidationError: If parameters or corporate member emails are invalid.
            NotFoundError: If ``workspace_id`` does not exist.
        """
        self._require_founder(ctx)
        cleaned_ws_id = workspace_id.strip()
        if not cleaned_ws_id or len(cleaned_ws_id) > _MAX_ID_LENGTH:
            msg = "Invalid workspace_id."
            raise ValidationError(msg)

        get_tier_spec(tier)
        if siret_limit < 1:
            msg = "siret_limit must be >= 1."
            raise ValidationError(msg)
        if member_limit < 1:
            msg = "member_limit must be >= 1."
            raise ValidationError(msg)
        if status not in ALLOWED_WORKSPACE_STATUSES:
            msg = f"Unsupported workspace status: '{status}'."
            raise ValidationError(msg)
        if "\x00" in internal_note:
            msg = "internal_note must not contain null bytes."
            raise ValidationError(msg)
        cleaned_note = internal_note.strip()
        if len(cleaned_note) > _MAX_NOTE_LENGTH:
            msg = f"internal_note exceeds maximum length of {_MAX_NOTE_LENGTH} characters."
            raise ValidationError(msg)

        member_specs: list[MemberSpec] | None = None
        existing_members = self._tenant_repo.list_workspace_members(cleaned_ws_id)
        if member_emails is not None:
            approved_indep: set[str] = set()
            for member in existing_members:
                existing_user = self._tenant_repo.get_user(member.user_id)
                if existing_user is not None and existing_user.freemail_approved:
                    approved_indep.add(member.email_canonical)
            member_specs = _parse_corporate_member_specs(
                member_emails,
                member_limit=member_limit,
                approved_independent_emails=frozenset(approved_indep),
            )
        else:
            if len(existing_members) > member_limit:
                msg = (
                    f"Existing member count ({len(existing_members)}) exceeds new "
                    f"member_limit ({member_limit}); supply member_emails to trim access."
                )
                raise ValidationError(msg)

        now_utc = _utc_now(now)
        updated_ws, updated_members, revoked_count = self._tenant_repo.admin_update_workspace(
            cleaned_ws_id,
            tier=tier,
            siret_limit=siret_limit,
            member_limit=member_limit,
            status=status,
            gate_j90_qualified=gate_j90_qualified,
            internal_note=cleaned_note,
            members=member_specs,
            now=now_utc,
        )

        # Record strictly non-PII operational metadata in the immutable audit log.
        audit = AuditLogEntry(
            entry_id=f"aud-{secrets.token_hex(8)}",
            actor_user_id=ctx.user.user_id,
            actor_masked_email=ctx.user.email_masked,
            workspace_id=cleaned_ws_id,
            action="ADMIN_UPDATE_WORKSPACE",
            summary=(
                f"Updated workspace: tier={tier}, siret_limit={siret_limit}, "
                f"member_limit={member_limit}, status={status}, "
                f"gate_j90={gate_j90_qualified}, members={len(updated_members)}, "
                f"revoked_sessions={revoked_count}."
            ),
            created_at=now_utc,
        )
        self._tenant_repo.append_audit_log(audit)
        return updated_ws, updated_members, revoked_count

    # --- Internal helpers ---

    def _build_workspace_summaries(self) -> list[AdminWorkspaceSummary]:
        """Build aggregate summaries strictly via ``count_watchlist_by_workspace``."""
        workspaces = self._tenant_repo.list_workspaces()
        counts_by_ws = self._tenant_repo.count_watchlist_by_workspace()
        summaries: list[AdminWorkspaceSummary] = []
        for ws in workspaces:
            members = self._tenant_repo.list_workspace_members(ws.workspace_id)
            summaries.append(
                AdminWorkspaceSummary(
                    workspace=ws,
                    watched_count=counts_by_ws.get(ws.workspace_id, 0),
                    member_count=len(members),
                    member_emails=tuple(m.email_canonical for m in members),
                    masked_member_emails=tuple(m.email_masked for m in members),
                )
            )
        return summaries

    def _enrich_requests_with_emails(
        self,
        requests: Sequence[CanaryRequest],
        *,
        summaries: Sequence[AdminWorkspaceSummary] | None = None,
    ) -> list[CanaryRequest]:
        """Backfill clear ``user_email`` on legacy Canary records from workspace members."""
        members_by_ws: dict[str, list[tuple[str, str]]] = {}
        if summaries is not None:
            for item in summaries:
                members_by_ws[item.workspace.workspace_id] = list(
                    zip(item.member_emails, item.masked_member_emails, strict=False)
                )

        enriched: list[CanaryRequest] = []
        for req in requests:
            if req.user_email:
                enriched.append(req)
                continue
            pairs = members_by_ws.get(req.workspace_id)
            if pairs is None:
                ws_members = self._tenant_repo.list_workspace_members(req.workspace_id)
                pairs = [(m.email_canonical, m.email_masked) for m in ws_members]
                members_by_ws[req.workspace_id] = pairs

            resolved: str | None = None
            for canonical, masked in pairs:
                if masked == req.user_masked_email:
                    resolved = canonical
                    break
            if resolved is None and len(pairs) == 1:
                resolved = pairs[0][0]

            if resolved is not None:
                enriched.append(req.model_copy(update={"user_email": resolved}))
            else:
                enriched.append(req)
        return enriched

    def _matches_segment(self, item: AdminWorkspaceSummary, *, segment: str) -> bool:
        """Evaluate allow-listed admin workspace segment predicates."""
        ws = item.workspace
        if segment == "ALL":
            return True
        if segment == "FREE":
            return not ws.is_paid
        if segment == "PAID":
            return ws.is_paid
        if segment == "QUOTA_80":
            return ws.siret_limit > 0 and (
                (item.watched_count / ws.siret_limit) >= QUOTA_ALERT_THRESHOLD_RATIO
            )
        if segment == "SUSPENDED":
            return not ws.is_active
        if segment == "GATE_J90":
            return ws.gate_j90_qualified and ws.is_active
        return False
