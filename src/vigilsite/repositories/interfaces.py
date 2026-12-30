"""Repository protocol interfaces for tenant state and ICPE catalog access.

Enforces CQRS-lite separation between:
1. ``TenantRepository`` — private multi-tenant transactional store (Firestore
   Native in production, thread-safe in-memory store for tests/local dev).
   Every tenant data read or mutation explicitly requires ``workspace_id`` so
   cross-tenant isolation is enforced as close to storage as possible.
2. ``CatalogRepository`` — read-only pre-indexed public ICPE catalog (SQLite
   FTS5 opened in ``mode=ro``). Never triggers live scraping or OCR.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import date, datetime
from typing import Literal, Protocol, runtime_checkable

from vigilsite.domain.models import (
    AuditLogEntry,
    CanaryEventType,
    CanaryRequest,
    CanaryRequestStatus,
    CatalogMeta,
    DeadlineEntry,
    DiagnosticRunRecord,
    DigestFrequency,
    EnforcementStatusCode,
    MagicTokenRecord,
    MemberSpec,
    ProductEvent,
    SessionRecord,
    SiteDossier,
    SiteSummary,
    SwapEvent,
    User,
    WatchlistEntry,
    Workspace,
    WorkspaceMember,
    WorkspaceStatus,
)
from vigilsite.domain.tiers import TierCode

DigestDeliveryStatus = Literal["claimed", "sent", "partial", "failed"]


@dataclass(frozen=True, slots=True)
class DigestDeliveryRecord:
    """Idempotency ledger record preventing duplicate scheduled digest emails."""

    delivery_key: str
    workspace_id: str
    cadence: str
    period_key: str
    recipient_count: int
    status: DigestDeliveryStatus
    created_at: datetime
    updated_at: datetime
    sent_count: int = 0


@runtime_checkable
class TenantRepository(Protocol):
    """Transactional persistence contract for private multi-tenant state."""

    # --- Magic Link Tokens (SHA-256 hash only) ---

    def create_magic_token(self, token: MagicTokenRecord) -> None:
        """Persist a newly issued hashed magic-link token record.

        Args:
            token: Record containing only the SHA-256 token digest and metadata.
        """
        ...

    def get_magic_token(self, token_sha256: str) -> MagicTokenRecord | None:
        """Read a magic-link token without consuming it (anti-Safe-Links GET).

        Args:
            token_sha256: 64-character hex SHA-256 digest of the token.

        Returns:
            Matching ``MagicTokenRecord`` if found, otherwise ``None``.
        """
        ...

    def consume_magic_token(self, token_sha256: str, *, now: datetime) -> MagicTokenRecord:
        """Atomically verify and mark a magic-link token as consumed.

        Must execute inside a transaction verifying ``consumed_at is None`` and
        ``expires_at > now`` to eliminate replay/TOCTOU race conditions.

        Args:
            token_sha256: 64-character hex SHA-256 digest of the token.
            now: Current UTC timestamp.

        Returns:
            The updated ``MagicTokenRecord`` with ``consumed_at`` populated.

        Raises:
            InvalidOrExpiredTokenError: If the token is missing, already used,
                or expired.
        """
        ...

    # --- Sessions (SHA-256 hash only) ---

    def create_session(self, session: SessionRecord) -> None:
        """Persist a newly created opaque server-side session.

        Args:
            session: Session record keyed by SHA-256 digest.
        """
        ...

    def get_session(self, session_id_hash: str) -> SessionRecord | None:
        """Fetch a session record by its SHA-256 hash.

        Args:
            session_id_hash: 64-character hex SHA-256 digest of cookie value.

        Returns:
            Matching ``SessionRecord`` or ``None``.
        """
        ...

    def touch_session(self, session_id_hash: str, *, new_expires_at: datetime) -> None:
        """Extend an active session's sliding expiration timestamp.

        Args:
            session_id_hash: 64-character hex SHA-256 session digest.
            new_expires_at: New UTC expiration bound (capped by max lifetime).
        """
        ...

    def revoke_session(self, session_id_hash: str, *, now: datetime) -> None:
        """Revoke a single session immediately (idempotent on logout).

        Args:
            session_id_hash: 64-character hex SHA-256 session digest.
            now: Current UTC revocation timestamp.
        """
        ...

    def revoke_user_sessions(
        self,
        user_id: str,
        *,
        workspace_id: str | None = None,
        now: datetime,
    ) -> int:
        """Revoke all active sessions for a user (optionally scoped to one workspace).

        Args:
            user_id: Target user identifier.
            workspace_id: Optional workspace scope when removing a member.
            now: Current UTC revocation timestamp.

        Returns:
            Number of sessions revoked.
        """
        ...

    def revoke_workspace_sessions(self, workspace_id: str, *, now: datetime) -> int:
        """Revoke every active session belonging to ``workspace_id``.

        Args:
            workspace_id: Target workspace identifier.
            now: Current UTC revocation timestamp.

        Returns:
            Number of sessions revoked.
        """
        ...

    # --- Users, Workspaces & Memberships ---

    def get_user(self, user_id: str) -> User | None:
        """Fetch a user by identifier.

        Args:
            user_id: Canonical user identifier.

        Returns:
            Matching ``User`` or ``None``.
        """
        ...

    def get_user_by_email(self, email_canonical: str) -> User | None:
        """Fetch a user by normalized lowercase email address.

        Args:
            email_canonical: Stripped lowercase email.

        Returns:
            Matching ``User`` or ``None``.
        """
        ...

    def get_workspace(self, workspace_id: str) -> Workspace | None:
        """Fetch a workspace by its identifier.

        Args:
            workspace_id: Canonical workspace identifier.

        Returns:
            Matching ``Workspace`` or ``None``.
        """
        ...

    def list_workspaces(self) -> list[Workspace]:
        """List all workspace metadata records for the ``/admin`` console.

        Never loads or exposes customer SIRET watchlists.

        Returns:
            List of all workspaces ordered deterministically.
        """
        ...

    def count_free_workspaces_for_domain(self, domain: str) -> int:
        """Count existing free-tier workspaces registered for a corporate domain.

        Args:
            domain: Normalized lowercase domain name.

        Returns:
            Number of free workspaces under ``domain``.
        """
        ...

    def get_membership_for_user(self, user_id: str) -> WorkspaceMember | None:
        """Return the workspace membership record for ``user_id``, if any.

        Args:
            user_id: User identifier.

        Returns:
            ``WorkspaceMember`` or ``None``.
        """
        ...

    def get_membership_by_email(self, email_canonical: str) -> WorkspaceMember | None:
        """Return the workspace membership record matching ``email_canonical``.

        Supports pre-provisioned paid team members logging in for the first time.

        Args:
            email_canonical: Stripped lowercase corporate email.

        Returns:
            ``WorkspaceMember`` or ``None``.
        """
        ...

    def list_workspace_members(self, workspace_id: str) -> list[WorkspaceMember]:
        """List all authorized members scoped to ``workspace_id``.

        Args:
            workspace_id: Target workspace identifier.

        Returns:
            Ordered list of ``WorkspaceMember`` records for ``workspace_id``.
        """
        ...

    def get_or_create_user_and_workspace(
        self,
        *,
        email_canonical: str,
        email_masked: str,
        domain: str,
        free_domain_cap: int = 2,
        now: datetime,
    ) -> tuple[User, Workspace, bool]:
        """Atomically resolve an existing member or provision a new free workspace.

        When the user or email already belongs to a workspace (including an
        admin-pre-provisioned paid workspace), updates ``last_login_at`` and
        returns that workspace without consuming a free-domain slot. Otherwise,
        atomically enforces ``free_domain_cap`` for ``domain`` before creating
        the new user, free workspace, and membership.

        Args:
            email_canonical: Stripped lowercase corporate email.
            email_masked: Privacy-masked display email (e.g. ``a***@corp.fr``).
            domain: Normalized corporate domain.
            free_domain_cap: Maximum free workspaces permitted per domain.
            now: Current UTC timestamp.

        Returns:
            Tuple of ``(user, workspace, is_new_workspace)``.

        Raises:
            DomainWorkspaceCapError: If creating a new free workspace would
                exceed ``free_domain_cap`` for ``domain``.
        """
        ...

    def update_workspace_digest(
        self,
        workspace_id: str,
        *,
        digest_enabled: bool,
        digest_freq: DigestFrequency,
        now: datetime,
    ) -> Workspace:
        """Update email digest preferences strictly for ``workspace_id``.

        Args:
            workspace_id: Target workspace identifier.
            digest_enabled: Whether scheduled email alerts are active.
            digest_freq: ``"weekly"`` or ``"daily"`` (paid tiers only).
            now: Current UTC timestamp.

        Returns:
            Updated ``Workspace``.

        Raises:
            NotFoundError: If ``workspace_id`` does not exist.
            ValidationError: If ``digest_freq`` is disallowed for the tier.
        """
        ...

    # --- Watchlists & Rolling 30-Day Swap Guardrails (Scoped by workspace_id) ---

    def list_watchlist(self, workspace_id: str) -> list[WatchlistEntry]:
        """List all watched ICPE sites belonging strictly to ``workspace_id``.

        Args:
            workspace_id: Target workspace identifier.

        Returns:
            Watchlist entries scoped to ``workspace_id``.
        """
        ...

    def get_watchlist_entry(
        self,
        workspace_id: str,
        site_id: str,
    ) -> WatchlistEntry | None:
        """Fetch one watchlist entry strictly within ``workspace_id``.

        Args:
            workspace_id: Target workspace identifier.
            site_id: ICPE establishment identifier.

        Returns:
            ``WatchlistEntry`` if watched by ``workspace_id``, else ``None``.
        """
        ...

    def count_watchlist(self, workspace_id: str) -> int:
        """Return the number of watched sites in ``workspace_id``.

        Args:
            workspace_id: Target workspace identifier.

        Returns:
            Active watchlist entry count.
        """
        ...

    def count_watchlist_by_workspace(self) -> dict[str, int]:
        """Return aggregate watchlist counts per workspace for ``/admin`` KPIs.

        Never returns site identifiers or SIRET values.

        Returns:
            Mapping of ``workspace_id`` to watched SIRET count.
        """
        ...

    def add_watchlist_entry_atomic(
        self,
        workspace_id: str,
        site_id: str,
        added_by_user_id: str,
        *,
        now: datetime,
    ) -> tuple[WatchlistEntry, int]:
        """Atomically add a site to ``workspace_id`` enforcing ``siret_limit``.

        Idempotent if ``site_id`` is already watched by ``workspace_id``.

        Args:
            workspace_id: Target workspace identifier.
            site_id: Validated pre-indexed ICPE site identifier.
            added_by_user_id: Authenticated actor user ID.
            now: Current UTC timestamp.

        Returns:
            Tuple of ``(entry, new_watchlist_count)``.

        Raises:
            NotFoundError: If ``workspace_id`` does not exist.
            WorkspaceSuspendedError: If the workspace is suspended.
            QuotaExceededError: If adding ``site_id`` would exceed ``siret_limit``.
        """
        ...

    def add_watchlist_entries_atomic(
        self,
        workspace_id: str,
        site_ids: Sequence[str],
        added_by_user_id: str,
        *,
        now: datetime,
    ) -> tuple[list[WatchlistEntry], int]:
        """Atomically add multiple sites (batch CSV confirm) enforcing ``siret_limit``.

        All new unique ``site_ids`` succeed together or the entire transaction
        fails with ``QuotaExceededError`` without partial writes.

        Args:
            workspace_id: Target workspace identifier.
            site_ids: Validated pre-indexed ICPE site identifiers.
            added_by_user_id: Authenticated actor user ID.
            now: Current UTC timestamp.

        Returns:
            Tuple of ``(newly_added_entries, new_watchlist_count)``.

        Raises:
            NotFoundError: If ``workspace_id`` does not exist.
            WorkspaceSuspendedError: If the workspace is suspended.
            QuotaExceededError: If the batch would exceed ``siret_limit``.
        """
        ...

    def remove_watchlist_entry_atomic(
        self,
        workspace_id: str,
        site_id: str,
        *,
        swap_limit_30d: int | None,
        typo_grace_seconds: int,
        typo_grace_uses_per_window: int,
        window_days: int,
        now: datetime,
    ) -> SwapEvent:
        """Atomically remove a watched site and record its swap or typo-grace event.

        Checks the rolling ``window_days`` swap ledger inside a transaction.
        Removals within ``typo_grace_seconds`` of ``added_at`` consume a typo
        grace slot (if unused in the current window) without counting toward
        ``swap_limit_30d``.

        Args:
            workspace_id: Target workspace identifier.
            site_id: Watched site identifier to remove.
            swap_limit_30d: Rolling swap cap, or ``None`` for unlimited tiers.
            typo_grace_seconds: Seconds after addition eligible for typo grace.
            typo_grace_uses_per_window: Maximum typo-grace uses per rolling window.
            window_days: Rolling swap window length in days.
            now: Current UTC timestamp.

        Returns:
            The recorded ``SwapEvent``.

        Raises:
            NotFoundError: If ``workspace_id`` or the watchlist entry does not exist.
            WorkspaceSuspendedError: If the workspace is suspended.
            SwapCapExceededError: If the workspace has reached ``swap_limit_30d``.
        """
        ...

    def list_recent_swap_events(
        self,
        workspace_id: str,
        *,
        since: datetime,
    ) -> list[SwapEvent]:
        """List swap events for ``workspace_id`` created on or after ``since``.

        Args:
            workspace_id: Target workspace identifier.
            since: Inclusive UTC window start timestamp.

        Returns:
            List of ``SwapEvent`` records scoped to ``workspace_id``.
        """
        ...

    # --- Canary Signals & Audit Log ---

    def create_canary_request(self, request: CanaryRequest) -> CanaryRequest:
        """Persist a new founder Canary signal or commercial request.

        Args:
            request: Validated ``CanaryRequest`` containing zero SIRET lists.

        Returns:
            Stored ``CanaryRequest``.
        """
        ...

    def list_canary_requests(
        self,
        *,
        status: CanaryRequestStatus | None = None,
        event_type: CanaryEventType | None = None,
        workspace_id: str | None = None,
    ) -> list[CanaryRequest]:
        """List Canary requests filtered by optional status, type, or workspace.

        Args:
            status: Optional ``"new"`` or ``"done"`` filter.
            event_type: Optional event type filter.
            workspace_id: Optional workspace filter.

        Returns:
            Matching requests ordered newest-first.
        """
        ...

    def get_canary_request(self, request_id: str) -> CanaryRequest | None:
        """Fetch a single Canary request by identifier.

        Args:
            request_id: Target Canary request identifier.

        Returns:
            Matching ``CanaryRequest`` or ``None``.
        """
        ...

    def update_canary_request_status(
        self,
        request_id: str,
        *,
        status: CanaryRequestStatus,
        now: datetime,
    ) -> CanaryRequest:
        """Mark a Canary request as ``"done"`` or reopen it as ``"new"``.

        Args:
            request_id: Target Canary request identifier.
            status: New workflow status.
            now: Current UTC timestamp.

        Returns:
            Updated ``CanaryRequest``.

        Raises:
            NotFoundError: If ``request_id`` does not exist.
        """
        ...

    def append_audit_log(self, entry: AuditLogEntry) -> None:
        """Append an immutable entry to the privileged action audit log.

        Args:
            entry: Audit log entry to record.
        """
        ...

    def list_audit_logs(
        self,
        *,
        workspace_id: str | None = None,
        limit: int = 100,
    ) -> list[AuditLogEntry]:
        """Return recent audit log entries, optionally scoped to ``workspace_id``.

        Args:
            workspace_id: Optional workspace filter.
            limit: Maximum number of entries to return.

        Returns:
            Audit log entries ordered newest-first.
        """
        ...

    # --- Privileged Admin Mutation & RGPD Self-Serve Deletion ---

    def admin_approve_independent_request(
        self,
        request_id: str,
        *,
        workspace_name: str,
        email_canonical: str,
        email_masked: str,
        domain: str,
        now: datetime,
    ) -> tuple[CanaryRequest, Workspace, User, bool]:
        """Atomically approve an independent freemail request and provision a free space.

        Sets ``User.freemail_approved = True`` strictly for ``email_canonical``,
        provisions an isolated 5-SIRET free workspace if the user does not
        already belong to one, and marks ``request_id`` as ``"done"``.

        Args:
            request_id: Target ``INDEPENDENT_ACCESS_REQUEST`` identifier.
            workspace_name: Validated workspace display name.
            email_canonical: Validated lowercase canonical email.
            email_masked: Masked email representation.
            domain: Lowercase email domain.
            now: Current UTC timestamp.

        Returns:
            Tuple of ``(updated_request, workspace, user, created_new_workspace)``.

        Raises:
            NotFoundError: If ``request_id`` does not exist.
        """
        ...

    def admin_update_workspace(
        self,
        workspace_id: str,
        *,
        tier: TierCode,
        siret_limit: int,
        member_limit: int,
        status: WorkspaceStatus,
        gate_j90_qualified: bool,
        internal_note: str,
        members: Sequence[MemberSpec] | None = None,
        now: datetime,
    ) -> tuple[Workspace, list[WorkspaceMember], int]:
        """Update workspace tier/limits/status/members and revoke dropped sessions.

        If ``status == "suspended"``, immediately revokes all active sessions
        for ``workspace_id``. If ``members`` is provided, replaces the
        authorized member list (enforcing ``len(members) <= member_limit``),
        creates user stubs for pre-provisioned emails, and immediately revokes
        all active sessions of any removed member. Downgrading to ``"free"``
        forces ``digest_freq = "weekly"``.

        Args:
            workspace_id: Target workspace identifier.
            tier: Updated commercial tier code.
            siret_limit: Updated maximum SIRET quota.
            member_limit: Updated maximum authorized members.
            status: ``"active"`` or ``"suspended"``.
            gate_j90_qualified: Whether this workspace counts toward Day-90 gate.
            internal_note: Founder operational note.
            members: Optional full replacement list of authorized members.
            now: Current UTC timestamp.

        Returns:
            Tuple of ``(updated_workspace, updated_members, revoked_sessions_count)``.

        Raises:
            NotFoundError: If ``workspace_id`` does not exist.
            ValidationError: If ``members`` exceeds ``member_limit`` or is empty.
        """
        ...

    def delete_free_workspace_atomic(
        self,
        workspace_id: str,
        *,
        now: datetime,
    ) -> int:
        """Atomically purge a free workspace, its watchlist, members, and sessions.

        Strictly restricted to ``tier == "free"`` workspaces to prevent
        accidental unverified deletion of shared paid team workspaces.

        Args:
            workspace_id: Target free workspace identifier.
            now: Current UTC timestamp.

        Returns:
            Number of active sessions revoked during deletion.

        Raises:
            NotFoundError: If ``workspace_id`` does not exist.
            ForbiddenError: If the workspace tier is not ``"free"``.
        """
        ...

    # --- Persisted Aggregate Diagnostic History (Zero SIRET Stored) ---

    def create_diagnostic_run(self, run: DiagnosticRunRecord) -> None:
        """Persist an aggregate diagnostic snapshot scoped to ``run.workspace_id``.

        Args:
            run: Frozen aggregate snapshot containing scalar counters only.
        """
        ...

    def list_diagnostic_runs(
        self,
        workspace_id: str,
        *,
        limit: int = 50,
    ) -> list[DiagnosticRunRecord]:
        """List saved diagnostic snapshots for ``workspace_id``, newest first.

        Args:
            workspace_id: Target workspace identifier.
            limit: Maximum number of snapshots to return.

        Returns:
            List of ``DiagnosticRunRecord`` strictly owned by ``workspace_id``.
        """
        ...

    def get_diagnostic_run(
        self,
        workspace_id: str,
        run_id: str,
    ) -> DiagnosticRunRecord | None:
        """Fetch one diagnostic snapshot verifying strict ``workspace_id`` ownership.

        Args:
            workspace_id: Caller's verified workspace identifier.
            run_id: Target diagnostic snapshot identifier.

        Returns:
            Matching ``DiagnosticRunRecord`` if owned by ``workspace_id``, else ``None``.
        """
        ...

    def delete_diagnostic_run(
        self,
        workspace_id: str,
        run_id: str,
    ) -> None:
        """Delete one diagnostic snapshot strictly owned by ``workspace_id``.

        Args:
            workspace_id: Caller's verified workspace identifier.
            run_id: Target diagnostic snapshot identifier.

        Raises:
            NotFoundError: If ``run_id`` does not exist or belongs to another workspace.
        """
        ...

    # --- First-Party Server-Side Product Telemetry (Zero SIRET / Zero PII) ---

    def append_product_event(self, event: ProductEvent) -> None:
        """Persist one strictly sanitized product telemetry event.

        Args:
            event: Frozen :class:`ProductEvent` containing closed-enum metadata only.
        """
        ...

    def list_product_events_since(
        self,
        *,
        since: datetime,
        limit: int = 5000,
    ) -> list[ProductEvent]:
        """List product telemetry events with ``created_at >= since``, newest first.

        Args:
            since: Inclusive UTC lower bound on ``created_at``.
            limit: Maximum number of records to return.

        Returns:
            List of :class:`ProductEvent` ordered newest first.
        """
        ...

    def delete_workspace_product_events(self, workspace_id: str) -> int:
        """Delete all product telemetry events associated with ``workspace_id``.

        Executed outside the atomic free-workspace deletion transaction in
        bounded batches so large event histories never hit Firestore's 500-op
        transaction ceiling.

        Args:
            workspace_id: Target workspace identifier being purged.

        Returns:
            Number of telemetry event documents deleted.
        """
        ...

    # --- Scheduled Digest Delivery Idempotency ---

    def claim_digest_delivery(
        self,
        delivery_key: str,
        *,
        workspace_id: str,
        cadence: str,
        period_key: str,
        recipient_count: int,
        now: datetime,
    ) -> bool:
        """Atomically claim a deterministic digest delivery slot for idempotency.

        Creates the ``digest_deliveries/{delivery_key}`` ledger entry inside a
        transaction only when it does not yet exist.

        Args:
            delivery_key: Deterministic unique delivery identifier (e.g.
                ``"{workspace_id}:weekly:2026-W52"`` or
                ``"founder:rollup:2026-12-29"``).
            workspace_id: Target workspace identifier or ``"__founder__"``.
            cadence: Cadence label (``"weekly"``, ``"daily"``, ``"founder_rollup"``).
            period_key: Period identifier (e.g. ``"2026-W52"`` or ``"2026-12-29"``).
            recipient_count: Number of recipients planned for this delivery.
            now: Current UTC timestamp.

        Returns:
            ``True`` if this caller won the claim, ``False`` if already claimed.

        Raises:
            ValidationError: If ``delivery_key`` or ``recipient_count`` is invalid.
        """
        ...


@runtime_checkable
class CatalogRepository(Protocol):
    """Read-only persistence contract for the pre-indexed ICPE SQLite catalog."""

    def get_meta(self) -> CatalogMeta:
        """Return sync timestamp, record count, and attribution metadata.

        Returns:
            ``CatalogMeta`` loaded from ``catalog_meta``.
        """
        ...

    def get_site_summary(self, site_id: str) -> SiteSummary | None:
        """Fetch a single establishment summary by ``site_id``.

        Args:
            site_id: Validated ICPE establishment identifier.

        Returns:
            ``SiteSummary`` or ``None``.
        """
        ...

    def get_site_dossier(self, site_id: str) -> SiteDossier | None:
        """Fetch the complete DREAL establishment dossier by ``site_id``.

        Args:
            site_id: Validated ICPE establishment identifier.

        Returns:
            ``SiteDossier`` or ``None``.
        """
        ...

    def get_sites_by_ids(self, site_ids: Sequence[str]) -> list[SiteSummary]:
        """Batch-fetch establishment summaries for a workspace watchlist.

        Args:
            site_ids: Sequence of ICPE site identifiers.

        Returns:
            Matching ``SiteSummary`` objects.
        """
        ...

    def get_dossiers_by_ids(self, site_ids: Sequence[str]) -> list[SiteDossier]:
        """Batch-fetch full establishment dossiers for exports and digests.

        Args:
            site_ids: Sequence of ICPE site identifiers.

        Returns:
            Matching ``SiteDossier`` objects.
        """
        ...

    def get_site_by_siret(self, siret: str) -> SiteSummary | None:
        """Look up a pre-indexed ICPE establishment by exact 14-digit SIRET.

        Args:
            siret: Normalized 14-digit SIRET string.

        Returns:
            Matching ``SiteSummary`` or ``None``.
        """
        ...

    def get_sites_by_sirets(self, sirets: Sequence[str]) -> dict[str, SiteSummary]:
        """Batch-lookup pre-indexed establishments by exact 14-digit SIRETs.

        Args:
            sirets: Sequence of normalized 14-digit SIRET strings.

        Returns:
            Mapping of matched ``siret`` to ``SiteSummary``.
        """
        ...

    def find_sites_by_siren(self, siren: str, *, limit: int = 25) -> list[SiteSummary]:
        """Find ICPE establishments sharing a 9-digit SIREN (HQ fallback).

        Args:
            siren: Normalized 9-digit SIREN string.
            limit: Maximum matching sites to return.

        Returns:
            Matching ``SiteSummary`` records under ``siren``.
        """
        ...

    def find_sites_by_sirens(
        self,
        sirens: Sequence[str],
    ) -> dict[str, list[SiteSummary]]:
        """Batch-lookup ICPE establishments by 9-digit SIREN for CSV HQ detection.

        Args:
            sirens: Sequence of normalized 9-digit SIREN strings.

        Returns:
            Mapping of ``siren`` to its matching ``SiteSummary`` list.
        """
        ...

    def search_sites(
        self,
        query: str,
        *,
        limit: int = 20,
        dept: str | None = None,
        status_code: EnforcementStatusCode | None = None,
    ) -> list[SiteSummary]:
        """Search pre-indexed sites by SIRET, SIREN, AIOT, name, city, or theme.

        Implementations must sanitize FTS5 syntax and use strictly parameterized
        SQL queries.

        Args:
            query: Untrusted user search query.
            limit: Maximum number of results to return.
            dept: Optional department filter.
            status_code: Optional enforcement status filter.

        Returns:
            Ranked list of matching ``SiteSummary`` records.
        """
        ...

    def list_deadlines_for_sites(
        self,
        site_ids: Sequence[str],
        *,
        reference_date: date | None = None,
    ) -> list[DeadlineEntry]:
        """Return sorted compliance deadlines for the given watched ``site_ids``.

        Args:
            site_ids: Watched establishment identifiers.
            reference_date: Optional UTC reference date for ``days_remaining``.

        Returns:
            Deadlines ordered chronologically (most overdue first).
        """
        ...

    def site_exists(self, site_id: str) -> bool:
        """Return True if ``site_id`` exists in the pre-indexed catalog.

        Args:
            site_id: Validated ICPE establishment identifier.

        Returns:
            True when present in the catalog.
        """
        ...

    def resolve_site_pdf(self, site_id: str, doc_id: str) -> tuple[str, str] | None:
        """Resolve a mirrored GCS PDF object and safe filename for ``site_id``.

        Args:
            site_id: Validated ICPE establishment identifier.
            doc_id: Opaque hexadecimal PDF document identifier.

        Returns:
            Tuple of ``(gcs_object_path, safe_download_filename)`` when found
            and mirrored on GCS, otherwise ``None``.
        """
        ...

    def health_check(self) -> bool:
        """Verify the read-only SQLite catalog is readable and intact.

        Returns:
            True when the catalog passes a lightweight read check.
        """
        ...
