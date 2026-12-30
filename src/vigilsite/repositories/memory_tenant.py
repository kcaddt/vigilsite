"""Thread-safe in-memory implementation of ``TenantRepository``.

Provides full transactional parity with ``FirestoreTenantRepository`` for unit
tests, IDOR/security integration suites, and local development runs. Uses an
internal ``threading.RLock`` so concurrent requests cannot bypass single-use
magic tokens, domain free-workspace caps, SIRET quotas, or swap guardrails.
"""

from __future__ import annotations

import threading
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Final
from uuid import uuid4

from vigilsite.domain.models import (
    AuditLogEntry,
    CanaryEventType,
    CanaryRequest,
    CanaryRequestStatus,
    DiagnosticRunRecord,
    DigestFrequency,
    MagicTokenRecord,
    MemberSpec,
    ProductEvent,
    SessionRecord,
    SwapEvent,
    User,
    WatchlistEntry,
    Workspace,
    WorkspaceMember,
    WorkspaceStatus,
)
from vigilsite.domain.tiers import TierCode, get_tier_spec
from vigilsite.exceptions import (
    DomainWorkspaceCapError,
    ForbiddenError,
    InvalidOrExpiredTokenError,
    NotFoundError,
    QuotaExceededError,
    SwapCapExceededError,
    ValidationError,
    WorkspaceSuspendedError,
)
from vigilsite.repositories.interfaces import DigestDeliveryRecord, DigestDeliveryStatus

RGPD_REDACTED_LABEL: Final[str] = "[supprimé RGPD]"
MAX_DELIVERY_KEY_LENGTH: Final[int] = 200


def _validate_delivery_key(delivery_key: str) -> str:
    """Validate safe deterministic document ID for digest delivery idempotency."""
    cleaned = delivery_key.strip()
    if (
        not cleaned
        or len(cleaned) > MAX_DELIVERY_KEY_LENGTH
        or "/" in cleaned
        or ".." in cleaned
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned)
    ):
        raise ValidationError("Invalid digest delivery key.")
    return cleaned


def _ensure_utc(value: datetime) -> datetime:
    """Normalize a datetime value to timezone-aware UTC."""
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _default_workspace_name(domain: str) -> str:
    """Derive a clean default French workspace display name from a domain."""
    root = domain.split(".")[0].replace("-", " ").replace("_", " ").strip()
    return f"Espace {root.title()}" if root else "Espace VigilSite"


class MemoryTenantRepository:
    """Thread-safe in-memory multi-tenant repository conforming to ``TenantRepository``."""

    def __init__(self) -> None:
        """Initialize empty in-memory collections protected by a reentrant lock."""
        self._lock = threading.RLock()
        self._magic_tokens: dict[str, MagicTokenRecord] = {}
        self._sessions: dict[str, SessionRecord] = {}
        self._users: dict[str, User] = {}
        self._workspaces: dict[str, Workspace] = {}
        self._members: dict[tuple[str, str], WorkspaceMember] = {}
        self._watchlists: dict[tuple[str, str], WatchlistEntry] = {}
        self._swap_events: dict[str, SwapEvent] = {}
        self._canary_requests: dict[str, CanaryRequest] = {}
        self._audit_logs: list[AuditLogEntry] = []
        self._diagnostic_runs: dict[str, DiagnosticRunRecord] = {}
        self._product_events: dict[str, ProductEvent] = {}
        self._digest_deliveries: dict[str, DigestDeliveryRecord] = {}

    # --- Magic Link Tokens ---

    def create_magic_token(self, token: MagicTokenRecord) -> None:
        """Persist a newly issued hashed magic-link token record."""
        with self._lock:
            self._magic_tokens[token.token_sha256] = token

    def get_magic_token(self, token_sha256: str) -> MagicTokenRecord | None:
        """Read a magic-link token without consuming it (anti-Safe-Links GET)."""
        with self._lock:
            return self._magic_tokens.get(token_sha256)

    def consume_magic_token(self, token_sha256: str, *, now: datetime) -> MagicTokenRecord:
        """Atomically verify and mark a magic-link token as consumed."""
        ts = _ensure_utc(now)
        with self._lock:
            token = self._magic_tokens.get(token_sha256)
            if token is None or token.consumed_at is not None or token.expires_at <= ts:
                raise InvalidOrExpiredTokenError("Magic link token is invalid or expired.")
            consumed = token.model_copy(update={"consumed_at": ts})
            self._magic_tokens[token_sha256] = consumed
            return consumed

    # --- Sessions ---

    def create_session(self, session: SessionRecord) -> None:
        """Persist a newly created opaque server-side session."""
        with self._lock:
            self._sessions[session.session_id_hash] = session

    def get_session(self, session_id_hash: str) -> SessionRecord | None:
        """Fetch a session record by its SHA-256 hash."""
        with self._lock:
            return self._sessions.get(session_id_hash)

    def touch_session(self, session_id_hash: str, *, new_expires_at: datetime) -> None:
        """Extend an active session's sliding expiration timestamp."""
        exp = _ensure_utc(new_expires_at)
        with self._lock:
            session = self._sessions.get(session_id_hash)
            if session is not None and session.revoked_at is None:
                self._sessions[session_id_hash] = session.model_copy(update={"expires_at": exp})

    def revoke_session(self, session_id_hash: str, *, now: datetime) -> None:
        """Revoke a single session immediately (idempotent on logout)."""
        ts = _ensure_utc(now)
        with self._lock:
            session = self._sessions.get(session_id_hash)
            if session is not None and session.revoked_at is None:
                self._sessions[session_id_hash] = session.model_copy(update={"revoked_at": ts})

    def revoke_user_sessions(
        self,
        user_id: str,
        *,
        workspace_id: str | None = None,
        now: datetime,
    ) -> int:
        """Revoke all active sessions for a user (optionally scoped to one workspace)."""
        ts = _ensure_utc(now)
        revoked = 0
        with self._lock:
            for key, session in list(self._sessions.items()):
                if session.user_id != user_id or session.revoked_at is not None:
                    continue
                if workspace_id is not None and session.workspace_id != workspace_id:
                    continue
                self._sessions[key] = session.model_copy(update={"revoked_at": ts})
                revoked += 1
        return revoked

    def revoke_workspace_sessions(self, workspace_id: str, *, now: datetime) -> int:
        """Revoke every active session belonging to ``workspace_id``."""
        ts = _ensure_utc(now)
        revoked = 0
        with self._lock:
            for key, session in list(self._sessions.items()):
                if session.workspace_id != workspace_id or session.revoked_at is not None:
                    continue
                self._sessions[key] = session.model_copy(update={"revoked_at": ts})
                revoked += 1
        return revoked

    # --- Users, Workspaces & Memberships ---

    def get_user(self, user_id: str) -> User | None:
        """Fetch a user by identifier."""
        with self._lock:
            return self._users.get(user_id)

    def get_user_by_email(self, email_canonical: str) -> User | None:
        """Fetch a user by normalized lowercase email address."""
        target = email_canonical.strip().lower()
        with self._lock:
            for user in self._users.values():
                if user.email_canonical == target:
                    return user
            return None

    def get_workspace(self, workspace_id: str) -> Workspace | None:
        """Fetch a workspace by its identifier."""
        with self._lock:
            return self._workspaces.get(workspace_id)

    def list_workspaces(self) -> list[Workspace]:
        """List all workspace metadata records ordered deterministically."""
        with self._lock:
            return sorted(
                self._workspaces.values(),
                key=lambda ws: (ws.created_at, ws.workspace_id),
                reverse=True,
            )

    def count_free_workspaces_for_domain(self, domain: str) -> int:
        """Count existing free-tier workspaces registered for a corporate domain."""
        target = domain.strip().lower()
        with self._lock:
            return sum(
                1 for ws in self._workspaces.values() if ws.domain == target and ws.tier == "free"
            )

    def get_membership_for_user(self, user_id: str) -> WorkspaceMember | None:
        """Return the workspace membership record for ``user_id``, if any."""
        with self._lock:
            for member in self._members.values():
                if member.user_id == user_id:
                    return member
            return None

    def get_membership_by_email(self, email_canonical: str) -> WorkspaceMember | None:
        """Return the workspace membership record matching ``email_canonical``."""
        target = email_canonical.strip().lower()
        with self._lock:
            for member in self._members.values():
                if member.email_canonical == target:
                    return member
            return None

    def list_workspace_members(self, workspace_id: str) -> list[WorkspaceMember]:
        """List all authorized members scoped strictly to ``workspace_id``."""
        with self._lock:
            members = [m for m in self._members.values() if m.workspace_id == workspace_id]
            members.sort(key=lambda m: (m.added_at, m.email_canonical))
            return members

    def get_or_create_user_and_workspace(
        self,
        *,
        email_canonical: str,
        email_masked: str,
        domain: str,
        free_domain_cap: int = 2,
        now: datetime,
    ) -> tuple[User, Workspace, bool]:
        """Atomically resolve an existing member or provision a new free workspace."""
        email = email_canonical.strip().lower()
        dom = domain.strip().lower()
        ts = _ensure_utc(now)

        with self._lock:
            existing_membership = self.get_membership_by_email(email)
            existing_user = self.get_user_by_email(email)

            if existing_membership is not None:
                ws = self._workspaces.get(existing_membership.workspace_id)
                if ws is not None:
                    user = self._users.get(existing_membership.user_id) or existing_user
                    if user is None:
                        user = User(
                            user_id=existing_membership.user_id,
                            email_canonical=email,
                            email_masked=email_masked,
                            domain=dom,
                            created_at=ts,
                            last_login_at=ts,
                        )
                    else:
                        user = user.model_copy(
                            update={"last_login_at": ts, "email_masked": email_masked}
                        )
                    self._users[user.user_id] = user
                    return user, ws, False

            # Enforce free-workspace domain cap before creating any new entities.
            free_count = self.count_free_workspaces_for_domain(dom)
            if free_count >= free_domain_cap:
                raise DomainWorkspaceCapError(domain=dom, limit=free_domain_cap)

            if existing_user is not None:
                user = existing_user.model_copy(
                    update={"last_login_at": ts, "email_masked": email_masked}
                )
            else:
                user = User(
                    user_id=f"usr_{uuid4().hex[:16]}",
                    email_canonical=email,
                    email_masked=email_masked,
                    domain=dom,
                    created_at=ts,
                    last_login_at=ts,
                )

            free_spec = get_tier_spec("free")
            ws = Workspace(
                workspace_id=f"ws_{uuid4().hex[:16]}",
                name=_default_workspace_name(dom),
                domain=dom,
                tier="free",
                siret_limit=free_spec.siret_limit,
                member_limit=free_spec.member_limit,
                status="active",
                digest_enabled=True,
                digest_freq="weekly",
                gate_j90_qualified=False,
                internal_note="",
                created_at=ts,
                updated_at=ts,
            )
            member = WorkspaceMember(
                workspace_id=ws.workspace_id,
                user_id=user.user_id,
                email_canonical=email,
                email_masked=email_masked,
                added_at=ts,
            )

            self._users[user.user_id] = user
            self._workspaces[ws.workspace_id] = ws
            self._members[(ws.workspace_id, user.user_id)] = member
            return user, ws, True

    def update_workspace_digest(
        self,
        workspace_id: str,
        *,
        digest_enabled: bool,
        digest_freq: DigestFrequency,
        now: datetime,
    ) -> Workspace:
        """Update email digest preferences strictly for ``workspace_id``."""
        ts = _ensure_utc(now)
        with self._lock:
            ws = self._workspaces.get(workspace_id)
            if ws is None:
                raise NotFoundError("Workspace not found.")
            if ws.tier == "free" and digest_freq == "daily":
                raise ValidationError("Free workspaces only support weekly email digests.")
            updated = ws.model_copy(
                update={
                    "digest_enabled": digest_enabled,
                    "digest_freq": digest_freq,
                    "updated_at": ts,
                }
            )
            self._workspaces[workspace_id] = updated
            return updated

    # --- Watchlists & Swaps ---

    def list_watchlist(self, workspace_id: str) -> list[WatchlistEntry]:
        """List all watched ICPE sites belonging strictly to ``workspace_id``."""
        with self._lock:
            entries = [e for e in self._watchlists.values() if e.workspace_id == workspace_id]
            entries.sort(key=lambda e: (e.added_at, e.site_id), reverse=True)
            return entries

    def get_watchlist_entry(self, workspace_id: str, site_id: str) -> WatchlistEntry | None:
        """Fetch one watchlist entry strictly within ``workspace_id``."""
        with self._lock:
            return self._watchlists.get((workspace_id, site_id))

    def count_watchlist(self, workspace_id: str) -> int:
        """Return the number of watched sites in ``workspace_id``."""
        with self._lock:
            return sum(1 for e in self._watchlists.values() if e.workspace_id == workspace_id)

    def count_watchlist_by_workspace(self) -> dict[str, int]:
        """Return aggregate watchlist counts per workspace (never SIRET IDs)."""
        with self._lock:
            counts: dict[str, int] = {ws_id: 0 for ws_id in self._workspaces}
            for entry in self._watchlists.values():
                counts[entry.workspace_id] = counts.get(entry.workspace_id, 0) + 1
            return counts

    def add_watchlist_entry_atomic(
        self,
        workspace_id: str,
        site_id: str,
        added_by_user_id: str,
        *,
        now: datetime,
    ) -> tuple[WatchlistEntry, int]:
        """Atomically add a site to ``workspace_id`` enforcing ``siret_limit``."""
        ts = _ensure_utc(now)
        with self._lock:
            ws = self._workspaces.get(workspace_id)
            if ws is None:
                raise NotFoundError("Workspace not found.")
            if not ws.is_active:
                raise WorkspaceSuspendedError(workspace_id=workspace_id)

            current_count = self.count_watchlist(workspace_id)
            existing = self._watchlists.get((workspace_id, site_id))
            if existing is not None:
                return existing, current_count

            if current_count >= ws.siret_limit:
                raise QuotaExceededError(limit=ws.siret_limit, current=current_count)

            entry = WatchlistEntry(
                workspace_id=workspace_id,
                site_id=site_id,
                added_by_user_id=added_by_user_id,
                added_at=ts,
            )
            self._watchlists[(workspace_id, site_id)] = entry
            return entry, current_count + 1

    def add_watchlist_entries_atomic(
        self,
        workspace_id: str,
        site_ids: Sequence[str],
        added_by_user_id: str,
        *,
        now: datetime,
    ) -> tuple[list[WatchlistEntry], int]:
        """Atomically add multiple sites enforcing ``siret_limit`` all-or-nothing."""
        ts = _ensure_utc(now)
        with self._lock:
            ws = self._workspaces.get(workspace_id)
            if ws is None:
                raise NotFoundError("Workspace not found.")
            if not ws.is_active:
                raise WorkspaceSuspendedError(workspace_id=workspace_id)

            current_count = self.count_watchlist(workspace_id)
            unique_new: list[str] = []
            seen: set[str] = set()
            for sid in site_ids:
                if sid in seen or (workspace_id, sid) in self._watchlists:
                    continue
                seen.add(sid)
                unique_new.append(sid)

            if current_count + len(unique_new) > ws.siret_limit:
                raise QuotaExceededError(limit=ws.siret_limit, current=current_count)

            # Validate all entries before mutating repository state.
            created = [
                WatchlistEntry(
                    workspace_id=workspace_id,
                    site_id=sid,
                    added_by_user_id=added_by_user_id,
                    added_at=ts,
                )
                for sid in unique_new
            ]
            for entry in created:
                self._watchlists[(workspace_id, entry.site_id)] = entry
            return created, current_count + len(created)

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
        """Atomically remove a watched site enforcing rolling 30d swap caps and typo grace."""
        ts = _ensure_utc(now)
        window_start = ts - timedelta(days=window_days)

        with self._lock:
            ws = self._workspaces.get(workspace_id)
            if ws is None:
                raise NotFoundError("Workspace not found.")
            if not ws.is_active:
                raise WorkspaceSuspendedError(workspace_id=workspace_id)

            entry = self._watchlists.get((workspace_id, site_id))
            if entry is None:
                raise NotFoundError("Watchlist entry not found.")

            recent = [
                ev
                for ev in self._swap_events.values()
                if ev.workspace_id == workspace_id and ev.created_at >= window_start
            ]
            elapsed_seconds = (ts - entry.added_at).total_seconds()
            within_grace = 0.0 <= elapsed_seconds <= float(typo_grace_seconds)
            grace_used = sum(1 for ev in recent if ev.is_typo_grace)
            use_typo_grace = within_grace and grace_used < typo_grace_uses_per_window

            if not use_typo_grace and swap_limit_30d is not None:
                swaps_used = sum(1 for ev in recent if not ev.is_typo_grace)
                if swaps_used >= swap_limit_30d:
                    raise SwapCapExceededError(limit=swap_limit_30d, window_days=window_days)

            event = SwapEvent(
                event_id=f"swp_{uuid4().hex[:16]}",
                workspace_id=workspace_id,
                site_id=site_id,
                is_typo_grace=use_typo_grace,
                created_at=ts,
                expires_at=ts + timedelta(days=window_days),
            )
            del self._watchlists[(workspace_id, site_id)]
            self._swap_events[event.event_id] = event
            return event

    def list_recent_swap_events(
        self,
        workspace_id: str,
        *,
        since: datetime,
    ) -> list[SwapEvent]:
        """List swap events strictly for ``workspace_id`` created on or after ``since``."""
        threshold = _ensure_utc(since)
        with self._lock:
            events = [
                ev
                for ev in self._swap_events.values()
                if ev.workspace_id == workspace_id and ev.created_at >= threshold
            ]
            events.sort(key=lambda ev: (ev.created_at, ev.event_id), reverse=True)
            return events

    # --- Canary Signals & Audit Log ---

    def create_canary_request(self, request: CanaryRequest) -> CanaryRequest:
        """Persist a new founder Canary signal or commercial request."""
        with self._lock:
            self._canary_requests[request.request_id] = request
            return request

    def list_canary_requests(
        self,
        *,
        status: CanaryRequestStatus | None = None,
        event_type: CanaryEventType | None = None,
        workspace_id: str | None = None,
    ) -> list[CanaryRequest]:
        """List Canary requests filtered by optional status, type, or workspace."""
        with self._lock:
            matches = [
                req
                for req in self._canary_requests.values()
                if (status is None or req.status == status)
                and (event_type is None or req.event_type == event_type)
                and (workspace_id is None or req.workspace_id == workspace_id)
            ]
            matches.sort(key=lambda r: (r.created_at, r.request_id), reverse=True)
            return matches

    def get_canary_request(self, request_id: str) -> CanaryRequest | None:
        """Fetch a single Canary request by identifier."""
        with self._lock:
            return self._canary_requests.get(request_id)

    def update_canary_request_status(
        self,
        request_id: str,
        *,
        status: CanaryRequestStatus,
        now: datetime,
    ) -> CanaryRequest:
        """Mark a Canary request as ``"done"`` or reopen it as ``"new"``."""
        ts = _ensure_utc(now)
        with self._lock:
            existing = self._canary_requests.get(request_id)
            if existing is None:
                raise NotFoundError("Canary request not found.")
            updated = existing.model_copy(update={"status": status, "updated_at": ts})
            self._canary_requests[request_id] = updated
            return updated

    def append_audit_log(self, entry: AuditLogEntry) -> None:
        """Append an immutable entry to the privileged action audit log."""
        with self._lock:
            self._audit_logs.append(entry)

    def list_audit_logs(
        self,
        *,
        workspace_id: str | None = None,
        limit: int = 100,
    ) -> list[AuditLogEntry]:
        """Return recent audit log entries ordered newest-first."""
        capped = max(0, limit)
        with self._lock:
            filtered = [
                entry
                for entry in self._audit_logs
                if workspace_id is None or entry.workspace_id == workspace_id
            ]
            filtered.sort(key=lambda e: (e.created_at, e.entry_id), reverse=True)
            return filtered[:capped]

    # --- Privileged Admin Mutation & RGPD Deletion ---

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
        """Atomically approve an independent freemail request and provision a free space."""
        email = email_canonical.strip().lower()
        dom = domain.strip().lower()
        ts = _ensure_utc(now)

        with self._lock:
            existing_req = self._canary_requests.get(request_id)
            if existing_req is None:
                raise NotFoundError("Canary request not found.")

            existing_membership = self.get_membership_by_email(email)
            existing_user = self.get_user_by_email(email)

            if existing_membership is not None:
                ws = self._workspaces.get(existing_membership.workspace_id)
                if ws is not None:
                    base_user = self._users.get(existing_membership.user_id) or existing_user
                    if base_user is None:
                        user = User(
                            user_id=existing_membership.user_id,
                            email_canonical=email,
                            email_masked=email_masked,
                            domain=dom,
                            freemail_approved=True,
                            created_at=ts,
                            last_login_at=None,
                        )
                    else:
                        user = base_user.model_copy(
                            update={"freemail_approved": True, "email_masked": email_masked}
                        )
                    self._users[user.user_id] = user
                    updated_req = existing_req.model_copy(
                        update={
                            "status": "done",
                            "workspace_id": ws.workspace_id,
                            "updated_at": ts,
                        }
                    )
                    self._canary_requests[request_id] = updated_req
                    return updated_req, ws, user, False

            if existing_user is not None:
                user = existing_user.model_copy(
                    update={"freemail_approved": True, "email_masked": email_masked}
                )
            else:
                user = User(
                    user_id=f"usr_{uuid4().hex[:16]}",
                    email_canonical=email,
                    email_masked=email_masked,
                    domain=dom,
                    freemail_approved=True,
                    created_at=ts,
                    last_login_at=None,
                )

            free_spec = get_tier_spec("free")
            ws = Workspace(
                workspace_id=f"ws_{uuid4().hex[:16]}",
                name=workspace_name.strip() or _default_workspace_name(dom),
                domain=dom,
                tier="free",
                siret_limit=free_spec.siret_limit,
                member_limit=free_spec.member_limit,
                status="active",
                digest_enabled=True,
                digest_freq="weekly",
                gate_j90_qualified=False,
                internal_note="Accès indépendant approuvé par le fondateur.",
                created_at=ts,
                updated_at=ts,
            )
            member = WorkspaceMember(
                workspace_id=ws.workspace_id,
                user_id=user.user_id,
                email_canonical=email,
                email_masked=email_masked,
                added_at=ts,
            )
            updated_req = existing_req.model_copy(
                update={
                    "status": "done",
                    "workspace_id": ws.workspace_id,
                    "updated_at": ts,
                }
            )
            self._users[user.user_id] = user
            self._workspaces[ws.workspace_id] = ws
            self._members[(ws.workspace_id, user.user_id)] = member
            self._canary_requests[request_id] = updated_req
            return updated_req, ws, user, True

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
        """Atomically update workspace tier, limits, status, members, and revoke sessions."""
        ts = _ensure_utc(now)
        if siret_limit < 1 or member_limit < 1:
            raise ValidationError("siret_limit and member_limit must be at least 1.")

        with self._lock:
            ws = self._workspaces.get(workspace_id)
            if ws is None:
                raise NotFoundError("Workspace not found.")

            if members is not None:
                if len(members) == 0:
                    raise ValidationError("Workspace must retain at least one authorized member.")
                if len(members) > member_limit:
                    raise ValidationError(
                        f"Member count ({len(members)}) exceeds member_limit ({member_limit})."
                    )
                seen_emails: set[str] = set()
                for spec in members:
                    if spec.email_canonical in seen_emails:
                        raise ValidationError("Duplicate member email in workspace update.")
                    seen_emails.add(spec.email_canonical)
                    other = self.get_membership_by_email(spec.email_canonical)
                    if other is not None and other.workspace_id != workspace_id:
                        raise ValidationError("Member email already belongs to another workspace.")

            new_digest_freq: DigestFrequency = "weekly" if tier == "free" else ws.digest_freq
            updated_ws = ws.model_copy(
                update={
                    "tier": tier,
                    "siret_limit": siret_limit,
                    "member_limit": member_limit,
                    "status": status,
                    "digest_freq": new_digest_freq,
                    "gate_j90_qualified": gate_j90_qualified,
                    "internal_note": internal_note,
                    "updated_at": ts,
                }
            )
            self._workspaces[workspace_id] = updated_ws

            revoked_sessions = 0
            if members is not None:
                existing_members = self.list_workspace_members(workspace_id)
                existing_by_email = {m.email_canonical: m for m in existing_members}
                new_emails = {spec.email_canonical for spec in members}

                for old_member in existing_members:
                    if old_member.email_canonical not in new_emails:
                        self._members.pop((workspace_id, old_member.user_id), None)
                        revoked_sessions += self.revoke_user_sessions(
                            old_member.user_id,
                            workspace_id=workspace_id,
                            now=ts,
                        )

                for spec in members:
                    prev = existing_by_email.get(spec.email_canonical)
                    if prev is not None:
                        self._members[(workspace_id, prev.user_id)] = prev.model_copy(
                            update={"email_masked": spec.email_masked}
                        )
                        continue

                    existing_user = self.get_user_by_email(spec.email_canonical)
                    if existing_user is None:
                        user = User(
                            user_id=f"usr_{uuid4().hex[:16]}",
                            email_canonical=spec.email_canonical,
                            email_masked=spec.email_masked,
                            domain=spec.domain.strip().lower(),
                            created_at=ts,
                            last_login_at=None,
                        )
                        self._users[user.user_id] = user
                    else:
                        user = existing_user

                    self._members[(workspace_id, user.user_id)] = WorkspaceMember(
                        workspace_id=workspace_id,
                        user_id=user.user_id,
                        email_canonical=spec.email_canonical,
                        email_masked=spec.email_masked,
                        added_at=ts,
                    )

            if status == "suspended":
                revoked_sessions += self.revoke_workspace_sessions(workspace_id, now=ts)

            updated_members = self.list_workspace_members(workspace_id)
            return updated_ws, updated_members, revoked_sessions

    def delete_free_workspace_atomic(
        self,
        workspace_id: str,
        *,
        now: datetime,
    ) -> int:
        """Atomically purge a free workspace, orphan users, canary PII, and sessions."""
        ts = _ensure_utc(now)
        with self._lock:
            ws = self._workspaces.get(workspace_id)
            if ws is None:
                raise NotFoundError("Workspace not found.")
            if ws.tier != "free":
                raise ForbiddenError(
                    "Self-serve RGPD deletion is restricted strictly to free workspaces."
                )

            removed_user_ids = {
                member.user_id
                for member in self._members.values()
                if member.workspace_id == workspace_id
            }

            revoked = self.revoke_workspace_sessions(workspace_id, now=ts)
            for key in [k for k in self._watchlists if k[0] == workspace_id]:
                del self._watchlists[key]
            swap_ids = [k for k, ev in self._swap_events.items() if ev.workspace_id == workspace_id]
            for ev_id in swap_ids:
                del self._swap_events[ev_id]
            for key in [k for k in self._members if k[0] == workspace_id]:
                del self._members[key]
            for run_id in [
                rid for rid, r in self._diagnostic_runs.items() if r.workspace_id == workspace_id
            ]:
                del self._diagnostic_runs[run_id]

            # Delete user records only when they have zero remaining workspace memberships.
            remaining_member_user_ids = {m.user_id for m in self._members.values()}
            for uid in removed_user_ids:
                if uid not in remaining_member_user_ids:
                    self._users.pop(uid, None)

            # Anonymize all Canary requests tied to the deleted workspace.
            for req_id, req in list(self._canary_requests.items()):
                if req.workspace_id == workspace_id:
                    self._canary_requests[req_id] = req.model_copy(
                        update={
                            "user_email": "",
                            "user_masked_email": RGPD_REDACTED_LABEL,
                            "payload_summary": RGPD_REDACTED_LABEL,
                            "updated_at": ts,
                        }
                    )

            del self._workspaces[workspace_id]
            return revoked

    # --- Persisted Aggregate Diagnostic History ---

    def create_diagnostic_run(self, run: DiagnosticRunRecord) -> None:
        """Persist an aggregate diagnostic snapshot scoped to ``run.workspace_id``."""
        with self._lock:
            self._diagnostic_runs[run.run_id] = run

    def list_diagnostic_runs(
        self,
        workspace_id: str,
        *,
        limit: int = 50,
    ) -> list[DiagnosticRunRecord]:
        """List saved diagnostic snapshots for ``workspace_id``, newest first."""
        capped = max(1, min(limit, 200))
        with self._lock:
            runs = [
                run for run in self._diagnostic_runs.values() if run.workspace_id == workspace_id
            ]
        runs.sort(key=lambda r: (r.created_at, r.run_id), reverse=True)
        return runs[:capped]

    def get_diagnostic_run(
        self,
        workspace_id: str,
        run_id: str,
    ) -> DiagnosticRunRecord | None:
        """Fetch one diagnostic snapshot verifying strict ``workspace_id`` ownership."""
        with self._lock:
            run = self._diagnostic_runs.get(run_id)
            if run is None or run.workspace_id != workspace_id:
                return None
            return run

    def delete_diagnostic_run(
        self,
        workspace_id: str,
        run_id: str,
    ) -> None:
        """Delete one diagnostic snapshot strictly owned by ``workspace_id``."""
        with self._lock:
            run = self._diagnostic_runs.get(run_id)
            if run is None or run.workspace_id != workspace_id:
                raise NotFoundError("Diagnostic run not found.")
            del self._diagnostic_runs[run_id]

    # --- First-Party Server-Side Product Telemetry ---

    def append_product_event(self, event: ProductEvent) -> None:
        """Persist one sanitized product telemetry event in memory."""
        with self._lock:
            self._product_events[event.event_id] = event

    def list_product_events_since(
        self,
        *,
        since: datetime,
        limit: int = 5000,
    ) -> list[ProductEvent]:
        """List product telemetry events with ``created_at >= since``, newest first."""
        cutoff = _ensure_utc(since)
        capped = max(1, min(limit, 10_000))
        with self._lock:
            matched = [ev for ev in self._product_events.values() if ev.created_at >= cutoff]
        matched.sort(key=lambda ev: (ev.created_at, ev.event_id), reverse=True)
        return matched[:capped]

    def delete_workspace_product_events(self, workspace_id: str) -> int:
        """Delete all product telemetry events belonging to ``workspace_id``."""
        with self._lock:
            to_remove = [
                ev_id
                for ev_id, ev in self._product_events.items()
                if ev.workspace_id == workspace_id
            ]
            for ev_id in to_remove:
                del self._product_events[ev_id]
            return len(to_remove)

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
        """Atomically claim a deterministic digest delivery slot for idempotency."""
        clean_key = _validate_delivery_key(delivery_key)
        if recipient_count < 0:
            raise ValidationError("recipient_count must be non-negative.")
        ts = _ensure_utc(now)
        with self._lock:
            if clean_key in self._digest_deliveries:
                return False
            self._digest_deliveries[clean_key] = DigestDeliveryRecord(
                delivery_key=clean_key,
                workspace_id=workspace_id,
                cadence=cadence,
                period_key=period_key,
                recipient_count=recipient_count,
                status="claimed",
                created_at=ts,
                updated_at=ts,
                sent_count=0,
            )
            return True

    def mark_digest_delivery_status(
        self,
        delivery_key: str,
        *,
        status: DigestDeliveryStatus,
        sent_count: int,
        now: datetime,
    ) -> None:
        """Update the delivery outcome status for a claimed digest slot."""
        clean_key = _validate_delivery_key(delivery_key)
        ts = _ensure_utc(now)
        with self._lock:
            existing = self._digest_deliveries.get(clean_key)
            if existing is None:
                return
            self._digest_deliveries[clean_key] = DigestDeliveryRecord(
                delivery_key=existing.delivery_key,
                workspace_id=existing.workspace_id,
                cadence=existing.cadence,
                period_key=existing.period_key,
                recipient_count=existing.recipient_count,
                status=status,
                created_at=existing.created_at,
                updated_at=ts,
                sent_count=max(0, sent_count),
            )

    def get_digest_delivery(self, delivery_key: str) -> DigestDeliveryRecord | None:
        """Return a digest delivery record by key for inspection/testing."""
        clean_key = _validate_delivery_key(delivery_key)
        with self._lock:
            return self._digest_deliveries.get(clean_key)

    def seed_demo_data(self, now: datetime | None = None) -> dict[str, str]:
        """Populate deterministic local demo workspaces (never invoked automatically).

        Args:
            now: Optional UTC reference timestamp.

        Returns:
            Dictionary of seeded demo workspace and user identifiers.
        """
        ts = _ensure_utc(now) if now is not None else datetime.now(UTC)
        with self._lock:
            free_user, free_ws, _ = self.get_or_create_user_and_workspace(
                email_canonical="qse@acmecorp.fr",
                email_masked="q***@acmecorp.fr",
                domain="acmecorp.fr",
                now=ts,
            )
            paid_user, paid_ws, _ = self.get_or_create_user_and_workspace(
                email_canonical="risques@logistique-pro.fr",
                email_masked="r***@logistique-pro.fr",
                domain="logistique-pro.fr",
                now=ts,
            )
            self.admin_update_workspace(
                paid_ws.workspace_id,
                tier="portfolio",
                siret_limit=100,
                member_limit=5,
                status="active",
                gate_j90_qualified=True,
                internal_note="Demo Portefeuille workspace",
                members=[
                    MemberSpec(
                        email_canonical="risques@logistique-pro.fr",
                        email_masked="r***@logistique-pro.fr",
                        domain="logistique-pro.fr",
                    ),
                    MemberSpec(
                        email_canonical="juridique@logistique-pro.fr",
                        email_masked="j***@logistique-pro.fr",
                        domain="logistique-pro.fr",
                    ),
                ],
                now=ts,
            )
            return {
                "free_user_id": free_user.user_id,
                "free_workspace_id": free_ws.workspace_id,
                "paid_user_id": paid_user.user_id,
                "paid_workspace_id": paid_ws.workspace_id,
            }
