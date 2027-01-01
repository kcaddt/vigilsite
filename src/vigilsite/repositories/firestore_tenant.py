"""Production Firestore Native implementation of ``TenantRepository``.

Enforces strict multi-tenant scoping by ``workspace_id``, executes every atomic
state transition inside ``google.cloud.firestore.transactional`` transactions
(all reads before writes), stores native UTC ``datetime`` fields for Firestore
TTL policies (``expires_at``), and wraps low-level backend failures so internal
Firestore details are never leaked to callers.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any, Final, TypeVar, cast
from uuid import uuid4

from google.cloud import firestore
from google.cloud.firestore_v1.base_query import FieldFilter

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
    VigilSiteError,
    WorkspaceSuspendedError,
)
from vigilsite.repositories.interfaces import DigestDeliveryStatus

logger = logging.getLogger(__name__)

_T = TypeVar("_T")

COL_WORKSPACES: Final[str] = "workspaces"
COL_USERS: Final[str] = "users"
COL_WORKSPACE_MEMBERS: Final[str] = "workspace_members"
COL_WATCHLISTS: Final[str] = "watchlists"
COL_SWAP_EVENTS: Final[str] = "swap_events"
COL_MAGIC_TOKENS: Final[str] = "magic_tokens"
COL_SESSIONS: Final[str] = "sessions"
COL_CANARY_REQUESTS: Final[str] = "canary_requests"
COL_AUDIT_LOG: Final[str] = "audit_log"
COL_DIAGNOSTIC_RUNS: Final[str] = "diagnostic_runs"
COL_PRODUCT_EVENTS: Final[str] = "product_events"
COL_DIGEST_DELIVERIES: Final[str] = "digest_deliveries"

RGPD_REDACTED_LABEL: Final[str] = "[supprimé RGPD]"
MAX_DELIVERY_KEY_LENGTH: Final[int] = 200
DIGEST_DELIVERY_TTL_DAYS: Final[int] = 90
FIRESTORE_DELETE_BATCH_SIZE: Final[int] = 400


def _validate_delivery_key(delivery_key: str) -> str:
    """Validate safe deterministic Firestore document ID for digest deliveries."""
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


def _composite_id(left: str, right: str) -> str:
    """Build deterministic composite Firestore document ID ``{left}__{right}``."""
    return f"{left}__{right}"


class FirestoreTenantRepository:
    """Firestore Native transactional persistence backend for ``TenantRepository``."""

    def __init__(
        self,
        *,
        project: str | None = None,
        database: str = "(default)",
        client: Any | None = None,
    ) -> None:
        """Initialize the Firestore tenant repository.

        Args:
            project: GCP project ID (e.g. ``marble-fund``). Ignored if ``client`` is given.
            database: Firestore database name (default ``(default)``).
            client: Optional pre-built ``google.cloud.firestore.Client`` (or test fake).
        """
        self._client: Any = (
            client if client is not None else firestore.Client(project=project, database=database)
        )

    def _col(self, name: str) -> Any:
        """Return a Firestore CollectionReference."""
        return self._client.collection(name)

    def _run_transaction(self, operation: Callable[[Any], _T]) -> _T:
        """Execute ``operation`` inside a Firestore transaction with safe error wrapping."""
        try:
            transaction = self._client.transaction()
            runner = firestore.transactional(operation)
            return cast(_T, runner(transaction))
        except VigilSiteError:
            raise
        except Exception as exc:
            logger.error("Firestore transaction failed (%s).", type(exc).__name__)
            raise VigilSiteError("Tenant persistence transaction failed.") from exc

    def _run_op(self, operation: Callable[[], _T]) -> _T:
        """Execute a non-transactional Firestore operation with safe error wrapping."""
        try:
            return operation()
        except VigilSiteError:
            raise
        except Exception as exc:
            logger.error("Firestore operation failed (%s).", type(exc).__name__)
            raise VigilSiteError("Tenant persistence operation failed.") from exc

    # --- Magic Link Tokens ---

    def create_magic_token(self, token: MagicTokenRecord) -> None:
        """Persist a newly issued hashed magic-link token with native UTC ``expires_at``."""

        def _op() -> None:
            self._col(COL_MAGIC_TOKENS).document(token.token_sha256).set(token.model_dump())

        self._run_op(_op)

    def get_magic_token(self, token_sha256: str) -> MagicTokenRecord | None:
        """Read a magic-link token without consuming it (anti-Safe-Links GET)."""

        def _op() -> MagicTokenRecord | None:
            snap = self._col(COL_MAGIC_TOKENS).document(token_sha256).get()
            if not snap.exists:
                return None
            return MagicTokenRecord.model_validate(snap.to_dict())

        return self._run_op(_op)

    def consume_magic_token(self, token_sha256: str, *, now: datetime) -> MagicTokenRecord:
        """Atomically verify and mark a magic-link token as consumed."""
        ts = _ensure_utc(now)

        def _txn(transaction: Any) -> MagicTokenRecord:
            doc_ref = self._col(COL_MAGIC_TOKENS).document(token_sha256)
            snap = doc_ref.get(transaction=transaction)
            if not snap.exists:
                raise InvalidOrExpiredTokenError("Magic link token is invalid or expired.")
            token = MagicTokenRecord.model_validate(snap.to_dict())
            if token.consumed_at is not None or token.expires_at <= ts:
                raise InvalidOrExpiredTokenError("Magic link token is invalid or expired.")
            transaction.update(doc_ref, {"consumed_at": ts})
            return token.model_copy(update={"consumed_at": ts})

        return self._run_transaction(_txn)

    # --- Sessions ---

    def create_session(self, session: SessionRecord) -> None:
        """Persist a newly created opaque server-side session with UTC ``expires_at``."""

        def _op() -> None:
            self._col(COL_SESSIONS).document(session.session_id_hash).set(session.model_dump())

        self._run_op(_op)

    def get_session(self, session_id_hash: str) -> SessionRecord | None:
        """Fetch a session record by its SHA-256 hash."""

        def _op() -> SessionRecord | None:
            snap = self._col(COL_SESSIONS).document(session_id_hash).get()
            if not snap.exists:
                return None
            return SessionRecord.model_validate(snap.to_dict())

        return self._run_op(_op)

    def touch_session(self, session_id_hash: str, *, new_expires_at: datetime) -> None:
        """Extend an active session's sliding expiration timestamp."""
        exp = _ensure_utc(new_expires_at)

        def _txn(transaction: Any) -> None:
            doc_ref = self._col(COL_SESSIONS).document(session_id_hash)
            snap = doc_ref.get(transaction=transaction)
            if not snap.exists:
                return
            session = SessionRecord.model_validate(snap.to_dict())
            if session.revoked_at is None:
                transaction.update(doc_ref, {"expires_at": exp})

        self._run_transaction(_txn)

    def revoke_session(self, session_id_hash: str, *, now: datetime) -> None:
        """Revoke a single session immediately (idempotent on logout)."""
        ts = _ensure_utc(now)

        def _txn(transaction: Any) -> None:
            doc_ref = self._col(COL_SESSIONS).document(session_id_hash)
            snap = doc_ref.get(transaction=transaction)
            if not snap.exists:
                return
            session = SessionRecord.model_validate(snap.to_dict())
            if session.revoked_at is None:
                transaction.update(doc_ref, {"revoked_at": ts})

        self._run_transaction(_txn)

    def revoke_user_sessions(
        self,
        user_id: str,
        *,
        workspace_id: str | None = None,
        now: datetime,
    ) -> int:
        """Revoke all active sessions for a user (optionally scoped to one workspace)."""
        ts = _ensure_utc(now)

        def _op() -> int:
            query = self._col(COL_SESSIONS).where(filter=FieldFilter("user_id", "==", user_id))
            revoked = 0
            for snap in query.stream():
                session = SessionRecord.model_validate(snap.to_dict())
                if session.revoked_at is not None:
                    continue
                if workspace_id is not None and session.workspace_id != workspace_id:
                    continue
                snap.reference.update({"revoked_at": ts})
                revoked += 1
            return revoked

        return self._run_op(_op)

    def revoke_workspace_sessions(self, workspace_id: str, *, now: datetime) -> int:
        """Revoke every active session belonging to ``workspace_id``."""
        ts = _ensure_utc(now)

        def _op() -> int:
            query = self._col(COL_SESSIONS).where(
                filter=FieldFilter("workspace_id", "==", workspace_id)
            )
            revoked = 0
            for snap in query.stream():
                session = SessionRecord.model_validate(snap.to_dict())
                if session.revoked_at is not None:
                    continue
                snap.reference.update({"revoked_at": ts})
                revoked += 1
            return revoked

        return self._run_op(_op)

    # --- Users, Workspaces & Memberships ---

    def get_user(self, user_id: str) -> User | None:
        """Fetch a user by identifier."""

        def _op() -> User | None:
            snap = self._col(COL_USERS).document(user_id).get()
            if not snap.exists:
                return None
            return User.model_validate(snap.to_dict())

        return self._run_op(_op)

    def get_user_by_email(self, email_canonical: str) -> User | None:
        """Fetch a user by normalized lowercase email address."""
        target = email_canonical.strip().lower()

        def _op() -> User | None:
            snaps = (
                self._col(COL_USERS)
                .where(filter=FieldFilter("email_canonical", "==", target))
                .limit(1)
                .stream()
            )
            for snap in snaps:
                return User.model_validate(snap.to_dict())
            return None

        return self._run_op(_op)

    def get_workspace(self, workspace_id: str) -> Workspace | None:
        """Fetch a workspace by its identifier."""

        def _op() -> Workspace | None:
            snap = self._col(COL_WORKSPACES).document(workspace_id).get()
            if not snap.exists:
                return None
            return Workspace.model_validate(snap.to_dict())

        return self._run_op(_op)

    def list_workspaces(self) -> list[Workspace]:
        """List all workspace metadata records ordered deterministically."""

        def _op() -> list[Workspace]:
            items = [
                Workspace.model_validate(snap.to_dict())
                for snap in self._col(COL_WORKSPACES).stream()
            ]
            items.sort(key=lambda ws: (ws.created_at, ws.workspace_id), reverse=True)
            return items

        return self._run_op(_op)

    def count_free_workspaces_for_domain(self, domain: str) -> int:
        """Count existing free-tier workspaces registered for a corporate domain."""
        target = domain.strip().lower()

        def _op() -> int:
            query = self._col(COL_WORKSPACES).where(filter=FieldFilter("domain", "==", target))
            return sum(
                1
                for snap in query.stream()
                if Workspace.model_validate(snap.to_dict()).tier == "free"
            )

        return self._run_op(_op)

    def get_membership_for_user(self, user_id: str) -> WorkspaceMember | None:
        """Return the workspace membership record for ``user_id``, if any."""

        def _op() -> WorkspaceMember | None:
            snaps = (
                self._col(COL_WORKSPACE_MEMBERS)
                .where(filter=FieldFilter("user_id", "==", user_id))
                .limit(1)
                .stream()
            )
            for snap in snaps:
                return WorkspaceMember.model_validate(snap.to_dict())
            return None

        return self._run_op(_op)

    def get_membership_by_email(self, email_canonical: str) -> WorkspaceMember | None:
        """Return the workspace membership record matching ``email_canonical``."""
        target = email_canonical.strip().lower()

        def _op() -> WorkspaceMember | None:
            snaps = (
                self._col(COL_WORKSPACE_MEMBERS)
                .where(filter=FieldFilter("email_canonical", "==", target))
                .limit(1)
                .stream()
            )
            for snap in snaps:
                return WorkspaceMember.model_validate(snap.to_dict())
            return None

        return self._run_op(_op)

    def list_workspace_members(self, workspace_id: str) -> list[WorkspaceMember]:
        """List all authorized members scoped strictly to ``workspace_id``."""

        def _op() -> list[WorkspaceMember]:
            snaps = (
                self._col(COL_WORKSPACE_MEMBERS)
                .where(filter=FieldFilter("workspace_id", "==", workspace_id))
                .stream()
            )
            members = [WorkspaceMember.model_validate(s.to_dict()) for s in snaps]
            members.sort(key=lambda m: (m.added_at, m.email_canonical))
            return members

        return self._run_op(_op)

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

        def _txn(transaction: Any) -> tuple[User, Workspace, bool]:
            # Phase 1: all reads before writes.
            member_snaps = list(
                self._col(COL_WORKSPACE_MEMBERS)
                .where(filter=FieldFilter("email_canonical", "==", email))
                .limit(1)
                .stream(transaction=transaction)
            )
            user_snaps = list(
                self._col(COL_USERS)
                .where(filter=FieldFilter("email_canonical", "==", email))
                .limit(1)
                .stream(transaction=transaction)
            )

            existing_member = (
                WorkspaceMember.model_validate(member_snaps[0].to_dict()) if member_snaps else None
            )
            existing_user = User.model_validate(user_snaps[0].to_dict()) if user_snaps else None

            if existing_member is not None:
                ws_snap = (
                    self._col(COL_WORKSPACES)
                    .document(existing_member.workspace_id)
                    .get(transaction=transaction)
                )
                member_user_snap = (
                    self._col(COL_USERS)
                    .document(existing_member.user_id)
                    .get(transaction=transaction)
                )
                if ws_snap.exists:
                    ws = Workspace.model_validate(ws_snap.to_dict())
                    if member_user_snap.exists:
                        base_user = User.model_validate(member_user_snap.to_dict())
                        user = base_user.model_copy(
                            update={"last_login_at": ts, "email_masked": email_masked}
                        )
                    elif existing_user is not None:
                        user = existing_user.model_copy(
                            update={"last_login_at": ts, "email_masked": email_masked}
                        )
                    else:
                        user = User(
                            user_id=existing_member.user_id,
                            email_canonical=email,
                            email_masked=email_masked,
                            domain=dom,
                            created_at=ts,
                            last_login_at=ts,
                        )
                    transaction.set(self._col(COL_USERS).document(user.user_id), user.model_dump())
                    return user, ws, False

            domain_ws_snaps = list(
                self._col(COL_WORKSPACES)
                .where(filter=FieldFilter("domain", "==", dom))
                .stream(transaction=transaction)
            )
            free_count = sum(
                1
                for snap in domain_ws_snaps
                if Workspace.model_validate(snap.to_dict()).tier == "free"
            )
            if free_count >= free_domain_cap:
                raise DomainWorkspaceCapError(domain=dom, limit=free_domain_cap)

            # Phase 2: transactional writes.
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

            transaction.set(self._col(COL_USERS).document(user.user_id), user.model_dump())
            transaction.set(self._col(COL_WORKSPACES).document(ws.workspace_id), ws.model_dump())
            transaction.set(
                self._col(COL_WORKSPACE_MEMBERS).document(
                    _composite_id(ws.workspace_id, user.user_id)
                ),
                member.model_dump(),
            )
            return user, ws, True

        return self._run_transaction(_txn)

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

        def _txn(transaction: Any) -> Workspace:
            ws_ref = self._col(COL_WORKSPACES).document(workspace_id)
            snap = ws_ref.get(transaction=transaction)
            if not snap.exists:
                raise NotFoundError("Workspace not found.")
            ws = Workspace.model_validate(snap.to_dict())
            if ws.tier == "free" and digest_freq == "daily":
                raise ValidationError("Free workspaces only support weekly email digests.")
            updated = ws.model_copy(
                update={
                    "digest_enabled": digest_enabled,
                    "digest_freq": digest_freq,
                    "updated_at": ts,
                }
            )
            transaction.update(
                ws_ref,
                {
                    "digest_enabled": digest_enabled,
                    "digest_freq": digest_freq,
                    "updated_at": ts,
                },
            )
            return updated

        return self._run_transaction(_txn)

    # --- Watchlists & Swaps ---

    def list_watchlist(self, workspace_id: str) -> list[WatchlistEntry]:
        """List all watched ICPE sites belonging strictly to ``workspace_id``."""

        def _op() -> list[WatchlistEntry]:
            snaps = (
                self._col(COL_WATCHLISTS)
                .where(filter=FieldFilter("workspace_id", "==", workspace_id))
                .stream()
            )
            entries = [WatchlistEntry.model_validate(s.to_dict()) for s in snaps]
            entries.sort(key=lambda e: (e.added_at, e.site_id), reverse=True)
            return entries

        return self._run_op(_op)

    def get_watchlist_entry(self, workspace_id: str, site_id: str) -> WatchlistEntry | None:
        """Fetch one watchlist entry strictly within ``workspace_id``."""

        def _op() -> WatchlistEntry | None:
            snap = self._col(COL_WATCHLISTS).document(_composite_id(workspace_id, site_id)).get()
            if not snap.exists:
                return None
            entry = WatchlistEntry.model_validate(snap.to_dict())
            return entry if entry.workspace_id == workspace_id else None

        return self._run_op(_op)

    def count_watchlist(self, workspace_id: str) -> int:
        """Return the number of watched sites in ``workspace_id``."""

        def _op() -> int:
            snaps = (
                self._col(COL_WATCHLISTS)
                .where(filter=FieldFilter("workspace_id", "==", workspace_id))
                .stream()
            )
            return sum(1 for _ in snaps)

        return self._run_op(_op)

    def count_watchlist_by_workspace(self) -> dict[str, int]:
        """Return aggregate watchlist counts per workspace (never SIRET IDs)."""

        def _op() -> dict[str, int]:
            counts: dict[str, int] = {snap.id: 0 for snap in self._col(COL_WORKSPACES).stream()}
            for snap in self._col(COL_WATCHLISTS).stream():
                data = snap.to_dict() or {}
                ws_id = data.get("workspace_id")
                if isinstance(ws_id, str):
                    counts[ws_id] = counts.get(ws_id, 0) + 1
            return counts

        return self._run_op(_op)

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

        def _txn(transaction: Any) -> tuple[WatchlistEntry, int]:
            ws_snap = self._col(COL_WORKSPACES).document(workspace_id).get(transaction=transaction)
            if not ws_snap.exists:
                raise NotFoundError("Workspace not found.")
            ws = Workspace.model_validate(ws_snap.to_dict())
            if not ws.is_active:
                raise WorkspaceSuspendedError(workspace_id=workspace_id)

            existing_snaps = list(
                self._col(COL_WATCHLISTS)
                .where(filter=FieldFilter("workspace_id", "==", workspace_id))
                .stream(transaction=transaction)
            )
            current_count = len(existing_snaps)
            for snap in existing_snaps:
                existing = WatchlistEntry.model_validate(snap.to_dict())
                if existing.site_id == site_id:
                    return existing, current_count

            if current_count >= ws.siret_limit:
                raise QuotaExceededError(limit=ws.siret_limit, current=current_count)

            entry = WatchlistEntry(
                workspace_id=workspace_id,
                site_id=site_id,
                added_by_user_id=added_by_user_id,
                added_at=ts,
            )
            doc_ref = self._col(COL_WATCHLISTS).document(_composite_id(workspace_id, site_id))
            transaction.set(doc_ref, entry.model_dump())
            return entry, current_count + 1

        return self._run_transaction(_txn)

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

        def _txn(transaction: Any) -> tuple[list[WatchlistEntry], int]:
            ws_snap = self._col(COL_WORKSPACES).document(workspace_id).get(transaction=transaction)
            if not ws_snap.exists:
                raise NotFoundError("Workspace not found.")
            ws = Workspace.model_validate(ws_snap.to_dict())
            if not ws.is_active:
                raise WorkspaceSuspendedError(workspace_id=workspace_id)

            existing_snaps = list(
                self._col(COL_WATCHLISTS)
                .where(filter=FieldFilter("workspace_id", "==", workspace_id))
                .stream(transaction=transaction)
            )
            existing_site_ids = {
                WatchlistEntry.model_validate(snap.to_dict()).site_id for snap in existing_snaps
            }
            current_count = len(existing_site_ids)

            unique_new: list[str] = []
            seen: set[str] = set()
            for sid in site_ids:
                if sid in seen or sid in existing_site_ids:
                    continue
                seen.add(sid)
                unique_new.append(sid)

            if current_count + len(unique_new) > ws.siret_limit:
                raise QuotaExceededError(limit=ws.siret_limit, current=current_count)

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
                doc_ref = self._col(COL_WATCHLISTS).document(
                    _composite_id(workspace_id, entry.site_id)
                )
                transaction.set(doc_ref, entry.model_dump())

            return created, current_count + len(created)

        return self._run_transaction(_txn)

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

        def _txn(transaction: Any) -> SwapEvent:
            # Phase 1: all reads before writes.
            ws_snap = self._col(COL_WORKSPACES).document(workspace_id).get(transaction=transaction)
            if not ws_snap.exists:
                raise NotFoundError("Workspace not found.")
            ws = Workspace.model_validate(ws_snap.to_dict())
            if not ws.is_active:
                raise WorkspaceSuspendedError(workspace_id=workspace_id)

            entry_ref = self._col(COL_WATCHLISTS).document(_composite_id(workspace_id, site_id))
            entry_snap = entry_ref.get(transaction=transaction)
            if not entry_snap.exists:
                raise NotFoundError("Watchlist entry not found.")
            entry = WatchlistEntry.model_validate(entry_snap.to_dict())
            if entry.workspace_id != workspace_id:
                raise NotFoundError("Watchlist entry not found.")

            swap_snaps = list(
                self._col(COL_SWAP_EVENTS)
                .where(filter=FieldFilter("workspace_id", "==", workspace_id))
                .stream(transaction=transaction)
            )
            recent = [
                ev
                for ev in (SwapEvent.model_validate(s.to_dict()) for s in swap_snaps)
                if ev.created_at >= window_start
            ]

            elapsed_seconds = (ts - entry.added_at).total_seconds()
            within_grace = 0.0 <= elapsed_seconds <= float(typo_grace_seconds)
            grace_used = sum(1 for ev in recent if ev.is_typo_grace)
            use_typo_grace = within_grace and grace_used < typo_grace_uses_per_window

            if not use_typo_grace and swap_limit_30d is not None:
                swaps_used = sum(1 for ev in recent if not ev.is_typo_grace)
                if swaps_used >= swap_limit_30d:
                    raise SwapCapExceededError(limit=swap_limit_30d, window_days=window_days)

            # Phase 2: transactional writes.
            event = SwapEvent(
                event_id=f"swp_{uuid4().hex[:16]}",
                workspace_id=workspace_id,
                site_id=site_id,
                is_typo_grace=use_typo_grace,
                created_at=ts,
                expires_at=ts + timedelta(days=window_days),
            )
            transaction.delete(entry_ref)
            transaction.set(
                self._col(COL_SWAP_EVENTS).document(event.event_id),
                event.model_dump(),
            )
            return event

        return self._run_transaction(_txn)

    def list_recent_swap_events(
        self,
        workspace_id: str,
        *,
        since: datetime,
    ) -> list[SwapEvent]:
        """List swap events strictly for ``workspace_id`` created on or after ``since``."""
        threshold = _ensure_utc(since)

        def _op() -> list[SwapEvent]:
            snaps = (
                self._col(COL_SWAP_EVENTS)
                .where(filter=FieldFilter("workspace_id", "==", workspace_id))
                .stream()
            )
            events = [
                ev
                for ev in (SwapEvent.model_validate(s.to_dict()) for s in snaps)
                if ev.created_at >= threshold
            ]
            events.sort(key=lambda ev: (ev.created_at, ev.event_id), reverse=True)
            return events

        return self._run_op(_op)

    # --- Canary Signals & Audit Log ---

    def create_canary_request(self, request: CanaryRequest) -> CanaryRequest:
        """Persist a new founder Canary signal or commercial request."""

        def _op() -> CanaryRequest:
            self._col(COL_CANARY_REQUESTS).document(request.request_id).set(request.model_dump())
            return request

        return self._run_op(_op)

    def list_canary_requests(
        self,
        *,
        status: CanaryRequestStatus | None = None,
        event_type: CanaryEventType | None = None,
        workspace_id: str | None = None,
    ) -> list[CanaryRequest]:
        """List Canary requests filtered by optional status, type, or workspace."""

        def _op() -> list[CanaryRequest]:
            query: Any = self._col(COL_CANARY_REQUESTS)
            if workspace_id is not None:
                query = query.where(filter=FieldFilter("workspace_id", "==", workspace_id))
            requests = [
                req
                for req in (CanaryRequest.model_validate(s.to_dict()) for s in query.stream())
                if (status is None or req.status == status)
                and (event_type is None or req.event_type == event_type)
            ]
            requests.sort(key=lambda r: (r.created_at, r.request_id), reverse=True)
            return requests

        return self._run_op(_op)

    def get_canary_request(self, request_id: str) -> CanaryRequest | None:
        """Fetch a single Canary request by identifier."""

        def _op() -> CanaryRequest | None:
            snap = self._col(COL_CANARY_REQUESTS).document(request_id).get()
            if not snap.exists:
                return None
            return CanaryRequest.model_validate(snap.to_dict())

        return self._run_op(_op)

    def update_canary_request_status(
        self,
        request_id: str,
        *,
        status: CanaryRequestStatus,
        now: datetime,
    ) -> CanaryRequest:
        """Mark a Canary request as ``"done"`` or reopen it as ``"new"``."""
        ts = _ensure_utc(now)

        def _txn(transaction: Any) -> CanaryRequest:
            doc_ref = self._col(COL_CANARY_REQUESTS).document(request_id)
            snap = doc_ref.get(transaction=transaction)
            if not snap.exists:
                raise NotFoundError("Canary request not found.")
            existing = CanaryRequest.model_validate(snap.to_dict())
            updated = existing.model_copy(update={"status": status, "updated_at": ts})
            transaction.update(doc_ref, {"status": status, "updated_at": ts})
            return updated

        return self._run_transaction(_txn)

    def append_audit_log(self, entry: AuditLogEntry) -> None:
        """Append an immutable entry to the privileged action audit log."""

        def _op() -> None:
            self._col(COL_AUDIT_LOG).document(entry.entry_id).set(entry.model_dump())

        self._run_op(_op)

    def list_audit_logs(
        self,
        *,
        workspace_id: str | None = None,
        limit: int = 100,
    ) -> list[AuditLogEntry]:
        """Return recent audit log entries ordered newest-first."""
        capped = max(0, limit)

        def _op() -> list[AuditLogEntry]:
            query: Any = self._col(COL_AUDIT_LOG)
            if workspace_id is not None:
                query = query.where(filter=FieldFilter("workspace_id", "==", workspace_id))
            entries = [AuditLogEntry.model_validate(s.to_dict()) for s in query.stream()]
            entries.sort(key=lambda e: (e.created_at, e.entry_id), reverse=True)
            return entries[:capped]

        return self._run_op(_op)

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

        def _txn(transaction: Any) -> tuple[CanaryRequest, Workspace, User, bool]:
            # Phase 1: all transactional reads before writes.
            req_ref = self._col(COL_CANARY_REQUESTS).document(request_id)
            req_snap = req_ref.get(transaction=transaction)
            if not req_snap.exists:
                raise NotFoundError("Canary request not found.")
            existing_req = CanaryRequest.model_validate(req_snap.to_dict())

            member_snaps = list(
                self._col(COL_WORKSPACE_MEMBERS)
                .where(filter=FieldFilter("email_canonical", "==", email))
                .limit(1)
                .stream(transaction=transaction)
            )
            user_snaps = list(
                self._col(COL_USERS)
                .where(filter=FieldFilter("email_canonical", "==", email))
                .limit(1)
                .stream(transaction=transaction)
            )
            existing_member = (
                WorkspaceMember.model_validate(member_snaps[0].to_dict()) if member_snaps else None
            )
            existing_user = User.model_validate(user_snaps[0].to_dict()) if user_snaps else None

            existing_ws: Workspace | None = None
            member_user: User | None = None
            if existing_member is not None:
                ws_snap = (
                    self._col(COL_WORKSPACES)
                    .document(existing_member.workspace_id)
                    .get(transaction=transaction)
                )
                if ws_snap.exists:
                    existing_ws = Workspace.model_validate(ws_snap.to_dict())
                member_user_snap = (
                    self._col(COL_USERS)
                    .document(existing_member.user_id)
                    .get(transaction=transaction)
                )
                if member_user_snap.exists:
                    member_user = User.model_validate(member_user_snap.to_dict())

            # Phase 2: transactional writes.
            if existing_member is not None and existing_ws is not None:
                base_user = member_user or existing_user
                if base_user is None:
                    user = User(
                        user_id=existing_member.user_id,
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
                updated_req = existing_req.model_copy(
                    update={
                        "status": "done",
                        "workspace_id": existing_ws.workspace_id,
                        "updated_at": ts,
                    }
                )
                transaction.set(self._col(COL_USERS).document(user.user_id), user.model_dump())
                transaction.update(
                    req_ref,
                    {
                        "status": "done",
                        "workspace_id": existing_ws.workspace_id,
                        "updated_at": ts,
                    },
                )
                return updated_req, existing_ws, user, False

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
            transaction.set(self._col(COL_USERS).document(user.user_id), user.model_dump())
            transaction.set(self._col(COL_WORKSPACES).document(ws.workspace_id), ws.model_dump())
            transaction.set(
                self._col(COL_WORKSPACE_MEMBERS).document(
                    _composite_id(ws.workspace_id, user.user_id)
                ),
                member.model_dump(),
            )
            transaction.update(
                req_ref,
                {
                    "status": "done",
                    "workspace_id": ws.workspace_id,
                    "updated_at": ts,
                },
            )
            return updated_req, ws, user, True

        return self._run_transaction(_txn)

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
        """Atomically update workspace metadata/members and revoke dropped sessions."""
        ts = _ensure_utc(now)
        if siret_limit < 1 or member_limit < 1:
            raise ValidationError("siret_limit and member_limit must be at least 1.")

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

        def _txn(transaction: Any) -> tuple[Workspace, list[WorkspaceMember], int]:
            # Phase 1: perform ALL transaction reads before any writes.
            ws_ref = self._col(COL_WORKSPACES).document(workspace_id)
            ws_snap = ws_ref.get(transaction=transaction)
            if not ws_snap.exists:
                raise NotFoundError("Workspace not found.")
            ws = Workspace.model_validate(ws_snap.to_dict())

            existing_member_snaps = list(
                self._col(COL_WORKSPACE_MEMBERS)
                .where(filter=FieldFilter("workspace_id", "==", workspace_id))
                .stream(transaction=transaction)
            )
            existing_members = [
                WorkspaceMember.model_validate(s.to_dict()) for s in existing_member_snaps
            ]
            existing_by_email = {m.email_canonical: m for m in existing_members}

            ws_session_snaps = list(
                self._col(COL_SESSIONS)
                .where(filter=FieldFilter("workspace_id", "==", workspace_id))
                .stream(transaction=transaction)
            )
            ws_sessions = [
                (snap.reference, SessionRecord.model_validate(snap.to_dict()))
                for snap in ws_session_snaps
            ]

            lookup_users: dict[str, User] = {}
            if members is not None:
                for spec in members:
                    if spec.email_canonical in existing_by_email:
                        continue
                    other_member_snaps = list(
                        self._col(COL_WORKSPACE_MEMBERS)
                        .where(filter=FieldFilter("email_canonical", "==", spec.email_canonical))
                        .limit(1)
                        .stream(transaction=transaction)
                    )
                    for other_snap in other_member_snaps:
                        other_member = WorkspaceMember.model_validate(other_snap.to_dict())
                        if other_member.workspace_id != workspace_id:
                            raise ValidationError(
                                "Member email already belongs to another workspace."
                            )
                    u_snaps = list(
                        self._col(COL_USERS)
                        .where(filter=FieldFilter("email_canonical", "==", spec.email_canonical))
                        .limit(1)
                        .stream(transaction=transaction)
                    )
                    if u_snaps:
                        lookup_users[spec.email_canonical] = User.model_validate(
                            u_snaps[0].to_dict()
                        )

            # Phase 2: perform ALL transaction writes.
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
            transaction.set(ws_ref, updated_ws.model_dump())

            removed_user_ids: set[str] = set()
            final_members: list[WorkspaceMember] = []
            if members is not None:
                new_emails = {spec.email_canonical for spec in members}
                for old_member in existing_members:
                    if old_member.email_canonical not in new_emails:
                        removed_user_ids.add(old_member.user_id)
                        transaction.delete(
                            self._col(COL_WORKSPACE_MEMBERS).document(
                                _composite_id(workspace_id, old_member.user_id)
                            )
                        )

                for spec in members:
                    prev = existing_by_email.get(spec.email_canonical)
                    if prev is not None:
                        kept = prev.model_copy(update={"email_masked": spec.email_masked})
                        transaction.set(
                            self._col(COL_WORKSPACE_MEMBERS).document(
                                _composite_id(workspace_id, kept.user_id)
                            ),
                            kept.model_dump(),
                        )
                        final_members.append(kept)
                        continue

                    user = lookup_users.get(spec.email_canonical)
                    if user is None:
                        user = User(
                            user_id=f"usr_{uuid4().hex[:16]}",
                            email_canonical=spec.email_canonical,
                            email_masked=spec.email_masked,
                            domain=spec.domain.strip().lower(),
                            created_at=ts,
                            last_login_at=None,
                        )
                        transaction.set(
                            self._col(COL_USERS).document(user.user_id),
                            user.model_dump(),
                        )

                    created_member = WorkspaceMember(
                        workspace_id=workspace_id,
                        user_id=user.user_id,
                        email_canonical=spec.email_canonical,
                        email_masked=spec.email_masked,
                        added_at=ts,
                    )
                    transaction.set(
                        self._col(COL_WORKSPACE_MEMBERS).document(
                            _composite_id(workspace_id, user.user_id)
                        ),
                        created_member.model_dump(),
                    )
                    final_members.append(created_member)
            else:
                final_members = list(existing_members)

            revoked_count = 0
            for sess_ref, sess in ws_sessions:
                if sess.revoked_at is not None:
                    continue
                if status == "suspended" or sess.user_id in removed_user_ids:
                    transaction.update(sess_ref, {"revoked_at": ts})
                    revoked_count += 1

            final_members.sort(key=lambda m: (m.added_at, m.email_canonical))
            return updated_ws, final_members, revoked_count

        return self._run_transaction(_txn)

    def delete_free_workspace_atomic(
        self,
        workspace_id: str,
        *,
        now: datetime,
    ) -> int:
        """Atomically purge a free workspace, orphan users, canary PII, and sessions."""
        ts = _ensure_utc(now)

        def _txn(transaction: Any) -> int:
            # Phase 1: perform ALL transaction reads before any writes.
            ws_ref = self._col(COL_WORKSPACES).document(workspace_id)
            ws_snap = ws_ref.get(transaction=transaction)
            if not ws_snap.exists:
                raise NotFoundError("Workspace not found.")
            ws = Workspace.model_validate(ws_snap.to_dict())
            if ws.tier != "free":
                raise ForbiddenError(
                    "Self-serve RGPD deletion is restricted strictly to free workspaces."
                )

            watchlist_snaps = list(
                self._col(COL_WATCHLISTS)
                .where(filter=FieldFilter("workspace_id", "==", workspace_id))
                .stream(transaction=transaction)
            )
            swap_snaps = list(
                self._col(COL_SWAP_EVENTS)
                .where(filter=FieldFilter("workspace_id", "==", workspace_id))
                .stream(transaction=transaction)
            )
            member_snaps = list(
                self._col(COL_WORKSPACE_MEMBERS)
                .where(filter=FieldFilter("workspace_id", "==", workspace_id))
                .stream(transaction=transaction)
            )
            session_snaps = list(
                self._col(COL_SESSIONS)
                .where(filter=FieldFilter("workspace_id", "==", workspace_id))
                .stream(transaction=transaction)
            )
            canary_snaps = list(
                self._col(COL_CANARY_REQUESTS)
                .where(filter=FieldFilter("workspace_id", "==", workspace_id))
                .stream(transaction=transaction)
            )
            diag_snaps = list(
                self._col(COL_DIAGNOSTIC_RUNS)
                .where(filter=FieldFilter("workspace_id", "==", workspace_id))
                .stream(transaction=transaction)
            )

            removed_user_ids = sorted(
                {WorkspaceMember.model_validate(snap.to_dict()).user_id for snap in member_snaps}
            )
            orphan_user_refs: list[Any] = []
            for uid in removed_user_ids:
                uid_member_snaps = list(
                    self._col(COL_WORKSPACE_MEMBERS)
                    .where(filter=FieldFilter("user_id", "==", uid))
                    .stream(transaction=transaction)
                )
                has_other_membership = any(
                    WorkspaceMember.model_validate(m_snap.to_dict()).workspace_id != workspace_id
                    for m_snap in uid_member_snaps
                )
                if not has_other_membership:
                    user_ref = self._col(COL_USERS).document(uid)
                    user_snap = user_ref.get(transaction=transaction)
                    if user_snap.exists:
                        orphan_user_refs.append(user_ref)

            # Phase 2: perform ALL transaction writes.
            revoked = 0
            for snap in session_snaps:
                sess = SessionRecord.model_validate(snap.to_dict())
                if sess.revoked_at is None:
                    transaction.update(snap.reference, {"revoked_at": ts})
                    revoked += 1
            for snap in watchlist_snaps:
                transaction.delete(snap.reference)
            for snap in swap_snaps:
                transaction.delete(snap.reference)
            for snap in member_snaps:
                transaction.delete(snap.reference)
            for snap in diag_snaps:
                transaction.delete(snap.reference)
            for user_ref in orphan_user_refs:
                transaction.delete(user_ref)
            for snap in canary_snaps:
                transaction.update(
                    snap.reference,
                    {
                        "user_email": "",
                        "user_masked_email": RGPD_REDACTED_LABEL,
                        "payload_summary": RGPD_REDACTED_LABEL,
                        "updated_at": ts,
                    },
                )
            transaction.delete(ws_ref)
            return revoked

        return self._run_transaction(_txn)

    # --- Persisted Aggregate Diagnostic History ---

    def create_diagnostic_run(self, run: DiagnosticRunRecord) -> None:
        """Persist an aggregate diagnostic snapshot in Firestore (zero SIRET stored)."""
        try:
            self._col(COL_DIAGNOSTIC_RUNS).document(run.run_id).set(run.model_dump(mode="python"))
        except Exception as exc:
            logger.exception("Failed to create diagnostic run in Firestore.")
            msg = "Unable to save diagnostic snapshot."
            raise VigilSiteError(msg) from exc

    def list_diagnostic_runs(
        self,
        workspace_id: str,
        *,
        limit: int = 50,
    ) -> list[DiagnosticRunRecord]:
        """List saved diagnostic snapshots for ``workspace_id``, newest first."""
        capped = max(1, min(limit, 200))
        try:
            snaps = (
                self._col(COL_DIAGNOSTIC_RUNS)
                .where(filter=FieldFilter("workspace_id", "==", workspace_id))
                .stream()
            )
            runs = [DiagnosticRunRecord.model_validate(s.to_dict()) for s in snaps]
            runs.sort(key=lambda r: (r.created_at, r.run_id), reverse=True)
            return runs[:capped]
        except Exception as exc:
            logger.exception("Failed to list diagnostic runs from Firestore.")
            msg = "Unable to read diagnostic history."
            raise VigilSiteError(msg) from exc

    def get_diagnostic_run(
        self,
        workspace_id: str,
        run_id: str,
    ) -> DiagnosticRunRecord | None:
        """Fetch one diagnostic snapshot verifying strict ``workspace_id`` ownership."""
        try:
            snap = self._col(COL_DIAGNOSTIC_RUNS).document(run_id).get()
            if not snap.exists:
                return None
            run = DiagnosticRunRecord.model_validate(snap.to_dict())
            if run.workspace_id != workspace_id:
                return None
            return run
        except Exception as exc:
            logger.exception("Failed to read diagnostic run from Firestore.")
            msg = "Unable to read diagnostic snapshot."
            raise VigilSiteError(msg) from exc

    def delete_diagnostic_run(
        self,
        workspace_id: str,
        run_id: str,
    ) -> None:
        """Atomically verify ownership and delete one diagnostic snapshot."""

        def _txn(transaction: Any) -> None:
            doc_ref = self._col(COL_DIAGNOSTIC_RUNS).document(run_id)
            snap = doc_ref.get(transaction=transaction)
            if not snap.exists:
                raise NotFoundError("Diagnostic run not found.")
            run = DiagnosticRunRecord.model_validate(snap.to_dict())
            if run.workspace_id != workspace_id:
                raise NotFoundError("Diagnostic run not found.")
            transaction.delete(doc_ref)

        self._run_transaction(_txn)

    # --- First-Party Server-Side Product Telemetry ---

    def append_product_event(self, event: ProductEvent) -> None:
        """Persist one strictly sanitized product telemetry event in Firestore."""
        try:
            self._col(COL_PRODUCT_EVENTS).document(event.event_id).set(
                event.model_dump(mode="python", exclude_none=True)
            )
        except Exception as exc:
            logger.warning("Failed to append product event '%s' in Firestore.", event.event_name)
            msg = "Unable to store product telemetry event."
            raise VigilSiteError(msg) from exc

    def list_product_events_since(
        self,
        *,
        since: datetime,
        limit: int = 5000,
    ) -> list[ProductEvent]:
        """List product telemetry events with ``created_at >= since``, newest first."""
        cutoff = _ensure_utc(since)
        capped = max(1, min(limit, 10_000))
        try:
            snaps = (
                self._col(COL_PRODUCT_EVENTS)
                .where(filter=FieldFilter("created_at", ">=", cutoff))
                .limit(capped)
                .stream()
            )
            events = [ProductEvent.model_validate(s.to_dict()) for s in snaps]
            events.sort(key=lambda ev: (ev.created_at, ev.event_id), reverse=True)
            return events[:capped]
        except Exception as exc:
            logger.exception("Failed to list product events from Firestore.")
            msg = "Unable to read product telemetry."
            raise VigilSiteError(msg) from exc

    def delete_workspace_product_events(self, workspace_id: str) -> int:
        """Delete workspace product events in bounded WriteBatch chunks (<= 400/batch)."""
        try:
            snaps = list(
                self._col(COL_PRODUCT_EVENTS)
                .where(filter=FieldFilter("workspace_id", "==", workspace_id))
                .stream()
            )
            deleted = 0
            for offset in range(0, len(snaps), FIRESTORE_DELETE_BATCH_SIZE):
                chunk = snaps[offset : offset + FIRESTORE_DELETE_BATCH_SIZE]
                batch = self._client.batch()
                for snap in chunk:
                    batch.delete(snap.reference)
                batch.commit()
                deleted += len(chunk)
            return deleted
        except Exception as exc:
            logger.exception("Failed to purge workspace product events from Firestore.")
            msg = "Unable to purge workspace telemetry."
            raise VigilSiteError(msg) from exc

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
        """Atomically claim a deterministic digest delivery slot in Firestore."""
        clean_key = _validate_delivery_key(delivery_key)
        if recipient_count < 0:
            raise ValidationError("recipient_count must be non-negative.")
        ts = _ensure_utc(now)

        def _txn(transaction: Any) -> bool:
            doc_ref = self._col(COL_DIGEST_DELIVERIES).document(clean_key)
            snap = doc_ref.get(transaction=transaction)
            if snap.exists:
                return False
            transaction.set(
                doc_ref,
                {
                    "delivery_key": clean_key,
                    "workspace_id": workspace_id,
                    "cadence": cadence,
                    "period_key": period_key,
                    "recipient_count": recipient_count,
                    "sent_count": 0,
                    "status": "claimed",
                    "created_at": ts,
                    "updated_at": ts,
                    "expires_at": ts + timedelta(days=DIGEST_DELIVERY_TTL_DAYS),
                },
            )
            return True

        return self._run_transaction(_txn)

    def mark_digest_delivery_status(
        self,
        delivery_key: str,
        *,
        status: DigestDeliveryStatus,
        sent_count: int,
        now: datetime,
    ) -> None:
        """Update the outcome status of a previously claimed digest delivery."""
        clean_key = _validate_delivery_key(delivery_key)
        ts = _ensure_utc(now)

        def _txn(transaction: Any) -> None:
            doc_ref = self._col(COL_DIGEST_DELIVERIES).document(clean_key)
            snap = doc_ref.get(transaction=transaction)
            if not snap.exists:
                return
            transaction.update(
                doc_ref,
                {
                    "status": status,
                    "sent_count": max(0, sent_count),
                    "updated_at": ts,
                },
            )

        self._run_transaction(_txn)
