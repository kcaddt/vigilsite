"""Unit tests for AdminService fail-closed founder guards and zero-SIRET isolation."""

from __future__ import annotations

import secrets
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta

import pytest

from vigilsite.config import Settings
from vigilsite.domain.models import (
    AuditLogEntry,
    AuthenticatedContext,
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
from vigilsite.domain.tiers import TierCode
from vigilsite.exceptions import ForbiddenError, NotFoundError, ValidationError
from vigilsite.services.admin_service import AdminService

BASE_NOW = datetime(2026, 12, 23, 10, 0, 0, tzinfo=UTC)
FOUNDER_EMAIL = "founder@vigilsite.com"


class PoisonedAdminTenantRepo:
    """TenantRepository fake that FAILS IMMEDIATELY if watchlists are ever read."""

    def __init__(self) -> None:
        self.workspaces: dict[str, Workspace] = {}
        self.users: dict[str, User] = {}
        self.members: dict[str, list[WorkspaceMember]] = {}
        self.watchlist_counts: dict[str, int] = {}
        self.canary_requests: list[CanaryRequest] = []
        self.audit_logs: list[AuditLogEntry] = []
        self.sessions: dict[str, SessionRecord] = {}
        self._secret_site_ids: dict[str, list[str]] = {}

    def seed_workspace(
        self,
        ws: Workspace,
        member_emails: Sequence[str],
        *,
        watched_site_ids: Sequence[str] = (),
    ) -> list[SessionRecord]:
        """Seed workspace, members, secret site IDs, and one active session per member."""
        self.workspaces[ws.workspace_id] = ws
        self._secret_site_ids[ws.workspace_id] = list(watched_site_ids)
        self.watchlist_counts[ws.workspace_id] = len(watched_site_ids)
        ws_members: list[WorkspaceMember] = []
        ws_sessions: list[SessionRecord] = []
        for idx, email in enumerate(member_emails):
            canonical = email.strip().lower()
            local, _, domain = canonical.partition("@")
            masked = f"{local[0]}***@{domain}"
            user_id = f"usr-{ws.workspace_id}-{idx}"
            user = User(
                user_id=user_id,
                email_canonical=canonical,
                email_masked=masked,
                domain=domain,
                created_at=ws.created_at,
                last_login_at=BASE_NOW,
            )
            self.users[user_id] = user
            ws_members.append(
                WorkspaceMember(
                    workspace_id=ws.workspace_id,
                    user_id=user_id,
                    email_canonical=canonical,
                    email_masked=masked,
                    added_at=ws.created_at,
                )
            )
            sess = SessionRecord(
                session_id_hash=secrets.token_hex(32),
                user_id=user_id,
                workspace_id=ws.workspace_id,
                csrf_secret=secrets.token_urlsafe(16),
                created_at=BASE_NOW,
                expires_at=BASE_NOW + timedelta(days=14),
            )
            self.sessions[sess.session_id_hash] = sess
            ws_sessions.append(sess)
        self.members[ws.workspace_id] = ws_members
        return ws_sessions

    # --- Poisoned watchlist methods (MUST NEVER be called by AdminService) ---
    def list_watchlist(self, workspace_id: str) -> list[WatchlistEntry]:
        raise AssertionError("AdminService MUST NEVER call list_watchlist()!")

    def get_watchlist_entry(self, workspace_id: str, site_id: str) -> WatchlistEntry | None:
        raise AssertionError("AdminService MUST NEVER call get_watchlist_entry()!")

    # --- Safe aggregate & metadata methods ---
    def count_watchlist(self, workspace_id: str) -> int:
        return self.watchlist_counts.get(workspace_id, 0)

    def count_watchlist_by_workspace(self) -> dict[str, int]:
        return dict(self.watchlist_counts)

    def list_workspaces(self) -> list[Workspace]:
        return list(self.workspaces.values())

    def get_workspace(self, workspace_id: str) -> Workspace | None:
        return self.workspaces.get(workspace_id)

    def list_workspace_members(self, workspace_id: str) -> list[WorkspaceMember]:
        return list(self.members.get(workspace_id, ()))

    def list_canary_requests(
        self,
        *,
        status: CanaryRequestStatus | None = None,
        event_type: CanaryEventType | None = None,
        workspace_id: str | None = None,
    ) -> list[CanaryRequest]:
        rows = [
            req
            for req in self.canary_requests
            if (status is None or req.status == status)
            and (event_type is None or req.event_type == event_type)
            and (workspace_id is None or req.workspace_id == workspace_id)
        ]
        rows.sort(key=lambda r: r.created_at, reverse=True)
        return rows

    def get_canary_request(self, request_id: str) -> CanaryRequest | None:
        for req in self.canary_requests:
            if req.request_id == request_id:
                return req
        return None

    def update_canary_request_status(
        self,
        request_id: str,
        *,
        status: CanaryRequestStatus,
        now: datetime,
    ) -> CanaryRequest:
        for idx, req in enumerate(self.canary_requests):
            if req.request_id == request_id:
                updated = req.model_copy(update={"status": status, "updated_at": now})
                self.canary_requests[idx] = updated
                return updated
        raise NotFoundError(f"Canary request '{request_id}' not found.")

    def append_audit_log(self, entry: AuditLogEntry) -> None:
        self.audit_logs.append(entry)

    def list_audit_logs(
        self,
        *,
        workspace_id: str | None = None,
        limit: int = 100,
    ) -> list[AuditLogEntry]:
        return list(self.audit_logs)[:limit]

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
        raise NotImplementedError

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
        ws = self.workspaces.get(workspace_id)
        if ws is None:
            raise NotFoundError(f"Workspace '{workspace_id}' not found.")
        digest_freq: DigestFrequency = "weekly" if tier == "free" else ws.digest_freq
        updated_ws = ws.model_copy(
            update={
                "tier": tier,
                "siret_limit": siret_limit,
                "member_limit": member_limit,
                "status": status,
                "digest_freq": digest_freq,
                "gate_j90_qualified": gate_j90_qualified,
                "internal_note": internal_note,
                "updated_at": now,
            }
        )
        self.workspaces[workspace_id] = updated_ws

        revoked = 0
        if status == "suspended":
            revoked += self.revoke_workspace_sessions(workspace_id, now=now)

        current_members = self.members.get(workspace_id, [])
        if members is not None:
            if not (1 <= len(members) <= member_limit):
                raise ValidationError("Invalid member count.")
            old_by_email = {m.email_canonical: m for m in current_members}
            new_emails = {spec.email_canonical for spec in members}
            for old_email, old_member in old_by_email.items():
                if old_email not in new_emails:
                    revoked += self.revoke_user_sessions(
                        old_member.user_id, workspace_id=workspace_id, now=now
                    )
            updated_members: list[WorkspaceMember] = []
            for spec in members:
                if spec.email_canonical in old_by_email:
                    updated_members.append(old_by_email[spec.email_canonical])
                else:
                    uid = f"usr-prov-{secrets.token_hex(4)}"
                    updated_members.append(
                        WorkspaceMember(
                            workspace_id=workspace_id,
                            user_id=uid,
                            email_canonical=spec.email_canonical,
                            email_masked=spec.email_masked,
                            added_at=now,
                        )
                    )
            self.members[workspace_id] = updated_members
            current_members = updated_members

        return updated_ws, list(current_members), revoked

    # --- Unused protocol methods ---
    def create_magic_token(self, token: MagicTokenRecord) -> None:
        raise NotImplementedError

    def get_magic_token(self, token_sha256: str) -> MagicTokenRecord | None:
        raise NotImplementedError

    def consume_magic_token(self, token_sha256: str, *, now: datetime) -> MagicTokenRecord:
        raise NotImplementedError

    def create_session(self, session: SessionRecord) -> None:
        raise NotImplementedError

    def get_session(self, session_id_hash: str) -> SessionRecord | None:
        return self.sessions.get(session_id_hash)

    def touch_session(self, session_id_hash: str, *, new_expires_at: datetime) -> None:
        raise NotImplementedError

    def revoke_session(self, session_id_hash: str, *, now: datetime) -> None:
        raise NotImplementedError

    def revoke_user_sessions(
        self,
        user_id: str,
        *,
        workspace_id: str | None = None,
        now: datetime,
    ) -> int:
        count = 0
        for key, sess in list(self.sessions.items()):
            if sess.user_id == user_id and sess.revoked_at is None:
                if workspace_id is None or sess.workspace_id == workspace_id:
                    self.sessions[key] = sess.model_copy(update={"revoked_at": now})
                    count += 1
        return count

    def revoke_workspace_sessions(self, workspace_id: str, *, now: datetime) -> int:
        count = 0
        for key, sess in list(self.sessions.items()):
            if sess.workspace_id == workspace_id and sess.revoked_at is None:
                self.sessions[key] = sess.model_copy(update={"revoked_at": now})
                count += 1
        return count

    def get_user(self, user_id: str) -> User | None:
        return self.users.get(user_id)

    def get_user_by_email(self, email_canonical: str) -> User | None:
        raise NotImplementedError

    def count_free_workspaces_for_domain(self, domain: str) -> int:
        raise NotImplementedError

    def get_membership_for_user(self, user_id: str) -> WorkspaceMember | None:
        raise NotImplementedError

    def get_membership_by_email(self, email_canonical: str) -> WorkspaceMember | None:
        raise NotImplementedError

    def get_or_create_user_and_workspace(
        self,
        *,
        email_canonical: str,
        email_masked: str,
        domain: str,
        free_domain_cap: int = 2,
        now: datetime,
    ) -> tuple[User, Workspace, bool]:
        raise NotImplementedError

    def update_workspace_digest(
        self,
        workspace_id: str,
        *,
        digest_enabled: bool,
        digest_freq: DigestFrequency,
        now: datetime,
    ) -> Workspace:
        raise NotImplementedError

    def add_watchlist_entry_atomic(
        self,
        workspace_id: str,
        site_id: str,
        added_by_user_id: str,
        *,
        now: datetime,
    ) -> tuple[WatchlistEntry, int]:
        raise NotImplementedError

    def add_watchlist_entries_atomic(
        self,
        workspace_id: str,
        site_ids: Sequence[str],
        added_by_user_id: str,
        *,
        now: datetime,
    ) -> tuple[list[WatchlistEntry], int]:
        raise NotImplementedError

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
        raise NotImplementedError

    def list_recent_swap_events(self, workspace_id: str, *, since: datetime) -> list[SwapEvent]:
        raise NotImplementedError

    def create_canary_request(self, request: CanaryRequest) -> CanaryRequest:
        self.canary_requests.append(request)
        return request

    def delete_free_workspace_atomic(self, workspace_id: str, *, now: datetime) -> int:
        raise NotImplementedError

    def create_diagnostic_run(self, run: DiagnosticRunRecord) -> None:
        raise NotImplementedError

    def list_diagnostic_runs(
        self, workspace_id: str, *, limit: int = 50
    ) -> list[DiagnosticRunRecord]:
        return []

    def get_diagnostic_run(self, workspace_id: str, run_id: str) -> DiagnosticRunRecord | None:
        return None

    def delete_diagnostic_run(self, workspace_id: str, run_id: str) -> None:
        raise NotImplementedError

    def append_product_event(self, event: ProductEvent) -> None:
        return None

    def list_product_events_since(
        self, *, since: datetime, limit: int = 5000
    ) -> list[ProductEvent]:
        return []

    def delete_workspace_product_events(self, workspace_id: str) -> int:
        return 0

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
        return True


def _make_auth_ctx(email: str, *, is_founder_admin: bool) -> AuthenticatedContext:
    local, _, domain = email.partition("@")
    user = User(
        user_id=f"usr-{local}",
        email_canonical=email,
        email_masked=f"{local[0]}***@{domain}",
        domain=domain,
        created_at=BASE_NOW,
    )
    ws = Workspace(
        workspace_id=f"ws-{local}",
        name="Actor Workspace",
        domain=domain,
        tier="free",
        created_at=BASE_NOW,
        updated_at=BASE_NOW,
    )
    session = SessionRecord(
        session_id_hash=secrets.token_hex(32),
        user_id=user.user_id,
        workspace_id=ws.workspace_id,
        csrf_secret=secrets.token_urlsafe(16),
        created_at=BASE_NOW,
        expires_at=BASE_NOW + timedelta(days=14),
    )
    return AuthenticatedContext(
        user=user,
        workspace=ws,
        session=session,
        is_founder_admin=is_founder_admin,
    )


@pytest.fixture
def seeded_admin_env() -> tuple[PoisonedAdminTenantRepo, Settings, AuthenticatedContext]:
    repo = PoisonedAdminTenantRepo()
    repo.seed_workspace(
        Workspace(
            workspace_id="ws-01",
            name="Fonciere Logistique",
            domain="fonciere-log-demo.fr",
            tier="enterprise",
            siret_limit=500,
            member_limit=15,
            status="active",
            digest_freq="daily",
            gate_j90_qualified=True,
            internal_note="Annual PO signed",
            created_at=BASE_NOW - timedelta(days=20),
            updated_at=BASE_NOW,
        ),
        ["alice@fonciere-log-demo.fr", "bob@fonciere-log-demo.fr"],
        watched_site_ids=["89058387500020", "31963279000048"],
    )
    repo.seed_workspace(
        Workspace(
            workspace_id="ws-02",
            name="Cabinet SSP Demo",
            domain="cabinet-ssp-demo.fr",
            tier="free",
            siret_limit=5,
            member_limit=1,
            status="active",
            gate_j90_qualified=False,
            created_at=BASE_NOW - timedelta(days=5),
            updated_at=BASE_NOW - timedelta(hours=2),
        ),
        ["claire@cabinet-ssp-demo.fr"],
        watched_site_ids=["0003800001", "0003800002", "0003800003", "0003800004"],
    )
    repo.canary_requests.append(
        CanaryRequest(
            request_id="req-01",
            workspace_id="ws-02",
            user_masked_email="c***@cabinet-ssp-demo.fr",
            event_type="UPGRADE_REQUEST",
            status="new",
            payload_summary="Requesting Portfolio tier for 3 team members.",
            suggested_tier="portfolio",
            created_at=BASE_NOW - timedelta(hours=1),
        )
    )
    settings = Settings(env="test", founder_admin_emails=FOUNDER_EMAIL)
    founder_ctx = _make_auth_ctx(FOUNDER_EMAIL, is_founder_admin=True)
    return repo, settings, founder_ctx


class TestAdminFailClosedGuards:
    """Every AdminService method fails closed unless both context and settings authorize founder."""

    @pytest.mark.parametrize(
        ("allowlist", "caller_email", "ctx_flag"),
        [
            ("", FOUNDER_EMAIL, True),  # Empty allowlist fails closed!
            (FOUNDER_EMAIL, "user@corp.fr", False),  # Standard user rejected
            (FOUNDER_EMAIL, "user@corp.fr", True),  # Spoofed flag without allowlist match
            (FOUNDER_EMAIL, FOUNDER_EMAIL, False),  # Missing ctx flag rejected
        ],
    )
    def test_all_admin_methods_fail_closed(
        self,
        seeded_admin_env: tuple[PoisonedAdminTenantRepo, Settings, AuthenticatedContext],
        allowlist: str,
        caller_email: str,
        ctx_flag: bool,
    ) -> None:
        """All five AdminService endpoints reject unauthorized callers with ForbiddenError."""
        repo, _, _ = seeded_admin_env
        settings = Settings(env="test", founder_admin_emails=allowlist)
        svc = AdminService(repo, settings)
        ctx = _make_auth_ctx(caller_email, is_founder_admin=ctx_flag)

        with pytest.raises(ForbiddenError):
            svc.get_overview(ctx)
        with pytest.raises(ForbiddenError):
            svc.list_requests(ctx)
        with pytest.raises(ForbiddenError):
            svc.mark_request_status(ctx, "req-01", status="done", now=BASE_NOW)
        with pytest.raises(ForbiddenError):
            svc.list_workspaces_summary(ctx)
        with pytest.raises(ForbiddenError):
            svc.update_workspace(
                ctx,
                "ws-02",
                tier="essentiel",
                siret_limit=25,
                member_limit=3,
                status="active",
                gate_j90_qualified=False,
                internal_note="Attempt",
                now=BASE_NOW,
            )


class TestAdminZeroSiretIsolationAndMutations:
    """Verify zero customer SIRET exposure, accurate KPIs, email validation, and revocations."""

    def test_overview_and_summaries_never_touch_watchlists_and_expose_clear_emails(
        self,
        seeded_admin_env: tuple[PoisonedAdminTenantRepo, Settings, AuthenticatedContext],
    ) -> None:
        """Admin overview and workspace list never read watchlists, while showing clear emails."""
        repo, settings, founder_ctx = seeded_admin_env
        svc = AdminService(repo, settings)

        overview = svc.get_overview(founder_ctx)
        assert overview.total_workspaces == 2
        assert overview.active_workspaces == 2
        assert overview.total_authorized_members == 3
        assert overview.total_watched_sirets == 6
        assert overview.pending_requests_count == 1
        assert overview.gate_j90_qualified_count == 1
        assert overview.gate_j90_target == 3

        serialized_overview = str(overview.model_dump())
        assert "89058387500020" not in serialized_overview
        assert "31963279000048" not in serialized_overview
        assert "alice@fonciere-log-demo.fr" in serialized_overview
        assert "claire@cabinet-ssp-demo.fr" in serialized_overview
        # Legacy CanaryRequest without user_email is enriched from workspace members.
        assert overview.pending_requests[0].display_email == "claire@cabinet-ssp-demo.fr"

        quota_80 = svc.list_workspaces_summary(founder_ctx, segment="QUOTA_80")
        assert [s.workspace.workspace_id for s in quota_80] == ["ws-02"]
        assert quota_80[0].watched_count == 4
        assert quota_80[0].member_emails == ("claire@cabinet-ssp-demo.fr",)
        assert quota_80[0].masked_member_emails == ("c***@cabinet-ssp-demo.fr",)

        paid_only = svc.list_workspaces_summary(founder_ctx, segment="PAID")
        assert [s.workspace.workspace_id for s in paid_only] == ["ws-01"]

        query_hit = svc.list_workspaces_summary(founder_ctx, query="alice@fonciere")
        assert [s.workspace.workspace_id for s in query_hit] == ["ws-01"]

        with pytest.raises(ValidationError):
            svc.list_workspaces_summary(founder_ctx, segment="UNKNOWN_SEGMENT")

    def test_mark_request_status_writes_audit_log(
        self,
        seeded_admin_env: tuple[PoisonedAdminTenantRepo, Settings, AuthenticatedContext],
    ) -> None:
        """Updating a Canary request status persists the state and appends an audit entry."""
        repo, settings, founder_ctx = seeded_admin_env
        svc = AdminService(repo, settings)

        pending = svc.list_requests(founder_ctx, status="new", event_type="UPGRADE_REQUEST")
        assert len(pending) == 1

        updated = svc.mark_request_status(founder_ctx, "req-01", status="done", now=BASE_NOW)
        assert updated.status == "done"
        assert svc.list_requests(founder_ctx, status="new") == []
        assert len(repo.audit_logs) == 1
        assert repo.audit_logs[0].action == "ADMIN_UPDATE_CANARY_REQUEST"
        assert repo.audit_logs[0].actor_masked_email == "f***@vigilsite.com"

    def test_update_workspace_validates_members_revokes_dropped_and_suspended_sessions(
        self,
        seeded_admin_env: tuple[PoisonedAdminTenantRepo, Settings, AuthenticatedContext],
    ) -> None:
        """Validates corporate emails, enforces limits, revokes removed/suspended sessions."""
        repo, settings, founder_ctx = seeded_admin_env
        svc = AdminService(repo, settings)

        # Reject invalid email syntax, duplicates, empty list, freemail/subdomain, control chars
        for bad_members in (
            [],
            ["not-an-email"],
            [".leading@corp.fr"],
            ["alice@corp.fr\r\n"],
            ["bad#char@corp.fr"],
            ["alice@corp.fr", "ALICE@corp.fr"],
            ["user@gmail.com"],
            ["user@mail.gmail.com"],
            ["user@gmx.fr"],
            ["user@yopmail.com"],
            ["user@yopmail.fr"],
            ["a@corp.fr", "b@corp.fr", "c@corp.fr", "d@corp.fr"],
        ):
            with pytest.raises(ValidationError):
                svc.update_workspace(
                    founder_ctx,
                    "ws-01",
                    tier="essentiel",
                    siret_limit=25,
                    member_limit=3,
                    status="active",
                    gate_j90_qualified=False,
                    internal_note="Invalid test",
                    member_emails=bad_members,
                    now=BASE_NOW,
                )

        # Reject shrinking member_limit below current member count without explicit member_emails
        with pytest.raises(ValidationError):
            svc.update_workspace(
                founder_ctx,
                "ws-01",
                tier="free",
                siret_limit=5,
                member_limit=1,
                status="active",
                gate_j90_qualified=False,
                internal_note="Shrink without trimming members",
                member_emails=None,
                now=BASE_NOW,
            )

        # Dropping bob@fonciere-log-demo.fr revokes bob's active session immediately
        ws_after_drop, members_after_drop, revoked_drop = svc.update_workspace(
            founder_ctx,
            "ws-01",
            tier="portfolio",
            siret_limit=100,
            member_limit=5,
            status="active",
            gate_j90_qualified=True,
            internal_note="Removed bob, added dave",
            member_emails=["alice@fonciere-log-demo.fr", "dave@fonciere-log-demo.fr"],
            now=BASE_NOW,
        )
        assert ws_after_drop.tier == "portfolio"
        assert len(members_after_drop) == 2
        assert revoked_drop == 1
        assert any(e.action == "ADMIN_UPDATE_WORKSPACE" for e in repo.audit_logs)
        assert "alice@fonciere-log-demo.fr" not in repo.audit_logs[-1].summary

        # Suspending workspace revokes remaining active session immediately
        ws_susp, _, revoked_susp = svc.update_workspace(
            founder_ctx,
            "ws-01",
            tier="portfolio",
            siret_limit=100,
            member_limit=5,
            status="suspended",
            gate_j90_qualified=True,
            internal_note="Pilot paused",
            now=BASE_NOW + timedelta(minutes=1),
        )
        assert ws_susp.status == "suspended"
        assert revoked_susp == 1
        overview_after_susp = svc.get_overview(founder_ctx)
        assert all(item.workspace.is_active for item in overview_after_susp.recent_workspaces)
        assert "ws-01" not in {
            item.workspace.workspace_id for item in overview_after_susp.recent_workspaces
        }
