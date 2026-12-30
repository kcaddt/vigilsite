"""Unit and security tests for tokens, email policy, rate limiting, email sender, and auth service.

Uses a self-contained local fake ``TenantRepository`` so Stage 1 auth-security
tests remain completely decoupled from the persistence worker.
"""

from __future__ import annotations

import json
import logging
import re
import secrets
from collections.abc import Collection, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
import pytest

from vigilsite.config import Settings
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
from vigilsite.domain.tiers import TierCode
from vigilsite.exceptions import (
    BlockedEmailDomainError,
    DomainWorkspaceCapError,
    ForbiddenError,
    InvalidOrExpiredTokenError,
    NotFoundError,
    RateLimitExceededError,
    ValidationError,
    WorkspaceSuspendedError,
)
from vigilsite.repositories.interfaces import TenantRepository
from vigilsite.security.email_policy import (
    DISPOSABLE_DOMAINS,
    FREEMAIL_DOMAINS,
    is_valid_email_syntax,
    normalize_and_validate_corporate_email,
    strip_subaddress,
)
from vigilsite.security.rate_limit import SlidingWindowRateLimiter, extract_client_ip
from vigilsite.security.tokens import (
    TOKEN_FORMAT_PATTERN,
    constant_time_equals,
    generate_opaque_token,
    hash_ip,
    is_valid_opaque_token_format,
    mask_email,
    sha256_hex,
)
from vigilsite.services.auth_service import (
    MAGIC_LINK_TTL_MINUTES,
    SESSION_MAX_LIFETIME_DAYS,
    SESSION_TTL_DAYS,
    AuthService,
)
from vigilsite.services.email_sender import (
    EmailDeliveryError,
    EmailSender,
    MemoryEmailSender,
    ResendEmailSender,
)

BASE_TIME = datetime(2026, 6, 15, 10, 0, 0, tzinfo=UTC)


class _LocalFakeTenantRepository:
    """Minimal in-memory fake conforming to ``TenantRepository`` for auth tests."""

    def __init__(self) -> None:
        self.magic_tokens: dict[str, MagicTokenRecord] = {}
        self.sessions: dict[str, SessionRecord] = {}
        self.users: dict[str, User] = {}
        self.users_by_email: dict[str, str] = {}
        self.workspaces: dict[str, Workspace] = {}
        self.memberships_by_user: dict[str, WorkspaceMember] = {}
        self.memberships_by_email: dict[str, WorkspaceMember] = {}
        self.canary_requests: list[CanaryRequest] = []
        self.audit_logs: list[AuditLogEntry] = []
        self._id_counter = 0

    def _next_id(self, prefix: str) -> str:
        self._id_counter += 1
        return f"{prefix}_{self._id_counter}"

    def seed_workspace_with_member(
        self,
        *,
        email_canonical: str,
        domain: str,
        tier: TierCode = "free",
        status: WorkspaceStatus = "active",
        create_user: bool = True,
        now: datetime = BASE_TIME,
    ) -> tuple[Workspace, WorkspaceMember]:
        """Seed a workspace and optional pre-provisioned or active member."""
        ws_id = self._next_id("ws")
        workspace = Workspace(
            workspace_id=ws_id,
            name=f"Workspace {domain}",
            domain=domain,
            tier=tier,
            siret_limit=5 if tier == "free" else 25,
            member_limit=1 if tier == "free" else 3,
            status=status,
            created_at=now,
            updated_at=now,
        )
        self.workspaces[ws_id] = workspace

        user_id = self._next_id("usr")
        masked = mask_email(email_canonical)
        if create_user:
            user = User(
                user_id=user_id,
                email_canonical=email_canonical,
                email_masked=masked,
                domain=domain,
                created_at=now,
                last_login_at=None,
            )
            self.users[user_id] = user
            self.users_by_email[email_canonical] = user_id

        member = WorkspaceMember(
            workspace_id=ws_id,
            user_id=user_id,
            email_canonical=email_canonical,
            email_masked=masked,
            added_at=now,
        )
        if create_user:
            self.memberships_by_user[user_id] = member
        self.memberships_by_email[email_canonical] = member
        return workspace, member

    def suspend_workspace(self, workspace_id: str, *, now: datetime = BASE_TIME) -> None:
        """Mark a seeded workspace as suspended."""
        ws = self.workspaces[workspace_id]
        self.workspaces[workspace_id] = ws.model_copy(
            update={"status": "suspended", "updated_at": now}
        )

    def remove_member(self, user_id: str) -> None:
        """Remove a user's workspace membership."""
        member = self.memberships_by_user.pop(user_id, None)
        if member is not None:
            self.memberships_by_email.pop(member.email_canonical, None)

    # --- Magic Link Tokens ---

    def create_magic_token(self, token: MagicTokenRecord) -> None:
        self.magic_tokens[token.token_sha256] = token

    def get_magic_token(self, token_sha256: str) -> MagicTokenRecord | None:
        return self.magic_tokens.get(token_sha256)

    def consume_magic_token(self, token_sha256: str, *, now: datetime) -> MagicTokenRecord:
        record = self.magic_tokens.get(token_sha256)
        if record is None or record.consumed_at is not None or record.expires_at <= now:
            raise InvalidOrExpiredTokenError("Magic link token is invalid, expired, or used.")
        consumed = record.model_copy(update={"consumed_at": now})
        self.magic_tokens[token_sha256] = consumed
        return consumed

    # --- Sessions ---

    def create_session(self, session: SessionRecord) -> None:
        self.sessions[session.session_id_hash] = session

    def get_session(self, session_id_hash: str) -> SessionRecord | None:
        return self.sessions.get(session_id_hash)

    def touch_session(self, session_id_hash: str, *, new_expires_at: datetime) -> None:
        session = self.sessions.get(session_id_hash)
        if session is not None and session.revoked_at is None:
            self.sessions[session_id_hash] = session.model_copy(
                update={"expires_at": new_expires_at}
            )

    def revoke_session(self, session_id_hash: str, *, now: datetime) -> None:
        session = self.sessions.get(session_id_hash)
        if session is not None and session.revoked_at is None:
            self.sessions[session_id_hash] = session.model_copy(update={"revoked_at": now})

    def revoke_user_sessions(
        self,
        user_id: str,
        *,
        workspace_id: str | None = None,
        now: datetime,
    ) -> int:
        count = 0
        for key, session in list(self.sessions.items()):
            if session.user_id != user_id or session.revoked_at is not None:
                continue
            if workspace_id is not None and session.workspace_id != workspace_id:
                continue
            self.sessions[key] = session.model_copy(update={"revoked_at": now})
            count += 1
        return count

    def revoke_workspace_sessions(self, workspace_id: str, *, now: datetime) -> int:
        count = 0
        for key, session in list(self.sessions.items()):
            if session.workspace_id == workspace_id and session.revoked_at is None:
                self.sessions[key] = session.model_copy(update={"revoked_at": now})
                count += 1
        return count

    # --- Users, Workspaces & Memberships ---

    def get_user(self, user_id: str) -> User | None:
        return self.users.get(user_id)

    def get_user_by_email(self, email_canonical: str) -> User | None:
        user_id = self.users_by_email.get(email_canonical)
        return self.users.get(user_id) if user_id is not None else None

    def get_workspace(self, workspace_id: str) -> Workspace | None:
        return self.workspaces.get(workspace_id)

    def list_workspaces(self) -> list[Workspace]:
        return list(self.workspaces.values())

    def count_free_workspaces_for_domain(self, domain: str) -> int:
        return sum(
            1 for ws in self.workspaces.values() if ws.domain == domain and ws.tier == "free"
        )

    def get_membership_for_user(self, user_id: str) -> WorkspaceMember | None:
        return self.memberships_by_user.get(user_id)

    def get_membership_by_email(self, email_canonical: str) -> WorkspaceMember | None:
        return self.memberships_by_email.get(email_canonical)

    def list_workspace_members(self, workspace_id: str) -> list[WorkspaceMember]:
        return [m for m in self.memberships_by_email.values() if m.workspace_id == workspace_id]

    def get_or_create_user_and_workspace(
        self,
        *,
        email_canonical: str,
        email_masked: str,
        domain: str,
        free_domain_cap: int = 2,
        now: datetime,
    ) -> tuple[User, Workspace, bool]:
        existing_user = self.get_user_by_email(email_canonical)
        existing_membership = (
            self.get_membership_for_user(existing_user.user_id)
            if existing_user is not None
            else self.get_membership_by_email(email_canonical)
        )

        if existing_membership is not None:
            workspace = self.workspaces[existing_membership.workspace_id]
            if existing_user is None:
                user = User(
                    user_id=existing_membership.user_id,
                    email_canonical=email_canonical,
                    email_masked=email_masked,
                    domain=domain,
                    created_at=now,
                    last_login_at=now,
                )
            else:
                user = existing_user.model_copy(update={"last_login_at": now})
            self.users[user.user_id] = user
            self.users_by_email[email_canonical] = user.user_id
            self.memberships_by_user[user.user_id] = existing_membership
            return user, workspace, False

        if self.count_free_workspaces_for_domain(domain) >= free_domain_cap:
            raise DomainWorkspaceCapError(domain=domain, limit=free_domain_cap)

        user_id = existing_user.user_id if existing_user is not None else self._next_id("usr")
        user = User(
            user_id=user_id,
            email_canonical=email_canonical,
            email_masked=email_masked,
            domain=domain,
            created_at=existing_user.created_at if existing_user is not None else now,
            last_login_at=now,
        )
        self.users[user_id] = user
        self.users_by_email[email_canonical] = user_id

        ws_id = self._next_id("ws")
        workspace = Workspace(
            workspace_id=ws_id,
            name=domain,
            domain=domain,
            tier="free",
            siret_limit=5,
            member_limit=1,
            status="active",
            created_at=now,
            updated_at=now,
        )
        self.workspaces[ws_id] = workspace
        membership = WorkspaceMember(
            workspace_id=ws_id,
            user_id=user_id,
            email_canonical=email_canonical,
            email_masked=email_masked,
            added_at=now,
        )
        self.memberships_by_user[user_id] = membership
        self.memberships_by_email[email_canonical] = membership
        return user, workspace, True

    def update_workspace_digest(
        self,
        workspace_id: str,
        *,
        digest_enabled: bool,
        digest_freq: DigestFrequency,
        now: datetime,
    ) -> Workspace:
        raise NotImplementedError

    # --- Watchlists & Swaps (unused in auth tests) ---

    def list_watchlist(self, workspace_id: str) -> list[WatchlistEntry]:
        return []

    def get_watchlist_entry(self, workspace_id: str, site_id: str) -> WatchlistEntry | None:
        return None

    def count_watchlist(self, workspace_id: str) -> int:
        return 0

    def count_watchlist_by_workspace(self) -> dict[str, int]:
        return {}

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

    def list_recent_swap_events(
        self,
        workspace_id: str,
        *,
        since: datetime,
    ) -> list[SwapEvent]:
        return []

    # --- Canary Requests & Audit Logs ---

    def create_canary_request(self, request: CanaryRequest) -> CanaryRequest:
        self.canary_requests.append(request)
        return request

    def list_canary_requests(
        self,
        *,
        status: CanaryRequestStatus | None = None,
        event_type: CanaryEventType | None = None,
        workspace_id: str | None = None,
    ) -> list[CanaryRequest]:
        results = list(self.canary_requests)
        if status is not None:
            results = [r for r in results if r.status == status]
        if event_type is not None:
            results = [r for r in results if r.event_type == event_type]
        if workspace_id is not None:
            results = [r for r in results if r.workspace_id == workspace_id]
        return results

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
        raise NotFoundError

    def append_audit_log(self, entry: AuditLogEntry) -> None:
        self.audit_logs.append(entry)

    def list_audit_logs(
        self,
        *,
        workspace_id: str | None = None,
        limit: int = 100,
    ) -> list[AuditLogEntry]:
        return self.audit_logs[:limit]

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
        raise NotImplementedError

    def delete_free_workspace_atomic(self, workspace_id: str, *, now: datetime) -> int:
        raise ForbiddenError

    def create_diagnostic_run(self, run: DiagnosticRunRecord) -> None:
        return None

    def list_diagnostic_runs(
        self, workspace_id: str, *, limit: int = 50
    ) -> list[DiagnosticRunRecord]:
        return []

    def get_diagnostic_run(self, workspace_id: str, run_id: str) -> DiagnosticRunRecord | None:
        return None

    def delete_diagnostic_run(self, workspace_id: str, run_id: str) -> None:
        raise NotFoundError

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


def _make_settings(**overrides: Any) -> Settings:
    """Create isolated test settings with ephemeral CSPRNG keys."""
    defaults: dict[str, Any] = {
        "env": "test",
        "app_base_url": "https://app.vigilsite.com",
        "session_hmac_key": secrets.token_urlsafe(32),
        "csrf_secret": secrets.token_urlsafe(32),
        "founder_admin_emails": "founder@vigilsite.com",
        "rate_limit_enabled": True,
    }
    defaults.update(overrides)
    return Settings(**defaults)


def _extract_raw_token_from_sender(sender: MemoryEmailSender) -> str:
    """Extract the query ``t`` token from the latest recorded magic-link email."""
    assert sender.messages, "Expected at least one sent email."
    latest = sender.messages[-1]
    assert latest.kind == "magic_link"
    assert latest.magic_link_url is not None
    parsed = urlparse(latest.magic_link_url)
    params = parse_qs(parsed.query)
    assert "t" in params and len(params["t"]) == 1
    return params["t"][0]


class TestTokenPrimitives:
    """Verify cryptographic token generation, SHA-256 hashing, masking, and IP HMAC."""

    def test_generate_opaque_token_entropy_and_format(self) -> None:
        tok_a = generate_opaque_token()
        tok_b = generate_opaque_token()
        assert tok_a != tok_b
        assert TOKEN_FORMAT_PATTERN.fullmatch(tok_a) is not None
        assert is_valid_opaque_token_format(tok_a) is True
        assert len(tok_a) >= 43

    def test_generate_opaque_token_rejects_weak_length(self) -> None:
        with pytest.raises(ValueError):
            generate_opaque_token(nbytes=8)

    def test_is_valid_opaque_token_format_rejects_malformed(self) -> None:
        assert is_valid_opaque_token_format("") is False
        assert is_valid_opaque_token_format("short") is False
        assert is_valid_opaque_token_format("a" * 129) is False
        assert is_valid_opaque_token_format("bad/chars+" + "a" * 32) is False
        assert is_valid_opaque_token_format("space " + "a" * 32) is False

    def test_sha256_hex_returns_64_lowercase_hex(self) -> None:
        digest = sha256_hex("vigilsite-test-input")
        assert len(digest) == 64
        assert re.fullmatch(r"^[0-9a-f]{64}$", digest) is not None
        assert digest == sha256_hex("vigilsite-test-input")
        assert digest != sha256_hex("vigilsite-other-input")

    def test_constant_time_equals_handles_ascii_and_unicode(self) -> None:
        assert constant_time_equals("abc", "abc") is True
        assert constant_time_equals("abc", "abd") is False
        assert constant_time_equals("échéance", "échéance") is True
        assert constant_time_equals("échéance", "echeance") is False

    def test_mask_email_hides_local_part(self) -> None:
        assert mask_email("analyse@cabinet-ssp-demo.fr") == "a***@cabinet-ssp-demo.fr"
        assert mask_email("  Alice.Martin@Corp.FR ") == "a***@corp.fr"
        assert mask_email("a@corp.fr") == "a***@corp.fr"
        assert mask_email("malformed") == "***"

    def test_hash_ip_uses_keyed_hmac_sha256(self) -> None:
        key_a = secrets.token_urlsafe(32)
        key_b = secrets.token_urlsafe(32)
        digest_a = hash_ip("203.0.113.10", key_a)
        digest_b = hash_ip("203.0.113.10", key_b)
        assert len(digest_a) == 64
        assert digest_a == hash_ip(" 203.0.113.10 ", key_a)
        assert digest_a != digest_b
        assert digest_a != hash_ip("203.0.113.11", key_a)
        with pytest.raises(ValueError):
            hash_ip("203.0.113.10", "")


class TestEmailPolicy:
    """Verify corporate email normalization, syntax checks, and domain blocking."""

    def test_valid_corporate_email_preserves_canonical_and_masks(self) -> None:
        canonical, masked, domain = normalize_and_validate_corporate_email(
            "  Analyse.Risque+ICPE@Cabinet-SSP-Demo.FR  "
        )
        assert canonical == "analyse.risque+icpe@cabinet-ssp-demo.fr"
        assert masked == "a***@cabinet-ssp-demo.fr"
        assert domain == "cabinet-ssp-demo.fr"
        assert strip_subaddress(canonical) == "analyse.risque@cabinet-ssp-demo.fr"

    @pytest.mark.parametrize(
        "raw_email,expected_domain",
        [
            ("user@gmail.com", "gmail.com"),
            ("  USER+bypass@GMAIL.COM  ", "gmail.com"),
            ("client@googlemail.com", "googlemail.com"),
            ("contact@outlook.fr", "outlook.fr"),
            ("contact@Outlook.COM", "outlook.com"),
            ("jean@orange.fr", "orange.fr"),
            ("jean@wanadoo.fr", "wanadoo.fr"),
            ("jean@free.fr", "free.fr"),
            ("jean@sfr.fr", "sfr.fr"),
            ("jean@laposte.net", "laposte.net"),
            ("jean@icloud.com", "icloud.com"),
            ("jean@proton.me", "proton.me"),
            ("jean@yahoo.fr", "yahoo.fr"),
            ("jean@zoho.com", "zoho.com"),
            ("jean@sub.gmail.com", "sub.gmail.com"),
        ],
    )
    def test_blocks_freemail_domains_and_variants(
        self,
        raw_email: str,
        expected_domain: str,
    ) -> None:
        with pytest.raises(BlockedEmailDomainError) as exc_info:
            normalize_and_validate_corporate_email(raw_email)
        assert exc_info.value.kind == "freemail"
        assert exc_info.value.domain == expected_domain

    @pytest.mark.parametrize(
        "raw_email,expected_domain",
        [
            ("test@yopmail.com", "yopmail.com"),
            ("  TEST+1@YOPMAIL.COM ", "yopmail.com"),
            ("anon@mailinator.com", "mailinator.com"),
            ("anon@eu.mailinator.com", "eu.mailinator.com"),
            ("temp@tempmail.com", "tempmail.com"),
            ("temp@temp-mail.org", "temp-mail.org"),
            ("temp@guerrillamail.com", "guerrillamail.com"),
            ("temp@trashmail.com", "trashmail.com"),
            ("temp@10minutemail.com", "10minutemail.com"),
            ("temp@sharklasers.com", "sharklasers.com"),
            ("temp@discard.email", "discard.email"),
            ("temp@getnada.com", "getnada.com"),
        ],
    )
    def test_blocks_disposable_domains_and_variants(
        self,
        raw_email: str,
        expected_domain: str,
    ) -> None:
        with pytest.raises(BlockedEmailDomainError) as exc_info:
            normalize_and_validate_corporate_email(raw_email)
        assert exc_info.value.kind == "disposable"
        assert exc_info.value.domain == expected_domain

    def test_curated_blocklists_are_non_empty_and_disjoint(self) -> None:
        required_disposable = {
            "yopmail.com",
            "mailinator.com",
            "tempmail.com",
            "guerrillamail.com",
            "trashmail.com",
            "10minutemail.com",
            "sharklasers.com",
            "discard.email",
            "getnada.com",
            "temp-mail.org",
        }
        required_freemail = {
            "gmail.com",
            "googlemail.com",
            "hotmail.com",
            "hotmail.fr",
            "outlook.com",
            "outlook.fr",
            "live.com",
            "live.fr",
            "msn.com",
            "yahoo.com",
            "yahoo.fr",
            "orange.fr",
            "wanadoo.fr",
            "free.fr",
            "sfr.fr",
            "bbox.fr",
            "laposte.net",
            "icloud.com",
            "me.com",
            "mac.com",
            "proton.me",
            "protonmail.com",
            "gmx.fr",
            "gmx.com",
            "aol.com",
            "mail.com",
            "zoho.com",
        }
        assert required_disposable.issubset(DISPOSABLE_DOMAINS)
        assert required_freemail.issubset(FREEMAIL_DOMAINS)
        assert FREEMAIL_DOMAINS.isdisjoint(DISPOSABLE_DOMAINS)

    @pytest.mark.parametrize(
        "bad_email",
        [
            "",
            "   ",
            "not-an-email",
            "user@",
            "@corp.fr",
            "user@localhost",
            "user..name@corp.fr",
            ".user@corp.fr",
            "user.@corp.fr",
            "user name@corp.fr",
            "user@corp..fr",
            "user@-corp.fr",
            "user@corp.123",
            "user@corp.fr\r\nBcc: evil@evil.com",
            "user\x00@corp.fr",
            "user\n@corp.fr",
            "a" * 65 + "@corp.fr",
            "a" * 60 + "@" + "b" * 200 + ".fr",
        ],
    )
    def test_rejects_malformed_and_control_char_emails(self, bad_email: str) -> None:
        assert is_valid_email_syntax(bad_email) is False
        with pytest.raises(ValidationError):
            normalize_and_validate_corporate_email(bad_email)

    def test_is_valid_email_syntax_accepts_structurally_valid_emails(self) -> None:
        assert is_valid_email_syntax("colleague@cabinet-ssp.fr") is True
        assert is_valid_email_syntax("test@gmail.com") is True


class TestRateLimiterAndIpExtraction:
    """Verify sliding-window rate limiting and hardened client IP extraction."""

    def test_sliding_window_enforces_limit_and_recovers(self) -> None:
        limiter = SlidingWindowRateLimiter()
        limiter.check_and_record("key-1", limit=2, window_seconds=60, now=100.0)
        limiter.check_and_record("key-1", limit=2, window_seconds=60, now=110.0)

        with pytest.raises(RateLimitExceededError) as exc_info:
            limiter.check_and_record("key-1", limit=2, window_seconds=60, now=120.0)
        assert exc_info.value.retry_after_seconds == 40

        # After the first entry expires at t=160.0, a new request succeeds.
        limiter.check_and_record("key-1", limit=2, window_seconds=60, now=160.1)

    def test_disabled_rate_limiter_allows_all_requests(self) -> None:
        limiter = SlidingWindowRateLimiter(enabled=False)
        for idx in range(5):
            limiter.check_and_record("key-disabled", limit=1, window_seconds=60, now=float(idx))

    def test_extract_client_ip_ignores_cf_header_when_untrusted(self) -> None:
        ip = extract_client_ip(
            {"CF-Connecting-IP": "198.51.100.5", "X-Forwarded-For": "198.51.100.9"},
            direct_host="203.0.113.42",
            trust_cf_header=False,
        )
        assert ip == "203.0.113.42"

    def test_extract_client_ip_uses_valid_cf_header_when_trusted(self) -> None:
        ip = extract_client_ip(
            {"cf-connecting-ip": "198.51.100.5"},
            direct_host="10.0.0.1",
            trust_cf_header=True,
        )
        assert ip == "198.51.100.5"

    def test_extract_client_ip_rejects_malformed_cf_header_and_falls_back(self) -> None:
        ip = extract_client_ip(
            {"CF-Connecting-IP": "198.51.100.5, spoofed"},
            direct_host="203.0.113.42",
            trust_cf_header=True,
        )
        assert ip == "203.0.113.42"

    def test_sliding_window_bounds_bucket_memory_and_resets(self) -> None:
        limiter = SlidingWindowRateLimiter(max_buckets=2)
        limiter.check_and_record("k1", limit=2, window_seconds=60, now=10.0)
        limiter.check_and_record("k2", limit=2, window_seconds=60, now=20.0)
        limiter.check_and_record("k3", limit=2, window_seconds=60, now=30.0)
        limiter.reset()
        limiter.check_and_record("k3", limit=1, window_seconds=60, now=31.0)

    def test_sliding_window_partitions_namespaces_against_cross_eviction(self) -> None:
        """Flooding magic_link:ip:* must never evict magic_link:email:* or api:* buckets."""
        limiter = SlidingWindowRateLimiter(max_buckets=4)
        for idx in range(3):
            limiter.check_and_record(
                "magic_link:email:victim_hash",
                limit=3,
                window_seconds=900,
                now=100.0 + idx,
            )
        limiter.check_and_record("api:canary:ws_1", limit=1, window_seconds=900, now=105.0)

        # Flood magic_link:ip:* far past max_buckets.
        for ip_idx in range(25):
            limiter.check_and_record(
                f"magic_link:ip:spoofed_{ip_idx}",
                limit=10,
                window_seconds=900,
                now=110.0 + ip_idx,
            )

        # Email and API buckets remain strictly enforced.
        with pytest.raises(RateLimitExceededError):
            limiter.check_and_record(
                "magic_link:email:victim_hash",
                limit=3,
                window_seconds=900,
                now=150.0,
            )
        with pytest.raises(RateLimitExceededError):
            limiter.check_and_record("api:canary:ws_1", limit=1, window_seconds=900, now=150.0)

    def test_extract_client_ip_requires_matching_cf_origin_secret(self) -> None:
        origin_secret = secrets.token_urlsafe(32)

        # Matching origin secret -> trusts CF-Connecting-IP.
        trusted_ip = extract_client_ip(
            {
                "CF-Connecting-IP": "198.51.100.5",
                "X-VigilSite-Origin-Secret": origin_secret,
                "X-Forwarded-For": "192.0.2.9, 203.0.113.88",
            },
            direct_host="10.0.0.1",
            trust_cf_header=True,
            cf_origin_secret=origin_secret,
            trust_rightmost_xff=True,
        )
        assert trusted_ip == "198.51.100.5"

        # Missing or wrong origin secret -> ignores spoofed CF-Connecting-IP, uses rightmost XFF.
        spoofed_ip = extract_client_ip(
            {
                "CF-Connecting-IP": "198.51.100.5",
                "X-VigilSite-Origin-Secret": secrets.token_urlsafe(32),
                "X-Forwarded-For": "192.0.2.9, 203.0.113.88",
            },
            direct_host="10.0.0.1",
            trust_cf_header=True,
            cf_origin_secret=origin_secret,
            trust_rightmost_xff=True,
        )
        assert spoofed_ip == "203.0.113.88"

        # Empty cf_origin_secret fails closed and refuses CF-Connecting-IP.
        fallback_ip = extract_client_ip(
            {"CF-Connecting-IP": "198.51.100.5"},
            direct_host="203.0.113.42",
            trust_cf_header=True,
            cf_origin_secret="",
            trust_rightmost_xff=False,
        )
        assert fallback_ip == "203.0.113.42"

    def test_extract_client_ip_rightmost_xff_never_walks_left_into_spoofed_entries(self) -> None:
        valid_rightmost = extract_client_ip(
            {"X-Forwarded-For": "198.51.100.1, 198.51.100.2, 203.0.113.99"},
            direct_host="10.0.0.1",
            trust_cf_header=False,
            trust_rightmost_xff=True,
        )
        assert valid_rightmost == "203.0.113.99"

        # Malformed rightmost XFF must fall back to direct_host, never trust leftmost entry.
        malformed_rightmost = extract_client_ip(
            {"X-Forwarded-For": "198.51.100.1, garbage-entry"},
            direct_host="203.0.113.42",
            trust_cf_header=False,
            trust_rightmost_xff=True,
        )
        assert malformed_rightmost == "203.0.113.42"

    def test_settings_cf_origin_secret_validation_and_redaction(self) -> None:
        valid_cf_key = secrets.token_urlsafe(32)
        prod_settings = Settings(
            env="prod",
            app_base_url="https://app.vigilsite.com",
            session_hmac_key=secrets.token_urlsafe(32),
            csrf_secret=secrets.token_urlsafe(32),
            cf_origin_secret=valid_cf_key,
            resend_api_key=secrets.token_urlsafe(24),
            resend_from_email="VigilSite <noreply@vigilsite.com>",
            founder_admin_emails="founder@vigilsite.com",
            dev_insecure_cookie=False,
        )
        assert prod_settings.cf_origin_secret == valid_cf_key
        assert valid_cf_key not in repr(prod_settings)

        # Short non-empty cf_origin_secret fails closed in prod.
        short_cf_key = secrets.token_urlsafe(8)
        with pytest.raises(ValueError, match="cf_origin_secret"):
            Settings(
                env="prod",
                app_base_url="https://app.vigilsite.com",
                session_hmac_key=secrets.token_urlsafe(32),
                csrf_secret=secrets.token_urlsafe(32),
                cf_origin_secret=short_cf_key,
                resend_api_key=secrets.token_urlsafe(24),
                resend_from_email="VigilSite <noreply@vigilsite.com>",
                founder_admin_emails="founder@vigilsite.com",
                dev_insecure_cookie=False,
            )


class TestEmailSenders:
    """Verify MemoryEmailSender and ResendEmailSender HTTP/escaping/logging contracts."""

    def test_memory_email_sender_records_without_logging_raw_token(
        self,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        sender = MemoryEmailSender()
        assert isinstance(sender, EmailSender)
        raw_tok = generate_opaque_token()
        url = f"https://app.vigilsite.com/auth/verify?t={raw_tok}"

        with caplog.at_level(logging.DEBUG):
            sender.send_magic_link(
                to_email="alice@cabinet-ssp.fr",
                magic_link_url=url,
                expires_minutes=15,
            )

        assert len(sender.messages) == 1
        assert raw_tok not in caplog.text
        assert "alice@cabinet-ssp.fr" not in caplog.text
        assert raw_tok not in repr(sender.messages[0])

    def test_resend_email_sender_sends_escaped_html_and_checks_status(
        self,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        captured_requests: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            captured_requests.append(request)
            return httpx.Response(200, json={"id": "msg_123"})

        transport = httpx.MockTransport(handler)
        raw_tok = generate_opaque_token()
        api_key = secrets.token_urlsafe(24)

        with httpx.Client(transport=transport) as client:
            sender = ResendEmailSender(
                api_key=api_key,
                from_email="VigilSite <noreply@vigilsite.com>",
                client=client,
            )
            with caplog.at_level(logging.DEBUG):
                sender.send_magic_link(
                    to_email="alice@cabinet-ssp.fr",
                    magic_link_url=f"https://app.vigilsite.com/auth/verify?t={raw_tok}",
                    expires_minutes=15,
                )
                sender.send_canary_alert(
                    to_emails=("founder@vigilsite.com",),
                    event_type="SIGNUP_PRO",
                    workspace_name='<script>alert("xss")</script>',
                    summary="New workspace <b>created</b>",
                )

        assert len(captured_requests) == 2
        assert captured_requests[0].headers["authorization"] == f"Bearer {api_key}"
        assert raw_tok not in caplog.text
        assert api_key not in caplog.text

        canary_payload = json.loads(captured_requests[1].content.decode("utf-8"))
        assert "<script>" not in canary_payload["html"]
        assert "<b>" not in canary_payload["html"]
        assert "&lt;script&gt;" in canary_payload["html"]
        assert "&lt;b&gt;created&lt;/b&gt;" in canary_payload["html"]

    def test_email_sender_multiline_jinja_autoescape_and_url_control_char_rejection(self) -> None:
        sender = MemoryEmailSender()
        sender.send_canary_alert(
            to_emails=("founder@vigilsite.com",),
            event_type="UPGRADE_REQUEST",
            workspace_name='Corp "A" & <B>',
            summary="Ligne 1 <img src=x onerror=alert(1)>\nLigne 2 & fin",
        )
        html_body = sender.messages[0].html_body
        assert "<img" not in html_body
        assert "<br>" in html_body
        assert "&lt;img src=x onerror=alert(1)&gt;<br>Ligne 2 &amp; fin" in html_body

        tok = generate_opaque_token()
        for bad_url in (
            f"https://app.vigilsite.com/auth/verify?t={tok}\r\nBcc:evil@x.com",
            f"https://app.vigilsite.com/auth/verify?t={tok}\t",
            f"https://app.vigilsite.com/auth/verify?t={tok} extra",
            f"https://user:pass@app.vigilsite.com/auth/verify?t={tok}",
            "javascript:alert(1)",
        ):
            with pytest.raises(ValueError):
                sender.send_magic_link(
                    to_email="alice@cabinet-ssp.fr",
                    magic_link_url=bad_url,
                    expires_minutes=15,
                )

    def test_resend_email_sender_raises_on_http_error(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(502, text="Upstream failure")

        with httpx.Client(transport=httpx.MockTransport(handler)) as client:
            sender = ResendEmailSender(
                api_key=secrets.token_urlsafe(24),
                from_email="VigilSite <noreply@vigilsite.com>",
                client=client,
            )
            with pytest.raises(EmailDeliveryError):
                sender.send_magic_link(
                    to_email="alice@cabinet-ssp.fr",
                    magic_link_url=f"https://app.vigilsite.com/auth/verify?t={generate_opaque_token()}",
                    expires_minutes=15,
                )

    def test_resend_email_sender_rejects_insecure_config_and_transport_errors(self) -> None:
        with pytest.raises(ValueError):
            ResendEmailSender(
                api_key=secrets.token_urlsafe(24),
                from_email="VigilSite <noreply@vigilsite.com>",
                api_url="http://api.resend.com/emails",
            )
        with pytest.raises(ValueError):
            ResendEmailSender(
                api_key="",
                from_email="VigilSite <noreply@vigilsite.com>",
            )

        def fail_transport(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("network unreachable")

        with httpx.Client(transport=httpx.MockTransport(fail_transport)) as client:
            sender = ResendEmailSender(
                api_key=secrets.token_urlsafe(24),
                from_email="VigilSite <noreply@vigilsite.com>",
                client=client,
            )
            with pytest.raises(EmailDeliveryError):
                sender.send_digest_email(
                    to_email="alice@cabinet-ssp.fr",
                    workspace_name="Cabinet SSP",
                    subject="Veille hebdomadaire",
                    text_body="Aucun nouvel arrêté.",
                    html_body="<p>Aucun nouvel arrêté.</p>",
                )


class TestAuthService:
    """End-to-end security tests for the passwordless Magic Link lifecycle."""

    def test_protocol_conformance_of_local_fake(self) -> None:
        repo = _LocalFakeTenantRepository()
        assert isinstance(repo, TenantRepository)

    def test_magic_link_get_inspect_never_consumes_and_post_is_single_use(
        self,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        repo = _LocalFakeTenantRepository()
        sender = MemoryEmailSender()
        settings = _make_settings()
        limiter = SlidingWindowRateLimiter()
        service = AuthService(repo, sender, settings, limiter)

        with caplog.at_level(logging.DEBUG):
            req_result = service.request_magic_link(
                "  Alice@Cabinet-SSP.FR ",
                client_ip="203.0.113.10",
                now=BASE_TIME,
            )
        assert req_result.email_masked == "a***@cabinet-ssp.fr"
        assert req_result.domain == "cabinet-ssp.fr"
        assert req_result.expires_in_minutes == MAGIC_LINK_TTL_MINUTES
        assert not hasattr(req_result, "raw_token")

        raw_token = _extract_raw_token_from_sender(sender)
        assert raw_token not in caplog.text
        assert "alice@cabinet-ssp.fr" not in caplog.text

        # Token is stored strictly as SHA-256 hash, never raw.
        assert raw_token not in repo.magic_tokens
        assert sha256_hex(raw_token) in repo.magic_tokens

        # Anti-Safe-Links: multiple GET inspections NEVER consume the token.
        inspect_1 = service.inspect_magic_link(raw_token, now=BASE_TIME + timedelta(minutes=1))
        inspect_2 = service.inspect_magic_link(raw_token, now=BASE_TIME + timedelta(minutes=2))
        assert inspect_1.is_valid is True
        assert inspect_1.email_masked == "a***@cabinet-ssp.fr"
        assert inspect_2.is_valid is True

        # POST consumes atomically and creates a new workspace + SIGNUP_PRO Canary signal.
        raw_session, ctx = service.verify_magic_link_post(
            raw_token,
            now=BASE_TIME + timedelta(minutes=3),
        )
        assert is_valid_opaque_token_format(raw_session) is True
        assert raw_session not in repo.sessions
        assert sha256_hex(raw_session) in repo.sessions
        assert ctx.user.email_canonical == "alice@cabinet-ssp.fr"
        assert ctx.workspace.domain == "cabinet-ssp.fr"
        assert ctx.is_founder_admin is False

        signup_signals = repo.list_canary_requests(event_type="SIGNUP_PRO")
        assert len(signup_signals) == 1
        assert signup_signals[0].workspace_id == ctx.workspace.workspace_id
        # P0-3: SIGNUP_PRO persists for daily founder rollup without sending instant email.
        assert all(msg.kind == "magic_link" for msg in sender.messages)

        # Replay on POST fails; subsequent GET inspect reports invalid.
        assert (
            service.inspect_magic_link(raw_token, now=BASE_TIME + timedelta(minutes=4)).is_valid
            is False
        )
        with pytest.raises(InvalidOrExpiredTokenError):
            service.verify_magic_link_post(raw_token, now=BASE_TIME + timedelta(minutes=4))

    def test_magic_link_expires_after_15_minutes(self) -> None:
        repo = _LocalFakeTenantRepository()
        sender = MemoryEmailSender()
        service = AuthService(repo, sender, _make_settings(), SlidingWindowRateLimiter())

        service.request_magic_link("bob@industrie.fr", client_ip="203.0.113.20", now=BASE_TIME)
        raw_token = _extract_raw_token_from_sender(sender)

        expired_time = BASE_TIME + timedelta(minutes=MAGIC_LINK_TTL_MINUTES, seconds=1)
        assert service.inspect_magic_link(raw_token, now=expired_time).is_valid is False
        with pytest.raises(InvalidOrExpiredTokenError):
            service.verify_magic_link_post(raw_token, now=expired_time)

    def test_domain_free_workspace_cap_blocks_third_new_workspace(self) -> None:
        repo = _LocalFakeTenantRepository()
        sender = MemoryEmailSender()
        service = AuthService(repo, sender, _make_settings(), SlidingWindowRateLimiter())

        repo.seed_workspace_with_member(email_canonical="u1@bigcorp.fr", domain="bigcorp.fr")
        repo.seed_workspace_with_member(email_canonical="u2@bigcorp.fr", domain="bigcorp.fr")

        # Third distinct user on same domain is blocked at request time.
        with pytest.raises(DomainWorkspaceCapError) as exc_info:
            service.request_magic_link("u3@bigcorp.fr", client_ip="203.0.113.30", now=BASE_TIME)
        assert exc_info.value.domain == "bigcorp.fr"
        assert len(sender.messages) == 0

        # Existing member u1@bigcorp.fr can still request a magic link!
        res = service.request_magic_link("u1@bigcorp.fr", client_ip="203.0.113.30", now=BASE_TIME)
        assert res.email_masked == "u***@bigcorp.fr"

    def test_suspended_workspace_refused_on_request_verify_and_session(self) -> None:
        repo = _LocalFakeTenantRepository()
        sender = MemoryEmailSender()
        service = AuthService(repo, sender, _make_settings(), SlidingWindowRateLimiter())

        # Create active workspace and sign in.
        service.request_magic_link("claire@audit-ssp.fr", client_ip="203.0.113.40", now=BASE_TIME)
        tok = _extract_raw_token_from_sender(sender)
        raw_session, ctx = service.verify_magic_link_post(tok, now=BASE_TIME + timedelta(seconds=5))
        assert (
            service.authenticate_session(raw_session, now=BASE_TIME + timedelta(minutes=1))
            is not None
        )

        # Suspend workspace -> active session is immediately rejected AND revoked!
        repo.suspend_workspace(ctx.workspace.workspace_id, now=BASE_TIME + timedelta(minutes=2))
        assert (
            service.authenticate_session(raw_session, now=BASE_TIME + timedelta(minutes=3)) is None
        )
        stored_session = repo.get_session(sha256_hex(raw_session))
        assert stored_session is not None and stored_session.revoked_at is not None

        # Suspended user cannot request a new magic link either.
        with pytest.raises(WorkspaceSuspendedError):
            service.request_magic_link(
                "claire@audit-ssp.fr",
                client_ip="203.0.113.41",
                now=BASE_TIME + timedelta(minutes=4),
            )

    def test_removed_member_session_is_rejected_and_revoked(self) -> None:
        repo = _LocalFakeTenantRepository()
        sender = MemoryEmailSender()
        service = AuthService(repo, sender, _make_settings(), SlidingWindowRateLimiter())

        service.request_magic_link("dan@cabinet.fr", client_ip="203.0.113.50", now=BASE_TIME)
        raw_session, ctx = service.verify_magic_link_post(
            _extract_raw_token_from_sender(sender),
            now=BASE_TIME + timedelta(seconds=10),
        )
        repo.remove_member(ctx.user.user_id)

        assert (
            service.authenticate_session(raw_session, now=BASE_TIME + timedelta(minutes=1)) is None
        )
        stored = repo.get_session(sha256_hex(raw_session))
        assert stored is not None and stored.revoked_at is not None

    def test_logout_revokes_session_idempotently_and_founder_flag_computed(self) -> None:
        repo = _LocalFakeTenantRepository()
        sender = MemoryEmailSender()
        settings = _make_settings(founder_admin_emails="founder@vigilsite.com")
        service = AuthService(repo, sender, settings, SlidingWindowRateLimiter())

        service.request_magic_link("founder@vigilsite.com", client_ip="203.0.113.60", now=BASE_TIME)
        raw_session, ctx = service.verify_magic_link_post(
            _extract_raw_token_from_sender(sender),
            now=BASE_TIME + timedelta(seconds=5),
        )
        assert ctx.is_founder_admin is True

        authed = service.authenticate_session(raw_session, now=BASE_TIME + timedelta(hours=1))
        assert authed is not None and authed.is_founder_admin is True

        # Logout is idempotent and invalidates the session.
        service.logout(raw_session, now=BASE_TIME + timedelta(hours=2))
        service.logout(raw_session, now=BASE_TIME + timedelta(hours=2))
        service.logout(None, now=BASE_TIME + timedelta(hours=2))
        assert service.authenticate_session(raw_session, now=BASE_TIME + timedelta(hours=2)) is None

    def test_session_expires_after_ttl_and_max_lifetime(self) -> None:
        repo = _LocalFakeTenantRepository()
        sender = MemoryEmailSender()
        service = AuthService(repo, sender, _make_settings(), SlidingWindowRateLimiter())

        service.request_magic_link("eva@entreprise.fr", client_ip="203.0.113.70", now=BASE_TIME)
        raw_session, _ = service.verify_magic_link_post(
            _extract_raw_token_from_sender(sender),
            now=BASE_TIME,
        )

        # Touching periodically extends sliding TTL, but never past 30-day max lifetime.
        mid = BASE_TIME + timedelta(days=SESSION_TTL_DAYS - 2)
        assert service.authenticate_session(raw_session, now=mid) is not None

        past_max = BASE_TIME + timedelta(days=SESSION_MAX_LIFETIME_DAYS, seconds=1)
        assert service.authenticate_session(raw_session, now=past_max) is None

    def test_request_magic_link_rate_limits_subaddress_variants_and_ip(self) -> None:
        repo = _LocalFakeTenantRepository()
        sender = MemoryEmailSender()
        service = AuthService(repo, sender, _make_settings(), SlidingWindowRateLimiter())

        # Subaddressing (+1, +2, +3, +4) shares the same per-email rate-limit bucket (limit=3).
        for idx in range(3):
            service.request_magic_link(
                f"alice+{idx}@entreprise.fr",
                client_ip=f"203.0.113.{100 + idx}",
                now=BASE_TIME + timedelta(seconds=idx),
            )
        with pytest.raises(RateLimitExceededError):
            service.request_magic_link(
                "alice+99@entreprise.fr",
                client_ip="203.0.113.200",
                now=BASE_TIME + timedelta(seconds=10),
            )

    def test_freemail_and_disposable_blocked_by_auth_service(self) -> None:
        repo = _LocalFakeTenantRepository()
        sender = MemoryEmailSender()
        service = AuthService(repo, sender, _make_settings(), SlidingWindowRateLimiter())

        with pytest.raises(BlockedEmailDomainError) as freemail_exc:
            service.request_magic_link("jean@gmail.com", client_ip="203.0.113.80", now=BASE_TIME)
        assert freemail_exc.value.kind == "freemail"

        with pytest.raises(BlockedEmailDomainError) as disp_exc:
            service.request_magic_link("anon@yopmail.com", client_ip="203.0.113.81", now=BASE_TIME)
        assert disp_exc.value.kind == "disposable"
        assert len(sender.messages) == 0

    def test_ip_rate_limit_exhaustion_across_distinct_emails(self) -> None:
        repo = _LocalFakeTenantRepository()
        sender = MemoryEmailSender()
        service = AuthService(
            repo,
            sender,
            _make_settings(),
            SlidingWindowRateLimiter(),
            ip_rate_limit=3,
            email_rate_limit=5,
        )

        for idx in range(3):
            service.request_magic_link(
                f"user{idx}@corp-{idx}.fr",
                client_ip="198.51.100.77",
                now=BASE_TIME + timedelta(seconds=idx),
            )
        with pytest.raises(RateLimitExceededError) as exc_info:
            service.request_magic_link(
                "user99@corp-99.fr",
                client_ip="198.51.100.77",
                now=BASE_TIME + timedelta(seconds=5),
            )
        assert exc_info.value.retry_after_seconds is not None
        assert exc_info.value.retry_after_seconds >= 1

    def test_preprovisioned_paid_member_bypasses_free_domain_cap(self) -> None:
        repo = _LocalFakeTenantRepository()
        sender = MemoryEmailSender()
        service = AuthService(repo, sender, _make_settings(), SlidingWindowRateLimiter())

        repo.seed_workspace_with_member(email_canonical="f1@group.fr", domain="group.fr")
        repo.seed_workspace_with_member(email_canonical="f2@group.fr", domain="group.fr")
        paid_ws, _ = repo.seed_workspace_with_member(
            email_canonical="invited@group.fr",
            domain="group.fr",
            tier="portfolio",
            create_user=False,
        )

        service.request_magic_link("invited@group.fr", client_ip="203.0.113.90", now=BASE_TIME)
        raw_tok = _extract_raw_token_from_sender(sender)
        _, ctx = service.verify_magic_link_post(raw_tok, now=BASE_TIME + timedelta(seconds=5))
        assert ctx.workspace.workspace_id == paid_ws.workspace_id
        assert ctx.workspace.tier == "portfolio"
        # Existing/pre-provisioned workspace does not emit a duplicate SIGNUP_PRO signal.
        assert repo.list_canary_requests(event_type="SIGNUP_PRO") == []

    def test_workspace_suspended_between_request_and_verify_refuses_session(self) -> None:
        repo = _LocalFakeTenantRepository()
        sender = MemoryEmailSender()
        service = AuthService(repo, sender, _make_settings(), SlidingWindowRateLimiter())

        ws, _ = repo.seed_workspace_with_member(email_canonical="ops@usine.fr", domain="usine.fr")
        service.request_magic_link("ops@usine.fr", client_ip="203.0.113.91", now=BASE_TIME)
        raw_tok = _extract_raw_token_from_sender(sender)

        repo.suspend_workspace(ws.workspace_id, now=BASE_TIME + timedelta(seconds=10))
        with pytest.raises(WorkspaceSuspendedError):
            service.verify_magic_link_post(raw_tok, now=BASE_TIME + timedelta(seconds=20))
        assert len(repo.sessions) == 0

    def test_malformed_token_rejected_on_inspect_and_verify(self) -> None:
        repo = _LocalFakeTenantRepository()
        sender = MemoryEmailSender()
        service = AuthService(repo, sender, _make_settings(), SlidingWindowRateLimiter())

        assert service.inspect_magic_link("not-a-valid-token", now=BASE_TIME).is_valid is False
        with pytest.raises(InvalidOrExpiredTokenError):
            service.verify_magic_link_post("not-a-valid-token", now=BASE_TIME)
        assert service.authenticate_session("not-a-valid-session", now=BASE_TIME) is None
        assert service.authenticate_session(None, now=BASE_TIME) is None

    def test_canary_alert_delivery_failure_does_not_block_user_signup(self) -> None:
        class _FlakyCanarySender(MemoryEmailSender):
            def send_canary_alert(
                self,
                *,
                to_emails: Collection[str],
                event_type: str,
                workspace_name: str,
                summary: str,
            ) -> None:
                raise EmailDeliveryError("Simulated transient Resend outage.")

        repo = _LocalFakeTenantRepository()
        sender = _FlakyCanarySender()
        service = AuthService(repo, sender, _make_settings(), SlidingWindowRateLimiter())

        service.request_magic_link("resilient@corp.fr", client_ip="203.0.113.95", now=BASE_TIME)
        raw_tok = _extract_raw_token_from_sender(sender)
        raw_session, ctx = service.verify_magic_link_post(raw_tok, now=BASE_TIME)
        assert ctx.user.email_canonical == "resilient@corp.fr"
        assert service.authenticate_session(raw_session, now=BASE_TIME) is not None
        assert len(repo.list_canary_requests(event_type="SIGNUP_PRO")) == 1
        # Founder admin signup does not create noisy SIGNUP_PRO records.
        service.request_magic_link("founder@vigilsite.com", client_ip="203.0.113.96", now=BASE_TIME)
        founder_tok = _extract_raw_token_from_sender(sender)
        _, founder_ctx = service.verify_magic_link_post(founder_tok, now=BASE_TIME)
        assert founder_ctx.is_founder_admin is True
        assert all(
            req.user_email != "founder@vigilsite.com"
            for req in repo.list_canary_requests(event_type="SIGNUP_PRO")
        )

    def test_allowed_login_domains_restricts_issuance_verify_and_sessions(self) -> None:
        """When allowed_login_domains is set, only listed exact domains can log in."""
        restricted_settings = Settings(
            env="test",
            app_base_url="https://app.vigilsite.com",
            session_hmac_key=secrets.token_urlsafe(32),
            csrf_secret=secrets.token_urlsafe(32),
            founder_admin_emails="lucien@vigilsite.com",
            allowed_login_domains="vigilsite.com",
            rate_limit_enabled=True,
        )
        assert restricted_settings.allowed_login_domain_set == frozenset({"vigilsite.com"})
        assert restricted_settings.is_login_domain_allowed("VigilSite.COM") is True
        assert restricted_settings.is_login_domain_allowed("evil-vigilsite.com") is False
        assert restricted_settings.is_login_domain_allowed("sub.vigilsite.com") is False

        repo = _LocalFakeTenantRepository()
        sender = MemoryEmailSender()
        service = AuthService(repo, sender, restricted_settings, SlidingWindowRateLimiter())

        # Non-allowlisted corporate domains and lookalikes are rejected before sending mail.
        for rejected in (
            "alice@othercorp.fr",
            "bob@evil-vigilsite.com",
            "carol@sub.vigilsite.com",
        ):
            with pytest.raises(BlockedEmailDomainError) as exc_info:
                service.request_magic_link(rejected, client_ip="203.0.113.50", now=BASE_TIME)
            assert exc_info.value.kind == "restricted"
        assert len(sender.messages) == 0

        # Freemails still produce kind='freemail'.
        with pytest.raises(BlockedEmailDomainError) as freemail_exc:
            service.request_magic_link(
                "lucien.varacca@gmail.com",
                client_ip="203.0.113.51",
                now=BASE_TIME,
            )
        assert freemail_exc.value.kind == "freemail"

        # Allowlisted @vigilsite.com completes the full Magic Link + session flow.
        service.request_magic_link(
            "Lucien@VigilSite.com",
            client_ip="203.0.113.52",
            now=BASE_TIME,
        )
        raw_tok = _extract_raw_token_from_sender(sender)
        assert service.inspect_magic_link(raw_tok, now=BASE_TIME).is_valid is True
        raw_session, ctx = service.verify_magic_link_post(raw_tok, now=BASE_TIME)
        assert ctx.user.email_canonical == "lucien@vigilsite.com"
        assert service.authenticate_session(raw_session, now=BASE_TIME) is not None

        # Pre-existing token/session for another domain fails closed once allowlist is active.
        open_service = AuthService(repo, sender, _make_settings(), SlidingWindowRateLimiter())
        open_service.request_magic_link(
            "external@client.fr",
            client_ip="203.0.113.53",
            now=BASE_TIME,
        )
        ext_token = _extract_raw_token_from_sender(sender)
        assert service.inspect_magic_link(ext_token, now=BASE_TIME).is_valid is False
        with pytest.raises(BlockedEmailDomainError) as verify_exc:
            service.verify_magic_link_post(ext_token, now=BASE_TIME)
        assert verify_exc.value.kind == "restricted"

        open_service.request_magic_link(
            "external2@client.fr",
            client_ip="203.0.113.54",
            now=BASE_TIME,
        )
        ext2_token = _extract_raw_token_from_sender(sender)
        ext_session, _ = open_service.verify_magic_link_post(ext2_token, now=BASE_TIME)
        assert service.authenticate_session(ext_session, now=BASE_TIME) is None

    def test_allowed_login_domains_validation_rejects_malformed_and_locked_out_prod_admin(
        self,
    ) -> None:
        with pytest.raises(ValueError, match="allowed_login_domains"):
            Settings(env="test", allowed_login_domains="not a domain")

        with pytest.raises(ValueError, match="founder_admin_emails"):
            Settings(
                env="prod",
                app_base_url="https://app.vigilsite.com",
                session_hmac_key=secrets.token_urlsafe(32),
                csrf_secret=secrets.token_urlsafe(32),
                resend_api_key=secrets.token_urlsafe(24),
                resend_from_email="VigilSite <noreply@auth.vigilsite.com>",
                founder_admin_emails="founder@othercorp.fr",
                allowed_login_domains="vigilsite.com",
                dev_insecure_cookie=False,
            )
