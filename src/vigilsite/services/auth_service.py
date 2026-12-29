"""Passwordless Magic Link authentication and server-side session service.

Security design:
- Issues 256-bit CSPRNG Magic Link tokens stored strictly as SHA-256 hashes
  with a 15-minute TTL and atomic single-use consumption on ``POST`` only.
- ``inspect_magic_link`` is strictly read-only so corporate email security
  scanners (Microsoft Safe Links, Mimecast, Proofpoint) issuing ``GET``
  prefetches never consume user links.
- Enforces corporate-only domains (blocking disposable and consumer freemail
  providers), the 2-free-workspaces-per-domain cap, suspended-workspace refusal,
  and immediate session revocation when a workspace is suspended or a member is
  removed.

TODO(security): OAuth 2.0 / OIDC SSO (Microsoft Entra ID / Google Workspace)
and second-factor MFA are intentionally deferred post-GO_GRADUATE per the
Canary v1 scope (< 10 EUR/mo lightweight portal). Canary v1 relies on
single-use 15-minute Magic Links delivered to verified corporate mailboxes.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta
from typing import Final

from pydantic import BaseModel, ConfigDict

from vigilsite.config import Settings
from vigilsite.domain.models import (
    AuthenticatedContext,
    CanaryRequest,
    MagicTokenRecord,
    SessionRecord,
    normalize_auth_source,
)
from vigilsite.domain.tiers import FREE_WORKSPACES_PER_DOMAIN_CAP
from vigilsite.exceptions import (
    BlockedEmailDomainError,
    DomainWorkspaceCapError,
    InvalidOrExpiredTokenError,
    WorkspaceSuspendedError,
)
from vigilsite.repositories.interfaces import TenantRepository
from vigilsite.security.email_policy import (
    normalize_and_validate_corporate_email,
    strip_subaddress,
)
from vigilsite.security.rate_limit import SlidingWindowRateLimiter
from vigilsite.security.tokens import (
    generate_opaque_token,
    hash_ip,
    is_valid_opaque_token_format,
    mask_email,
    sha256_hex,
)
from vigilsite.services.email_sender import EmailSender

logger = logging.getLogger(__name__)

MAGIC_LINK_TTL_MINUTES: Final[int] = 15
SESSION_TTL_DAYS: Final[int] = 14
SESSION_MAX_LIFETIME_DAYS: Final[int] = 30
SESSION_TOUCH_THRESHOLD_HOURS: Final[int] = 24

MAGIC_LINK_IP_LIMIT: Final[int] = 10
MAGIC_LINK_EMAIL_LIMIT: Final[int] = 3
MAGIC_LINK_RATE_WINDOW_SECONDS: Final[int] = 900


def _normalize_now(now: datetime | None) -> datetime:
    """Return a timezone-aware UTC timestamp."""
    if now is None:
        return datetime.now(UTC)
    if now.tzinfo is None:
        return now.replace(tzinfo=UTC)
    return now.astimezone(UTC)


class MagicLinkRequestResult(BaseModel):
    """Safe public result of requesting a Magic Link (never exposes raw token)."""

    model_config = ConfigDict(frozen=True)

    email_masked: str
    domain: str
    expires_in_minutes: int = MAGIC_LINK_TTL_MINUTES


class MagicLinkInspection(BaseModel):
    """Read-only inspection outcome for ``GET /auth/verify?t=...``."""

    model_config = ConfigDict(frozen=True)

    is_valid: bool
    email_masked: str | None = None
    expires_at: datetime | None = None


class AuthService:
    """Orchestrates corporate Magic Link issuance, verification, and sessions."""

    def __init__(
        self,
        tenant_repo: TenantRepository,
        email_sender: EmailSender,
        settings: Settings,
        rate_limiter: SlidingWindowRateLimiter,
        *,
        ip_rate_limit: int = MAGIC_LINK_IP_LIMIT,
        email_rate_limit: int = MAGIC_LINK_EMAIL_LIMIT,
        rate_window_seconds: int = MAGIC_LINK_RATE_WINDOW_SECONDS,
    ) -> None:
        """Initialize the authentication service with its collaborators.

        Args:
            tenant_repo: Transactional multi-tenant persistence repository.
            email_sender: Transactional email delivery adapter.
            settings: Validated runtime application settings.
            rate_limiter: Sliding-window rate limiter instance.
            ip_rate_limit: Max magic-link requests per IP hash per window.
            email_rate_limit: Max magic-link requests per base email hash per window.
            rate_window_seconds: Sliding window duration in seconds.
        """
        self._tenant_repo = tenant_repo
        self._email_sender = email_sender
        self._settings = settings
        self._rate_limiter = rate_limiter
        self._ip_rate_limit = ip_rate_limit
        self._email_rate_limit = email_rate_limit
        self._rate_window_seconds = rate_window_seconds

    def request_magic_link(
        self,
        raw_email: str,
        *,
        client_ip: str,
        source: str | None = None,
        now: datetime | None = None,
    ) -> MagicLinkRequestResult:
        """Validate a corporate email, enforce guardrails, and send a Magic Link.

        Args:
            raw_email: Untrusted email string submitted on ``POST /connexion``.
            client_ip: Extracted client IP address for privacy-safe rate limiting.
            source: Optional allow-listed attribution slug (e.g. ``home_hero``).
            now: Optional UTC timestamp override for deterministic tests.

        Returns:
            :class:`MagicLinkRequestResult` containing only masked display data
            (never the raw token).

        Raises:
            RateLimitExceededError: If IP or base-email rate limits are exceeded.
            ValidationError: If ``raw_email`` fails structural syntax validation.
            BlockedEmailDomainError: If the domain is disposable or freemail.
            WorkspaceSuspendedError: If the user's workspace is suspended.
            DomainWorkspaceCapError: If creating a new free workspace would
                exceed the 2-workspace-per-domain cap.
        """
        current_now = _normalize_now(now)
        ip_hash = hash_ip(client_ip, self._settings.session_hmac_key)
        clean_source = normalize_auth_source(source)

        if self._settings.rate_limit_enabled:
            self._rate_limiter.check_and_record(
                f"magic_link:ip:{ip_hash}",
                limit=self._ip_rate_limit,
                window_seconds=self._rate_window_seconds,
                now=current_now,
            )

        email_canonical, email_masked, domain = normalize_and_validate_corporate_email(raw_email)

        if not self._settings.is_login_domain_allowed(domain):
            raise BlockedEmailDomainError(domain=domain, kind="restricted")

        if self._settings.rate_limit_enabled:
            # Bucket on the subaddress-stripped base address so +alias variants
            # cannot circumvent per-email throttling.
            base_email_hash = hash_ip(
                strip_subaddress(email_canonical),
                self._settings.session_hmac_key,
            )
            self._rate_limiter.check_and_record(
                f"magic_link:email:{base_email_hash}",
                limit=self._email_rate_limit,
                window_seconds=self._rate_window_seconds,
                now=current_now,
            )

        self._enforce_account_eligibility(email_canonical=email_canonical, domain=domain)

        raw_token = generate_opaque_token(32)
        token_record = MagicTokenRecord(
            token_sha256=sha256_hex(raw_token),
            email_canonical=email_canonical,
            created_at=current_now,
            expires_at=current_now + timedelta(minutes=MAGIC_LINK_TTL_MINUTES),
            consumed_at=None,
            request_ip_hash=ip_hash,
            source=clean_source,
        )
        self._tenant_repo.create_magic_token(token_record)

        magic_link_url = f"{self._settings.normalized_app_base_url}/auth/verify?t={raw_token}"
        self._email_sender.send_magic_link(
            to_email=email_canonical,
            magic_link_url=magic_link_url,
            expires_minutes=MAGIC_LINK_TTL_MINUTES,
        )
        logger.info("Issued magic link for %s (domain=%s).", email_masked, domain)

        return MagicLinkRequestResult(
            email_masked=email_masked,
            domain=domain,
            expires_in_minutes=MAGIC_LINK_TTL_MINUTES,
        )

    def inspect_magic_link(
        self,
        raw_token: str,
        *,
        now: datetime | None = None,
    ) -> MagicLinkInspection:
        """Perform a strictly read-only validity check for ``GET /auth/verify``.

        Never consumes or mutates the token so security link-scanners cannot
        invalidate a user's Magic Link on prefetch.

        Args:
            raw_token: Untrusted token value from query parameter ``t``.
            now: Optional UTC timestamp override.

        Returns:
            :class:`MagicLinkInspection` indicating validity and masked email.
        """
        if not is_valid_opaque_token_format(raw_token):
            return MagicLinkInspection(is_valid=False)

        current_now = _normalize_now(now)
        record = self._tenant_repo.get_magic_token(sha256_hex(raw_token))
        if record is None or record.consumed_at is not None or record.expires_at <= current_now:
            return MagicLinkInspection(is_valid=False)

        record_domain = record.email_canonical.partition("@")[2]
        if not self._settings.is_login_domain_allowed(record_domain):
            return MagicLinkInspection(is_valid=False)

        return MagicLinkInspection(
            is_valid=True,
            email_masked=mask_email(record.email_canonical),
            expires_at=record.expires_at,
        )

    def verify_magic_link_post(
        self,
        raw_token: str,
        *,
        now: datetime | None = None,
    ) -> tuple[str, AuthenticatedContext]:
        """Atomically consume a Magic Link on ``POST`` and establish a session.

        Args:
            raw_token: Untrusted token submitted by the confirmation form.
            now: Optional UTC timestamp override.

        Returns:
            Tuple of ``(raw_session_id, AuthenticatedContext)``. The caller
            must place ``raw_session_id`` exclusively in a hardened
            ``__Host-session`` HttpOnly cookie and never log it.

        Raises:
            InvalidOrExpiredTokenError: If the token is malformed, missing,
                expired, or already consumed.
            BlockedEmailDomainError: If the token's email fails domain policy.
            DomainWorkspaceCapError: If atomic workspace creation hits the
                2-free-workspaces-per-domain cap.
            WorkspaceSuspendedError: If the resolved workspace is suspended.
        """
        if not is_valid_opaque_token_format(raw_token):
            raise InvalidOrExpiredTokenError("Invalid or expired magic link token.")

        current_now = _normalize_now(now)
        token_record = self._tenant_repo.consume_magic_token(
            sha256_hex(raw_token),
            now=current_now,
        )

        # Defense-in-depth re-check of corporate domain policy and pre-launch allowlist.
        email_canonical, email_masked, domain = normalize_and_validate_corporate_email(
            token_record.email_canonical
        )
        if not self._settings.is_login_domain_allowed(domain):
            raise BlockedEmailDomainError(domain=domain, kind="restricted")

        user, workspace, is_new_workspace = self._tenant_repo.get_or_create_user_and_workspace(
            email_canonical=email_canonical,
            email_masked=email_masked,
            domain=domain,
            free_domain_cap=FREE_WORKSPACES_PER_DOMAIN_CAP,
            now=current_now,
        )

        if not workspace.is_active:
            raise WorkspaceSuspendedError(workspace_id=workspace.workspace_id)

        raw_session_id = generate_opaque_token(32)
        session = SessionRecord(
            session_id_hash=sha256_hex(raw_session_id),
            user_id=user.user_id,
            workspace_id=workspace.workspace_id,
            csrf_secret=generate_opaque_token(32),
            created_at=current_now,
            expires_at=current_now + timedelta(days=SESSION_TTL_DAYS),
            revoked_at=None,
        )
        self._tenant_repo.create_session(session)

        if is_new_workspace:
            self._emit_signup_canary_signal(
                workspace_id=workspace.workspace_id,
                domain=domain,
                user_email=user.email_canonical,
                user_masked_email=user.email_masked,
                source=token_record.source,
                now=current_now,
            )

        context = AuthenticatedContext(
            user=user,
            workspace=workspace,
            session=session,
            is_founder_admin=self._settings.is_founder_admin(user.email_canonical),
        )
        logger.info(
            "Authenticated session established for %s (workspace_id=%s, new_workspace=%s).",
            user.email_masked,
            workspace.workspace_id,
            is_new_workspace,
        )
        return raw_session_id, context

    def authenticate_session(
        self,
        raw_session_id: str | None,
        *,
        now: datetime | None = None,
    ) -> AuthenticatedContext | None:
        """Resolve and validate a server-side session from the session cookie.

        Immediately revokes the session if its absolute lifetime has elapsed,
        if the workspace has been suspended or deleted, or if the user's
        membership has been removed.

        Args:
            raw_session_id: Raw cookie token from ``__Host-session``.
            now: Optional UTC timestamp override.

        Returns:
            :class:`AuthenticatedContext` if valid and active, else ``None``.
        """
        if raw_session_id is None or not is_valid_opaque_token_format(raw_session_id):
            return None

        current_now = _normalize_now(now)
        session_hash = sha256_hex(raw_session_id)
        session = self._tenant_repo.get_session(session_hash)
        if session is None or not session.is_valid_at(current_now):
            return None

        max_expires_at = session.created_at + timedelta(days=SESSION_MAX_LIFETIME_DAYS)
        if current_now >= max_expires_at:
            self._tenant_repo.revoke_session(session_hash, now=current_now)
            return None

        user = self._tenant_repo.get_user(session.user_id)
        workspace = self._tenant_repo.get_workspace(session.workspace_id)
        membership = self._tenant_repo.get_membership_for_user(session.user_id)

        if (
            user is None
            or workspace is None
            or not workspace.is_active
            or membership is None
            or membership.workspace_id != session.workspace_id
            or not self._settings.is_login_domain_allowed(user.domain)
        ):
            self._tenant_repo.revoke_session(session_hash, now=current_now)
            return None

        session = self._maybe_extend_session(
            session=session,
            max_expires_at=max_expires_at,
            now=current_now,
        )

        return AuthenticatedContext(
            user=user,
            workspace=workspace,
            session=session,
            is_founder_admin=self._settings.is_founder_admin(user.email_canonical),
        )

    def logout(
        self,
        raw_session_id: str | None,
        *,
        now: datetime | None = None,
    ) -> None:
        """Revoke the provided session hash idempotently.

        Args:
            raw_session_id: Raw cookie token from ``__Host-session``, if any.
            now: Optional UTC timestamp override.
        """
        if raw_session_id is None or not is_valid_opaque_token_format(raw_session_id):
            return
        current_now = _normalize_now(now)
        self._tenant_repo.revoke_session(sha256_hex(raw_session_id), now=current_now)

    def logout_all_sessions(
        self,
        user_id: str,
        *,
        workspace_id: str | None = None,
        now: datetime | None = None,
    ) -> int:
        """Revoke all active sessions for a user (optionally scoped to a workspace).

        Args:
            user_id: Canonical user identifier.
            workspace_id: Optional workspace scope.
            now: Optional UTC timestamp override.

        Returns:
            Number of sessions revoked.
        """
        current_now = _normalize_now(now)
        return self._tenant_repo.revoke_user_sessions(
            user_id,
            workspace_id=workspace_id,
            now=current_now,
        )

    def _enforce_account_eligibility(self, *, email_canonical: str, domain: str) -> None:
        """Verify workspace suspension status and per-domain free-workspace cap."""
        existing_user = self._tenant_repo.get_user_by_email(email_canonical)
        membership = (
            self._tenant_repo.get_membership_for_user(existing_user.user_id)
            if existing_user is not None
            else None
        )
        if membership is None:
            membership = self._tenant_repo.get_membership_by_email(email_canonical)

        if membership is not None:
            workspace = self._tenant_repo.get_workspace(membership.workspace_id)
            if workspace is None or not workspace.is_active:
                raise WorkspaceSuspendedError(workspace_id=membership.workspace_id)
            return

        free_count = self._tenant_repo.count_free_workspaces_for_domain(domain)
        if free_count >= FREE_WORKSPACES_PER_DOMAIN_CAP:
            raise DomainWorkspaceCapError(
                domain=domain,
                limit=FREE_WORKSPACES_PER_DOMAIN_CAP,
            )

    def _maybe_extend_session(
        self,
        *,
        session: SessionRecord,
        max_expires_at: datetime,
        now: datetime,
    ) -> SessionRecord:
        """Slide session expiration forward when more than 24h has elapsed."""
        desired_expires_at = min(now + timedelta(days=SESSION_TTL_DAYS), max_expires_at)
        refresh_threshold = timedelta(hours=SESSION_TOUCH_THRESHOLD_HOURS)
        if desired_expires_at - session.expires_at >= refresh_threshold:
            self._tenant_repo.touch_session(
                session.session_id_hash,
                new_expires_at=desired_expires_at,
            )
            return session.model_copy(update={"expires_at": desired_expires_at})
        return session

    def _emit_signup_canary_signal(
        self,
        *,
        workspace_id: str,
        domain: str,
        user_email: str,
        user_masked_email: str,
        source: str | None = None,
        now: datetime,
    ) -> None:
        """Persist a ``SIGNUP_PRO`` Canary request for the daily founder rollup.

        Skips founder admin accounts and intentionally avoids sending an instant
        Resend alert per signup so the Resend Free 100/day quota is reserved for
        interactive Magic Links and batched digests (P0-3 / P1-11).
        """
        if self._settings.is_founder_admin(user_email):
            return

        summary = f"Nouvel espace gratuit créé pour le domaine {domain}."
        clean_source = normalize_auth_source(source)
        if clean_source:
            summary = f"{summary} Source : {clean_source}."

        canary_request = CanaryRequest(
            request_id=f"req_{generate_opaque_token(16)}",
            workspace_id=workspace_id,
            user_email=user_email,
            user_masked_email=user_masked_email,
            event_type="SIGNUP_PRO",
            status="new",
            payload_summary=summary,
            suggested_tier=None,
            created_at=now,
        )
        self._tenant_repo.create_canary_request(canary_request)
