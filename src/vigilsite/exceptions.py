"""Typed domain and application exception hierarchy for VigilSite.

Every service, repository, and web dependency raises explicit subclasses of
``VigilSiteError`` so HTTP error handlers can return generic, safe user
responses without leaking internal stack traces or backend details.
"""

from __future__ import annotations

from typing import Literal

EmailDomainBlockKind = Literal["freemail", "disposable", "restricted"]


class VigilSiteError(Exception):
    """Base exception for all VigilSite domain and infrastructure errors."""

    error_code: str = "VIGILSITE_ERROR"
    http_status: int = 500

    def __init__(self, message: str = "") -> None:
        """Initialize the base error with an optional diagnostic message.

        Args:
            message: Human-readable diagnostic description.
        """
        super().__init__(message or self.error_code)


class AuthError(VigilSiteError):
    """Base exception for authentication and session lifecycle failures."""

    error_code: str = "AUTH_ERROR"
    http_status: int = 401


class BlockedEmailDomainError(AuthError):
    """Raised when a login or signup email uses a freemail or disposable domain."""

    error_code: str = "BLOCKED_EMAIL_DOMAIN"
    http_status: int = 400

    def __init__(
        self,
        domain: str,
        kind: EmailDomainBlockKind,
        message: str | None = None,
    ) -> None:
        """Initialize a blocked email domain error.

        Args:
            domain: Normalized domain name that was rejected.
            kind: Classification of the rejected domain (``freemail`` or ``disposable``).
            message: Optional custom diagnostic message.
        """
        self.domain = domain
        self.kind: EmailDomainBlockKind = kind
        super().__init__(message or f"Email domain '{domain}' is blocked ({kind}).")


class DomainWorkspaceCapError(AuthError):
    """Raised when a corporate domain already owns the maximum free workspaces."""

    error_code: str = "DOMAIN_WORKSPACE_CAP"
    http_status: int = 403

    def __init__(
        self,
        domain: str,
        limit: int = 2,
        message: str | None = None,
    ) -> None:
        """Initialize a corporate domain free-workspace cap error.

        Args:
            domain: Normalized corporate domain that reached the free cap.
            limit: Maximum number of free workspaces permitted per domain.
            message: Optional custom diagnostic message.
        """
        self.domain = domain
        self.limit = limit
        super().__init__(
            message or f"Domain '{domain}' has reached the limit of {limit} free workspaces."
        )


class WorkspaceSuspendedError(AuthError):
    """Raised when a user accesses or authenticates against a suspended workspace."""

    error_code: str = "WORKSPACE_SUSPENDED"
    http_status: int = 403

    def __init__(
        self,
        workspace_id: str | None = None,
        message: str | None = None,
    ) -> None:
        """Initialize a suspended workspace error.

        Args:
            workspace_id: Optional identifier of the suspended workspace.
            message: Optional custom diagnostic message.
        """
        self.workspace_id = workspace_id
        super().__init__(message or "Workspace access is currently suspended.")


class InvalidOrExpiredTokenError(AuthError):
    """Raised when a magic link token is missing, malformed, expired, or consumed."""

    error_code: str = "INVALID_OR_EXPIRED_TOKEN"
    http_status: int = 400


class CsrfError(VigilSiteError):
    """Raised when a state-changing request lacks a valid CSRF token."""

    error_code: str = "CSRF_ERROR"
    http_status: int = 403


class ForbiddenError(VigilSiteError):
    """Raised when an authenticated actor lacks permission for an action or resource."""

    error_code: str = "FORBIDDEN"
    http_status: int = 403


class NotFoundError(VigilSiteError):
    """Raised when a requested resource does not exist in the caller's scope."""

    error_code: str = "NOT_FOUND"
    http_status: int = 404


class QuotaExceededError(VigilSiteError):
    """Raised when adding SIRET entries would exceed the workspace SIRET cap."""

    error_code: str = "QUOTA_EXCEEDED"
    http_status: int = 409

    def __init__(
        self,
        limit: int,
        current: int | None = None,
        message: str | None = None,
    ) -> None:
        """Initialize a SIRET quota exceeded error.

        Args:
            limit: Maximum active SIRET count allowed for the workspace.
            current: Optional current count of watched SIRET entries.
            message: Optional custom diagnostic message.
        """
        self.limit = limit
        self.current = current
        super().__init__(message or f"Workspace SIRET quota exceeded (limit: {limit}).")


class SwapCapExceededError(VigilSiteError):
    """Raised when a workspace exhausts its rolling 30-day SIRET swap cap."""

    error_code: str = "SWAP_CAP_EXCEEDED"
    http_status: int = 409

    def __init__(
        self,
        limit: int,
        window_days: int = 30,
        message: str | None = None,
    ) -> None:
        """Initialize a SIRET swap cap exceeded error.

        Args:
            limit: Maximum swaps permitted in the rolling window.
            window_days: Rolling window length in days.
            message: Optional custom diagnostic message.
        """
        self.limit = limit
        self.window_days = window_days
        super().__init__(
            message or f"SIRET swap limit exceeded ({limit} swaps per {window_days} days)."
        )


class ValidationError(VigilSiteError):
    """Raised when untrusted input fails domain validation rules."""

    error_code: str = "VALIDATION_ERROR"
    http_status: int = 400


class RateLimitExceededError(VigilSiteError):
    """Raised when an IP address or principal exceeds a rate-limit window."""

    error_code: str = "RATE_LIMIT_EXCEEDED"
    http_status: int = 429

    def __init__(
        self,
        message: str = "Too many requests. Please retry later.",
        retry_after_seconds: int | None = None,
    ) -> None:
        """Initialize a rate-limit exceeded error.

        Args:
            message: Generic safe message returned to the client.
            retry_after_seconds: Optional hint for the ``Retry-After`` HTTP header.
        """
        self.retry_after_seconds = retry_after_seconds
        super().__init__(message)


class CatalogUnavailableError(VigilSiteError):
    """Raised when the read-only pre-indexed ICPE SQLite catalog is unavailable."""

    error_code: str = "CATALOG_UNAVAILABLE"
    http_status: int = 503
