"""Application settings with fail-closed production validation.

Configuration is loaded from environment variables via ``pydantic-settings``.
No production secrets are ever hardcoded; in ``dev`` and ``test`` environments,
missing cryptographic keys fall back to ephemeral CSPRNG values with a warning.
"""

from __future__ import annotations

import logging
import re
import secrets
import tempfile
from pathlib import Path
from typing import Literal
from urllib.parse import urlparse

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

logger = logging.getLogger(__name__)

MIN_CRYPTO_KEY_LENGTH = 32
_ALLOWED_DOMAIN_RE = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$",
)


def _parse_allowed_domains(raw_csv: str) -> frozenset[str]:
    """Parse a comma-separated login domain allowlist into lowercase hostnames.

    Args:
        raw_csv: Comma-separated domain string (e.g., ``"vigilsite.com"``).

    Returns:
        Immutable set of validated lowercase domain names (empty when unrestricted).

    Raises:
        ValueError: If any non-empty entry is not a valid DNS domain name.
    """
    parsed: set[str] = set()
    for part in raw_csv.split(","):
        cleaned = part.strip().lower()
        if not cleaned:
            continue
        if not _ALLOWED_DOMAIN_RE.fullmatch(cleaned):
            msg = "allowed_login_domains contains a malformed domain name."
            raise ValueError(msg)
        parsed.add(cleaned)
    return frozenset(parsed)


def _default_catalog_sqlite_path() -> str:
    """Return a Bandit-safe temporary path for the read-only SQLite catalog.

    Returns:
        Absolute path inside the OS temporary directory.
    """
    return str(Path(tempfile.gettempdir()) / "vigilsite-catalog.sqlite")


def _parse_admin_emails(raw_csv: str) -> frozenset[str]:
    """Parse a comma-separated admin email allowlist into lowercase emails.

    Args:
        raw_csv: Comma-separated email string from configuration.

    Returns:
        Immutable set of stripped lowercase email addresses.

    Raises:
        ValueError: If any non-empty entry is structurally malformed.
    """
    parsed: set[str] = set()
    for part in raw_csv.split(","):
        cleaned = part.strip().lower()
        if not cleaned:
            continue
        local, sep, domain = cleaned.partition("@")
        if not sep or not local or "." not in domain or any(ch.isspace() for ch in cleaned):
            msg = "founder_admin_emails contains a malformed email address."
            raise ValueError(msg)
        parsed.add(cleaned)
    return frozenset(parsed)


class Settings(BaseSettings):
    """Runtime configuration for the VigilSite portal (``app.vigilsite.com``).

    Production startups fail closed if cryptographic secrets, Resend API
    credentials, founder admin allowlist, HTTPS base URL, or secure cookie
    flags are missing or weakened.
    """

    model_config = SettingsConfigDict(
        extra="ignore",
        frozen=True,
        case_sensitive=False,
    )

    env: Literal["dev", "test", "prod"] = "dev"
    app_base_url: str = "http://127.0.0.1:8000"
    session_hmac_key: str = Field(default="", repr=False)
    csrf_secret: str = Field(default="", repr=False)
    cf_origin_secret: str = Field(default="", repr=False)
    resend_api_key: str = Field(default="", repr=False)
    resend_from_email: str = "VigilSite <noreply@auth.vigilsite.com>"
    founder_admin_emails: str = ""
    allowed_login_domains: str = ""
    gcp_project_id: str = "marble-fund"
    firestore_database: str = "(default)"
    catalog_sqlite_path: str = Field(default_factory=_default_catalog_sqlite_path)
    catalog_gcs_bucket: str = "vigilsite-lakehouse"
    catalog_gcs_object: str = "catalog/catalog.sqlite.gz"
    catalog_refresh_interval_seconds: int = Field(default=900, ge=0)
    max_daily_digest_emails: int = Field(default=60, ge=1, le=500)
    pdf_mirror_enabled: bool = True
    tenant_backend: Literal["memory", "firestore"] = "memory"
    email_backend: Literal["memory", "resend"] = "memory"
    dev_insecure_cookie: bool = False
    rate_limit_enabled: bool = True

    @model_validator(mode="after")
    def _validate_security_posture(self) -> Settings:
        """Enforce fail-closed production invariants and ephemeral dev keys.

        Returns:
            Validated Settings instance.

        Raises:
            ValueError: When production security requirements are not satisfied
                or when configured allowlist emails are malformed.
        """
        admin_emails = _parse_admin_emails(self.founder_admin_emails)
        allowed_domains = _parse_allowed_domains(self.allowed_login_domains)

        if self.env == "prod":
            self._validate_prod_requirements(admin_emails, allowed_domains)
            return self

        # Generate instance-isolated ephemeral secrets in dev/test when unset
        # so source code never embeds hardcoded fallback secret literals.
        if not self.session_hmac_key.strip():
            logger.warning(
                "Generating ephemeral session_hmac_key for %s environment; "
                "instance-isolated and unsuitable for production.",
                self.env,
            )
            object.__setattr__(self, "session_hmac_key", secrets.token_urlsafe(32))

        if not self.csrf_secret.strip():
            logger.warning(
                "Generating ephemeral csrf_secret for %s environment; "
                "instance-isolated and unsuitable for production.",
                self.env,
            )
            object.__setattr__(self, "csrf_secret", secrets.token_urlsafe(32))

        return self

    def _validate_prod_requirements(
        self,
        admin_emails: frozenset[str],
        allowed_domains: frozenset[str],
    ) -> None:
        """Validate strict fail-closed security settings required in production.

        Args:
            admin_emails: Parsed lowercase founder admin email allowlist.
            allowed_domains: Optional pre-launch login domain allowlist.

        Raises:
            ValueError: If any production security requirement fails.
        """
        if len(self.session_hmac_key.strip()) < MIN_CRYPTO_KEY_LENGTH:
            msg = f"session_hmac_key must be at least {MIN_CRYPTO_KEY_LENGTH} characters in prod."
            raise ValueError(msg)
        if len(self.csrf_secret.strip()) < MIN_CRYPTO_KEY_LENGTH:
            msg = f"csrf_secret must be at least {MIN_CRYPTO_KEY_LENGTH} characters in prod."
            raise ValueError(msg)
        if (
            self.cf_origin_secret.strip()
            and len(self.cf_origin_secret.strip()) < MIN_CRYPTO_KEY_LENGTH
        ):
            msg = f"cf_origin_secret must be at least {MIN_CRYPTO_KEY_LENGTH} characters in prod."
            raise ValueError(msg)
        if not self.resend_api_key.strip():
            msg = "resend_api_key must be non-empty in prod."
            raise ValueError(msg)
        if not self.resend_from_email.strip():
            msg = "resend_from_email must be non-empty in prod."
            raise ValueError(msg)
        if not admin_emails:
            msg = "founder_admin_emails must contain at least one admin email in prod."
            raise ValueError(msg)
        if allowed_domains and not any(
            email.partition("@")[2] in allowed_domains for email in admin_emails
        ):
            msg = (
                "founder_admin_emails must include at least one address matching "
                "allowed_login_domains in prod."
            )
            raise ValueError(msg)
        if self.dev_insecure_cookie:
            msg = "dev_insecure_cookie must be False in prod."
            raise ValueError(msg)

        parsed_url = urlparse(self.app_base_url.strip())
        if parsed_url.scheme != "https" or not parsed_url.netloc:
            msg = "app_base_url must start with https:// and include a valid host in prod."
            raise ValueError(msg)

    @property
    def is_prod(self) -> bool:
        """Return True when running in the production environment."""
        return self.env == "prod"

    @property
    def cookie_secure(self) -> bool:
        """Return whether cookies must set the Secure flag (always True in prod)."""
        return self.env == "prod" or not self.dev_insecure_cookie

    @property
    def normalized_app_base_url(self) -> str:
        """Return ``app_base_url`` stripped of surrounding whitespace and trailing slash."""
        return self.app_base_url.strip().rstrip("/")

    @property
    def founder_admin_email_set(self) -> frozenset[str]:
        """Return the normalized lowercase set of authorized founder admin emails."""
        return _parse_admin_emails(self.founder_admin_emails)

    @property
    def allowed_login_domain_set(self) -> frozenset[str]:
        """Return the optional pre-launch login domain allowlist (empty = open B2B)."""
        return _parse_allowed_domains(self.allowed_login_domains)

    def is_login_domain_allowed(self, domain: str) -> bool:
        """Check whether a normalized corporate email domain may authenticate.

        When ``allowed_login_domains`` is empty, all corporate domains passing
        ``email_policy`` are allowed. When populated, only exact matches in the
        allowlist are permitted.

        Args:
            domain: Normalized email domain to check.

        Returns:
            True if the domain is allowed to authenticate.
        """
        allowed = self.allowed_login_domain_set
        if not allowed:
            return True
        return domain.strip().lower() in allowed

    def is_founder_admin(self, email: str) -> bool:
        """Check whether an email is allowlisted for the ``/admin`` console.

        Fails closed (returns ``False``) whenever ``founder_admin_emails`` is empty.

        Args:
            email: Email address to check.

        Returns:
            True if the normalized email is present in the admin allowlist.
        """
        allowed = self.founder_admin_email_set
        if not allowed:
            return False
        return email.strip().lower() in allowed
