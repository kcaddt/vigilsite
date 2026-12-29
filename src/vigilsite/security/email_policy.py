"""Corporate email validation, normalization, and freemail/disposable policy.

VigilSite restricts self-serve accounts to verified corporate domains in order
to enforce the 2-free-workspaces-per-domain Canary guardrail and keep B2B
demand signals clean.
"""

from __future__ import annotations

import re
from typing import Final

from vigilsite.exceptions import BlockedEmailDomainError, ValidationError
from vigilsite.security.tokens import mask_email

MAX_EMAIL_LENGTH: Final[int] = 254
MAX_LOCAL_PART_LENGTH: Final[int] = 64
MAX_DOMAIN_LENGTH: Final[int] = 253

_LOCAL_PART_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"^[a-z0-9](?:[a-z0-9._%+-]{0,62}[a-z0-9])?$"
)
_DOMAIN_LABEL_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)
_TLD_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[a-z]{2,63}$")

DISPOSABLE_DOMAINS: Final[frozenset[str]] = frozenset(
    {
        "10minutemail.com",
        "10minutemail.net",
        "burnermail.io",
        "crazymailing.com",
        "discard.email",
        "discardmail.com",
        "dispostable.com",
        "emailondeck.com",
        "fakeinbox.com",
        "getnada.com",
        "grr.la",
        "guerrillamail.com",
        "guerrillamail.info",
        "guerrillamail.net",
        "guerrillamail.org",
        "guerrillamailblock.com",
        "jetable.org",
        "mailcatch.com",
        "maildrop.cc",
        "mailinator.com",
        "mailnesia.com",
        "mintemail.com",
        "mohmal.com",
        "mytemp.email",
        "nada.email",
        "pokemail.net",
        "sharklasers.com",
        "spam4.me",
        "temp-mail.io",
        "temp-mail.org",
        "tempail.com",
        "tempmail.com",
        "throwawaymail.com",
        "tmpmail.net",
        "tmpmail.org",
        "trashmail.com",
        "trashmail.fr",
        "trashmail.me",
        "yopmail.com",
        "yopmail.fr",
        "yopmail.net",
    }
)

FREEMAIL_DOMAINS: Final[frozenset[str]] = frozenset(
    {
        "aliceadsl.fr",
        "aol.com",
        "aol.fr",
        "bbox.fr",
        "club-internet.fr",
        "fastmail.com",
        "free.fr",
        "gmail.com",
        "gmx.com",
        "gmx.fr",
        "gmx.net",
        "googlemail.com",
        "hey.com",
        "hotmail.com",
        "hotmail.fr",
        "icloud.com",
        "laposte.net",
        "live.com",
        "live.fr",
        "mac.com",
        "mail.com",
        "mail.ru",
        "me.com",
        "msn.com",
        "neuf.fr",
        "numericable.fr",
        "orange.fr",
        "outlook.com",
        "outlook.fr",
        "pm.me",
        "proton.me",
        "protonmail.ch",
        "protonmail.com",
        "sfr.fr",
        "tuta.com",
        "tuta.io",
        "tutanota.com",
        "voila.fr",
        "wanadoo.fr",
        "yahoo.com",
        "yahoo.fr",
        "yandex.com",
        "yandex.ru",
        "zoho.com",
    }
)


def _domain_matches_blocklist(domain: str, blocklist: frozenset[str]) -> bool:
    """Return True if ``domain`` equals or is a subdomain of any blocked host."""
    if domain in blocklist:
        return True
    return any(domain.endswith(f".{blocked}") for blocked in blocklist)


def _parse_and_validate_syntax(raw_email: str) -> tuple[str, str, str]:
    """Validate and normalize email syntax without applying corporate domain rules.

    Args:
        raw_email: Untrusted email string from form or request payload.

    Returns:
        Tuple of ``(email_canonical, email_masked, domain)``.

    Raises:
        ValidationError: If the email contains control characters, invalid
            whitespace, exceeds length limits, or fails structural validation.
    """
    if not isinstance(raw_email, str):
        msg = "Email address must be a string."
        raise ValidationError(msg)

    # Reject ASCII control characters (including CR/LF/NUL/TAB) before trimming
    # spaces so header-injection or null-byte payloads are always refused.
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_email):
        msg = "Email address contains forbidden control characters."
        raise ValidationError(msg)

    cleaned = raw_email.strip(" ").lower()
    if not cleaned or len(cleaned) > MAX_EMAIL_LENGTH:
        msg = "Email address is empty or exceeds maximum length."
        raise ValidationError(msg)

    if any(ch.isspace() for ch in cleaned):
        msg = "Email address must not contain whitespace."
        raise ValidationError(msg)

    if cleaned.count("@") != 1:
        msg = "Email address must contain exactly one '@' separator."
        raise ValidationError(msg)

    local, _, domain = cleaned.partition("@")
    if (
        not local
        or len(local) > MAX_LOCAL_PART_LENGTH
        or ".." in local
        or _LOCAL_PART_PATTERN.fullmatch(local) is None
    ):
        msg = "Email local part is invalid."
        raise ValidationError(msg)

    if (
        not domain
        or len(domain) > MAX_DOMAIN_LENGTH
        or ".." in domain
        or domain.startswith(".")
        or domain.endswith(".")
    ):
        msg = "Email domain is invalid."
        raise ValidationError(msg)

    labels = domain.split(".")
    if len(labels) < 2:
        msg = "Email domain must contain at least one dot."
        raise ValidationError(msg)

    if any(_DOMAIN_LABEL_PATTERN.fullmatch(label) is None for label in labels):
        msg = "Email domain contains an invalid DNS label."
        raise ValidationError(msg)

    if _TLD_PATTERN.fullmatch(labels[-1]) is None:
        msg = "Email top-level domain is invalid."
        raise ValidationError(msg)

    return cleaned, mask_email(cleaned), domain


def is_valid_email_syntax(raw_email: str) -> bool:
    """Return True when ``raw_email`` passes strict structural syntax validation.

    Intended for validating form inputs such as team member invitation requests
    before applying domain or workspace policy checks.

    Args:
        raw_email: Untrusted email string.

    Returns:
        True if syntactically valid, False otherwise.
    """
    try:
        _parse_and_validate_syntax(raw_email)
    except ValidationError:
        return False
    return True


def strip_subaddress(email_canonical: str) -> str:
    """Remove any ``+tag`` subaddress suffix for abuse/rate-limit bucketing.

    Preserves the canonical stored address elsewhere while preventing callers
    from bypassing per-email rate limits using ``user+1@corp.fr`` variants.

    Args:
        email_canonical: Validated lowercase canonical email address.

    Returns:
        Normalized base email with ``+...`` removed from the local part.
    """
    local, sep, domain = email_canonical.strip().lower().partition("@")
    if not sep or not local or not domain:
        return email_canonical.strip().lower()
    base_local, _, _ = local.partition("+")
    return f"{base_local or local}@{domain}"


def is_freemail_domain(domain: str) -> bool:
    """Return True if ``domain`` matches or is a subdomain of a blocked freemail host.

    Args:
        domain: Normalized lowercase email domain.

    Returns:
        True when ``domain`` is a consumer freemail provider.
    """
    return _domain_matches_blocklist(domain.strip().lower(), FREEMAIL_DOMAINS)


def normalize_and_validate_independent_email(raw_email: str) -> tuple[str, str, str]:
    """Validate email syntax and block disposable hosts while allowing freemail.

    Used strictly for founder-reviewed independent access requests and
    nominatively approved independent accounts (``User.freemail_approved``).
    Disposable / throwaway domains remain unconditionally blocked.

    Args:
        raw_email: Untrusted user-submitted email address.

    Returns:
        Tuple of ``(email_canonical, email_masked, domain)``.

    Raises:
        ValidationError: If the email is syntactically malformed.
        BlockedEmailDomainError: If the email domain belongs to a disposable host.
    """
    email_canonical, email_masked, domain = _parse_and_validate_syntax(raw_email)

    if _domain_matches_blocklist(domain, DISPOSABLE_DOMAINS):
        raise BlockedEmailDomainError(domain=domain, kind="disposable")

    return email_canonical, email_masked, domain


def normalize_and_validate_corporate_email(raw_email: str) -> tuple[str, str, str]:
    """Validate corporate email syntax and enforce disposable/freemail blocks.

    Preserves canonical lowercase ``local@domain`` (including any ``+``
    subaddress on corporate domains) while ensuring disposable and freemail
    domains cannot be bypassed via casing, surrounding spaces, subdomains, or
    ``+`` aliases.

    Args:
        raw_email: Untrusted user-submitted email address.

    Returns:
        Tuple of ``(email_canonical, email_masked, domain)``.

    Raises:
        ValidationError: If the email is syntactically malformed.
        BlockedEmailDomainError: If the email domain belongs to a disposable or
            consumer freemail provider.
    """
    email_canonical, email_masked, domain = _parse_and_validate_syntax(raw_email)

    if _domain_matches_blocklist(domain, DISPOSABLE_DOMAINS):
        raise BlockedEmailDomainError(domain=domain, kind="disposable")

    if _domain_matches_blocklist(domain, FREEMAIL_DOMAINS):
        raise BlockedEmailDomainError(domain=domain, kind="freemail")

    return email_canonical, email_masked, domain
