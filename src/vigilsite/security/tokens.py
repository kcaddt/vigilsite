"""Cryptographic token, hashing, constant-time comparison, and masking primitives.

All secret tokens (Magic Links, opaque sessions, CSRF secrets) are generated
with OS CSPRNG entropy via :mod:`secrets` and stored exclusively as SHA-256
hexadecimal digests. Raw secrets must never be persisted or logged.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from typing import Final

MIN_TOKEN_BYTES: Final[int] = 16
TOKEN_FORMAT_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9_-]{32,128}$")


def generate_opaque_token(nbytes: int = 32) -> str:
    """Generate a URL-safe CSPRNG opaque token.

    Args:
        nbytes: Number of random bytes of entropy (default 32 = 256 bits).

    Returns:
        URL-safe base64 token string without padding.

    Raises:
        ValueError: If ``nbytes`` is below ``MIN_TOKEN_BYTES``.
    """
    if nbytes < MIN_TOKEN_BYTES:
        msg = f"nbytes must be at least {MIN_TOKEN_BYTES} to preserve cryptographic strength."
        raise ValueError(msg)
    return secrets.token_urlsafe(nbytes)


def is_valid_opaque_token_format(raw_token: str) -> bool:
    """Check whether an untrusted token string matches the allowed opaque format.

    Args:
        raw_token: Untrusted token value from query, form, or cookie input.

    Returns:
        True if ``raw_token`` matches ``^[A-Za-z0-9_-]{32,128}$``.
    """
    return bool(raw_token) and TOKEN_FORMAT_PATTERN.fullmatch(raw_token) is not None


def sha256_hex(raw: str) -> str:
    """Return the 64-character lowercase hexadecimal SHA-256 digest of ``raw``.

    Args:
        raw: Input UTF-8 string (such as a raw magic token or session ID).

    Returns:
        64-character lowercase hexadecimal SHA-256 digest.
    """
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def constant_time_equals(a: str, b: str) -> bool:
    """Compare two strings in constant time using :func:`hmac.compare_digest`.

    Encodes both strings as UTF-8 bytes so non-ASCII inputs never trigger a
    ``TypeError`` in Python's ``hmac.compare_digest``.

    Args:
        a: First string to compare.
        b: Second string to compare.

    Returns:
        True when both strings are byte-for-byte identical.
    """
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def mask_email(email: str) -> str:
    """Mask an email address for UI labels, audit records, and safe logs.

    Examples:
        ``analyse@cabinet-ssp-demo.fr`` -> ``a***@cabinet-ssp-demo.fr``.

    Args:
        email: Email address to mask.

    Returns:
        Masked email showing only the first character of the local part and the
        normalized domain, or ``"***"`` if the input is structurally invalid.
    """
    cleaned = email.strip().lower()
    if cleaned.count("@") != 1:
        return "***"
    local, _, domain = cleaned.partition("@")
    if not local or not domain:
        return "***"
    return f"{local[0]}***@{domain}"


def hash_ip(ip: str, hmac_key: str) -> str:
    """Compute a keyed HMAC-SHA256 digest of a client IP or identifier.

    Used for privacy-safe audit logs and in-memory rate-limit bucket keys so
    raw client IP addresses are never persisted.

    Args:
        ip: Client IP address (or normalized identifier) to hash.
        hmac_key: Server-side secret HMAC key.

    Returns:
        64-character lowercase hexadecimal HMAC-SHA256 digest.

    Raises:
        ValueError: If ``hmac_key`` is empty or whitespace-only.
    """
    if not hmac_key.strip():
        msg = "hmac_key must be non-empty."
        raise ValueError(msg)
    return hmac.new(
        hmac_key.encode("utf-8"),
        ip.strip().encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
