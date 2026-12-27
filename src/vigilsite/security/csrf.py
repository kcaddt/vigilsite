"""CSRF protection helpers for authenticated and anonymous state changes.

Combines three complementary defenses:
1. Session-bound HMAC-SHA256 synchronizer tokens for authenticated ``POST``
   requests (keyed by ``Settings.csrf_secret`` and per-session ``csrf_secret``).
2. Double-submit CSPRNG cookie + form verification for pre-authentication forms
   (``POST /connexion`` and ``POST /auth/verify``).
3. Strict ``Origin`` / ``Referer`` same-origin verification rejecting cross-site
   requests, sandboxed ``Origin: null``, scheme downgrades, and spoofed hosts.
"""

from __future__ import annotations

import hashlib
import hmac
from typing import Final
from urllib.parse import urlsplit

from vigilsite.exceptions import CsrfError
from vigilsite.security.tokens import (
    constant_time_equals,
    generate_opaque_token,
    is_valid_opaque_token_format,
)

ANON_CSRF_COOKIE_NAME: Final[str] = "__Host-csrf"
_CSRF_HMAC_DOMAIN_SEPARATOR: Final[str] = "vigilsite-csrf-v1:"
_DEFAULT_PORTS: Final[dict[str, int]] = {"http": 80, "https": 443}


def generate_csrf_token(session_csrf_secret: str, app_csrf_secret: str) -> str:
    """Derive a session-bound HMAC-SHA256 CSRF token.

    Args:
        session_csrf_secret: Per-session CSPRNG secret stored on ``SessionRecord``.
        app_csrf_secret: Application-wide CSRF signing key from ``Settings``.

    Returns:
        64-character lowercase hexadecimal HMAC-SHA256 token.

    Raises:
        ValueError: If either secret input is empty.
    """
    if not session_csrf_secret.strip() or not app_csrf_secret.strip():
        msg = "Both session_csrf_secret and app_csrf_secret must be non-empty."
        raise ValueError(msg)
    payload = f"{_CSRF_HMAC_DOMAIN_SEPARATOR}{session_csrf_secret}".encode()
    return hmac.new(
        app_csrf_secret.encode("utf-8"),
        payload,
        hashlib.sha256,
    ).hexdigest()


def verify_csrf_token(
    submitted: str | None,
    session_csrf_secret: str,
    app_csrf_secret: str,
) -> None:
    """Verify a submitted session-bound CSRF token in constant time.

    Args:
        submitted: Untrusted CSRF token from form field or request header.
        session_csrf_secret: Per-session CSPRNG secret stored on ``SessionRecord``.
        app_csrf_secret: Application-wide CSRF signing key from ``Settings``.

    Raises:
        CsrfError: If the token is missing, malformed, or does not match.
    """
    if (
        not submitted
        or not isinstance(submitted, str)
        or not session_csrf_secret.strip()
        or not app_csrf_secret.strip()
    ):
        raise CsrfError("Missing or invalid CSRF token.")

    expected = generate_csrf_token(session_csrf_secret, app_csrf_secret)
    if not constant_time_equals(submitted, expected):
        raise CsrfError("Invalid CSRF token.")


def generate_anon_csrf_token() -> str:
    """Generate a fresh 256-bit CSPRNG token for pre-auth double-submit cookies.

    Returns:
        URL-safe opaque token string suitable for both cookie and hidden input.
    """
    return generate_opaque_token(32)


def verify_anon_csrf(cookie_val: str | None, form_val: str | None) -> None:
    """Verify a pre-authentication double-submit CSRF cookie against form input.

    Rejects missing, weak, or syntactically invalid tokens even if both sides
    are set to the same attacker-chosen short string.

    Args:
        cookie_val: Value read from the pre-auth CSRF cookie.
        form_val: Value submitted in the HTML form or header.

    Raises:
        CsrfError: If either value is missing, malformed, or mismatched.
    """
    if (
        not cookie_val
        or not form_val
        or not is_valid_opaque_token_format(cookie_val)
        or not is_valid_opaque_token_format(form_val)
    ):
        raise CsrfError("Missing or malformed pre-authentication CSRF token.")

    if not constant_time_equals(cookie_val, form_val):
        raise CsrfError("Pre-authentication CSRF token mismatch.")


def _parse_normalized_origin(raw_url: str) -> tuple[str, str, int] | None:
    """Parse an HTTP(S) URL into a normalized ``(scheme, hostname, port)`` tuple."""
    cleaned = raw_url.strip()
    if not cleaned or cleaned.lower() == "null":
        return None
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        return None

    try:
        parsed = urlsplit(cleaned)
        port = parsed.port
    except ValueError:
        return None

    scheme = parsed.scheme.lower()
    if scheme not in _DEFAULT_PORTS:
        return None
    # Reject URLs carrying embedded credentials (e.g. https://trusted@evil.com).
    if parsed.username is not None or parsed.password is not None:
        return None
    if not parsed.hostname:
        return None

    resolved_port = port if port is not None else _DEFAULT_PORTS[scheme]
    return scheme, parsed.hostname.lower(), resolved_port


def verify_same_origin(
    origin: str | None,
    referer: str | None,
    expected_origin: str,
    *,
    require_header: bool = False,
) -> None:
    """Verify that request ``Origin`` or ``Referer`` matches ``expected_origin``.

    Args:
        origin: Raw ``Origin`` HTTP request header, if present.
        referer: Raw ``Referer`` HTTP request header, if present.
        expected_origin: Canonical expected application base URL/origin.
        require_header: When True, fail closed if both ``Origin`` and
            ``Referer`` are absent. Defaults to False so defense-in-depth calls
            remain compatible with clients/proxies stripping both headers while
            mandatory cryptographic CSRF tokens still protect every mutation.

    Raises:
        CsrfError: If ``expected_origin`` is invalid, if a supplied ``Origin``
            or ``Referer`` does not match ``expected_origin``, or if both
            headers are missing when ``require_header=True``.
    """
    expected = _parse_normalized_origin(expected_origin)
    if expected is None:
        raise CsrfError("Invalid expected application origin configuration.")

    if origin is not None:
        actual_origin = _parse_normalized_origin(origin)
        if actual_origin is None or actual_origin != expected:
            raise CsrfError("Cross-origin request rejected.")
        return

    if referer is not None:
        actual_referer = _parse_normalized_origin(referer)
        if actual_referer is None or actual_referer != expected:
            raise CsrfError("Cross-site referer rejected.")
        return

    if require_header:
        raise CsrfError("Missing Origin and Referer headers.")
