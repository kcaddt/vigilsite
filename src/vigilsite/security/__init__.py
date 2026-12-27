"""Security primitives for VigilSite (`app.vigilsite.com`)."""

from __future__ import annotations

from vigilsite.security.csrf import (
    ANON_CSRF_COOKIE_NAME,
    generate_anon_csrf_token,
    generate_csrf_token,
    verify_anon_csrf,
    verify_csrf_token,
    verify_same_origin,
)
from vigilsite.security.email_policy import (
    DISPOSABLE_DOMAINS,
    FREEMAIL_DOMAINS,
    MAX_EMAIL_LENGTH,
    is_valid_email_syntax,
    normalize_and_validate_corporate_email,
    strip_subaddress,
)
from vigilsite.security.headers import STRICT_CSP, SecurityHeadersMiddleware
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

__all__ = [
    "ANON_CSRF_COOKIE_NAME",
    "DISPOSABLE_DOMAINS",
    "FREEMAIL_DOMAINS",
    "MAX_EMAIL_LENGTH",
    "STRICT_CSP",
    "TOKEN_FORMAT_PATTERN",
    "SecurityHeadersMiddleware",
    "SlidingWindowRateLimiter",
    "constant_time_equals",
    "extract_client_ip",
    "generate_anon_csrf_token",
    "generate_csrf_token",
    "generate_opaque_token",
    "hash_ip",
    "is_valid_email_syntax",
    "is_valid_opaque_token_format",
    "mask_email",
    "normalize_and_validate_corporate_email",
    "sha256_hex",
    "strip_subaddress",
    "verify_anon_csrf",
    "verify_csrf_token",
    "verify_same_origin",
]
