"""Thread-safe sliding-window rate limiter and hardened client IP extraction.

Designed for single-instance or low-concurrency Cloud Run Canary deployments
(zero Redis cost) with per-namespace bounded in-memory bucket capacity so
high-cardinality IP floods can never evict email or API rate-limit buckets.
"""

from __future__ import annotations

import ipaddress
import math
import re
import threading
import time
from collections import deque
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Final

from vigilsite.exceptions import RateLimitExceededError
from vigilsite.security.tokens import constant_time_equals

DEFAULT_MAX_BUCKETS: Final[int] = 10_000
DEFAULT_MAX_NAMESPACES: Final[int] = 128
DEFAULT_CF_ORIGIN_HEADER: Final[str] = "X-VigilSite-Origin-Secret"
_DEFAULT_NAMESPACE: Final[str] = "_default"
_SAFE_HOST_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")


def _to_epoch_seconds(now: float | datetime | None) -> float:
    """Convert an optional timestamp override into epoch seconds."""
    if now is None:
        return time.time()
    if isinstance(now, datetime):
        normalized = now.replace(tzinfo=UTC) if now.tzinfo is None else now.astimezone(UTC)
        return normalized.timestamp()
    return float(now)


def _get_header_case_insensitive(headers: Mapping[str, str], target_name: str) -> str | None:
    """Look up an HTTP header name case-insensitively across any mapping."""
    lowered = target_name.lower()
    for key, value in headers.items():
        if key.lower() == lowered:
            return value
    return None


def _parse_valid_ip(candidate: str | None) -> str | None:
    """Parse and canonicalize an IPv4 or IPv6 address, returning None if invalid."""
    if not candidate:
        return None
    stripped = candidate.strip()
    if not stripped:
        return None
    try:
        return str(ipaddress.ip_address(stripped))
    except ValueError:
        return None


def _extract_rightmost_xff_ip(headers: Mapping[str, str]) -> str | None:
    """Extract strictly the rightmost entry of ``X-Forwarded-For`` if valid.

    Behind Cloud Run's Google Front End (GFE), the rightmost entry represents
    the authenticated TCP peer IP appended by GFE. Never walks left into
    client-controlled entries if the rightmost element is malformed.
    """
    raw_xff = _get_header_case_insensitive(headers, "X-Forwarded-For")
    if not raw_xff:
        return None
    rightmost_raw = raw_xff.rsplit(",", 1)[-1]
    return _parse_valid_ip(rightmost_raw)


def _namespace_for_key(key: str) -> str:
    """Derive a rate-limit isolation namespace from a colon-prefixed key."""
    prefix, sep, _ = key.rpartition(":")
    if sep and prefix:
        return prefix
    return _DEFAULT_NAMESPACE


def extract_client_ip(
    headers: Mapping[str, str],
    direct_host: str | None,
    *,
    trust_cf_header: bool = False,
    cf_origin_secret: str | None = None,
    cf_origin_header: str = DEFAULT_CF_ORIGIN_HEADER,
    trust_rightmost_xff: bool = False,
) -> str:
    """Resolve the client IP address without trusting spoofable proxy headers.

    When ``trust_cf_header=True`` and ``cf_origin_secret`` is provided,
    ``CF-Connecting-IP`` is accepted **only** when ``cf_origin_secret`` is
    non-empty and the request presents a constant-time matching value in
    ``cf_origin_header`` (proving the request transited Cloudflare). When
    ``CF-Connecting-IP`` is not trusted or fails origin-secret verification and
    ``trust_rightmost_xff=True``, extracts strictly the rightmost valid IP from
    ``X-Forwarded-For`` (Cloud Run GFE peer IP) before falling back to
    ``direct_host``. Never trusts client-spoofable leftmost ``X-Forwarded-For``
    entries.

    Args:
        headers: Request HTTP headers mapping.
        direct_host: Peer host reported by the ASGI server transport.
        trust_cf_header: Whether ``CF-Connecting-IP`` may be considered.
        cf_origin_secret: Shared secret injected by a Cloudflare Transform Rule.
            When not ``None``, requests must match this secret in constant time
            for ``CF-Connecting-IP`` to be trusted.
        cf_origin_header: Header carrying the Cloudflare origin secret.
        trust_rightmost_xff: Whether to fall back to the rightmost valid IP in
            ``X-Forwarded-For`` (e.g. Cloud Run GFE peer IP).

    Returns:
        Canonical IP address string, safe local transport identifier (such as
        ``testclient``), or ``"unknown"``.
    """
    if trust_cf_header:
        cf_authorized = True
        if cf_origin_secret is not None:
            expected_secret = cf_origin_secret.strip()
            presented_secret = _get_header_case_insensitive(headers, cf_origin_header)
            cf_authorized = (
                bool(expected_secret)
                and presented_secret is not None
                and constant_time_equals(presented_secret.strip(), expected_secret)
            )
        if cf_authorized:
            cf_raw = _get_header_case_insensitive(headers, "CF-Connecting-IP")
            cf_ip = _parse_valid_ip(cf_raw)
            if cf_ip is not None:
                return cf_ip

    if trust_rightmost_xff:
        xff_ip = _extract_rightmost_xff_ip(headers)
        if xff_ip is not None:
            return xff_ip

    direct_ip = _parse_valid_ip(direct_host)
    if direct_ip is not None:
        return direct_ip

    if direct_host:
        cleaned = direct_host.strip()
        if _SAFE_HOST_PATTERN.fullmatch(cleaned) is not None:
            return cleaned

    return "unknown"


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter partitioned by namespace."""

    def __init__(
        self,
        *,
        enabled: bool = True,
        max_buckets: int = DEFAULT_MAX_BUCKETS,
        max_namespaces: int = DEFAULT_MAX_NAMESPACES,
    ) -> None:
        """Initialize the sliding-window rate limiter.

        Buckets are partitioned by key namespace prefix (``key.rsplit(":", 1)[0]``)
        so flooding one namespace (e.g. ``magic_link:ip:*``) can never evict
        active buckets in another namespace (e.g. ``magic_link:email:*`` or
        ``api:*``).

        Args:
            enabled: When False, ``check_and_record`` acts as a no-op.
            max_buckets: Maximum distinct keys retained per namespace.
            max_namespaces: Maximum distinct namespaces retained in memory.

        Raises:
            ValueError: If ``max_buckets`` or ``max_namespaces`` is less than 1.
        """
        if max_buckets < 1:
            msg = "max_buckets must be at least 1."
            raise ValueError(msg)
        if max_namespaces < 1:
            msg = "max_namespaces must be at least 1."
            raise ValueError(msg)
        self._enabled = enabled
        self._max_buckets = max_buckets
        self._max_namespaces = max_namespaces
        self._lock = threading.Lock()
        self._namespaces: dict[str, dict[str, deque[float]]] = {}

    def check_and_record(
        self,
        key: str,
        limit: int,
        window_seconds: float,
        *,
        now: float | datetime | None = None,
    ) -> None:
        """Enforce a sliding-window quota and record the current request hit.

        Args:
            key: Scoped rate-limit bucket key (should use hashed IPs/emails).
            limit: Maximum permitted hits within ``window_seconds``.
            window_seconds: Sliding window duration in seconds.
            now: Optional deterministic timestamp for unit tests.

        Raises:
            ValueError: If ``limit < 1`` or ``window_seconds <= 0``.
            RateLimitExceededError: If the bucket has already reached ``limit``.
        """
        if limit < 1:
            msg = "limit must be at least 1."
            raise ValueError(msg)
        if window_seconds <= 0:
            msg = "window_seconds must be positive."
            raise ValueError(msg)
        if not self._enabled:
            return

        current_ts = _to_epoch_seconds(now)
        cutoff = current_ts - float(window_seconds)
        namespace = _namespace_for_key(key)

        with self._lock:
            ns_buckets = self._namespaces.get(namespace)
            if ns_buckets is None:
                self._evict_namespace_if_full()
                ns_buckets = {}
                self._namespaces[namespace] = ns_buckets

            bucket = ns_buckets.get(key)
            if bucket is None:
                self._evict_buckets_if_full(ns_buckets, cutoff)
                bucket = deque()
                ns_buckets[key] = bucket

            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= limit:
                retry_after = max(1, math.ceil(bucket[0] + float(window_seconds) - current_ts))
                raise RateLimitExceededError(retry_after_seconds=retry_after)

            bucket.append(current_ts)

    def reset(self) -> None:
        """Clear all tracked rate-limit buckets across every namespace."""
        with self._lock:
            self._namespaces.clear()

    def _evict_namespace_if_full(self) -> None:
        """Bound total distinct namespaces to prevent dynamic-prefix memory growth."""
        while len(self._namespaces) >= self._max_namespaces:
            oldest_ns = next(iter(self._namespaces))
            self._namespaces.pop(oldest_ns, None)

    def _evict_buckets_if_full(
        self,
        ns_buckets: dict[str, deque[float]],
        cutoff: float,
    ) -> None:
        """Prune stale buckets inside a single namespace before inserting a key."""
        if len(ns_buckets) < self._max_buckets:
            return

        stale_keys = [
            existing_key
            for existing_key, timestamps in ns_buckets.items()
            if not timestamps or timestamps[-1] <= cutoff
        ]
        for stale_key in stale_keys:
            ns_buckets.pop(stale_key, None)

        while len(ns_buckets) >= self._max_buckets:
            oldest_key = next(iter(ns_buckets))
            ns_buckets.pop(oldest_key, None)
