"""Hardened HTTP client for API Géorisques v1 incremental crawling and PDF downloads.

Security & reliability guarantees:
- Strictly enforces HTTPS and allow-listed Géorisques hostnames on initial URLs
  and every HTTP redirect hop (prevents SSRF / open-redirect pivoting).
- Uses ``page_size=10``, ``Connection: close``, and bounded linear retries to
  tolerate F5 BIG-IP mid-stream drops and upstream maintenance windows.
- Enforces streaming byte ceilings (<= 15 MiB) and ``%PDF-`` magic-byte checks
  before accepting any downloaded PDF payload.
"""

from __future__ import annotations

import logging
import re
import time
from collections.abc import Callable
from typing import Any, Final
from urllib.parse import urljoin, urlparse, urlunparse

import httpx

from vigilsite.exceptions import VigilSiteError

logger = logging.getLogger(__name__)

GEORISQUES_V1_URL: Final[str] = "https://georisques.gouv.fr/api/v1/installations_classees"
CANONICAL_PDF_HOST: Final[str] = "www.georisques.gouv.fr"
ALLOWED_GEORISQUES_HOSTS: Final[frozenset[str]] = frozenset(
    {"www.georisques.gouv.fr", "georisques.gouv.fr"}
)
MAX_PDF_DOWNLOAD_BYTES: Final[int] = 15 * 1024 * 1024
PDF_MAGIC_BYTES: Final[bytes] = b"%PDF-"
USER_AGENT: Final[str] = "vigilsite-sync/1.0 (open-data-etalab-v2; contact@vigilsite.com)"

_ISO_DATE_RE: Final[re.Pattern[str]] = re.compile(r"(\d{4})-(\d{2})-(\d{2})")
_FR_DATE_RE: Final[re.Pattern[str]] = re.compile(r"(\d{2})/(\d{2})/(\d{4})")
_RETRYABLE_STATUS_CODES: Final[frozenset[int]] = frozenset({429, 500, 502, 503, 504})
_REDIRECT_STATUS_CODES: Final[frozenset[int]] = frozenset({301, 302, 303, 307, 308})


class GeorisquesUpstreamError(VigilSiteError):
    """Raised when API Géorisques v1 is unavailable or returns malformed data."""

    error_code: str = "GEORISQUES_UPSTREAM_ERROR"
    http_status: int = 503


class PdfValidationError(VigilSiteError):
    """Raised when a PDF URL or downloaded payload fails strict security checks."""

    error_code: str = "PDF_VALIDATION_ERROR"
    http_status: int = 400


def validate_georisques_pdf_url(url: str) -> str:
    """Validate and canonicalize an official Géorisques HTTPS PDF URL.

    Rejects non-HTTPS schemes, non-allowlisted hosts, embedded credentials,
    whitespace, and control characters. Normalizes ``georisques.gouv.fr`` to
    ``www.georisques.gouv.fr`` so downstream URL contracts stay consistent.

    Args:
        url: Untrusted upstream URL string.

    Returns:
        Canonicalized HTTPS URL on ``www.georisques.gouv.fr``.

    Raises:
        PdfValidationError: If any URL security invariant fails.
    """
    if not isinstance(url, str) or not url.strip():
        raise PdfValidationError("PDF URL must be a non-empty string.")
    if any(ch.isspace() or ord(ch) < 32 for ch in url):
        raise PdfValidationError("PDF URL contains forbidden whitespace or control characters.")

    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise PdfValidationError("PDF URL must use HTTPS.")
    if parsed.username is not None or parsed.password is not None:
        raise PdfValidationError("PDF URL must not contain embedded credentials.")
    hostname = (parsed.hostname or "").lower()
    if hostname not in ALLOWED_GEORISQUES_HOSTS:
        raise PdfValidationError(f"Refused non-allowlisted PDF host: {hostname!r}.")
    if parsed.port is not None and parsed.port != 443:
        raise PdfValidationError("PDF URL must use standard HTTPS port 443.")

    canonical_netloc = CANONICAL_PDF_HOST
    return urlunparse(
        (
            "https",
            canonical_netloc,
            parsed.path,
            parsed.params,
            parsed.query,
            "",
        )
    )


def parse_georisques_date(raw: str | None) -> str | None:
    """Normalize Géorisques date strings to ISO ``YYYY-MM-DD`` format.

    Args:
        raw: Raw date string (e.g., ``"2026-12-18/14-20-00"`` or ``"18/12/2026"``).

    Returns:
        Normalized ``YYYY-MM-DD`` string, or ``None`` if absent or invalid.
    """
    if not isinstance(raw, str) or not raw.strip():
        return None
    iso_match = _ISO_DATE_RE.search(raw)
    if iso_match:
        return f"{iso_match.group(1)}-{iso_match.group(2)}-{iso_match.group(3)}"
    fr_match = _FR_DATE_RE.search(raw)
    if fr_match:
        return f"{fr_match.group(3)}-{fr_match.group(2)}-{fr_match.group(1)}"
    return None


class GeorisquesClient:
    """Polite, SSRF-hardened API Géorisques v1 and PDF download client."""

    def __init__(
        self,
        *,
        http_client: httpx.Client | None = None,
        timeout_seconds: float = 25.0,
        max_retries: int = 3,
        request_delay_seconds: float = 0.22,
        pdf_delay_seconds: float = 1.05,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        """Initialize the Géorisques client.

        Args:
            http_client: Optional injected ``httpx.Client`` (tests / reuse).
            timeout_seconds: Per-request network timeout in seconds.
            max_retries: Retry attempts on transient transport or 5xx/429 errors.
            request_delay_seconds: Polite pause between API JSON pages (~4.5 req/s).
            pdf_delay_seconds: Polite pause between PDF downloads (<= 1 req/s).
            sleep_fn: Injectable sleep callable for deterministic testing.
        """
        self._owns_client = http_client is None
        self._client = (
            http_client
            if http_client is not None
            else httpx.Client(follow_redirects=False, timeout=timeout_seconds)
        )
        self._max_retries = max(1, max_retries)
        self._request_delay_seconds = max(0.0, request_delay_seconds)
        self._pdf_delay_seconds = max(0.0, pdf_delay_seconds)
        self._sleep = sleep_fn
        self._last_pdf_fetch_mono: float = 0.0

    def close(self) -> None:
        """Close the owned HTTP client if created internally."""
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> GeorisquesClient:
        """Enter context manager."""
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        """Close owned HTTP resources on exit."""
        self.close()

    def fetch_installations_page(
        self,
        *,
        regime: str | None = None,
        date_maj: str | None = None,
        code_aiot: str | None = None,
        page: int = 1,
        page_size: int = 10,
    ) -> dict[str, Any]:
        """Fetch one paginated JSON response from API Géorisques v1.

        Args:
            regime: Optional ICPE regime code (``"A"`` or ``"E"``).
            date_maj: Optional ISO ``YYYY-MM-DD`` lower bound for modification date.
            code_aiot: Optional exact Code AIOT filter.
            page: 1-based page index.
            page_size: Page size (kept at 10 to avoid F5 BIG-IP chunked drops).

        Returns:
            Parsed JSON response dictionary.

        Raises:
            GeorisquesUpstreamError: When all retry attempts fail or JSON is invalid.
        """
        params: dict[str, str | int] = {"page": page, "page_size": page_size}
        if regime:
            params["regime"] = regime
        if date_maj:
            params["dateMaj"] = date_maj
        if code_aiot:
            params["codeAIOT"] = code_aiot

        headers = {
            "User-Agent": USER_AGENT,
            "Accept": "application/json",
            "Connection": "close",
        }

        last_detail = "unknown error"
        for attempt in range(1, self._max_retries + 1):
            try:
                response = self._client.get(GEORISQUES_V1_URL, params=params, headers=headers)
            except httpx.HTTPError as exc:
                last_detail = str(exc)
                if attempt < self._max_retries:
                    self._sleep(0.8 * attempt)
                    continue
                raise GeorisquesUpstreamError(
                    f"Géorisques API network error after {self._max_retries} attempts: "
                    f"{last_detail}"
                ) from exc

            if response.status_code in _RETRYABLE_STATUS_CODES:
                last_detail = f"HTTP {response.status_code}"
                if attempt < self._max_retries:
                    self._sleep(0.8 * attempt)
                    continue
                raise GeorisquesUpstreamError(
                    f"Géorisques API returned {last_detail} after {self._max_retries} attempts."
                )

            if response.status_code != 200:
                raise GeorisquesUpstreamError(
                    f"Géorisques API returned unexpected HTTP {response.status_code}."
                )

            try:
                payload = response.json()
            except ValueError as exc:
                raise GeorisquesUpstreamError("Géorisques API returned invalid JSON.") from exc

            if not isinstance(payload, dict):
                raise GeorisquesUpstreamError("Géorisques API JSON root must be an object.")
            return payload

        raise GeorisquesUpstreamError(f"Géorisques API request failed: {last_detail}")

    def crawl_modified_sites(
        self,
        *,
        regimes: tuple[str, ...] = ("A", "E"),
        date_maj: str | None = None,
        page_size: int = 10,
        max_pages_per_regime: int | None = None,
        start_page: int = 1,
        progress_every_pages: int = 100,
    ) -> list[dict[str, Any]]:
        """Crawl all A/E ICPE establishments updated on or after ``date_maj``.

        Deduplicates establishments across regimes by ``codeAIOT`` preserving
        first-seen order.

        Args:
            regimes: Tuple of ICPE regime codes to crawl (default ``("A", "E")``).
            date_maj: Optional ``YYYY-MM-DD`` incremental modification cursor.
            page_size: Results per page (default 10 for F5 proxy stability).
            max_pages_per_regime: Optional safety cap on pages crawled per regime.
            start_page: 1-based starting page per regime (default 1).
            progress_every_pages: Emit an INFO progress log every N pages.

        Returns:
            Deduplicated list of raw Géorisques establishment dictionaries.
        """
        seen: dict[str, dict[str, Any]] = {}
        for regime in regimes:
            page = max(1, start_page)
            total_pages = page
            while page <= total_pages:
                if max_pages_per_regime is not None and page > max_pages_per_regime:
                    break
                payload = self.fetch_installations_page(
                    regime=regime,
                    date_maj=date_maj,
                    page=page,
                    page_size=page_size,
                )
                raw_total = payload.get("total_pages")
                if isinstance(raw_total, int) and raw_total >= 0:
                    total_pages = raw_total
                elif page == start_page:
                    total_pages = start_page

                rows = payload.get("data")
                if isinstance(rows, list):
                    for row in rows:
                        if not isinstance(row, dict):
                            continue
                        code_aiot = str(row.get("codeAIOT") or "").strip()
                        if code_aiot and code_aiot not in seen:
                            seen[code_aiot] = row

                if progress_every_pages > 0 and (
                    page == start_page or page % progress_every_pages == 0 or page >= total_pages
                ):
                    logger.info(
                        "Géorisques crawl regime=%s page=%d/%d unique_sites=%d",
                        regime,
                        page,
                        total_pages,
                        len(seen),
                    )

                if total_pages == 0 or not rows:
                    break
                page += 1
                if page <= total_pages and self._request_delay_seconds > 0:
                    self._sleep(self._request_delay_seconds)
        return list(seen.values())

    def download_pdf_bytes(
        self,
        url: str,
        *,
        max_bytes: int = MAX_PDF_DOWNLOAD_BYTES,
        max_redirects: int = 3,
    ) -> bytes:
        """Download and validate an official PDF from Géorisques with SSRF guards.

        Re-validates every redirect ``Location`` hop strictly against
        ``ALLOWED_GEORISQUES_HOSTS``, enforces a streaming byte cap, and checks
        the ``%PDF-`` magic header.

        Args:
            url: Official Géorisques PDF URL.
            max_bytes: Maximum accepted byte size (default 15 MiB).
            max_redirects: Maximum same-origin HTTPS redirect hops allowed.

        Returns:
            Verified raw PDF bytes.

        Raises:
            PdfValidationError: On untrusted host/redirect, size cap, or non-PDF payload.
            GeorisquesUpstreamError: On persistent HTTP 5xx/429 or transport errors.
        """
        if max_bytes <= 0:
            raise PdfValidationError("max_bytes must be positive.")

        current_url = validate_georisques_pdf_url(url)
        headers = {
            "User-Agent": USER_AGENT,
            "Accept": "application/pdf",
            "Connection": "close",
        }

        # Enforce polite <= 1 req/s rate on Géorisques PDF report endpoints.
        if self._pdf_delay_seconds > 0 and self._last_pdf_fetch_mono > 0:
            elapsed = time.monotonic() - self._last_pdf_fetch_mono
            remaining = self._pdf_delay_seconds - elapsed
            if remaining > 0:
                self._sleep(remaining)

        for _hop in range(max_redirects + 1):
            payload_bytes, redirect_target = self._download_single_hop(
                current_url,
                headers=headers,
                max_bytes=max_bytes,
            )
            self._last_pdf_fetch_mono = time.monotonic()
            if redirect_target is not None:
                resolved_next = urljoin(current_url, redirect_target)
                current_url = validate_georisques_pdf_url(resolved_next)
                continue
            if not payload_bytes.startswith(PDF_MAGIC_BYTES):
                raise PdfValidationError(
                    f"Downloaded payload lacks %PDF- magic header ({len(payload_bytes)} bytes)."
                )
            return payload_bytes

        raise PdfValidationError("Exceeded maximum allowed redirect hops for PDF download.")

    def _download_single_hop(
        self,
        url: str,
        *,
        headers: dict[str, str],
        max_bytes: int,
    ) -> tuple[bytes, str | None]:
        """Execute one bounded streaming GET hop with transient error retries."""
        last_detail = "unknown error"
        for attempt in range(1, self._max_retries + 1):
            try:
                with self._client.stream("GET", url, headers=headers) as response:
                    status = response.status_code
                    if status in _REDIRECT_STATUS_CODES:
                        location = response.headers.get("location")
                        if not location:
                            raise PdfValidationError("Redirect response missing Location header.")
                        return b"", location

                    if status in _RETRYABLE_STATUS_CODES:
                        last_detail = f"HTTP {status}"
                        if attempt < self._max_retries:
                            self._sleep(1.0 * attempt)
                            continue
                        raise GeorisquesUpstreamError(
                            f"Géorisques PDF endpoint returned {last_detail} after retries."
                        )

                    if status != 200:
                        raise GeorisquesUpstreamError(
                            f"Géorisques PDF endpoint returned HTTP {status}."
                        )

                    declared_len = response.headers.get("content-length")
                    if declared_len is not None:
                        try:
                            if int(declared_len) > max_bytes:
                                raise PdfValidationError(
                                    f"Declared PDF size exceeds {max_bytes} bytes cap."
                                )
                        except ValueError:
                            pass

                    chunks: list[bytes] = []
                    total = 0
                    for chunk in response.iter_bytes(chunk_size=65_536):
                        total += len(chunk)
                        if total > max_bytes:
                            raise PdfValidationError(
                                f"Streamed PDF payload exceeded {max_bytes} bytes cap."
                            )
                        chunks.append(chunk)
                    return b"".join(chunks), None
            except (PdfValidationError, GeorisquesUpstreamError):
                raise
            except httpx.HTTPError as exc:
                last_detail = str(exc)
                if attempt < self._max_retries:
                    self._sleep(1.0 * attempt)
                    continue
                raise GeorisquesUpstreamError(
                    f"Géorisques PDF network error after {self._max_retries} attempts: "
                    f"{last_detail}"
                ) from exc

        raise GeorisquesUpstreamError(f"Géorisques PDF download failed: {last_detail}")
