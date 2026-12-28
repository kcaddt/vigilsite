"""Strict HTTP security headers ASGI middleware for VigilSite.

Enforces defense-in-depth browser headers on every response, including strict
Content-Security-Policy (zero ``unsafe-inline`` / ``unsafe-eval``), clickjacking
protection, MIME sniffing prevention, ``no-store`` caching on all private
routes, and HSTS in production.
"""

from __future__ import annotations

from typing import Final

from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from vigilsite.config import Settings

STRICT_CSP: Final[str] = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "form-action 'self'; "
    "base-uri 'self'; "
    "frame-ancestors 'none'; "
    "object-src 'none'"
)
PDF_STRICT_CSP: Final[str] = "default-src 'none'; object-src 'self'; frame-ancestors 'none'"
X_CONTENT_TYPE_OPTIONS: Final[str] = "nosniff"
X_FRAME_OPTIONS: Final[str] = "DENY"
REFERRER_POLICY: Final[str] = "strict-origin-when-cross-origin"
PERMISSIONS_POLICY: Final[str] = "camera=(), microphone=(), geolocation=(), payment=()"
STATIC_CACHE_CONTROL: Final[str] = "public, max-age=3600"
PDF_PRIVATE_CACHE_CONTROL: Final[str] = "private, max-age=3600"
PRIVATE_CACHE_CONTROL: Final[str] = "no-store"
X_ROBOTS_TAG: Final[str] = "noindex, nofollow"
HSTS_HEADER_VALUE: Final[str] = "max-age=31536000; includeSubDomains"


def _is_clean_static_path(path: str) -> bool:
    """Return True only for normalized static asset paths under ``/static/``."""
    return path.startswith("/static/") and ".." not in path


def _is_mirrored_pdf_path(path: str) -> bool:
    """Return True for authenticated mirrored PDF paths ``/dossier/.../pdf/...``."""
    return path.startswith("/dossier/") and "/pdf/" in path and ".." not in path


class SecurityHeadersMiddleware:
    """Pure ASGI middleware attaching mandatory security headers to HTTP responses."""

    def __init__(self, app: ASGIApp, settings: Settings) -> None:
        """Initialize the middleware with runtime settings.

        Args:
            app: Downstream ASGI application.
            settings: Application configuration controlling prod HSTS activation.
        """
        self._app = app
        self._settings = settings

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Inject strict security headers on every HTTP response start event.

        Args:
            scope: ASGI connection scope.
            receive: ASGI receive callable.
            send: ASGI send callable.
        """
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return

        path = str(scope.get("path", ""))
        is_static_path = _is_clean_static_path(path)
        is_pdf_path = _is_mirrored_pdf_path(path)
        include_hsts = self._settings.env == "prod"

        async def _send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                status_code = int(message.get("status", 200))
                headers = MutableHeaders(scope=message)
                content_type = headers.get("content-type", "").lower()
                is_pdf_response = (
                    is_pdf_path
                    and 200 <= status_code < 400
                    and content_type.startswith("application/pdf")
                )
                if is_static_path and 200 <= status_code < 400:
                    cache_control = STATIC_CACHE_CONTROL
                elif is_pdf_response:
                    cache_control = PDF_PRIVATE_CACHE_CONTROL
                else:
                    cache_control = PRIVATE_CACHE_CONTROL
                headers["Content-Security-Policy"] = (
                    PDF_STRICT_CSP if is_pdf_response else STRICT_CSP
                )
                headers["X-Content-Type-Options"] = X_CONTENT_TYPE_OPTIONS
                headers["X-Frame-Options"] = X_FRAME_OPTIONS
                headers["Referrer-Policy"] = REFERRER_POLICY
                headers["Permissions-Policy"] = PERMISSIONS_POLICY
                headers["Cache-Control"] = cache_control
                if not is_static_path:
                    headers["X-Robots-Tag"] = X_ROBOTS_TAG
                if include_hsts:
                    headers["Strict-Transport-Security"] = HSTS_HEADER_VALUE
            await send(message)

        await self._app(scope, receive, _send_with_headers)
