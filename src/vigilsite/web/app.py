"""FastAPI application factory, lifespan catalog loader, and error handlers.

Wires Option A (FastAPI + Jinja2 autoescape=True + Firestore/Memory tenant repo
+ read-only SQLite FTS5 catalog) with strict security headers, HTTP method
allow-listing, and non-leaking 403/404/500 error responses.
"""

from __future__ import annotations

import hashlib
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Final

import jinja2
from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from vigilsite.catalog.builder import build_catalog_from_json
from vigilsite.config import Settings
from vigilsite.exceptions import (
    AuthError,
    CatalogUnavailableError,
    CsrfError,
    ForbiddenError,
    NotFoundError,
    QuotaExceededError,
    RateLimitExceededError,
    SwapCapExceededError,
    ValidationError,
    VigilSiteError,
    WorkspaceSuspendedError,
)
from vigilsite.repositories.firestore_tenant import FirestoreTenantRepository
from vigilsite.repositories.interfaces import CatalogRepository, TenantRepository
from vigilsite.repositories.memory_tenant import MemoryTenantRepository
from vigilsite.repositories.outbound_repo import (
    FirestoreOutboundRepository,
    MemoryOutboundRepository,
    OutboundRepository,
)
from vigilsite.repositories.sqlite_catalog import (
    SqliteCatalogRepository,
    download_catalog_from_gcs_with_generation,
)
from vigilsite.security.headers import SecurityHeadersMiddleware
from vigilsite.security.rate_limit import SlidingWindowRateLimiter
from vigilsite.services.admin_service import AdminService
from vigilsite.services.auth_service import AuthService
from vigilsite.services.csv_import_service import MAX_CSV_BYTES, MAX_DIAGNOSTIC_CSV_BYTES
from vigilsite.services.email_sender import (
    EmailSender,
    MemoryEmailSender,
    ResendEmailSender,
)
from vigilsite.services.telemetry_service import TelemetryService
from vigilsite.web import (
    routes_admin,
    routes_auth,
    routes_csv,
    routes_outbound_admin,
    routes_portal,
)
from vigilsite.web.dependencies import (
    AppServices,
    HtmlAuthRedirectError,
    clear_session_cookie,
    get_services,
)

logger = logging.getLogger(__name__)

WEB_DIR: Final[Path] = Path(__file__).resolve().parent
TEMPLATES_DIR: Final[Path] = WEB_DIR / "templates"
STATIC_DIR: Final[Path] = WEB_DIR.parent / "static"
REPO_ROOT: Final[Path] = WEB_DIR.parents[2]
DEV_SAMPLE_JSON_RELATIVE: Final[Path] = Path("sample") / "sandbox" / "data" / "sample_250.json"

ALLOWED_HTTP_METHODS: Final[frozenset[str]] = frozenset({"GET", "POST", "HEAD"})
MAX_DEFAULT_REQUEST_BODY_BYTES: Final[int] = 64 * 1024
MAX_CSV_PREVIEW_REQUEST_BODY_BYTES: Final[int] = MAX_CSV_BYTES + (32 * 1024)
MAX_CSV_DIAGNOSTIC_REQUEST_BODY_BYTES: Final[int] = MAX_DIAGNOSTIC_CSV_BYTES + (32 * 1024)
CSV_UPLOAD_PATHS: Final[frozenset[str]] = frozenset({"/api/csv/preview", "/api/csv/diagnostic"})


class PayloadTooLargeError(VigilSiteError):
    """Raised when a streaming or declared request body exceeds its byte ceiling."""

    error_code: str = "PAYLOAD_TOO_LARGE"
    http_status: int = 413


class MaxRequestBodySizeMiddleware:
    """Pure-ASGI middleware enforcing upfront and streaming request body byte caps.

    Prevents memory exhaustion and ``/tmp`` disk spooling from oversized or
    chunked ``Transfer-Encoding`` multipart uploads (``2 080 KiB`` on
    ``/api/csv/diagnostic``, ``544 KiB`` on ``/api/csv/preview``, ``64 KiB``
    on all other routes).
    """

    def __init__(self, app: ASGIApp) -> None:
        """Initialize the middleware wrapping ``app``."""
        self._app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Enforce both ``Content-Length`` and cumulative streamed chunk caps."""
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return

        method = str(scope.get("method", "")).upper()
        if method in {"GET", "HEAD"}:
            await self._app(scope, receive, send)
            return

        path = str(scope.get("path", ""))
        if path == "/api/csv/diagnostic":
            max_bytes = MAX_CSV_DIAGNOSTIC_REQUEST_BODY_BYTES
        elif path == "/api/csv/preview":
            max_bytes = MAX_CSV_PREVIEW_REQUEST_BODY_BYTES
        else:
            max_bytes = MAX_DEFAULT_REQUEST_BODY_BYTES

        # Upfront Content-Length validation before invoking downstream parsers.
        raw_headers = scope.get("headers", ())
        for header_name, header_val in raw_headers:
            if header_name.lower() == b"content-length":
                try:
                    declared = int(header_val.decode("ascii").strip())
                except (UnicodeDecodeError, ValueError):
                    await self._send_error(
                        scope,
                        receive,
                        send,
                        path=path,
                        status_code=400,
                        detail="En-tête Content-Length invalide.",
                    )
                    return
                if declared < 0:
                    await self._send_error(
                        scope,
                        receive,
                        send,
                        path=path,
                        status_code=400,
                        detail="En-tête Content-Length invalide.",
                    )
                    return
                if declared > max_bytes:
                    await self._send_error(
                        scope,
                        receive,
                        send,
                        path=path,
                        status_code=413,
                        detail="Requête trop volumineuse.",
                    )
                    return
                break

        bytes_received = 0
        exceeded = False
        response_started = False

        async def _bounded_receive() -> Message:
            nonlocal bytes_received, exceeded
            message = await receive()
            if message.get("type") == "http.request":
                body = message.get("body", b"")
                if isinstance(body, bytes):
                    bytes_received += len(body)
                    if bytes_received > max_bytes:
                        exceeded = True
                        raise PayloadTooLargeError("Request body exceeds maximum allowed size.")
            return message

        async def _tracking_send(message: Message) -> None:
            nonlocal response_started
            if exceeded:
                # Downstream parsers (e.g. FastAPI Form() error wrapping) may catch
                # PayloadTooLargeError and try to emit a generic 400; drop it so
                # the authoritative 413 response is sent below.
                return
            if message.get("type") == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self._app(scope, _bounded_receive, _tracking_send)
        except PayloadTooLargeError:
            exceeded = True

        if exceeded and not response_started:
            await self._send_error(
                scope,
                receive,
                send,
                path=path,
                status_code=413,
                detail="Requête trop volumineuse.",
            )

    async def _send_error(
        self,
        scope: Scope,
        receive: Receive,
        send: Send,
        *,
        path: str,
        status_code: int,
        detail: str,
    ) -> None:
        """Emit a safe JSON or plain-text error response without HTML interpolation."""
        response: Response
        if path.startswith("/api/"):
            response = JSONResponse({"detail": detail}, status_code=status_code)
        else:
            response = PlainTextResponse(detail, status_code=status_code)
        await response(scope, receive, send)


class AllowedMethodsMiddleware:
    """ASGI middleware enforcing a strict allow-list of HTTP methods (GET/POST/HEAD).

    Disables TRACE, PUT, DELETE, PATCH, and other unused verbs to minimize
    attack surface per secure web backend guidelines.
    """

    def __init__(self, app: ASGIApp) -> None:
        """Initialize the middleware wrapping ``app``."""
        self._app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Reject disallowed HTTP methods and strip response bodies on ``HEAD``."""
        if scope["type"] == "http":
            method = str(scope.get("method", "")).upper()
            if method not in ALLOWED_HTTP_METHODS:
                path = str(scope.get("path", ""))
                headers = {"Allow": "GET, POST, HEAD"}
                response: Response
                if path.startswith("/api/"):
                    response = JSONResponse(
                        {"detail": "Méthode HTTP non autorisée."},
                        status_code=405,
                        headers=headers,
                    )
                else:
                    response = PlainTextResponse(
                        "Méthode HTTP non autorisée.",
                        status_code=405,
                        headers=headers,
                    )
                await response(scope, receive, send)
                return
            if method == "HEAD":
                # Route HEAD through read-only GET handlers (FastAPI APIRoutes only
                # register GET by default) and emit an RFC 9110 empty response body.
                head_scope: Scope = dict(scope)
                head_scope["method"] = "GET"
                body_sent = False

                async def _head_send(message: Message) -> None:
                    nonlocal body_sent
                    if message.get("type") == "http.response.body":
                        if not body_sent:
                            body_sent = True
                            await send(
                                {
                                    "type": "http.response.body",
                                    "body": b"",
                                    "more_body": False,
                                }
                            )
                        return
                    await send(message)

                await self._app(head_scope, receive, _head_send)
                return
        await self._app(scope, receive, send)


def _compute_static_asset_version(filename: str) -> str:
    """Return a deterministic 10-char SHA-256 content hash for cache busting."""
    asset_path = STATIC_DIR / filename
    if not asset_path.is_file():
        return ""
    return hashlib.sha256(asset_path.read_bytes()).hexdigest()[:10]


def _create_templates() -> Jinja2Templates:
    """Create ``Jinja2Templates`` with explicit ``autoescape=True`` verified."""
    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=True,
    )
    env.globals["static_css_v"] = _compute_static_asset_version("portal.css")
    env.globals["static_js_v"] = _compute_static_asset_version("portal.js")
    return Jinja2Templates(env=env)


def _resolve_dev_sample_json() -> Path | None:
    """Locate ``sample/sandbox/data/sample_250.json`` when present in dev."""
    for candidate_root in (REPO_ROOT, Path.cwd()):
        candidate = candidate_root / DEV_SAMPLE_JSON_RELATIVE
        if candidate.is_file():
            return candidate
    return None


def _load_startup_catalog(settings: Settings) -> SqliteCatalogRepository | None:
    """Ensure the read-only SQLite catalog exists on disk and open it read-only."""
    base_catalog_path = Path(settings.catalog_sqlite_path)
    active_catalog_path = base_catalog_path
    initial_generation: str | None = None

    if not base_catalog_path.is_file():
        if settings.env == "prod":
            try:
                active_catalog_path, initial_generation = download_catalog_from_gcs_with_generation(
                    settings.catalog_gcs_bucket,
                    settings.catalog_gcs_object,
                    base_catalog_path,
                    allowed_dir=base_catalog_path.parent,
                    append_generation_suffix=True,
                )
            except VigilSiteError as exc:
                logger.error("Startup GCS catalog download failed (%s).", exc.error_code)
                return None
        else:
            sample_json = _resolve_dev_sample_json()
            if sample_json is not None:
                try:
                    build_catalog_from_json(sample_json, base_catalog_path)
                except VigilSiteError as exc:
                    logger.error("Startup dev catalog build failed (%s).", exc.error_code)
                    return None

    if not active_catalog_path.is_file():
        logger.warning("Pre-indexed SQLite catalog is missing at startup.")
        return None

    try:
        if settings.env == "prod":
            return SqliteCatalogRepository(
                active_catalog_path,
                base_db_path=base_catalog_path,
                gcs_bucket=settings.catalog_gcs_bucket,
                gcs_object=settings.catalog_gcs_object,
                refresh_interval_seconds=settings.catalog_refresh_interval_seconds,
                initial_generation=initial_generation,
            )
        return SqliteCatalogRepository(active_catalog_path)
    except CatalogUnavailableError as exc:
        logger.error("Failed to open SQLite catalog read-only (%s).", exc.error_code)
        return None


def _render_error_response(
    request: Request,
    *,
    status_code: int,
    api_detail: str,
    error_title: str,
    error_desc: str,
    error_cta_label: str = "Retour au portefeuille",
    error_cta_href: str = "/",
    headers: dict[str, str] | None = None,
) -> Response:
    """Return safe JSON for ``/api/*`` or render ``error.html`` for HTML routes."""
    if request.url.path.startswith("/api/"):
        return JSONResponse(
            {"detail": api_detail},
            status_code=status_code,
            headers=headers,
        )

    services = get_services(request)
    try:
        return services.templates.TemplateResponse(
            request=request,
            name="error.html",
            context={
                "page_title": f"Erreur {status_code} — VigilSite",
                "error_code": status_code,
                "error_title": error_title,
                "error_desc": error_desc,
                "error_cta_label": error_cta_label,
                "error_cta_href": error_cta_href,
            },
            status_code=status_code,
            headers=headers,
        )
    except jinja2.TemplateError:
        logger.warning("Fallback error response used because error.html could not be rendered.")
        return PlainTextResponse(
            content=f"Erreur {status_code} : {error_title}",
            status_code=status_code,
            headers=headers,
        )


def _register_exception_handlers(app: FastAPI) -> None:
    """Attach safe, non-leaking exception handlers across all HTTP error codes."""

    @app.exception_handler(HtmlAuthRedirectError)
    async def _handle_html_auth_redirect(
        request: Request,
        exc: HtmlAuthRedirectError,
    ) -> Response:
        services = get_services(request)
        target = f"/connexion?notice={exc.notice}" if exc.notice else "/connexion"
        response = RedirectResponse(url=target, status_code=303)
        clear_session_cookie(response, services.settings)
        return response

    @app.exception_handler(AuthError)
    async def _handle_auth_error(request: Request, _exc: AuthError) -> Response:
        services = get_services(request)
        if request.url.path.startswith("/api/"):
            return JSONResponse({"detail": "Authentification requise."}, status_code=401)
        response = RedirectResponse(url="/connexion?notice=session_expired", status_code=303)
        clear_session_cookie(response, services.settings)
        return response

    @app.exception_handler(WorkspaceSuspendedError)
    async def _handle_workspace_suspended(
        request: Request,
        _exc: WorkspaceSuspendedError,
    ) -> Response:
        services = get_services(request)
        response = _render_error_response(
            request,
            status_code=403,
            api_detail="Cet espace est temporairement suspendu.",
            error_title="Espace suspendu",
            error_desc=(
                "L'accès à cet espace VigilSite est temporairement suspendu. "
                "Contactez l'équipe VigilSite pour toute question."
            ),
            error_cta_label="Retour à la connexion",
            error_cta_href="/connexion",
        )
        clear_session_cookie(response, services.settings)
        return response

    @app.exception_handler(CsrfError)
    async def _handle_csrf_error(request: Request, _exc: CsrfError) -> Response:
        return _render_error_response(
            request,
            status_code=403,
            api_detail="Jeton de sécurité CSRF manquant ou invalide.",
            error_title="Requête non autorisée",
            error_desc=(
                "Le jeton de sécurité de ce formulaire est manquant ou expiré. "
                "Rechargez la page puis réessayez."
            ),
        )

    @app.exception_handler(ForbiddenError)
    async def _handle_forbidden_error(request: Request, _exc: ForbiddenError) -> Response:
        return _render_error_response(
            request,
            status_code=403,
            api_detail="Accès refusé.",
            error_title="Accès refusé",
            error_desc=(
                "Vous ne disposez pas des droits nécessaires pour accéder à cette ressource."
            ),
        )

    @app.exception_handler(NotFoundError)
    async def _handle_not_found_error(request: Request, _exc: NotFoundError) -> Response:
        return _render_error_response(
            request,
            status_code=404,
            api_detail="Ressource introuvable.",
            error_title="Page introuvable",
            error_desc=(
                "La ressource demandée est introuvable ou ne figure pas dans le catalogue "
                "pré-indexé."
            ),
        )

    @app.exception_handler(QuotaExceededError)
    async def _handle_quota_error(request: Request, exc: QuotaExceededError) -> Response:
        if request.url.path.startswith("/api/"):
            return JSONResponse(
                {
                    "detail": "Le quota de SIRET de cet espace est atteint.",
                    "code": "QUOTA_EXCEEDED",
                    "limit": exc.limit,
                },
                status_code=409,
            )
        return RedirectResponse(url="/offres?reason=quota", status_code=303)

    @app.exception_handler(SwapCapExceededError)
    async def _handle_swap_error(request: Request, _exc: SwapCapExceededError) -> Response:
        if request.url.path.startswith("/api/"):
            return JSONResponse(
                {
                    "detail": "Le plafond de remplacements sur 30 jours est atteint.",
                    "code": "SWAP_CAP_EXCEEDED",
                },
                status_code=409,
            )
        return RedirectResponse(url="/offres?reason=swap_cap", status_code=303)

    @app.exception_handler(ValidationError)
    async def _handle_validation_error(request: Request, exc: ValidationError) -> Response:
        return _render_error_response(
            request,
            status_code=400,
            api_detail=str(exc),
            error_title="Requête invalide",
            error_desc="Les paramètres fournis ne respectent pas le format attendu.",
        )

    @app.exception_handler(RequestValidationError)
    async def _handle_request_validation_error(
        request: Request,
        _exc: RequestValidationError,
    ) -> Response:
        return _render_error_response(
            request,
            status_code=400,
            api_detail="Paramètres de requête invalides.",
            error_title="Requête invalide",
            error_desc="Certains champs soumis sont incomplets ou mal formés.",
        )

    @app.exception_handler(RateLimitExceededError)
    async def _handle_rate_limit_error(
        request: Request,
        exc: RateLimitExceededError,
    ) -> Response:
        headers = (
            {"Retry-After": str(exc.retry_after_seconds)}
            if exc.retry_after_seconds is not None
            else None
        )
        return _render_error_response(
            request,
            status_code=429,
            api_detail="Trop de requêtes. Veuillez patienter avant de réessayer.",
            error_title="Trop de requêtes",
            error_desc="Veuillez patienter quelques instants avant de renouveler cette action.",
            headers=headers,
        )

    @app.exception_handler(PayloadTooLargeError)
    async def _handle_payload_too_large(
        request: Request,
        _exc: PayloadTooLargeError,
    ) -> Response:
        return _render_error_response(
            request,
            status_code=413,
            api_detail="Fichier ou requête trop volumineux.",
            error_title="Requête trop volumineuse",
            error_desc="La taille maximale autorisée pour cette requête est dépassée.",
        )

    @app.exception_handler(CatalogUnavailableError)
    async def _handle_catalog_unavailable(
        request: Request,
        _exc: CatalogUnavailableError,
    ) -> Response:
        return _render_error_response(
            request,
            status_code=503,
            api_detail="Le catalogue ICPE pré-indexé est momentanément indisponible.",
            error_title="Catalogue momentanément indisponible",
            error_desc=(
                "La base pré-indexée Géorisques est en cours de chargement. "
                "Réessayez dans quelques instants."
            ),
        )

    @app.exception_handler(StarletteHTTPException)
    async def _handle_http_exception(
        request: Request,
        exc: StarletteHTTPException,
    ) -> Response:
        status_code = exc.status_code
        if status_code == 403:
            title = "Accès refusé"
            desc = "Vous ne disposez pas des droits nécessaires pour accéder à cette ressource."
            detail = "Accès refusé."
        elif status_code == 404:
            title = "Page introuvable"
            desc = "La page demandée n'existe pas ou a été déplacée."
            detail = "Ressource introuvable."
        elif status_code == 413:
            title = "Fichier trop volumineux"
            max_label = "2 Mo" if request.url.path == "/api/csv/diagnostic" else "512 Ko"
            desc = f"La taille maximale autorisée pour ce fichier CSV est de {max_label}."
            detail = (
                exc.detail
                if isinstance(exc.detail, str)
                else f"Fichier trop volumineux (limite maximale : {max_label})."
            )
        elif status_code == 405:
            title = "Méthode non autorisée"
            desc = "Cette action HTTP n'est pas prise en charge."
            detail = "Méthode HTTP non autorisée."
        else:
            title = "Erreur de requête"
            desc = "La requête n'a pas pu être traitée."
            detail = exc.detail if isinstance(exc.detail, str) else "Requête invalide."

        headers = dict(exc.headers) if exc.headers else None
        return _render_error_response(
            request,
            status_code=status_code,
            api_detail=detail,
            error_title=title,
            error_desc=desc,
            headers=headers,
        )

    @app.exception_handler(Exception)
    async def _handle_unhandled_exception(
        request: Request,
        _exc: Exception,
    ) -> Response:
        # Log server-side diagnostic traceback without ever exposing internals to clients.
        logger.exception("Unhandled server error on path %s", request.url.path)
        return _render_error_response(
            request,
            status_code=500,
            api_detail="Une erreur interne est survenue.",
            error_title="Erreur interne",
            error_desc=(
                "Un incident technique momentané empêche l'affichage de cette page. "
                "Aucune donnée n'a été perdue."
            ),
        )


def create_app(
    settings: Settings | None = None,
    *,
    tenant_repo: TenantRepository | None = None,
    catalog_repo: CatalogRepository | None = None,
    outbound_repo: OutboundRepository | None = None,
    email_sender: EmailSender | None = None,
    rate_limiter: SlidingWindowRateLimiter | None = None,
    pdf_storage_client: Any | None = None,
) -> FastAPI:
    """Build and configure the VigilSite FastAPI application.

    Args:
        settings: Optional validated ``Settings`` instance (loads env by default).
        tenant_repo: Optional injected ``TenantRepository`` for testing/overrides.
        catalog_repo: Optional injected read-only ``CatalogRepository``.
        outbound_repo: Optional injected ``OutboundRepository`` for founder outbound.
        email_sender: Optional injected ``EmailSender``.
        rate_limiter: Optional injected ``SlidingWindowRateLimiter``.

    Returns:
        Configured ``FastAPI`` ASGI application ready for uvicorn or TestClient.
    """
    resolved_settings = settings if settings is not None else Settings()

    resolved_tenant_repo: TenantRepository
    if tenant_repo is not None:
        resolved_tenant_repo = tenant_repo
    elif resolved_settings.tenant_backend == "firestore":
        resolved_tenant_repo = FirestoreTenantRepository(
            project=resolved_settings.gcp_project_id,
            database=resolved_settings.firestore_database,
        )
    else:
        resolved_tenant_repo = MemoryTenantRepository()

    resolved_outbound_repo: OutboundRepository
    if outbound_repo is not None:
        resolved_outbound_repo = outbound_repo
    elif resolved_settings.tenant_backend == "firestore":
        resolved_outbound_repo = FirestoreOutboundRepository(
            project=resolved_settings.gcp_project_id,
            database=resolved_settings.firestore_database,
        )
    else:
        resolved_outbound_repo = MemoryOutboundRepository()

    resolved_email_sender: EmailSender
    if email_sender is not None:
        resolved_email_sender = email_sender
    elif resolved_settings.email_backend == "resend":
        resolved_email_sender = ResendEmailSender(
            api_key=resolved_settings.resend_api_key,
            from_email=resolved_settings.resend_from_email,
        )
    else:
        resolved_email_sender = MemoryEmailSender()

    resolved_rate_limiter = (
        rate_limiter
        if rate_limiter is not None
        else SlidingWindowRateLimiter(enabled=resolved_settings.rate_limit_enabled)
    )

    templates = _create_templates()
    auth_service = AuthService(
        resolved_tenant_repo,
        resolved_email_sender,
        resolved_settings,
        resolved_rate_limiter,
    )
    admin_service = AdminService(resolved_tenant_repo, resolved_settings)
    telemetry_service = TelemetryService(resolved_tenant_repo)

    services = AppServices(
        settings=resolved_settings,
        tenant_repo=resolved_tenant_repo,
        catalog_repo=None,
        outbound_repo=resolved_outbound_repo,
        email_sender=resolved_email_sender,
        rate_limiter=resolved_rate_limiter,
        auth_service=auth_service,
        portfolio_service=None,
        csv_import_service=None,
        digest_service=None,
        admin_service=admin_service,
        telemetry_service=telemetry_service,
        templates=templates,
        owns_catalog_repo=False,
        pdf_storage_client=pdf_storage_client,
    )
    if catalog_repo is not None:
        services.attach_catalog(catalog_repo, owned=False)

    @asynccontextmanager
    async def _lifespan(_fastapi_app: FastAPI) -> AsyncIterator[None]:
        if services.catalog_repo is None:
            loaded = _load_startup_catalog(resolved_settings)
            if loaded is not None:
                services.attach_catalog(loaded, owned=True)
        try:
            yield
        finally:
            if services.owns_catalog_repo and services.catalog_repo is not None:
                close_fn = getattr(services.catalog_repo, "close", None)
                if callable(close_fn):
                    close_fn()
                services.catalog_repo = None
                services.portfolio_service = None
                services.csv_import_service = None
                services.digest_service = None
                services.owns_catalog_repo = False

    # Disable Swagger/ReDoc UIs so no third-party CDN assets or internal schema leaks occur.
    app = FastAPI(
        title="VigilSite Portal",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=_lifespan,
    )
    app.state.services = services

    # Register middlewares in LIFO order:
    # SecurityHeadersMiddleware (outermost) -> AllowedMethodsMiddleware
    # -> MaxRequestBodySizeMiddleware.
    app.add_middleware(MaxRequestBodySizeMiddleware)
    app.add_middleware(AllowedMethodsMiddleware)
    app.add_middleware(SecurityHeadersMiddleware, settings=resolved_settings)

    app.mount(
        "/static",
        StaticFiles(directory=STATIC_DIR, check_dir=False, follow_symlink=False),
        name="static",
    )

    _register_exception_handlers(app)

    def _build_health_response() -> JSONResponse:
        """Build readiness JSON response and schedule non-blocking GCS refresh."""
        ready = False
        if services.catalog_repo is not None:
            try:
                trigger_fn = getattr(services.catalog_repo, "trigger_background_refresh", None)
                if callable(trigger_fn):
                    trigger_fn()
                ready = bool(services.catalog_repo.health_check())
            except VigilSiteError:
                ready = False
        status_code = 200 if ready else 503
        return JSONResponse(
            {"status": "ok" if ready else "degraded", "catalog_ready": ready},
            status_code=status_code,
        )

    @app.api_route("/healthz", methods=["GET", "HEAD"], tags=["ops"])
    async def healthz() -> JSONResponse:
        """Return readiness status of the read-only pre-indexed SQLite catalog."""
        return _build_health_response()

    @app.api_route("/health", methods=["GET", "HEAD"], tags=["ops"])
    async def health() -> JSONResponse:
        """Mirror ``/healthz`` on a non-GFE-reserved path for external uptime checks."""
        return _build_health_response()

    app.include_router(routes_auth.router)
    app.include_router(routes_portal.router)
    app.include_router(routes_csv.router)
    app.include_router(routes_admin.router)
    app.include_router(routes_outbound_admin.router)

    return app
