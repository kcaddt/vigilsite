"""FastAPI dependencies, hardened cookie helpers, CSRF guards, and template contexts.

Enforces server-side authentication strictly from the opaque session cookie,
double-checked founder-admin authorization, same-origin + cryptographic CSRF
verification on all mutations, API rate limiting, and allow-listed flash messages.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Annotated, Any, Final

from fastapi import Depends, Request, Response
from fastapi.templating import Jinja2Templates

from vigilsite.config import Settings
from vigilsite.domain.models import AuthenticatedContext, CatalogMeta
from vigilsite.domain.tiers import TIER_ORDER, TIER_SPECS
from vigilsite.exceptions import (
    AuthError,
    CatalogUnavailableError,
    CsrfError,
    ForbiddenError,
)
from vigilsite.repositories.interfaces import CatalogRepository, TenantRepository
from vigilsite.repositories.outbound_repo import OutboundRepository
from vigilsite.security.csrf import (
    ANON_CSRF_COOKIE_NAME,
    generate_anon_csrf_token,
    generate_csrf_token,
    verify_anon_csrf,
    verify_csrf_token,
    verify_same_origin,
)
from vigilsite.security.rate_limit import SlidingWindowRateLimiter
from vigilsite.security.tokens import hash_ip, is_valid_opaque_token_format
from vigilsite.services.admin_service import AdminService
from vigilsite.services.auth_service import SESSION_TTL_DAYS, AuthService
from vigilsite.services.csv_import_service import CsvImportService
from vigilsite.services.digest_service import DigestService
from vigilsite.services.email_sender import EmailSender
from vigilsite.services.portfolio_service import PortfolioService, PortfolioView
from vigilsite.services.telemetry_service import TelemetryService

SESSION_COOKIE_NAME_PROD: Final[str] = "__Host-session"
SESSION_COOKIE_NAME_DEV: Final[str] = "vigilsite_session"
ANON_CSRF_COOKIE_NAME_PROD: Final[str] = ANON_CSRF_COOKIE_NAME
ANON_CSRF_COOKIE_NAME_DEV: Final[str] = "vigilsite_csrf"

SESSION_COOKIE_MAX_AGE_SECONDS: Final[int] = SESSION_TTL_DAYS * 86_400
ANON_CSRF_COOKIE_MAX_AGE_SECONDS: Final[int] = 3_600

# Allow-listed flash code -> (French display text, UI tone).
# Arbitrary query strings are never reflected to prevent content spoofing.
FLASH_MESSAGES: Final[dict[str, tuple[str, str]]] = {
    "site_added": ("Établissement ajouté à votre veille ICPE.", "success"),
    "sites_added_batch": ("Établissements ajoutés à votre veille ICPE.", "success"),
    "csv_imported": ("Import CSV en lot enregistré dans votre veille ICPE.", "success"),
    "site_removed": ("Établissement retiré de votre veille.", "info"),
    "site_removed_grace": (
        "Établissement retiré (correction rapide : aucun remplacement décompté).",
        "info",
    ),
    "team_req_ok": (
        "Demande d'espace partagé enregistrée. Nous revenons vers vous sous 24 h ouvrées.",
        "success",
    ),
    "digest_saved": ("Préférences d'alertes email enregistrées.", "success"),
    "connector_req_ok": (
        "Votre demande d'intégration a bien été enregistrée.",
        "success",
    ),
    "members_req_ok": (
        "Votre demande de modification des membres a bien été transmise.",
        "success",
    ),
    "close_req_ok": (
        "Votre demande de clôture d'espace a bien été enregistrée pour vérification.",
        "info",
    ),
    "upgrade_req_ok": (
        "Votre demande d'extension a bien été enregistrée. "
        "Nous vous recontactons sous 24 h ouvrées.",
        "success",
    ),
    "rgpd_confirm_invalid": (
        "Saisissez exactement SUPPRIMER en majuscules pour confirmer "
        "la suppression de l'espace gratuit.",
        "warning",
    ),
    "req_updated": ("Statut de la demande mis à jour.", "success"),
    "indep_approved": (
        "Accès indépendant approuvé et espace gratuit créé (5 SIRET). "
        "L'utilisateur peut désormais se connecter sur /connexion.",
        "success",
    ),
    "ws_updated": ("Configuration de l'espace enregistrée.", "success"),
    "dossier_watch_required": (
        "Ajoutez cet établissement à votre portefeuille pour consulter "
        "sa fiche DREAL et son arrêté PDF.",
        "info",
    ),
    "ws_update_error": (
        "Impossible d'enregistrer les modifications de l'espace : "
        "vérifiez les emails saisis et les plafonds.",
        "warning",
    ),
    "diag_deleted": ("Diagnostic supprimé de l'historique.", "info"),
    "outbound_status_updated": ("Statut du lead outbound mis à jour.", "success"),
    "outbound_lead_deleted": ("Lead outbound supprimé définitivement (RGPD).", "info"),
    "outbound_account_added": (
        "Compte cible enregistré dans la rotation outbound.",
        "success",
    ),
    "outbound_action_error": (
        "Action outbound impossible : vérifiez les champs saisis ou rechargez la page.",
        "warning",
    ),
}


class HtmlAuthRedirectError(Exception):
    """Internal control-flow error redirecting unauthenticated HTML views to ``/connexion``."""

    def __init__(self, notice: str | None = None) -> None:
        """Initialize the redirect error with an optional allow-listed notice code.

        Args:
            notice: Optional notice query key (e.g. ``session_expired``).
        """
        self.notice = notice
        super().__init__("Authentication required for HTML view.")


@dataclass
class AppServices:
    """Typed service container attached to ``app.state.services``."""

    settings: Settings
    tenant_repo: TenantRepository
    catalog_repo: CatalogRepository | None
    outbound_repo: OutboundRepository
    email_sender: EmailSender
    rate_limiter: SlidingWindowRateLimiter
    auth_service: AuthService
    portfolio_service: PortfolioService | None
    csv_import_service: CsvImportService | None
    digest_service: DigestService | None
    admin_service: AdminService
    telemetry_service: TelemetryService
    templates: Jinja2Templates
    owns_catalog_repo: bool = False
    pdf_storage_client: Any | None = None

    def attach_catalog(self, catalog_repo: CatalogRepository, *, owned: bool) -> None:
        """Wire a loaded read-only catalog repository into dependent services.

        Args:
            catalog_repo: Ready ``CatalogRepository`` instance.
            owned: Whether the application lifespan should close this repository.
        """
        self.catalog_repo = catalog_repo
        self.owns_catalog_repo = owned
        self.portfolio_service = PortfolioService(self.tenant_repo, catalog_repo)
        self.csv_import_service = CsvImportService(self.tenant_repo, catalog_repo)
        self.digest_service = DigestService(self.tenant_repo, catalog_repo)


def get_services(request: Request) -> AppServices:
    """Return the typed ``AppServices`` container from ``request.app.state``."""
    services: AppServices = request.app.state.services
    return services


def get_catalog_repo(request: Request) -> CatalogRepository:
    """Return the active read-only catalog repository or raise 503.

    Schedules a non-blocking monotonic-throttled background GCS generation check
    when hot-reload is configured on the repository.
    """
    repo = get_services(request).catalog_repo
    if repo is None:
        raise CatalogUnavailableError("Pre-indexed ICPE catalog is unavailable.")
    trigger_fn = getattr(repo, "trigger_background_refresh", None)
    if callable(trigger_fn):
        trigger_fn()
    return repo


def get_portfolio_service(request: Request) -> PortfolioService:
    """Return the active ``PortfolioService`` or raise 503 if catalog is offline."""
    service = get_services(request).portfolio_service
    if service is None:
        raise CatalogUnavailableError("Pre-indexed ICPE catalog is unavailable.")
    return service


def get_csv_import_service(request: Request) -> CsvImportService:
    """Return the active ``CsvImportService`` or raise 503 if catalog is offline."""
    service = get_services(request).csv_import_service
    if service is None:
        raise CatalogUnavailableError("Pre-indexed ICPE catalog is unavailable.")
    return service


def get_digest_service(request: Request) -> DigestService:
    """Return the active ``DigestService`` or raise 503 if catalog is offline."""
    service = get_services(request).digest_service
    if service is None:
        raise CatalogUnavailableError("Pre-indexed ICPE catalog is unavailable.")
    return service


def session_cookie_name(settings: Settings) -> str:
    """Return ``__Host-session`` unless local dev insecure cookies are enabled."""
    if settings.env != "prod" and settings.dev_insecure_cookie:
        return SESSION_COOKIE_NAME_DEV
    return SESSION_COOKIE_NAME_PROD


def anon_csrf_cookie_name(settings: Settings) -> str:
    """Return ``__Host-csrf`` unless local dev insecure cookies are enabled."""
    if settings.env != "prod" and settings.dev_insecure_cookie:
        return ANON_CSRF_COOKIE_NAME_DEV
    return ANON_CSRF_COOKIE_NAME_PROD


def set_session_cookie(response: Response, raw_session_id: str, settings: Settings) -> None:
    """Attach a hardened HttpOnly session cookie (never sets ``Domain``)."""
    response.set_cookie(
        key=session_cookie_name(settings),
        value=raw_session_id,
        max_age=SESSION_COOKIE_MAX_AGE_SECONDS,
        path="/",
        domain=None,
        secure=settings.cookie_secure,
        httponly=True,
        samesite="lax",
    )


def clear_session_cookie(response: Response, settings: Settings) -> None:
    """Expire and remove the session cookie from the client."""
    response.delete_cookie(
        key=session_cookie_name(settings),
        path="/",
        domain=None,
        secure=settings.cookie_secure,
        httponly=True,
        samesite="lax",
    )


def set_anon_csrf_cookie(response: Response, token: str, settings: Settings) -> None:
    """Attach the pre-authentication double-submit CSRF cookie."""
    response.set_cookie(
        key=anon_csrf_cookie_name(settings),
        value=token,
        max_age=ANON_CSRF_COOKIE_MAX_AGE_SECONDS,
        path="/",
        domain=None,
        secure=settings.cookie_secure,
        httponly=True,
        samesite="lax",
    )


def get_or_create_anon_csrf_token(request: Request, settings: Settings) -> tuple[str, bool]:
    """Read an existing valid pre-auth CSRF cookie or generate a fresh one.

    Args:
        request: Incoming FastAPI request.
        settings: Application settings.

    Returns:
        Tuple of ``(token, should_set_cookie)``.
    """
    existing = request.cookies.get(anon_csrf_cookie_name(settings))
    if existing and is_valid_opaque_token_format(existing):
        return existing, False
    return generate_anon_csrf_token(), True


def resolve_flash_message(flash_code: str | None) -> tuple[str | None, str]:
    """Map an allow-listed query flash key to a safe French message and tone."""
    if not flash_code:
        return None, "info"
    resolved = FLASH_MESSAGES.get(flash_code.strip())
    if resolved is None:
        return None, "info"
    return resolved


def enforce_api_rate_limit(
    request: Request,
    *,
    scope: str,
    subject: str,
    limit: int,
    window_seconds: int = 60,
) -> None:
    """Enforce sliding-window rate limiting on authenticated API endpoints.

    Args:
        request: Incoming request carrying ``AppServices``.
        scope: Logical endpoint bucket prefix (e.g. ``api:catalog_search``).
        subject: Identifier to hash (e.g. ``user_id`` or client IP).
        limit: Max hits allowed per ``window_seconds``.
        window_seconds: Sliding window size in seconds.
    """
    services = get_services(request)
    if not services.settings.rate_limit_enabled:
        return
    subject_hash = hash_ip(subject, services.settings.session_hmac_key)
    services.rate_limiter.check_and_record(
        f"{scope}:{subject_hash}",
        limit=limit,
        window_seconds=window_seconds,
    )


def require_authenticated_member(request: Request) -> AuthenticatedContext:
    """Resolve and enforce an active server-side session from the session cookie.

    Never reads ``workspace_id`` or ``user_id`` from query strings, headers, or
    request bodies. Raises ``AuthError`` (JSON 401) for ``/api/*`` routes and
    ``HtmlAuthRedirectError`` (303 to ``/connexion``) for browser HTML routes.

    Args:
        request: Incoming FastAPI request.

    Returns:
        Server-verified ``AuthenticatedContext``.

    Raises:
        AuthError: For unauthenticated ``/api/*`` calls.
        HtmlAuthRedirectError: For unauthenticated HTML page/form requests.
    """
    services = get_services(request)
    cookie_key = session_cookie_name(services.settings)
    raw_session_id = request.cookies.get(cookie_key)
    ctx = services.auth_service.authenticate_session(raw_session_id)
    if ctx is not None:
        return ctx

    if request.url.path.startswith("/api/"):
        raise AuthError("Authentification requise.")

    notice = "session_expired" if raw_session_id else None
    raise HtmlAuthRedirectError(notice=notice)


def require_founder_admin(
    request: Request,
    ctx: Annotated[AuthenticatedContext, Depends(require_authenticated_member)],
) -> AuthenticatedContext:
    """Enforce double-checked founder-admin authorization (fail-closed 403).

    Args:
        request: Incoming FastAPI request.
        ctx: Server-verified authenticated session context.

    Returns:
        The verified founder ``AuthenticatedContext``.

    Raises:
        ForbiddenError: Whenever the allowlist is empty or excludes the caller.
    """
    services = get_services(request)
    if not (ctx.is_founder_admin and services.settings.is_founder_admin(ctx.user.email_canonical)):
        raise ForbiddenError("Accès réservé à l'administration VigilSite.")
    return ctx


async def require_csrf(
    request: Request,
    ctx: Annotated[AuthenticatedContext, Depends(require_authenticated_member)],
) -> None:
    """Verify same-origin headers and session-bound HMAC CSRF token on ``POST``.

    Accepts the token via ``X-CSRF-Token`` header or ``csrf_token`` form field.

    Args:
        request: Incoming state-changing FastAPI request.
        ctx: Server-verified authenticated session context.

    Raises:
        CsrfError: If origin verification or cryptographic token check fails.
    """
    services = get_services(request)
    verify_same_origin(
        request.headers.get("origin"),
        request.headers.get("referer"),
        services.settings.normalized_app_base_url,
    )

    submitted: str | None = request.headers.get("x-csrf-token")
    if submitted is None:
        form = await request.form(max_files=0, max_fields=30, max_part_size=64 * 1024)
        raw_field = form.get("csrf_token")
        submitted = raw_field if isinstance(raw_field, str) else None

    verify_csrf_token(
        submitted,
        ctx.session.csrf_secret,
        services.settings.csrf_secret,
    )


async def require_anon_csrf(request: Request) -> None:
    """Verify same-origin headers and pre-auth double-submit CSRF cookie + form.

    Protects ``POST /connexion`` and ``POST /auth/verify`` against login CSRF.

    Args:
        request: Incoming pre-authentication ``POST`` request.

    Raises:
        CsrfError: If origin verification or double-submit CSRF check fails.
    """
    services = get_services(request)
    verify_same_origin(
        request.headers.get("origin"),
        request.headers.get("referer"),
        services.settings.normalized_app_base_url,
    )

    cookie_val = request.cookies.get(anon_csrf_cookie_name(services.settings))
    # Fail closed before parsing request body so unauthenticated callers cannot
    # force multipart form buffering without a valid pre-auth CSRF cookie.
    if not cookie_val or not is_valid_opaque_token_format(cookie_val):
        raise CsrfError("Missing or malformed pre-authentication CSRF cookie.")

    form_val: str | None = request.headers.get("x-csrf-token")
    if form_val is None:
        form = await request.form(max_files=0, max_fields=10, max_part_size=64 * 1024)
        raw_field = form.get("csrf_token")
        form_val = raw_field if isinstance(raw_field, str) else None

    verify_anon_csrf(cookie_val, form_val)


def build_portal_context(
    request: Request,
    ctx: AuthenticatedContext,
    *,
    active_nav: str,
    page_title: str,
    page_subtitle: str,
    status_filter: str = "ALL",
    flash_message: str | None = None,
    flash_tone: str = "info",
    portfolio_view: PortfolioView | None = None,
) -> dict[str, Any]:
    """Assemble the locked shared Jinja2 template context for portal views.

    Args:
        request: Incoming FastAPI request.
        ctx: Server-verified authenticated session context.
        active_nav: Active sidebar navigation key.
        page_title: Primary French view heading.
        page_subtitle: Secondary French view subtitle.
        status_filter: Active portfolio quick-filter key (default ``"ALL"``).
        flash_message: Optional safe banner message text.
        flash_tone: Visual tone (``info``, ``success``, ``warning``, ``danger``).
        portfolio_view: Optional pre-computed ``PortfolioView`` to avoid duplicate work.

    Returns:
        Dictionary matching the shared ``web-backend`` / ``web-frontend`` contract.
    """
    services = get_services(request)
    portfolio_service = get_portfolio_service(request)
    catalog_repo = get_catalog_repo(request)

    view = portfolio_view or portfolio_service.get_portfolio_view(ctx)
    members_count = len(services.tenant_repo.list_workspace_members(ctx.workspace.workspace_id))
    diagnostic_runs_count = len(
        services.tenant_repo.list_diagnostic_runs(ctx.workspace.workspace_id, limit=50)
    )
    catalog_meta: CatalogMeta = catalog_repo.get_meta()
    csrf_token = generate_csrf_token(ctx.session.csrf_secret, services.settings.csrf_secret)

    return {
        "ctx": ctx,
        "csrf_token": csrf_token,
        "active_nav": active_nav,
        "status_filter": status_filter,
        "page_title": page_title,
        "page_subtitle": page_subtitle,
        "kpis": view.kpis,
        "swap_status": view.swap_status,
        "members_count": members_count,
        "diagnostic_runs_count": diagnostic_runs_count,
        "catalog_meta": catalog_meta,
        "pdf_mirror_enabled": services.settings.pdf_mirror_enabled,
        "flash_message": flash_message,
        "flash_tone": flash_tone,
        "tiers": TIER_SPECS,
        "tier_order": TIER_ORDER,
    }
