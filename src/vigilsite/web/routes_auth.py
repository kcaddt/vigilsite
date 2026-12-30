"""Authentication routes for passwordless Magic Link login and logout.

Enforces anti-Safe-Links read-only ``GET /auth/verify``, atomic single-use
``POST /auth/verify``, double-submit anonymous CSRF protection, strict
corporate email policy, and safe cookie lifecycle management.
"""

from __future__ import annotations

from typing import Annotated, Any, Final

from fastapi import APIRouter, Depends, Form, Query, Request, Response
from fastapi.responses import JSONResponse, RedirectResponse

from vigilsite.domain.models import normalize_auth_next, normalize_auth_source
from vigilsite.exceptions import (
    BlockedEmailDomainError,
    DomainWorkspaceCapError,
    InvalidOrExpiredTokenError,
    RateLimitExceededError,
    ValidationError,
    WorkspaceSuspendedError,
)
from vigilsite.security.rate_limit import extract_client_ip
from vigilsite.security.tokens import mask_email
from vigilsite.services.email_sender import EmailDeliveryError
from vigilsite.web.dependencies import (
    clear_session_cookie,
    enforce_api_rate_limit,
    get_or_create_anon_csrf_token,
    get_services,
    require_anon_csrf,
    require_authenticated_member,
    require_csrf,
    session_cookie_name,
    set_anon_csrf_cookie,
    set_session_cookie,
)

router = APIRouter(tags=["auth"])

_NOTICE_BANNERS: Final[dict[str, tuple[str, str]]] = {
    "session_expired": (
        "Votre session a expiré. Saisissez votre adresse professionnelle pour "
        "recevoir un nouveau lien de connexion.",
        "warning",
    ),
    "logged_out": (
        "Vous avez bien été déconnecté de votre espace VigilSite.",
        "info",
    ),
    "deleted_rgpd": (
        "Votre espace gratuit et sa liste de surveillance ont été définitivement "
        "supprimés conformément à votre demande RGPD.",
        "success",
    ),
    "indep_req_ok": (
        "Votre demande d'accès indépendant a bien été transmise. "
        "Nous l'examinons sous 24 h ouvrées.",
        "success",
    ),
}


def _auth_context(
    *,
    auth_step: str,
    anon_csrf_token: str,
    email_value: str = "",
    email_error: str | None = None,
    show_independent_fallback: bool = False,
    context_banner: str | None = None,
    context_tone: str = "info",
    sent_email_masked: str = "",
    sent_email_raw: str = "",
    auth_source: str = "",
    auth_next: str = "",
    domain_cap_host: str = "",
    suspended_email_masked: str = "",
    verify_token: str = "",
    verify_email_masked: str = "",
) -> dict[str, Any]:
    """Build the locked ``auth.html`` template context dictionary."""
    return {
        "page_title": "Connexion — VigilSite",
        "auth_step": auth_step,
        "anon_csrf_token": anon_csrf_token,
        "email_value": email_value,
        "email_error": email_error,
        "show_independent_fallback": show_independent_fallback,
        "context_banner": context_banner,
        "context_tone": context_tone,
        "sent_email_masked": sent_email_masked,
        "sent_email_raw": sent_email_raw,
        "auth_source": auth_source,
        "auth_next": auth_next,
        "domain_cap_host": domain_cap_host,
        "suspended_email_masked": suspended_email_masked,
        "verify_token": verify_token,
        "verify_email_masked": verify_email_masked,
    }


def _render_auth(
    request: Request,
    context: dict[str, Any],
    *,
    status_code: int = 200,
    headers: dict[str, str] | None = None,
    set_csrf_token: str | None = None,
) -> Response:
    """Render ``auth.html`` and optionally attach the pre-auth CSRF cookie."""
    services = get_services(request)
    response = services.templates.TemplateResponse(
        request=request,
        name="auth.html",
        context=context,
        status_code=status_code,
        headers=headers,
    )
    if set_csrf_token is not None:
        set_anon_csrf_cookie(response, set_csrf_token, services.settings)
    return response


def _resolve_client_ip(request: Request) -> str:
    """Resolve client IP trusting ``CF-Connecting-IP`` only with verified origin secret."""
    services = get_services(request)
    direct_host = request.client.host if request.client is not None else None
    cf_secret = services.settings.cf_origin_secret.strip()
    return extract_client_ip(
        request.headers,
        direct_host,
        trust_cf_header=bool(services.settings.is_prod and cf_secret),
        cf_origin_secret=cf_secret or None,
        trust_rightmost_xff=services.settings.is_prod,
    )


@router.get("/connexion")
async def get_connexion(
    request: Request,
    notice: Annotated[str | None, Query()] = None,
    source: Annotated[str | None, Query()] = None,
    next: Annotated[str | None, Query()] = None,
) -> Response:
    """Render the standalone Magic Link login page (or bounce already-signed-in users)."""
    services = get_services(request)
    clean_next = normalize_auth_next(next) or ""

    raw_session_id = request.cookies.get(session_cookie_name(services.settings))
    if raw_session_id:
        existing_ctx = services.auth_service.authenticate_session(raw_session_id)
        if existing_ctx is not None:
            target = "/diagnostic" if clean_next == "diagnostic" else "/"
            return RedirectResponse(url=target, status_code=303)

    anon_token, must_set = get_or_create_anon_csrf_token(request, services.settings)
    clean_source = normalize_auth_source(source) or (
        "diag_csv" if clean_next == "diagnostic" else ""
    )

    banner: str | None = None
    tone = "info"
    if notice:
        matched = _NOTICE_BANNERS.get(notice.strip())
        if matched is not None:
            banner, tone = matched

    ctx = _auth_context(
        auth_step="login",
        anon_csrf_token=anon_token,
        show_independent_fallback=True,
        context_banner=banner,
        context_tone=tone,
        auth_source=clean_source,
        auth_next=clean_next,
    )
    services.telemetry_service.record(
        event_name="auth_login_viewed",
        route_template="/connexion",
        source=clean_source or None,
    )
    return _render_auth(
        request,
        ctx,
        status_code=200,
        set_csrf_token=anon_token if must_set else None,
    )


@router.post("/connexion", dependencies=[Depends(require_anon_csrf)])
async def post_connexion(
    request: Request,
    email: Annotated[str, Form()] = "",
    source: Annotated[str, Form()] = "",
    next_action: Annotated[str, Form()] = "",
) -> Response:
    """Validate a corporate (or approved independent) email and send a Magic Link."""
    services = get_services(request)
    anon_token, must_set = get_or_create_anon_csrf_token(request, services.settings)
    csrf_to_set = anon_token if must_set else None
    cleaned_email = email.strip()
    clean_source = normalize_auth_source(source) or ""
    clean_next = normalize_auth_next(next_action) or ""

    client_ip = _resolve_client_ip(request)

    try:
        result = services.auth_service.request_magic_link(
            cleaned_email,
            client_ip=client_ip,
            source=clean_source or None,
            next_action=clean_next or None,
        )
    except BlockedEmailDomainError as exc:
        if exc.kind == "restricted":
            services.telemetry_service.record(
                event_name="auth_blocked_freemail",
                route_template="/connexion",
                source=clean_source or None,
                reason="restricted",
            )
            return _render_auth(
                request,
                _auth_context(
                    auth_step="login",
                    anon_csrf_token=anon_token,
                    email_value=cleaned_email,
                    email_error=(
                        "Accès en pré-lancement temporairement restreint aux comptes autorisés. "
                        "L'ouverture au public sera annoncée prochainement sur vigilsite.com."
                    ),
                    show_independent_fallback=False,
                    auth_source=clean_source,
                    auth_next=clean_next,
                ),
                status_code=403,
                set_csrf_token=csrf_to_set,
            )
        if exc.kind == "disposable":
            msg = (
                "Les adresses temporaires ou jetables ne sont pas acceptées. "
                "Utilisez votre adresse professionnelle nominative."
            )
        else:
            msg = (
                "Les adresses personnelles grand public ne sont pas acceptées. "
                "Utilisez votre adresse professionnelle."
            )
        services.telemetry_service.record(
            event_name="auth_blocked_freemail",
            route_template="/connexion",
            source=clean_source or None,
            reason="disposable" if exc.kind == "disposable" else "freemail",
        )
        return _render_auth(
            request,
            _auth_context(
                auth_step="login",
                anon_csrf_token=anon_token,
                email_value=cleaned_email,
                email_error=msg,
                show_independent_fallback=True,
                auth_source=clean_source,
                auth_next=clean_next,
            ),
            status_code=400,
            set_csrf_token=csrf_to_set,
        )
    except DomainWorkspaceCapError as exc:
        services.telemetry_service.record(
            event_name="auth_domain_cap_hit",
            route_template="/connexion",
            source=clean_source or None,
            reason="domain_cap",
        )
        return _render_auth(
            request,
            _auth_context(
                auth_step="domain_cap",
                anon_csrf_token=anon_token,
                domain_cap_host=exc.domain,
                auth_source=clean_source,
                auth_next=clean_next,
            ),
            status_code=403,
            set_csrf_token=csrf_to_set,
        )
    except WorkspaceSuspendedError:
        return _render_auth(
            request,
            _auth_context(
                auth_step="suspended",
                anon_csrf_token=anon_token,
                suspended_email_masked=mask_email(cleaned_email),
                auth_source=clean_source,
                auth_next=clean_next,
            ),
            status_code=403,
            set_csrf_token=csrf_to_set,
        )
    except RateLimitExceededError as exc:
        headers = (
            {"Retry-After": str(exc.retry_after_seconds)}
            if exc.retry_after_seconds is not None
            else None
        )
        return _render_auth(
            request,
            _auth_context(
                auth_step="login",
                anon_csrf_token=anon_token,
                email_value=cleaned_email,
                email_error=(
                    "Trop de demandes de connexion sur cette période. "
                    "Veuillez patienter quelques minutes avant de réessayer."
                ),
                auth_source=clean_source,
                auth_next=clean_next,
            ),
            status_code=429,
            headers=headers,
            set_csrf_token=csrf_to_set,
        )
    except ValidationError:
        return _render_auth(
            request,
            _auth_context(
                auth_step="login",
                anon_csrf_token=anon_token,
                email_value=cleaned_email,
                email_error="Saisissez une adresse email professionnelle valide.",
                auth_source=clean_source,
                auth_next=clean_next,
            ),
            status_code=400,
            set_csrf_token=csrf_to_set,
        )
    except EmailDeliveryError:
        return _render_auth(
            request,
            _auth_context(
                auth_step="login",
                anon_csrf_token=anon_token,
                email_value=cleaned_email,
                email_error=(
                    "L'envoi de l'email de connexion est momentanément indisponible. "
                    "Veuillez réessayer dans un instant."
                ),
                auth_source=clean_source,
                auth_next=clean_next,
            ),
            status_code=502,
            set_csrf_token=csrf_to_set,
        )

    services.telemetry_service.record(
        event_name="auth_magic_requested",
        route_template="/connexion",
        source=clean_source or None,
    )
    return _render_auth(
        request,
        _auth_context(
            auth_step="sent",
            anon_csrf_token=anon_token,
            email_value=cleaned_email,
            sent_email_masked=result.email_masked,
            sent_email_raw=cleaned_email,
            auth_source=clean_source,
            auth_next=clean_next,
        ),
        status_code=200,
        set_csrf_token=csrf_to_set,
    )


@router.post("/connexion/demande-independant", dependencies=[Depends(require_anon_csrf)])
async def post_independent_access_request(
    request: Request,
    email: Annotated[str, Form()] = "",
    workspace_name: Annotated[str, Form()] = "",
    note: Annotated[str, Form()] = "",
    website: Annotated[str, Form()] = "",
) -> Response:
    """Accept an independent user access request from the ``/connexion`` modal."""
    services = get_services(request)
    wants_json = "application/json" in (request.headers.get("accept") or "").lower()
    success_msg = (
        "Votre demande a bien été transmise. Nous vérifions votre accès sous 24 h ouvrées "
        "avant activation de votre espace."
    )

    # Silent honeypot absorption: bots filling the hidden website field get 200 without writes.
    if website.strip():
        if wants_json:
            return JSONResponse({"ok": True, "message": success_msg})
        return RedirectResponse(url="/connexion?notice=indep_req_ok", status_code=303)

    client_ip = _resolve_client_ip(request)
    try:
        services.auth_service.submit_independent_access_request(
            raw_email=email,
            workspace_name=workspace_name,
            note=note,
            client_ip=client_ip,
        )
    except RateLimitExceededError as exc:
        headers = (
            {"Retry-After": str(exc.retry_after_seconds)}
            if exc.retry_after_seconds is not None
            else None
        )
        detail = (
            "Une demande a déjà été enregistrée récemment pour cette adresse ou connexion. "
            "Veuillez patienter avant de réessayer."
        )
        if wants_json:
            return JSONResponse({"detail": detail}, status_code=429, headers=headers)
        anon_token, must_set = get_or_create_anon_csrf_token(request, services.settings)
        return _render_auth(
            request,
            _auth_context(
                auth_step="login",
                anon_csrf_token=anon_token,
                email_value=email.strip(),
                email_error=detail,
                show_independent_fallback=True,
            ),
            status_code=429,
            headers=headers,
            set_csrf_token=anon_token if must_set else None,
        )
    except BlockedEmailDomainError:
        detail = "Les adresses email temporaires ou jetables ne sont pas acceptées."
        if wants_json:
            return JSONResponse({"detail": detail}, status_code=400)
        anon_token, must_set = get_or_create_anon_csrf_token(request, services.settings)
        return _render_auth(
            request,
            _auth_context(
                auth_step="login",
                anon_csrf_token=anon_token,
                email_value=email.strip(),
                email_error=detail,
                show_independent_fallback=True,
            ),
            status_code=400,
            set_csrf_token=anon_token if must_set else None,
        )
    except ValidationError as exc:
        raw_err = str(exc)
        if "SIRET" in raw_err:
            detail = "N'indiquez pas de numéro SIRET à 14 chiffres dans votre demande d'accès."
        elif "nom d'espace" in raw_err:
            detail = raw_err
        else:
            detail = "Vérifiez votre adresse email et le nom d'espace saisi (2 à 80 caractères)."
        if wants_json:
            return JSONResponse({"detail": detail}, status_code=400)
        anon_token, must_set = get_or_create_anon_csrf_token(request, services.settings)
        return _render_auth(
            request,
            _auth_context(
                auth_step="login",
                anon_csrf_token=anon_token,
                email_value=email.strip(),
                email_error=detail,
                show_independent_fallback=True,
            ),
            status_code=400,
            set_csrf_token=anon_token if must_set else None,
        )

    services.telemetry_service.record(
        event_name="indep_access_requested",
        route_template="/connexion/demande-independant",
    )
    if wants_json:
        return JSONResponse({"ok": True, "message": success_msg})
    return RedirectResponse(url="/connexion?notice=indep_req_ok", status_code=303)


@router.get("/auth/verify")
async def get_auth_verify(
    request: Request,
    t: Annotated[str, Query()] = "",
) -> Response:
    """Inspect a Magic Link strictly read-only (anti-Safe-Links/Mimecast prefetch)."""
    enforce_api_rate_limit(
        request,
        scope="auth:verify",
        subject=_resolve_client_ip(request),
        limit=30,
        window_seconds=900,
    )
    services = get_services(request)
    anon_token, must_set = get_or_create_anon_csrf_token(request, services.settings)
    csrf_to_set = anon_token if must_set else None

    inspection = services.auth_service.inspect_magic_link(t.strip())
    if inspection.is_valid:
        return _render_auth(
            request,
            _auth_context(
                auth_step="verify",
                anon_csrf_token=anon_token,
                verify_token=t.strip(),
                verify_email_masked=inspection.email_masked or "",
            ),
            status_code=200,
            set_csrf_token=csrf_to_set,
        )

    return _render_auth(
        request,
        _auth_context(
            auth_step="expired",
            anon_csrf_token=anon_token,
        ),
        status_code=400,
        set_csrf_token=csrf_to_set,
    )


@router.post("/auth/verify", dependencies=[Depends(require_anon_csrf)])
async def post_auth_verify(
    request: Request,
    token: Annotated[str, Form()] = "",
) -> Response:
    """Atomically consume a Magic Link on ``POST``, set session cookie, and redirect."""
    enforce_api_rate_limit(
        request,
        scope="auth:verify",
        subject=_resolve_client_ip(request),
        limit=30,
        window_seconds=900,
    )
    services = get_services(request)
    anon_token, must_set = get_or_create_anon_csrf_token(request, services.settings)
    csrf_to_set = anon_token if must_set else None

    try:
        raw_session_id, auth_ctx = services.auth_service.verify_magic_link_post(token.strip())
    except InvalidOrExpiredTokenError:
        return _render_auth(
            request,
            _auth_context(
                auth_step="expired",
                anon_csrf_token=anon_token,
            ),
            status_code=400,
            set_csrf_token=csrf_to_set,
        )
    except BlockedEmailDomainError as exc:
        if exc.kind == "restricted":
            services.telemetry_service.record(
                event_name="auth_blocked_freemail",
                route_template="/auth/verify",
                reason="restricted",
            )
            return _render_auth(
                request,
                _auth_context(
                    auth_step="login",
                    anon_csrf_token=anon_token,
                    email_error=(
                        "Accès en pré-lancement temporairement restreint aux comptes autorisés. "
                        "L'ouverture au public sera annoncée prochainement sur vigilsite.com."
                    ),
                    show_independent_fallback=False,
                ),
                status_code=403,
                set_csrf_token=csrf_to_set,
            )
        return _render_auth(
            request,
            _auth_context(
                auth_step="login",
                anon_csrf_token=anon_token,
                email_error=(
                    "Cette adresse email n'est pas autorisée. "
                    "Utilisez votre adresse professionnelle."
                ),
                show_independent_fallback=True,
            ),
            status_code=400,
            set_csrf_token=csrf_to_set,
        )
    except DomainWorkspaceCapError as exc:
        return _render_auth(
            request,
            _auth_context(
                auth_step="domain_cap",
                anon_csrf_token=anon_token,
                domain_cap_host=exc.domain,
            ),
            status_code=403,
            set_csrf_token=csrf_to_set,
        )
    except WorkspaceSuspendedError:
        return _render_auth(
            request,
            _auth_context(
                auth_step="suspended",
                anon_csrf_token=anon_token,
            ),
            status_code=403,
            set_csrf_token=csrf_to_set,
        )

    services.telemetry_service.record(
        event_name="auth_login_succeeded",
        route_template="/auth/verify",
        workspace_id=auth_ctx.workspace.workspace_id,
        tier=auth_ctx.workspace.tier,
        is_founder=auth_ctx.is_founder_admin,
        source=auth_ctx.login_source,
    )
    redirect_target = "/diagnostic" if auth_ctx.post_login_action == "diagnostic" else "/"
    response = RedirectResponse(url=redirect_target, status_code=303)
    set_session_cookie(response, raw_session_id, services.settings)
    return response


@router.post(
    "/auth/logout",
    dependencies=[Depends(require_authenticated_member), Depends(require_csrf)],
)
async def post_auth_logout(request: Request) -> Response:
    """Revoke the active server-side session, clear the cookie, and redirect."""
    services = get_services(request)
    raw_session_id = request.cookies.get(session_cookie_name(services.settings))
    services.auth_service.logout(raw_session_id)

    response = RedirectResponse(url="/connexion?notice=logged_out", status_code=303)
    clear_session_cookie(response, services.settings)
    return response
