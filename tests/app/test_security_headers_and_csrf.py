"""Unit and integration tests for CSRF protection and HTTP security headers."""

from __future__ import annotations

import secrets

import pytest
from fastapi import FastAPI
from fastapi.responses import PlainTextResponse
from fastapi.testclient import TestClient

from vigilsite.config import Settings
from vigilsite.exceptions import CsrfError
from vigilsite.security.csrf import (
    generate_anon_csrf_token,
    generate_csrf_token,
    verify_anon_csrf,
    verify_csrf_token,
    verify_same_origin,
)
from vigilsite.security.headers import STRICT_CSP, SecurityHeadersMiddleware


def _build_test_app(settings: Settings) -> FastAPI:
    """Create a minimal FastAPI app wrapped with ``SecurityHeadersMiddleware``."""
    app = FastAPI()
    app.add_middleware(SecurityHeadersMiddleware, settings=settings)

    @app.get("/portal")
    def portal_view() -> PlainTextResponse:
        return PlainTextResponse("ok")

    @app.get("/static/portal.css")
    def static_asset() -> PlainTextResponse:
        return PlainTextResponse("body {}", media_type="text/css")

    return app


class TestSessionBoundCsrf:
    """Verify HMAC-SHA256 session-bound CSRF token generation and verification."""

    def test_valid_session_csrf_token_passes(self) -> None:
        session_key = secrets.token_urlsafe(32)
        app_key = secrets.token_urlsafe(32)
        token = generate_csrf_token(session_key, app_key)
        assert len(token) == 64
        verify_csrf_token(token, session_key, app_key)

    def test_missing_or_tampered_session_csrf_token_rejected(self) -> None:
        session_key = secrets.token_urlsafe(32)
        other_session_key = secrets.token_urlsafe(32)
        app_key = secrets.token_urlsafe(32)
        token = generate_csrf_token(session_key, app_key)

        for bad_value in (
            None,
            "",
            "invalid-token",
            token[:-1] + ("0" if token[-1] != "0" else "1"),
        ):
            with pytest.raises(CsrfError):
                verify_csrf_token(bad_value, session_key, app_key)

        # Token bound to session A cannot be replayed on session B.
        with pytest.raises(CsrfError):
            verify_csrf_token(token, other_session_key, app_key)


class TestAnonymousDoubleSubmitCsrf:
    """Verify pre-auth double-submit CSRF cookie + form token checks."""

    def test_matching_anon_csrf_tokens_pass(self) -> None:
        tok = generate_anon_csrf_token()
        verify_anon_csrf(tok, tok)

    def test_mismatched_missing_or_weak_anon_csrf_rejected(self) -> None:
        tok_a = generate_anon_csrf_token()
        tok_b = generate_anon_csrf_token()

        with pytest.raises(CsrfError):
            verify_anon_csrf(tok_a, tok_b)
        with pytest.raises(CsrfError):
            verify_anon_csrf(None, tok_a)
        with pytest.raises(CsrfError):
            verify_anon_csrf(tok_a, None)
        with pytest.raises(CsrfError):
            verify_anon_csrf("", "")
        # Rejects attacker-chosen weak/short values even when identical.
        with pytest.raises(CsrfError):
            verify_anon_csrf("weak", "weak")


class TestSameOriginVerification:
    """Verify Origin/Referer checks against cross-site and spoofed origins."""

    def test_exact_same_origin_and_referer_allowed(self) -> None:
        expected = "https://app.vigilsite.com"
        verify_same_origin("https://app.vigilsite.com", None, expected)
        verify_same_origin("https://app.vigilsite.com:443", None, expected)
        verify_same_origin(None, "https://app.vigilsite.com/connexion?next=/", expected)
        # Missing both headers allowed by default (defense-in-depth with CSRF token).
        verify_same_origin(None, None, expected)

    def test_missing_headers_rejected_when_strict_mode_enabled(self) -> None:
        with pytest.raises(CsrfError):
            verify_same_origin(None, None, "https://app.vigilsite.com", require_header=True)

    @pytest.mark.parametrize(
        "origin,referer",
        [
            ("https://evil.example", None),
            ("null", None),
            ("", None),
            ("http://app.vigilsite.com", None),
            ("https://app.vigilsite.com:8443", None),
            ("https://app.vigilsite.com.evil.com", None),
            ("https://app.vigilsite.com@evil.com", None),
            (None, "https://evil.example/phish"),
            (None, "http://app.vigilsite.com/connexion"),
            (None, ""),
        ],
    )
    def test_cross_site_or_spoofed_origin_and_referer_rejected(
        self,
        origin: str | None,
        referer: str | None,
    ) -> None:
        with pytest.raises(CsrfError):
            verify_same_origin(origin, referer, "https://app.vigilsite.com")


class TestSecurityHeadersMiddleware:
    """Verify strict CSP, clickjacking, MIME, referrer, permissions, cache, and HSTS headers."""

    def test_non_static_route_in_test_env_sets_strict_headers_without_hsts(self) -> None:
        settings = Settings(
            env="test",
            app_base_url="http://127.0.0.1:8000",
            session_hmac_key=secrets.token_urlsafe(32),
            csrf_secret=secrets.token_urlsafe(32),
        )
        client = TestClient(_build_test_app(settings))
        response = client.get("/portal")

        assert response.status_code == 200
        assert response.headers["content-security-policy"] == STRICT_CSP
        assert "unsafe-inline" not in response.headers["content-security-policy"]
        assert "unsafe-eval" not in response.headers["content-security-policy"]
        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.headers["x-frame-options"] == "DENY"
        assert response.headers["referrer-policy"] == "strict-origin-when-cross-origin"
        assert (
            response.headers["permissions-policy"]
            == "camera=(), microphone=(), geolocation=(), payment=()"
        )
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["x-robots-tag"] == "noindex, nofollow"
        assert "strict-transport-security" not in response.headers

    def test_static_route_sets_public_cache_control(self) -> None:
        settings = Settings(
            env="test",
            app_base_url="http://127.0.0.1:8000",
            session_hmac_key=secrets.token_urlsafe(32),
            csrf_secret=secrets.token_urlsafe(32),
        )
        client = TestClient(_build_test_app(settings))
        response = client.get("/static/portal.css")

        assert response.status_code == 200
        assert response.headers["cache-control"] == "public, max-age=3600"
        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.headers["content-security-policy"] == STRICT_CSP

    def test_static_404_falls_back_to_no_store(self) -> None:
        settings = Settings(
            env="test",
            app_base_url="http://127.0.0.1:8000",
            session_hmac_key=secrets.token_urlsafe(32),
            csrf_secret=secrets.token_urlsafe(32),
        )
        client = TestClient(_build_test_app(settings))
        response = client.get("/static/missing.css")

        assert response.status_code == 404
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["content-security-policy"] == STRICT_CSP

    def test_prod_env_enables_hsts_header(self) -> None:
        settings = Settings(
            env="prod",
            app_base_url="https://app.vigilsite.com",
            session_hmac_key=secrets.token_urlsafe(32),
            csrf_secret=secrets.token_urlsafe(32),
            resend_api_key=secrets.token_urlsafe(24),
            resend_from_email="VigilSite <noreply@vigilsite.com>",
            founder_admin_emails="founder@vigilsite.com",
            dev_insecure_cookie=False,
        )
        client = TestClient(_build_test_app(settings))
        response = client.get("/portal")

        assert response.status_code == 200
        assert (
            response.headers["strict-transport-security"] == "max-age=31536000; includeSubDomains"
        )
        assert response.headers["cache-control"] == "no-store"
