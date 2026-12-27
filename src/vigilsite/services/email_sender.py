"""Transactional email delivery protocol and Resend / in-memory implementations.

Provides Jinja2 auto-escaped French transactional emails for Magic Links,
scheduled monitoring digests, and founder Canary notifications. Raw Magic Link
tokens, API credentials, and recipient PII are never written to logs.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Collection
from dataclasses import dataclass, field
from typing import Final, Literal, Protocol, runtime_checkable
from urllib.parse import urlsplit

import httpx
import jinja2

from vigilsite.exceptions import VigilSiteError

logger = logging.getLogger(__name__)

RESEND_EMAILS_API_URL: Final[str] = "https://api.resend.com/emails"
DEFAULT_RESEND_TIMEOUT_SECONDS: Final[float] = 10.0

EmailKind = Literal["magic_link", "digest", "canary_alert"]

_EMAIL_JINJA_ENV: Final[jinja2.Environment] = jinja2.Environment(
    autoescape=True,
    trim_blocks=True,
    lstrip_blocks=True,
)

_MAGIC_LINK_HTML_TEMPLATE: Final[jinja2.Template] = _EMAIL_JINJA_ENV.from_string(
    "<!DOCTYPE html>"
    '<html lang="fr"><body style="font-family:Arial,sans-serif;color:#111827;'
    'line-height:1.5;margin:0;padding:24px;background:#f8fafc;">'
    '<div style="max-width:560px;margin:0 auto;background:#ffffff;'
    'border:1px solid #e2e8f0;border-radius:8px;padding:24px;">'
    '<h1 style="font-size:18px;margin:0 0 12px 0;color:#0f172a;">'
    "Connexion à votre espace VigilSite"
    "</h1>"
    '<p style="margin:0 0 16px 0;">'
    "Cliquez sur le bouton ci-dessous pour accéder à votre espace de veille ICPE. "
    "Ce lien est à usage unique et valable {{ expires_minutes }} minutes."
    "</p>"
    '<p style="margin:24px 0;">'
    '<a href="{{ magic_link_url }}" style="display:inline-block;background:#0f172a;'
    "color:#ffffff;text-decoration:none;padding:12px 20px;border-radius:6px;"
    'font-weight:600;">Se connecter à VigilSite</a>'
    "</p>"
    '<p style="font-size:12px;color:#475569;word-break:break-all;margin:0 0 16px 0;">'
    "Ou copiez ce lien dans votre navigateur : {{ magic_link_url }}"
    "</p>"
    '<p style="font-size:12px;color:#64748b;margin:0;">'
    "Si vous n'avez pas demandé ce lien, ignorez simplement ce message."
    "</p>"
    "</div></body></html>"
)

_CANARY_ALERT_HTML_TEMPLATE: Final[jinja2.Template] = _EMAIL_JINJA_ENV.from_string(
    "<!DOCTYPE html>"
    '<html lang="fr"><body style="font-family:Arial,sans-serif;color:#111827;'
    'line-height:1.5;margin:0;padding:24px;background:#f8fafc;">'
    '<div style="max-width:560px;margin:0 auto;background:#ffffff;'
    'border:1px solid #e2e8f0;border-radius:8px;padding:24px;">'
    '<h1 style="font-size:17px;margin:0 0 12px 0;color:#0f172a;">'
    "Signal Canary : {{ event_type }}"
    "</h1>"
    '<p style="margin:0 0 12px 0;"><strong>Espace :</strong> {{ workspace_name }}</p>'
    '<p style="margin:0;color:#334155;">'
    "{% for line in summary_lines %}{{ line }}{% if not loop.last %}<br>{% endif %}{% endfor %}"
    "</p>"
    "</div></body></html>"
)


class EmailDeliveryError(VigilSiteError):
    """Raised when an upstream transactional email provider fails delivery."""

    error_code: str = "EMAIL_DELIVERY_ERROR"
    http_status: int = 502


@dataclass(frozen=True, slots=True)
class SentEmail:
    """In-memory record captured by :class:`MemoryEmailSender` for tests/dev.

    Sensitive fields (``magic_link_url``, ``text_body``, ``html_body``) are
    excluded from ``repr`` so accidental tracebacks never expose raw tokens.
    """

    kind: EmailKind
    to_emails: tuple[str, ...]
    subject: str
    text_body: str = field(repr=False)
    html_body: str = field(repr=False)
    magic_link_url: str | None = field(default=None, repr=False)


def _sanitize_header_text(value: str) -> str:
    """Strip CR/LF characters from email subjects or labels to prevent injection."""
    return value.replace("\r", " ").replace("\n", " ").strip()


def _normalize_recipient_email(raw_email: str) -> str:
    """Normalize a single recipient email and reject CR/LF control characters."""
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_email):
        msg = "Recipient email contains forbidden control characters."
        raise ValueError(msg)
    cleaned = raw_email.strip().lower()
    if not cleaned or "@" not in cleaned:
        msg = "Recipient email is invalid."
        raise ValueError(msg)
    return cleaned


def _validate_magic_link_url(magic_link_url: str) -> str:
    """Ensure Magic Link URLs are control-char/whitespace-free and use HTTPS (or local dev HTTP)."""
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in magic_link_url):
        msg = "magic_link_url contains forbidden control characters."
        raise ValueError(msg)
    cleaned = magic_link_url.strip(" ")
    if not cleaned or any(ch.isspace() for ch in cleaned):
        msg = "magic_link_url must not be empty or contain whitespace."
        raise ValueError(msg)
    parsed = urlsplit(cleaned)
    if parsed.username is not None or parsed.password is not None:
        msg = "magic_link_url must not contain embedded credentials."
        raise ValueError(msg)
    if parsed.scheme == "https" and parsed.netloc:
        return cleaned
    if parsed.scheme == "http" and parsed.hostname in {"127.0.0.1", "localhost"}:
        return cleaned
    msg = "magic_link_url must use https:// (or http://127.0.0.1 / http://localhost in dev)."
    raise ValueError(msg)


def _render_magic_link_email(
    *,
    magic_link_url: str,
    expires_minutes: int,
) -> tuple[str, str, str]:
    """Render subject, plain-text, and auto-escaped French HTML for a Magic Link."""
    safe_url = _validate_magic_link_url(magic_link_url)
    ttl_minutes = int(expires_minutes)
    subject = "Votre lien de connexion VigilSite"

    text_body = (
        "Bonjour,\n\n"
        "Vous avez demandé un lien de connexion à votre espace VigilSite.\n"
        f"Ce lien est à usage unique et expire dans {ttl_minutes} minutes :\n\n"
        f"{safe_url}\n\n"
        "Si vous n'êtes pas à l'origine de cette demande, vous pouvez ignorer cet e-mail.\n\n"
        "— L'équipe VigilSite\n"
    )
    html_body = _MAGIC_LINK_HTML_TEMPLATE.render(
        magic_link_url=safe_url,
        expires_minutes=ttl_minutes,
    )
    return subject, text_body, html_body


def _render_canary_alert_email(
    *,
    event_type: str,
    workspace_name: str,
    summary: str,
) -> tuple[str, str, str]:
    """Render subject, plain-text, and auto-escaped French HTML for a Canary alert."""
    clean_event = _sanitize_header_text(event_type)
    clean_workspace = _sanitize_header_text(workspace_name)
    subject = f"[VigilSite Canary] {clean_event} — {clean_workspace}"

    text_body = (
        f"Signal Canary VigilSite : {clean_event}\nEspace : {clean_workspace}\n\n{summary}\n"
    )
    html_body = _CANARY_ALERT_HTML_TEMPLATE.render(
        event_type=clean_event,
        workspace_name=clean_workspace,
        summary_lines=summary.splitlines(),
    )
    return subject, text_body, html_body


@runtime_checkable
class EmailSender(Protocol):
    """Transactional email delivery interface for VigilSite."""

    def send_magic_link(
        self,
        *,
        to_email: str,
        magic_link_url: str,
        expires_minutes: int,
    ) -> None:
        """Send a single-use Magic Link authentication email.

        Args:
            to_email: Recipient corporate email address.
            magic_link_url: Full verification link containing the raw token.
            expires_minutes: Link expiration duration in minutes.
        """
        ...

    def send_digest_email(
        self,
        *,
        to_email: str,
        workspace_name: str,
        subject: str,
        text_body: str,
        html_body: str,
    ) -> None:
        """Send a scheduled ICPE regulatory monitoring digest email.

        Args:
            to_email: Recipient authorized member email.
            workspace_name: Display name of the member's workspace.
            subject: Email subject line.
            text_body: Plain-text digest content.
            html_body: Pre-escaped HTML digest content.
        """
        ...

    def send_canary_alert(
        self,
        *,
        to_emails: Collection[str],
        event_type: str,
        workspace_name: str,
        summary: str,
    ) -> None:
        """Send a founder Canary notification email (never includes SIRET lists).

        Args:
            to_emails: Allowlisted founder recipient email addresses.
            event_type: Canary signal type (e.g. ``SIGNUP_PRO``).
            workspace_name: Workspace name or domain label.
            summary: Human-readable commercial/activity summary.
        """
        ...


class MemoryEmailSender:
    """Thread-safe in-memory email sender for local dev and automated tests."""

    def __init__(self) -> None:
        """Initialize an empty in-memory message store."""
        self._lock = threading.Lock()
        self._messages: list[SentEmail] = []

    @property
    def messages(self) -> tuple[SentEmail, ...]:
        """Return an immutable snapshot of all recorded messages."""
        with self._lock:
            return tuple(self._messages)

    def clear(self) -> None:
        """Remove all recorded in-memory messages."""
        with self._lock:
            self._messages.clear()

    def send_magic_link(
        self,
        *,
        to_email: str,
        magic_link_url: str,
        expires_minutes: int,
    ) -> None:
        """Record a rendered Magic Link email in memory without logging secrets."""
        subject, text_body, html_body = _render_magic_link_email(
            magic_link_url=magic_link_url,
            expires_minutes=expires_minutes,
        )
        record = SentEmail(
            kind="magic_link",
            to_emails=(_normalize_recipient_email(to_email),),
            subject=subject,
            text_body=text_body,
            html_body=html_body,
            magic_link_url=magic_link_url.strip(" "),
        )
        with self._lock:
            self._messages.append(record)
        logger.debug("Recorded magic_link email in MemoryEmailSender.")

    def send_digest_email(
        self,
        *,
        to_email: str,
        workspace_name: str,
        subject: str,
        text_body: str,
        html_body: str,
    ) -> None:
        """Record a digest email in memory."""
        _ = workspace_name
        record = SentEmail(
            kind="digest",
            to_emails=(_normalize_recipient_email(to_email),),
            subject=_sanitize_header_text(subject),
            text_body=text_body,
            html_body=html_body,
        )
        with self._lock:
            self._messages.append(record)
        logger.debug("Recorded digest email in MemoryEmailSender.")

    def send_canary_alert(
        self,
        *,
        to_emails: Collection[str],
        event_type: str,
        workspace_name: str,
        summary: str,
    ) -> None:
        """Record a founder Canary alert email in memory."""
        recipients = tuple(
            sorted({_normalize_recipient_email(email) for email in to_emails if email.strip()})
        )
        if not recipients:
            return
        subject, text_body, html_body = _render_canary_alert_email(
            event_type=event_type,
            workspace_name=workspace_name,
            summary=summary,
        )
        record = SentEmail(
            kind="canary_alert",
            to_emails=recipients,
            subject=subject,
            text_body=text_body,
            html_body=html_body,
        )
        with self._lock:
            self._messages.append(record)
        logger.debug("Recorded canary_alert email in MemoryEmailSender.")


class ResendEmailSender:
    """Production email sender calling the Resend HTTPS API via ``httpx``."""

    def __init__(
        self,
        *,
        api_key: str,
        from_email: str,
        api_url: str = RESEND_EMAILS_API_URL,
        timeout_seconds: float = DEFAULT_RESEND_TIMEOUT_SECONDS,
        client: httpx.Client | None = None,
    ) -> None:
        """Configure the Resend API email sender.

        Args:
            api_key: Secret Resend API key loaded from GCP Secret Manager / env.
            from_email: Verified sender address (e.g. ``VigilSite <noreply@vigilsite.com>``).
            api_url: HTTPS endpoint for the Resend email API.
            timeout_seconds: HTTP request timeout in seconds (default 10.0).
            client: Optional injected ``httpx.Client`` for testing/connection pooling.

        Raises:
            ValueError: If ``api_key`` or ``from_email`` is empty, or if
                ``api_url`` is not HTTPS.
        """
        if not api_key.strip():
            msg = "Resend api_key must be non-empty."
            raise ValueError(msg)
        if not from_email.strip():
            msg = "Resend from_email must be non-empty."
            raise ValueError(msg)
        if not api_url.startswith("https://"):
            msg = "Resend api_url must use https://."
            raise ValueError(msg)
        if timeout_seconds <= 0:
            msg = "timeout_seconds must be positive."
            raise ValueError(msg)

        self._api_key = api_key.strip()
        self._from_email = _sanitize_header_text(from_email)
        self._api_url = api_url
        self._timeout_seconds = timeout_seconds
        self._client = client

    def send_magic_link(
        self,
        *,
        to_email: str,
        magic_link_url: str,
        expires_minutes: int,
    ) -> None:
        """Deliver a single-use Magic Link email via Resend HTTPS API."""
        subject, text_body, html_body = _render_magic_link_email(
            magic_link_url=magic_link_url,
            expires_minutes=expires_minutes,
        )
        self._post_email(
            kind="magic_link",
            recipients=[_normalize_recipient_email(to_email)],
            subject=subject,
            text_body=text_body,
            html_body=html_body,
        )

    def send_digest_email(
        self,
        *,
        to_email: str,
        workspace_name: str,
        subject: str,
        text_body: str,
        html_body: str,
    ) -> None:
        """Deliver a scheduled regulatory monitoring digest via Resend HTTPS API."""
        _ = workspace_name
        self._post_email(
            kind="digest",
            recipients=[_normalize_recipient_email(to_email)],
            subject=_sanitize_header_text(subject),
            text_body=text_body,
            html_body=html_body,
        )

    def send_canary_alert(
        self,
        *,
        to_emails: Collection[str],
        event_type: str,
        workspace_name: str,
        summary: str,
    ) -> None:
        """Deliver a founder Canary signal email via Resend HTTPS API."""
        recipients = sorted(
            {_normalize_recipient_email(email) for email in to_emails if email.strip()}
        )
        if not recipients:
            return
        subject, text_body, html_body = _render_canary_alert_email(
            event_type=event_type,
            workspace_name=workspace_name,
            summary=summary,
        )
        self._post_email(
            kind="canary_alert",
            recipients=recipients,
            subject=subject,
            text_body=text_body,
            html_body=html_body,
        )

    def _post_email(
        self,
        *,
        kind: EmailKind,
        recipients: list[str],
        subject: str,
        text_body: str,
        html_body: str,
    ) -> None:
        """Submit a JSON email payload to Resend with strict status verification."""
        payload = {
            "from": self._from_email,
            "to": recipients,
            "subject": subject,
            "text": text_body,
            "html": html_body,
        }
        headers = {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
        }

        try:
            if self._client is not None:
                response = self._client.post(
                    self._api_url,
                    json=payload,
                    headers=headers,
                    timeout=self._timeout_seconds,
                )
            else:
                with httpx.Client(timeout=self._timeout_seconds) as client:
                    response = client.post(
                        self._api_url,
                        json=payload,
                        headers=headers,
                    )
        except httpx.HTTPError as exc:
            logger.error("Resend %s email transport failed (%s).", kind, type(exc).__name__)
            raise EmailDeliveryError("Failed to contact transactional email provider.") from exc

        if not (200 <= response.status_code < 300):
            logger.error(
                "Resend %s email rejected with HTTP status %d.",
                kind,
                response.status_code,
            )
            raise EmailDeliveryError("Transactional email provider rejected the request.")

        logger.info("Dispatched %s email via Resend.", kind)
