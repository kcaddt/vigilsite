"""Transactional email delivery protocol and Resend / in-memory implementations.

Provides Jinja2 auto-escaped French transactional emails for Magic Links,
scheduled monitoring digests, and founder Canary notifications. Raw Magic Link
tokens, API credentials, and recipient PII are never written to logs.
"""

from __future__ import annotations

import logging
import math
import threading
import time
from collections.abc import Callable, Collection, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from email.utils import parsedate_to_datetime
from typing import TYPE_CHECKING, Final, Literal, Protocol, runtime_checkable
from urllib.parse import urlsplit

import httpx
import jinja2

from vigilsite.exceptions import VigilSiteError

if TYPE_CHECKING:
    from vigilsite.domain.models import CanaryRequest
    from vigilsite.services.digest_service import DigestPreview

logger = logging.getLogger(__name__)

RESEND_EMAILS_API_URL: Final[str] = "https://api.resend.com/emails"
DEFAULT_RESEND_TIMEOUT_SECONDS: Final[float] = 10.0
MAX_RESEND_429_RETRIES: Final[int] = 2
DEFAULT_429_BACKOFF_SECONDS: Final[float] = 1.0
MAX_429_RETRY_AFTER_SECONDS: Final[float] = 2.0
MAX_DIGEST_DEADLINES_IN_EMAIL: Final[int] = 5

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

_DIGEST_HTML_TEMPLATE: Final[jinja2.Template] = _EMAIL_JINJA_ENV.from_string(
    "<!DOCTYPE html>"
    '<html lang="fr"><body style="font-family:Arial,sans-serif;color:#111827;'
    'line-height:1.5;margin:0;padding:24px;background:#f8fafc;">'
    '<div style="max-width:620px;margin:0 auto;background:#ffffff;'
    'border:1px solid #e2e8f0;border-radius:8px;padding:24px;">'
    '<h1 style="font-size:18px;margin:0 0 8px 0;color:#0f172a;">'
    "Veille ICPE VigilSite — {{ workspace_name }}"
    "</h1>"
    '<p style="margin:0 0 16px 0;color:#334155;font-size:14px;">'
    "{{ total_watched }} établissement(s) suivi(s) · "
    "{{ active_sites_count }} APMD active(s) · "
    "{{ overdue_count }} dépassée(s) · "
    "{{ urgent_30d_count }} échéance(s) ≤ 30 j"
    "{% if suspension_risk_count > 0 %} · "
    "{{ suspension_risk_count }} risque(s) L.171-8 II{% endif %}"
    "</p>"
    "{% if site_rows %}"
    '<h2 style="font-size:15px;margin:16px 0 8px 0;color:#0f172a;">'
    "Établissements prioritaires"
    "</h2>"
    '<ul style="margin:0 0 16px 0;padding-left:18px;color:#1e293b;font-size:14px;">'
    "{% for row in site_rows %}"
    '<li style="margin:0 0 8px 0;">'
    '<a href="{{ row.url }}" style="color:#0f172a;font-weight:600;text-decoration:none;">'
    "{{ row.name }}"
    "</a>"
    "{% if row.location %} ({{ row.location }}){% endif %}"
    " — {{ row.status_label }}"
    "{% if row.deadline_fr %} · Échéance {{ row.deadline_fr }}{% endif %}"
    "{% if row.suspension_risk %} · Risque suspension L.171-8 II{% endif %}"
    "</li>"
    "{% endfor %}"
    "</ul>"
    "{% else %}"
    '<p style="margin:12px 0 16px 0;color:#334155;font-size:14px;">'
    "Aucune mise en demeure ouverte sur vos {{ total_watched }} établissement(s) suivi(s) "
    "— la veille reste active."
    "</p>"
    "{% endif %}"
    "{% if extra_notes %}"
    '<p style="margin:0 0 16px 0;font-size:13px;color:#475569;">'
    "{{ extra_notes }}"
    "</p>"
    "{% endif %}"
    "{% if deadline_rows %}"
    '<h2 style="font-size:15px;margin:16px 0 8px 0;color:#0f172a;">'
    "Prochaines échéances réglementaires"
    "</h2>"
    '<ul style="margin:0 0 16px 0;padding-left:18px;color:#1e293b;font-size:14px;">'
    "{% for item in deadline_rows %}"
    '<li style="margin:0 0 6px 0;">'
    "<strong>{{ item.deadline_fr }}</strong> ({{ item.delta_fr }}) — "
    "{{ item.site_name }}{% if item.summary %} : {{ item.summary }}{% endif %}"
    "</li>"
    "{% endfor %}"
    "</ul>"
    "{% endif %}"
    '<p style="margin:20px 0 16px 0;">'
    '<a href="{{ portfolio_url }}" style="display:inline-block;background:#143d2b;'
    "color:#ffffff;text-decoration:none;padding:10px 18px;border-radius:6px;"
    'font-weight:600;font-size:14px;">Ouvrir mon portefeuille VigilSite</a>'
    "</p>"
    '<p style="font-size:12px;color:#64748b;margin:0 0 8px 0;">'
    '<a href="{{ alerts_url }}" style="color:#475569;">Gérer mes préférences d\'alertes</a>'
    " · "
    '<a href="{{ deadlines_url }}" style="color:#475569;">Voir toutes les échéances</a>'
    "</p>"
    '<p style="font-size:11px;color:#64748b;margin:0;">'
    "Données publiques MTE / DREAL — API Géorisques (Licence Ouverte Etalab v2.0). "
    "Cette synthèse ne vaut pas attestation de conformité réglementaire."
    "</p>"
    "</div></body></html>"
)

_FOUNDER_ROLLUP_HTML_TEMPLATE: Final[jinja2.Template] = _EMAIL_JINJA_ENV.from_string(
    "<!DOCTYPE html>"
    '<html lang="fr"><body style="font-family:Arial,sans-serif;color:#111827;'
    'line-height:1.5;margin:0;padding:24px;background:#f8fafc;">'
    '<div style="max-width:620px;margin:0 auto;background:#ffffff;'
    'border:1px solid #e2e8f0;border-radius:8px;padding:24px;">'
    '<h1 style="font-size:18px;margin:0 0 8px 0;color:#0f172a;">'
    "Récapitulatif Canary quotidien — {{ period_key }}"
    "</h1>"
    '<p style="margin:0 0 16px 0;color:#334155;font-size:14px;">'
    "{{ total_count }} signal(aux) sur les dernières 24 h "
    "({{ signup_count }} SIGNUP_PRO · {{ quota_count }} QUOTA_80PCT)."
    "</p>"
    '<ul style="margin:0 0 16px 0;padding-left:18px;color:#1e293b;font-size:14px;">'
    "{% for item in items %}"
    '<li style="margin:0 0 8px 0;">'
    "<strong>[{{ item.event_type }}]</strong> {{ item.display_email }} "
    "({{ item.workspace_id }}) — {{ item.summary }} "
    '<span style="color:#64748b;font-size:12px;">({{ item.created_at_utc }})</span>'
    "</li>"
    "{% endfor %}"
    "</ul>"
    '<p style="margin:16px 0 0 0;">'
    '<a href="{{ admin_requests_url }}" style="display:inline-block;background:#0f172a;'
    "color:#ffffff;text-decoration:none;padding:10px 18px;border-radius:6px;"
    'font-weight:600;font-size:14px;">Ouvrir les demandes admin</a>'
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


def _validate_app_base_url(app_base_url: str) -> str:
    """Validate and normalize ``app_base_url`` for links embedded inside emails."""
    validated = _validate_magic_link_url(app_base_url)
    return validated.rstrip("/")


def _format_date_fr(value: date | None) -> str:
    """Format an optional calendar date as French ``DD/MM/YYYY``."""
    if value is None:
        return ""
    return value.strftime("%d/%m/%Y")


def _format_deadline_delta_fr(days_remaining: int) -> str:
    """Format remaining days until a compliance deadline in French."""
    if days_remaining < 0:
        return f"Dépassée ({abs(days_remaining)} j)"
    if days_remaining == 0:
        return "Aujourd'hui"
    return f"J-{days_remaining}"


def _parse_retry_after_seconds(raw_value: str | None, *, attempt: int) -> float:
    """Parse an HTTP ``Retry-After`` header capped strictly to ``MAX_429_RETRY_AFTER_SECONDS``."""
    fallback = min(DEFAULT_429_BACKOFF_SECONDS * (attempt + 1), MAX_429_RETRY_AFTER_SECONDS)
    if raw_value is None or not raw_value.strip():
        return fallback
    cleaned = raw_value.strip()
    try:
        numeric = float(cleaned)
        if math.isfinite(numeric):
            return min(max(0.0, numeric), MAX_429_RETRY_AFTER_SECONDS)
    except ValueError:
        pass
    try:
        parsed_dt = parsedate_to_datetime(cleaned)
        if parsed_dt.tzinfo is None:
            parsed_dt = parsed_dt.replace(tzinfo=UTC)
        delta = (parsed_dt.astimezone(UTC) - datetime.now(UTC)).total_seconds()
        return min(max(0.0, delta), MAX_429_RETRY_AFTER_SECONDS)
    except (TypeError, ValueError, OverflowError):
        return fallback


def render_digest_email_bodies(
    *,
    workspace_name: str,
    preview: DigestPreview,
    app_base_url: str,
) -> tuple[str, str]:
    """Render auto-escaped HTML and plain-text bodies for a workspace monitoring digest.

    Args:
        workspace_name: Display name of the workspace (sanitized against CR/LF and XSS).
        preview: Urgency-sorted ``DigestPreview`` scoped to one workspace.
        app_base_url: Validated HTTPS (or local dev HTTP) portal base URL.

    Returns:
        Tuple of ``(html_body, text_body)``.
    """
    safe_base_url = _validate_app_base_url(app_base_url)
    clean_workspace = _sanitize_header_text(workspace_name) or "Espace VigilSite"

    site_rows: list[dict[str, object]] = []
    for site in preview.highlighted_sites:
        loc_parts = [part for part in (site.city.strip(), site.dept.strip()) if part]
        location = ", ".join(loc_parts)
        site_rows.append(
            {
                "name": _sanitize_header_text(site.name),
                "location": _sanitize_header_text(location),
                "status_label": _sanitize_header_text(site.status_label or site.status_code),
                "deadline_fr": _format_date_fr(site.deadline_date),
                "suspension_risk": site.suspension_risk,
                "url": f"{safe_base_url}/dossier/{site.site_id}",
            }
        )

    deadline_rows: list[dict[str, str]] = []
    for entry in preview.upcoming_deadlines[:MAX_DIGEST_DEADLINES_IN_EMAIL]:
        deadline_rows.append(
            {
                "site_name": _sanitize_header_text(entry.site_name),
                "deadline_fr": _format_date_fr(entry.deadline_date),
                "delta_fr": _format_deadline_delta_fr(entry.days_remaining),
                "summary": _sanitize_header_text(entry.summary)[:180],
            }
        )

    extra_parts: list[str] = []
    if preview.remaining_active_count > 0:
        extra_parts.append(f"+ {preview.remaining_active_count} autre(s) site(s) en APMD active")
    if preview.remaining_lifted_count > 0:
        extra_parts.append(f"{preview.remaining_lifted_count} site(s) avec levée publiée")
    if preview.remaining_clear_count > 0:
        extra_parts.append(f"{preview.remaining_clear_count} site(s) sans APMD publiée")
    extra_notes = " · ".join(extra_parts)

    portfolio_url = f"{safe_base_url}/"
    alerts_url = f"{safe_base_url}/alertes"
    deadlines_url = f"{safe_base_url}/echeances"

    html_body = _DIGEST_HTML_TEMPLATE.render(
        workspace_name=clean_workspace,
        total_watched=preview.total_watched,
        active_sites_count=preview.active_sites_count,
        overdue_count=preview.overdue_count,
        urgent_30d_count=preview.urgent_30d_count,
        suspension_risk_count=preview.suspension_risk_count,
        site_rows=site_rows,
        extra_notes=extra_notes,
        deadline_rows=deadline_rows,
        portfolio_url=portfolio_url,
        alerts_url=alerts_url,
        deadlines_url=deadlines_url,
    )

    text_lines = [
        f"Veille ICPE VigilSite — {clean_workspace}",
        "",
        (
            f"{preview.total_watched} établissement(s) suivi(s) | "
            f"{preview.active_sites_count} APMD active(s) | "
            f"{preview.overdue_count} dépassée(s) | "
            f"{preview.urgent_30d_count} échéance(s) <= 30 j"
            + (
                f" | {preview.suspension_risk_count} risque(s) L.171-8 II"
                if preview.suspension_risk_count > 0
                else ""
            )
        ),
        "",
    ]
    if site_rows:
        text_lines.append("Établissements prioritaires :")
        for row in site_rows:
            loc_suffix = f" ({row['location']})" if row["location"] else ""
            dl_suffix = f" | Échéance {row['deadline_fr']}" if row["deadline_fr"] else ""
            susp_suffix = " | Risque suspension L.171-8 II" if row["suspension_risk"] else ""
            text_lines.append(
                f"- {row['name']}{loc_suffix} — {row['status_label']}"
                f"{dl_suffix}{susp_suffix} ({row['url']})"
            )
    else:
        text_lines.append(
            f"Aucune mise en demeure ouverte sur vos {preview.total_watched} "
            "établissement(s) suivi(s) — la veille reste active."
        )
    if extra_notes:
        text_lines.extend(["", extra_notes])
    if deadline_rows:
        text_lines.extend(["", "Prochaines échéances réglementaires :"])
        for item in deadline_rows:
            summary_part = f" : {item['summary']}" if item["summary"] else ""
            text_lines.append(
                f"- {item['deadline_fr']} ({item['delta_fr']}) — {item['site_name']}{summary_part}"
            )
    text_lines.extend(
        [
            "",
            f"Portefeuille : {portfolio_url}",
            f"Échéances : {deadlines_url}",
            f"Préférences d'alertes : {alerts_url}",
            "",
            "Données publiques MTE / DREAL — API Géorisques (Licence Ouverte Etalab v2.0).",
            "Cette synthèse ne vaut pas attestation de conformité réglementaire.",
        ]
    )
    text_body = "\n".join(text_lines) + "\n"
    return html_body, text_body


def format_founder_rollup_summary(
    *,
    period_key: str,
    requests: Sequence[CanaryRequest],
    app_base_url: str,
) -> str:
    """Format a plain-text daily founder rollup summary for ``SIGNUP_PRO`` / ``QUOTA_80PCT``.

    Args:
        period_key: ISO date label (``YYYY-MM-DD``).
        requests: Qualifying Canary requests from the last 24 hours.
        app_base_url: Validated HTTPS (or local dev HTTP) portal base URL.

    Returns:
        Multi-line CR-free plain-text summary suitable for ``send_canary_alert``.
    """
    safe_base_url = _validate_app_base_url(app_base_url)
    clean_period = _sanitize_header_text(period_key)
    signup_count = sum(1 for r in requests if r.event_type == "SIGNUP_PRO")
    quota_count = sum(1 for r in requests if r.event_type == "QUOTA_80PCT")

    lines = [
        f"Récapitulatif Canary quotidien ({clean_period}) : {len(requests)} signal(aux) sur 24 h",
        f"- SIGNUP_PRO : {signup_count}",
        f"- QUOTA_80PCT : {quota_count}",
        "",
    ]
    for req in requests:
        clean_email = _sanitize_header_text(req.display_email)
        clean_ws = _sanitize_header_text(req.workspace_id)
        clean_summary = _sanitize_header_text(req.payload_summary)
        created_utc = req.created_at.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")
        lines.append(
            f"- [{req.event_type}] {clean_email} ({clean_ws}) — {clean_summary} ({created_utc})"
        )
    lines.extend(["", f"Console admin : {safe_base_url}/admin/demandes"])
    return "\n".join(lines)


def render_founder_rollup_bodies(
    *,
    period_key: str,
    requests: Sequence[CanaryRequest],
    app_base_url: str,
) -> tuple[str, str]:
    """Render auto-escaped HTML and plain-text bodies for the daily founder Canary rollup.

    Args:
        period_key: ISO date label (``YYYY-MM-DD``).
        requests: Qualifying Canary requests from the last 24 hours.
        app_base_url: Validated HTTPS (or local dev HTTP) portal base URL.

    Returns:
        Tuple of ``(html_body, text_body)``.
    """
    safe_base_url = _validate_app_base_url(app_base_url)
    clean_period = _sanitize_header_text(period_key)
    signup_count = sum(1 for r in requests if r.event_type == "SIGNUP_PRO")
    quota_count = sum(1 for r in requests if r.event_type == "QUOTA_80PCT")
    items = [
        {
            "event_type": _sanitize_header_text(req.event_type),
            "display_email": _sanitize_header_text(req.display_email),
            "workspace_id": _sanitize_header_text(req.workspace_id),
            "summary": _sanitize_header_text(req.payload_summary),
            "created_at_utc": req.created_at.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC"),
        }
        for req in requests
    ]
    html_body = _FOUNDER_ROLLUP_HTML_TEMPLATE.render(
        period_key=clean_period,
        total_count=len(requests),
        signup_count=signup_count,
        quota_count=quota_count,
        items=items,
        admin_requests_url=f"{safe_base_url}/admin/demandes",
    )
    text_body = (
        format_founder_rollup_summary(
            period_key=clean_period,
            requests=requests,
            app_base_url=safe_base_url,
        )
        + "\n"
    )
    return html_body, text_body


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
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        """Configure the Resend API email sender.

        Args:
            api_key: Secret Resend API key loaded from GCP Secret Manager / env.
            from_email: Verified sender address (e.g. ``VigilSite <noreply@vigilsite.com>``).
            api_url: HTTPS endpoint for the Resend email API.
            timeout_seconds: HTTP request timeout in seconds (default 10.0).
            client: Optional injected ``httpx.Client`` for testing/connection pooling.
            sleep_fn: Injectable sleep function for bounded HTTP 429 retry tests.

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
        self._sleep_fn = sleep_fn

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
        """Submit a JSON email payload to Resend with bounded HTTP 429 retry."""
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

        for attempt in range(MAX_RESEND_429_RETRIES + 1):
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

            if 200 <= response.status_code < 300:
                logger.info("Dispatched %s email via Resend.", kind)
                return

            if response.status_code == 429 and attempt < MAX_RESEND_429_RETRIES:
                delay = _parse_retry_after_seconds(
                    response.headers.get("retry-after"),
                    attempt=attempt,
                )
                logger.warning(
                    "Resend %s email rate-limited (HTTP 429); retrying in %.2fs (attempt %d/%d).",
                    kind,
                    delay,
                    attempt + 1,
                    MAX_RESEND_429_RETRIES,
                )
                self._sleep_fn(delay)
                continue

            logger.error(
                "Resend %s email rejected with HTTP status %d.",
                kind,
                response.status_code,
            )
            raise EmailDeliveryError("Transactional email provider rejected the request.")
