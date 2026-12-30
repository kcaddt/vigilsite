"""First-party server-side product telemetry service (zero cookies, zero SIRET).

Records strictly allow-listed portal lifecycle events in ``TenantRepository``
with a 90-day native TTL and builds founder-only activation funnel and usage
aggregates for ``/admin/usage``. Recording is strictly fail-open so a transient
telemetry storage failure never disrupts a user-facing portal request.
"""

from __future__ import annotations

import logging
import secrets
from collections import Counter
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Final, Literal

from pydantic import BaseModel, ConfigDict, Field

from vigilsite.domain.models import (
    CountBucket,
    ProductEvent,
    ProductEventName,
    ProductEventReason,
    ProductRouteTemplate,
    normalize_auth_source,
)
from vigilsite.domain.tiers import TierCode
from vigilsite.exceptions import VigilSiteError
from vigilsite.repositories.interfaces import TenantRepository

logger = logging.getLogger(__name__)

PRODUCT_EVENT_TTL_DAYS: Final[int] = 90
ALLOWED_USAGE_WINDOW_DAYS: Final[frozenset[int]] = frozenset({7, 30, 90})

_EVENT_LABELS_FR: Final[dict[ProductEventName, str]] = {
    "auth_login_viewed": "Page connexion ouverte",
    "auth_magic_requested": "Lien magique demandé",
    "auth_blocked_freemail": "Email personnel bloqué",
    "auth_domain_cap_hit": "Plafond 2 espaces / domaine",
    "auth_login_succeeded": "Connexion réussie",
    "indep_access_requested": "Demande accès indépendant",
    "catalog_searched": "Recherche catalogue",
    "site_added": "Site ajouté à la veille",
    "site_removed": "Site retiré de la veille",
    "dossier_viewed": "Fiche DREAL consultée",
    "pdf_opened": "Arrêté PDF consulté",
    "csv_exported": "Export CSV téléchargé",
    "diagnostic_completed": "Diagnostic parc exécuté",
    "digest_settings_updated": "Préférences alertes modifiées",
    "extension_viewed": "Page Offres consultée",
    "connectors_viewed": "Page Connecteurs consultée",
    "upgrade_request_submitted": "Demande commerciale envoyée",
    "quota_limit_hit": "Plafond SIRET atteint",
    "swap_cap_hit": "Plafond remplacements atteint",
}

_CORE_ACTION_EVENTS: Final[frozenset[ProductEventName]] = frozenset(
    {
        "catalog_searched",
        "site_added",
        "site_removed",
        "dossier_viewed",
        "pdf_opened",
        "csv_exported",
        "diagnostic_completed",
        "digest_settings_updated",
    }
)
_CONVERSION_SIGNAL_EVENTS: Final[frozenset[ProductEventName]] = frozenset(
    {
        "extension_viewed",
        "connectors_viewed",
        "upgrade_request_submitted",
        "indep_access_requested",
    }
)


def _utc_now(now: datetime | None) -> datetime:
    """Normalize an optional datetime to timezone-aware UTC."""
    if now is None:
        return datetime.now(UTC)
    if now.tzinfo is None:
        return now.replace(tzinfo=UTC)
    return now.astimezone(UTC)


def bucket_count(value: int) -> CountBucket:
    """Map a non-negative item count onto a coarse, non-identifying magnitude bucket.

    Args:
        value: Non-negative integer count (e.g. search hits or CSV rows).

    Returns:
        Closed literal bucket string.
    """
    if value <= 0:
        return "0"
    if value == 1:
        return "1"
    if value <= 5:
        return "2_5"
    if value <= 25:
        return "6_25"
    if value <= 100:
        return "26_100"
    return "101_plus"


class FunnelStep(BaseModel):
    """Single stage in the workspace-level B2B activation funnel."""

    model_config = ConfigDict(frozen=True)

    key: str = Field(min_length=1, max_length=64)
    label: str = Field(min_length=1, max_length=120)
    workspaces_count: int = Field(ge=0)
    share_pct: int = Field(ge=0, le=100)


class EventCountRow(BaseModel):
    """Aggregated count row for event, attribution source, or friction breakdowns."""

    model_config = ConfigDict(frozen=True)

    key: str = Field(min_length=1, max_length=64)
    label: str = Field(min_length=1, max_length=120)
    count: int = Field(ge=0)


class UsageSummary(BaseModel):
    """Founder-only aggregated product usage summary for ``/admin/usage``."""

    model_config = ConfigDict(frozen=True)

    window_days: int = Field(ge=1)
    include_founder: bool
    total_events: int = Field(ge=0)
    successful_logins: int = Field(ge=0)
    active_workspaces: int = Field(ge=0)
    core_actions: int = Field(ge=0)
    conversion_signals: int = Field(ge=0)
    freemail_blocks: int = Field(ge=0)
    quota_hits: int = Field(ge=0)
    swap_cap_hits: int = Field(ge=0)
    founder_events_excluded: int = Field(ge=0)
    funnel_steps: tuple[FunnelStep, ...]
    top_events: tuple[EventCountRow, ...]
    top_sources: tuple[EventCountRow, ...]
    top_reasons: tuple[EventCountRow, ...]


class TelemetryService:
    """Fail-open recorder and pure aggregator for first-party portal telemetry."""

    def __init__(self, tenant_repo: TenantRepository) -> None:
        """Initialize the service with the active multi-tenant repository.

        Args:
            tenant_repo: Storage backend implementing ``append_product_event``
                and ``list_product_events_since``.
        """
        self._tenant_repo = tenant_repo

    def record(
        self,
        *,
        event_name: ProductEventName,
        route_template: ProductRouteTemplate,
        workspace_id: str | None = None,
        tier: TierCode | Literal["anon"] = "anon",
        is_founder: bool = False,
        source: str | None = None,
        reason: ProductEventReason | None = None,
        count: int | None = None,
        now: datetime | None = None,
    ) -> ProductEvent | None:
        """Validate and persist one sanitized product event in fail-open mode.

        Args:
            event_name: Closed allow-listed product event identifier.
            route_template: Literal route pattern (never contains real IDs/SIRETs).
            workspace_id: Authenticated workspace identifier, or ``None`` pre-auth.
            tier: Active workspace tier or ``"anon"`` pre-auth.
            is_founder: Whether the actor is in ``FOUNDER_ADMIN_EMAILS``.
            source: Optional landing attribution slug normalized via allowlist.
            reason: Optional closed allow-listed reason/context token.
            count: Optional non-negative integer quantized via :func:`bucket_count`.
            now: Optional UTC timestamp override for deterministic tests.

        Returns:
            The persisted :class:`ProductEvent`, or ``None`` if storage failed.
        """
        ts = _utc_now(now)
        bucket: CountBucket | None = bucket_count(count) if count is not None else None
        event = ProductEvent(
            event_id=f"evt_{secrets.token_hex(8)}",
            event_name=event_name,
            route_template=route_template,
            workspace_id=workspace_id,
            tier=tier,
            is_founder=is_founder,
            source=normalize_auth_source(source),
            reason=reason,
            count_bucket=bucket,
            created_at=ts,
            expires_at=ts + timedelta(days=PRODUCT_EVENT_TTL_DAYS),
        )
        try:
            self._tenant_repo.append_product_event(event)
            return event
        except (VigilSiteError, RuntimeError, OSError):
            # Fail open strictly on telemetry writes so product routes never break.
            logger.warning(
                "Skipped product telemetry persistence for event=%s due to storage error.",
                event_name,
            )
            return None

    def get_usage_summary(
        self,
        *,
        window_days: int = 30,
        include_founder: bool = False,
        now: datetime | None = None,
    ) -> UsageSummary:
        """Load events for ``window_days`` and aggregate funnel and usage KPIs.

        Args:
            window_days: Rolling lookback window (typically 7, 30, or 90 days).
            include_founder: Include founder-admin QA events when ``True``.
            now: Optional UTC timestamp override.

        Returns:
            Aggregated :class:`UsageSummary` ready for ``/admin/usage``.
        """
        ts = _utc_now(now)
        since = ts - timedelta(days=window_days)
        events = self._tenant_repo.list_product_events_since(since=since, limit=5000)
        return self.build_usage_summary(
            events,
            window_days=window_days,
            include_founder=include_founder,
        )

    @staticmethod
    def build_usage_summary(
        events: Sequence[ProductEvent],
        *,
        window_days: int,
        include_founder: bool,
    ) -> UsageSummary:
        """Compute deterministic funnel, KPI, source, and friction breakdowns."""
        founder_excluded = 0
        scoped: list[ProductEvent] = []
        for ev in events:
            if ev.is_founder and not include_founder:
                founder_excluded += 1
                continue
            scoped.append(ev)

        event_counts: Counter[ProductEventName] = Counter()
        source_counts: Counter[str] = Counter()
        reason_counts: Counter[str] = Counter()

        active_workspaces: set[str] = set()
        ws_logged_in: set[str] = set()
        ws_site_added: set[str] = set()
        ws_dossier_or_pdf: set[str] = set()
        ws_export_or_diag: set[str] = set()
        ws_pricing_or_conn: set[str] = set()
        ws_upgrade_req: set[str] = set()

        core_actions = 0
        conversion_signals = 0

        for ev in scoped:
            event_counts[ev.event_name] += 1
            if ev.source:
                source_counts[ev.source] += 1
            if ev.reason:
                reason_counts[ev.reason] += 1
            if ev.event_name in _CORE_ACTION_EVENTS:
                core_actions += 1
            if ev.event_name in _CONVERSION_SIGNAL_EVENTS:
                conversion_signals += 1

            ws_id = ev.workspace_id
            if not ws_id:
                continue
            active_workspaces.add(ws_id)
            if ev.event_name == "auth_login_succeeded":
                ws_logged_in.add(ws_id)
            elif ev.event_name == "site_added":
                ws_site_added.add(ws_id)
            elif ev.event_name in {"dossier_viewed", "pdf_opened"}:
                ws_dossier_or_pdf.add(ws_id)
            elif ev.event_name in {"csv_exported", "diagnostic_completed"}:
                ws_export_or_diag.add(ws_id)
            elif ev.event_name in {"extension_viewed", "connectors_viewed"}:
                ws_pricing_or_conn.add(ws_id)
            elif ev.event_name == "upgrade_request_submitted":
                ws_upgrade_req.add(ws_id)

        # Anchor funnel denominator on workspaces that logged in OR were active in window.
        logged_or_active = ws_logged_in | active_workspaces
        denom = len(logged_or_active)

        def _pct(count: int) -> int:
            if denom <= 0:
                return 0
            return min(100, round(count * 100 / denom))

        funnel_specs: tuple[tuple[str, str, int], ...] = (
            ("logged_in", "Espaces connectés ou actifs", len(logged_or_active)),
            ("site_added", "Au moins 1 SIRET ajouté", len(ws_site_added)),
            ("dossier_or_pdf", "Fiche DREAL ou PDF consulté", len(ws_dossier_or_pdf)),
            ("export_or_diagnostic", "Export CSV ou diagnostic parc", len(ws_export_or_diag)),
            ("pricing_or_connectors", "Offres ou connecteurs consultés", len(ws_pricing_or_conn)),
            ("upgrade_requested", "Demande commerciale soumise", len(ws_upgrade_req)),
        )
        funnel_steps = tuple(
            FunnelStep(key=key, label=label, workspaces_count=cnt, share_pct=_pct(cnt))
            for key, label, cnt in funnel_specs
        )

        top_events = tuple(
            EventCountRow(
                key=name,
                label=_EVENT_LABELS_FR.get(name, name),
                count=cnt,
            )
            for name, cnt in event_counts.most_common(12)
        )
        top_sources = tuple(
            EventCountRow(key=src, label=src, count=cnt)
            for src, cnt in source_counts.most_common(10)
        )
        top_reasons = tuple(
            EventCountRow(key=rsn, label=rsn, count=cnt)
            for rsn, cnt in reason_counts.most_common(10)
        )

        return UsageSummary(
            window_days=window_days,
            include_founder=include_founder,
            total_events=len(scoped),
            successful_logins=event_counts["auth_login_succeeded"],
            active_workspaces=len(active_workspaces),
            core_actions=core_actions,
            conversion_signals=conversion_signals,
            freemail_blocks=event_counts["auth_blocked_freemail"],
            quota_hits=event_counts["quota_limit_hit"],
            swap_cap_hits=event_counts["swap_cap_hit"],
            founder_events_excluded=founder_excluded,
            funnel_steps=funnel_steps,
            top_events=top_events,
            top_sources=top_sources,
            top_reasons=top_reasons,
        )
