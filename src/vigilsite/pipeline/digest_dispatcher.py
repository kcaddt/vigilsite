"""Scheduled Cloud Run Job dispatching weekly/daily ICPE monitoring email digests.

Entrypoint: ``python -m vigilsite.pipeline.digest_dispatcher``

Designed to stay strictly within the Canary free-tier budget (< 10 EUR/mo) on
Resend Free (100 emails/day):
- Enforces an atomic per-workspace/per-period idempotency ledger via
  ``TenantRepository.claim_digest_delivery`` (Firestore ``digest_deliveries``).
- Applies a hard daily send ceiling (``settings.max_daily_digest_emails``,
  default 60/day) so >= 40 emails/day remain reserved for interactive Magic Links.
- Paces outbound sends at ``0.6 s`` (< 2 req/s Resend API limit).
- Filters ``daily`` digests strictly to paid workspaces with a recent prefectural
  act (``act_date >= ref_date - 2d``) or urgent deadline (overdue / <= 7d / == 30d).
- Optionally aggregates the last 24 h of new ``SIGNUP_PRO`` and ``QUOTA_80PCT``
  Canary signals into a single daily founder rollup email.
"""

from __future__ import annotations

import argparse
import json
import logging
import tempfile
import time
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Final, Literal
from zoneinfo import ZoneInfo

from vigilsite.config import Settings
from vigilsite.domain.models import DeadlineEntry, SiteSummary, Workspace
from vigilsite.exceptions import VigilSiteError
from vigilsite.outbound.models import OutboundPolicyError
from vigilsite.outbound.service import OutboundRunSummary, OutboundService
from vigilsite.repositories.firestore_tenant import FirestoreTenantRepository
from vigilsite.repositories.interfaces import (
    CatalogRepository,
    DigestDeliveryStatus,
    TenantRepository,
)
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
from vigilsite.services.digest_service import DigestService
from vigilsite.services.email_sender import (
    EmailDeliveryError,
    EmailSender,
    MemoryEmailSender,
    ResendEmailSender,
    format_founder_rollup_summary,
    render_digest_email_bodies,
)
from vigilsite.services.portfolio_service import ACTIVE_ENFORCEMENT_STATUSES

logger = logging.getLogger(__name__)

Cadence = Literal["weekly", "daily"]

DEFAULT_RESEND_PACING_SECONDS: Final[float] = 0.6
DAILY_RECENT_ACT_LOOKBACK_DAYS: Final[int] = 2
DAILY_URGENT_DEADLINE_MAX_DAYS: Final[int] = 7
DAILY_J30_DEADLINE_DAYS: Final[int] = 30
FOUNDER_ROLLUP_WINDOW_HOURS: Final[int] = 24
FOUNDER_ROLLUP_EVENT_TYPES: Final[frozenset[str]] = frozenset({"SIGNUP_PRO", "QUOTA_80PCT"})
FOUNDER_ROLLUP_WORKSPACE_ID: Final[str] = "__founder__"
EUROPE_PARIS_TZ: Final[ZoneInfo] = ZoneInfo("Europe/Paris")


@dataclass(frozen=True, slots=True)
class DigestDispatchResult:
    """Structured non-PII execution summary returned by ``run_digest_dispatch``."""

    cadence: Cadence
    period_key: str
    dry_run: bool
    workspaces_evaluated: int
    workspaces_dispatched: int
    emails_sent: int
    failed_emails: int
    planned_emails: int
    skipped_already_sent: int
    skipped_no_daily_trigger: int
    founder_rollup_sent: bool
    founder_rollup_signals_count: int
    quota_capped: bool


def _ensure_utc(value: datetime | None) -> datetime:
    """Normalize an optional datetime to timezone-aware UTC."""
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _compute_period_key(cadence: Cadence, ref_date: date) -> str:
    """Build deterministic ISO period key (``YYYY-Www`` for weekly, ``YYYY-MM-DD`` for daily)."""
    if cadence == "weekly":
        iso_year, iso_week, _ = ref_date.isocalendar()
        return f"{iso_year}-W{iso_week:02d}"
    return ref_date.isoformat()


def has_daily_digest_trigger(
    watched_sites: Sequence[SiteSummary],
    deadlines: Sequence[DeadlineEntry],
    *,
    ref_date: date,
) -> bool:
    """Return True when a paid daily workspace has a recent act or urgent deadline.

    Triggers when at least one watched site has:
    - a recent prefectural act (``act_date >= ref_date - 2d``), OR
    - an overdue enforcement status or deadline, OR
    - an active deadline within ``<= 7`` days or crossing ``== 30`` days.

    Args:
        watched_sites: All ICPE establishments watched by the workspace.
        deadlines: Computed active compliance deadlines for the workspace.
        ref_date: Reference calendar date (Europe/Paris local date in prod).

    Returns:
        True if a daily alert digest should be dispatched today.
    """
    recent_cutoff = ref_date - timedelta(days=DAILY_RECENT_ACT_LOOKBACK_DAYS)
    for site in watched_sites:
        if site.act_date is not None and site.act_date >= recent_cutoff:
            return True
        if site.status_code == "OVERDUE":
            return True
        if site.status_code in ACTIVE_ENFORCEMENT_STATUSES and site.deadline_date is not None:
            delta = (site.deadline_date - ref_date).days
            if delta <= DAILY_URGENT_DEADLINE_MAX_DAYS or delta == DAILY_J30_DEADLINE_DAYS:
                return True

    for entry in deadlines:
        if (
            entry.is_overdue
            or entry.days_remaining <= DAILY_URGENT_DEADLINE_MAX_DAYS
            or entry.days_remaining == DAILY_J30_DEADLINE_DAYS
        ):
            return True

    return False


def _mark_delivery_outcome(
    tenant_repo: TenantRepository,
    *,
    delivery_key: str,
    status: DigestDeliveryStatus,
    sent_count: int,
    now: datetime,
) -> None:
    """Persist final delivery status when supported by the concrete repository."""
    updater = getattr(tenant_repo, "mark_digest_delivery_status", None)
    if callable(updater):
        updater(delivery_key, status=status, sent_count=sent_count, now=now)


def _select_candidate_workspaces(
    workspaces: Sequence[Workspace],
    *,
    cadence: Cadence,
) -> list[Workspace]:
    """Filter active workspaces matching ``cadence`` with paid tiers prioritized first."""
    candidates: list[Workspace] = []
    for ws in workspaces:
        if not ws.is_active or not ws.digest_enabled:
            continue
        if cadence == "weekly":
            if ws.digest_freq != "weekly":
                continue
        else:
            if not ws.is_paid or ws.digest_freq != "daily":
                continue
        candidates.append(ws)
    # Prioritize paying workspaces first if daily Resend quota cap is ever approached.
    candidates.sort(key=lambda ws: (not ws.is_paid, ws.created_at, ws.workspace_id))
    return candidates


def run_digest_dispatch(
    *,
    tenant_repo: TenantRepository,
    catalog_repo: CatalogRepository,
    email_sender: EmailSender,
    settings: Settings,
    cadence: Cadence,
    founder_rollup: bool = False,
    dry_run: bool = False,
    max_emails: int | None = None,
    now: datetime | None = None,
    reference_date: date | None = None,
    pacing_seconds: float = DEFAULT_RESEND_PACING_SECONDS,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> DigestDispatchResult:
    """Execute one scheduled digest (and optional founder rollup) dispatch run.

    Args:
        tenant_repo: Multi-tenant transactional state repository.
        catalog_repo: Read-only pre-indexed SQLite ICPE catalog repository.
        email_sender: Transactional email delivery backend.
        settings: Validated runtime application settings.
        cadence: ``"weekly"`` or ``"daily"``.
        founder_rollup: When True, also aggregate last-24 h ``SIGNUP_PRO`` and
            ``QUOTA_80PCT`` signals into 1 founder summary email.
        dry_run: When True, compute counts without claiming or sending emails.
        max_emails: Optional hard cap override (defaults to
            ``settings.max_daily_digest_emails``).
        now: Optional UTC execution timestamp.
        reference_date: Optional calendar reference date (defaults to Paris date).
        pacing_seconds: Sleep interval between consecutive outbound sends.
        sleep_fn: Injectable sleep callable for fast deterministic tests.

    Returns:
        ``DigestDispatchResult`` summarizing counts without exposing PII.
    """
    ts = _ensure_utc(now)
    ref_date = (
        reference_date if reference_date is not None else ts.astimezone(EUROPE_PARIS_TZ).date()
    )
    period_key = _compute_period_key(cadence, ref_date)
    effective_max = (
        settings.max_daily_digest_emails if max_emails is None else max(1, min(max_emails, 500))
    )

    digest_service = DigestService(tenant_repo, catalog_repo)
    candidates = _select_candidate_workspaces(tenant_repo.list_workspaces(), cadence=cadence)

    workspaces_evaluated = 0
    workspaces_dispatched = 0
    emails_sent = 0
    failed_emails = 0
    planned_emails = 0
    skipped_already_sent = 0
    skipped_no_daily_trigger = 0
    founder_rollup_sent = False
    founder_rollup_signals_count = 0
    quota_capped = False
    send_attempts_made = 0

    for ws in candidates:
        workspaces_evaluated += 1
        watchlist = tenant_repo.list_watchlist(ws.workspace_id)
        if not watchlist:
            continue

        preview, recipients = digest_service.build_digest_for_workspace(
            ws,
            reference_date=ref_date,
        )
        if preview.total_watched <= 0 or not recipients:
            continue

        if cadence == "daily":
            watched_sites = catalog_repo.get_sites_by_ids([entry.site_id for entry in watchlist])
            if not has_daily_digest_trigger(
                watched_sites,
                preview.upcoming_deadlines,
                ref_date=ref_date,
            ):
                skipped_no_daily_trigger += 1
                continue

        # Enforce hard Resend daily quota shield BEFORE claiming so skipped
        # workspaces are never partially sent or falsely marked claimed.
        budget_used = planned_emails if dry_run else (emails_sent + failed_emails)
        if budget_used + len(recipients) > effective_max:
            quota_capped = True
            logger.warning(
                "Digest dispatch reached daily quota cap (%d emails); deferring remaining.",
                effective_max,
            )
            break

        if dry_run:
            planned_emails += len(recipients)
            continue

        delivery_key = f"{ws.workspace_id}:{cadence}:{period_key}"
        claimed = tenant_repo.claim_digest_delivery(
            delivery_key,
            workspace_id=ws.workspace_id,
            cadence=cadence,
            period_key=period_key,
            recipient_count=len(recipients),
            now=ts,
        )
        if not claimed:
            skipped_already_sent += 1
            continue

        html_body, text_body = render_digest_email_bodies(
            workspace_name=ws.name,
            preview=preview,
            app_base_url=settings.normalized_app_base_url,
        )

        ws_sent = 0
        for recipient_email in recipients:
            if send_attempts_made > 0 and pacing_seconds > 0:
                sleep_fn(pacing_seconds)
            send_attempts_made += 1
            try:
                email_sender.send_digest_email(
                    to_email=recipient_email,
                    workspace_name=ws.name,
                    subject=preview.subject_fr,
                    text_body=text_body,
                    html_body=html_body,
                )
                ws_sent += 1
                emails_sent += 1
            except EmailDeliveryError:
                failed_emails += 1
                logger.error(
                    "Failed to send %s digest email for workspace %s.",
                    cadence,
                    ws.workspace_id,
                )

        if ws_sent == len(recipients):
            status: DigestDeliveryStatus = "sent"
            workspaces_dispatched += 1
        elif ws_sent > 0:
            status = "partial"
            workspaces_dispatched += 1
        else:
            status = "failed"
        _mark_delivery_outcome(
            tenant_repo,
            delivery_key=delivery_key,
            status=status,
            sent_count=ws_sent,
            now=ts,
        )

    # Optional daily founder rollup (1 single email to FOUNDER_ADMIN_EMAILS).
    if founder_rollup:
        founder_emails = sorted(settings.founder_admin_email_set)
        if not founder_emails:
            logger.warning("Founder rollup skipped: founder_admin_emails is empty.")
        else:
            cutoff_24h = ts - timedelta(hours=FOUNDER_ROLLUP_WINDOW_HOURS)
            rollup_requests = [
                req
                for req in tenant_repo.list_canary_requests(status="new")
                if req.event_type in FOUNDER_ROLLUP_EVENT_TYPES and req.created_at >= cutoff_24h
            ]
            founder_rollup_signals_count = len(rollup_requests)
            if rollup_requests:
                budget_used = planned_emails if dry_run else (emails_sent + failed_emails)
                if budget_used + 1 > effective_max:
                    quota_capped = True
                elif dry_run:
                    planned_emails += 1
                else:
                    rollup_period = ref_date.isoformat()
                    rollup_key = f"founder:rollup:{rollup_period}"
                    claimed_rollup = tenant_repo.claim_digest_delivery(
                        rollup_key,
                        workspace_id=FOUNDER_ROLLUP_WORKSPACE_ID,
                        cadence="founder_rollup",
                        period_key=rollup_period,
                        recipient_count=len(founder_emails),
                        now=ts,
                    )
                    if not claimed_rollup:
                        skipped_already_sent += 1
                    else:
                        if send_attempts_made > 0 and pacing_seconds > 0:
                            sleep_fn(pacing_seconds)
                        send_attempts_made += 1
                        summary = format_founder_rollup_summary(
                            period_key=rollup_period,
                            requests=rollup_requests,
                            app_base_url=settings.normalized_app_base_url,
                        )
                        try:
                            email_sender.send_canary_alert(
                                to_emails=founder_emails,
                                event_type="DAILY_ROLLUP",
                                workspace_name=f"{rollup_period} ({len(rollup_requests)} signaux)",
                                summary=summary,
                            )
                            founder_rollup_sent = True
                            emails_sent += 1
                            _mark_delivery_outcome(
                                tenant_repo,
                                delivery_key=rollup_key,
                                status="sent",
                                sent_count=1,
                                now=ts,
                            )
                        except EmailDeliveryError:
                            failed_emails += 1
                            logger.error("Failed to send daily founder Canary rollup email.")
                            _mark_delivery_outcome(
                                tenant_repo,
                                delivery_key=rollup_key,
                                status="failed",
                                sent_count=0,
                                now=ts,
                            )

    return DigestDispatchResult(
        cadence=cadence,
        period_key=period_key,
        dry_run=dry_run,
        workspaces_evaluated=workspaces_evaluated,
        workspaces_dispatched=workspaces_dispatched,
        emails_sent=emails_sent,
        failed_emails=failed_emails,
        planned_emails=planned_emails,
        skipped_already_sent=skipped_already_sent,
        skipped_no_daily_trigger=skipped_no_daily_trigger,
        founder_rollup_sent=founder_rollup_sent,
        founder_rollup_signals_count=founder_rollup_signals_count,
        quota_capped=quota_capped,
    )


def run_founder_outbound_dispatch(
    *,
    catalog_path: Path,
    outbound_repo: OutboundRepository,
    tenant_repo: TenantRepository,
    email_sender: EmailSender,
    settings: Settings,
    dry_run: bool = False,
    dinum_offline: bool = False,
    mx_offline: bool = False,
    now: datetime | None = None,
    reference_date: date | None = None,
) -> OutboundRunSummary:
    """Run the weekly automated founder outbound pipeline reusing a local ``catalog.sqlite``.

    Enforces atomic weekly email idempotency via ``tenant_repo.claim_digest_delivery``
    (key ``founder:outbound:<YYYY-Www>``) and fails closed with ``OutboundPolicyError``
    if ``settings.founder_admin_email_set`` is empty during a live run.

    Args:
        catalog_path: Already-downloaded local ``catalog.sqlite`` or ``.sqlite.gz`` path.
        outbound_repo: Outbound persistence backend matching ``settings.tenant_backend``.
        tenant_repo: Tenant repository used for ``SIGNUP_PRO`` suppression and idempotency.
        email_sender: Transactional email sender for founder-only Monday briefings.
        settings: Validated runtime application settings.
        dry_run: When True, performs zero writes and sends zero emails.
        dinum_offline: When True, skips live DINUM HTTP lookups.
        mx_offline: When True, skips live Cloudflare DoH MX lookups.
        now: Optional UTC execution timestamp.
        reference_date: Optional calendar reference date (defaults to Europe/Paris date).

    Returns:
        Non-PII ``OutboundRunSummary`` counters.
    """
    ts = _ensure_utc(now)
    ref_date = (
        reference_date if reference_date is not None else ts.astimezone(EUROPE_PARIS_TZ).date()
    )
    period_key = _compute_period_key("weekly", ref_date)

    send_email = False
    delivery_key = f"founder:outbound:{period_key}"
    if not dry_run:
        founder_emails = sorted(settings.founder_admin_email_set)
        if not founder_emails:
            msg = (
                "Cannot dispatch founder outbound briefing: "
                "settings.founder_admin_emails allowlist is empty."
            )
            raise OutboundPolicyError(msg)
        send_email = tenant_repo.claim_digest_delivery(
            delivery_key,
            workspace_id=FOUNDER_ROLLUP_WORKSPACE_ID,
            cadence="founder_outbound",
            period_key=period_key,
            recipient_count=len(founder_emails),
            now=ts,
        )

    service = OutboundService(
        outbound_repo=outbound_repo,
        settings=settings,
        tenant_repo=tenant_repo,
        email_sender=email_sender,
        now_fn=lambda: ts,
    )
    try:
        summary = service.run_weekly_pipeline(
            catalog_path,
            ref_date=ref_date,
            dry_run=dry_run,
            send_founder_email=send_email,
            dinum_offline=dinum_offline,
            mx_offline=mx_offline,
        )
    except Exception:
        if send_email:
            _mark_delivery_outcome(
                tenant_repo,
                delivery_key=delivery_key,
                status="failed",
                sent_count=0,
                now=ts,
            )
        raise

    if send_email:
        _mark_delivery_outcome(
            tenant_repo,
            delivery_key=delivery_key,
            status="sent",
            sent_count=summary.founder_emails_sent,
            now=ts,
        )
    return summary


def _build_arg_parser() -> argparse.ArgumentParser:
    """Construct CLI parser for ``python -m vigilsite.pipeline.digest_dispatcher``."""
    parser = argparse.ArgumentParser(
        prog="vigilsite.pipeline.digest_dispatcher",
        description="Dispatch scheduled VigilSite weekly/daily ICPE monitoring email digests.",
    )
    parser.add_argument(
        "--cadence",
        choices=("weekly", "daily"),
        default=None,
        help="Digest schedule to dispatch ('weekly' or 'daily').",
    )
    parser.add_argument(
        "--founder-rollup",
        action="store_true",
        help="Also send 1 daily rollup email of new SIGNUP_PRO and QUOTA_80PCT signals.",
    )
    parser.add_argument(
        "--founder-outbound",
        action="store_true",
        help="Run the weekly founder outbound pipeline reusing the loaded catalog.sqlite.",
    )
    parser.add_argument(
        "--outbound-offline",
        action="store_true",
        help="Skip live DINUM and DoH MX network lookups when running --founder-outbound.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Evaluate eligible workspaces without claiming deliveries or sending emails.",
    )
    parser.add_argument(
        "--max-emails",
        type=int,
        default=None,
        help="Override maximum daily digest email budget (1..500; defaults to Settings).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for Cloud Run Job digest dispatch execution.

    Args:
        argv: Optional argument sequence (defaults to ``sys.argv[1:]``).

    Returns:
        Process exit code (``0`` on success, ``1`` on fatal configuration/catalog error).
    """
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    args = _build_arg_parser().parse_args(argv)
    if args.cadence is None and not args.founder_outbound:
        logger.error("Specify --cadence ('weekly'|'daily') and/or --founder-outbound.")
        return 2
    if args.max_emails is not None and not (1 <= args.max_emails <= 500):
        logger.error("--max-emails must be between 1 and 500.")
        return 2

    try:
        settings = Settings()
    except Exception as exc:
        logger.error("Failed to load Settings (%s).", type(exc).__name__)
        return 1

    tenant_repo: TenantRepository = (
        FirestoreTenantRepository(
            project=settings.gcp_project_id,
            database=settings.firestore_database,
        )
        if settings.tenant_backend == "firestore"
        else MemoryTenantRepository()
    )
    outbound_repo: OutboundRepository = (
        FirestoreOutboundRepository(
            project=settings.gcp_project_id,
            database=settings.firestore_database,
        )
        if settings.tenant_backend == "firestore"
        else MemoryOutboundRepository()
    )
    email_sender: EmailSender = (
        ResendEmailSender(
            api_key=settings.resend_api_key,
            from_email=settings.resend_from_email,
        )
        if settings.email_backend == "resend"
        else MemoryEmailSender()
    )

    local_catalog = Path(settings.catalog_sqlite_path)
    tmp_dir_ctx: tempfile.TemporaryDirectory[str] | None = None
    catalog_repo: SqliteCatalogRepository | None = None
    try:
        if local_catalog.is_file() and settings.env != "prod":
            catalog_path = local_catalog
        else:
            tmp_dir_ctx = tempfile.TemporaryDirectory(prefix="vigilsite-digest-")
            dest = Path(tmp_dir_ctx.name) / "vigilsite-catalog.sqlite"
            catalog_path, _ = download_catalog_from_gcs_with_generation(
                settings.catalog_gcs_bucket,
                settings.catalog_gcs_object,
                dest,
                allowed_dir=Path(tmp_dir_ctx.name),
                append_generation_suffix=True,
            )

        if args.cadence is not None:
            catalog_repo = SqliteCatalogRepository(catalog_path)
            result = run_digest_dispatch(
                tenant_repo=tenant_repo,
                catalog_repo=catalog_repo,
                email_sender=email_sender,
                settings=settings,
                cadence=args.cadence,
                founder_rollup=bool(args.founder_rollup),
                dry_run=bool(args.dry_run),
                max_emails=args.max_emails,
            )
            logger.info("Digest dispatch completed: %s", json.dumps(asdict(result), sort_keys=True))

        if args.founder_outbound:
            outbound_summary = run_founder_outbound_dispatch(
                catalog_path=catalog_path,
                outbound_repo=outbound_repo,
                tenant_repo=tenant_repo,
                email_sender=email_sender,
                settings=settings,
                dry_run=bool(args.dry_run),
                dinum_offline=bool(args.outbound_offline),
                mx_offline=bool(args.outbound_offline),
            )
            logger.info(
                "Founder outbound dispatch completed: %s",
                json.dumps(outbound_summary.model_dump(mode="json"), sort_keys=True),
            )
        return 0
    except VigilSiteError as exc:
        logger.error("Digest dispatch aborted (%s).", exc.error_code)
        return 1
    finally:
        if catalog_repo is not None:
            catalog_repo.close()
        if tmp_dir_ctx is not None:
            tmp_dir_ctx.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
