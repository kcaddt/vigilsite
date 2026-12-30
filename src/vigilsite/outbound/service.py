"""Weekly outbound pipeline orchestrator and pluggable draft sink for VigilSite.

Coordinates closed-loop ``SIGNUP_PRO`` workspace-domain suppression, read-only
ICPE signal extraction from ``catalog.sqlite[.gz]``, DINUM 30-day cached
enrichment, Angle B/C curated account rotation, passive DoH MX gateway auditing,
deterministic French copy synthesis + ``linter_v7`` gating, pluggable draft
preparation (Option 2A ``MailtoLinkSink``; Phase B ``GmailDraftSink``-ready),
non-clobbering lead persistence, ``J+4``/``J+10`` follow-up surfacing, and
fail-closed founder-only Monday briefings.
"""

from __future__ import annotations

import logging
from collections import Counter
from collections.abc import Callable
from datetime import UTC, date, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Final, Protocol, runtime_checkable
from zoneinfo import ZoneInfo

from pydantic import BaseModel, ConfigDict, Field

from vigilsite.config import Settings
from vigilsite.outbound.copy_generator import build_mailto_url, generate_draft_bundle
from vigilsite.outbound.enrichment import (
    DinumCorporateProfile,
    DinumEnricher,
    MxAuditResult,
    audit_domain_mx_gateway,
    normalize_domain_name,
    recommended_channel_for_mx,
    resolve_linkedin_search_url,
)
from vigilsite.outbound.models import (
    AccountArchetype,
    MxGatewayType,
    OutboundAccount,
    OutboundAngle,
    OutboundLead,
    OutboundPolicyError,
    OutboundSignal,
    RecommendedChannel,
    compute_lead_id,
)
from vigilsite.outbound.signal_engine import (
    SignalEngineConfig,
    extract_outbound_signals,
    is_domain_suppressed,
)
from vigilsite.security.email_policy import is_freemail_domain

if TYPE_CHECKING:
    from vigilsite.repositories.interfaces import TenantRepository
    from vigilsite.repositories.outbound_repo import OutboundRepository
    from vigilsite.services.email_sender import EmailSender

logger = logging.getLogger(__name__)

EUROPE_PARIS_TZ: Final[ZoneInfo] = ZoneInfo("Europe/Paris")
_DEFAULT_DINUM_CACHE_TTL_DAYS: Final[int] = 30

# Preferred curated account archetype tiers per Angle B/C outbound angle.
# Within each tier, accounts preserve OutboundRepository rotation ordering
# (uncontacted first, then least recently contacted).
_ANGLE_ACCOUNT_PREFERENCES: Final[dict[OutboundAngle, tuple[frozenset[AccountArchetype], ...]]] = {
    "ANGLE_C_SSP_DEMAND": (frozenset({"SSP"}),),
    "ANGLE_B_REIT_INSURANCE_1510": (
        frozenset({"REIT_LOGISTICS", "INSURANCE_BROKER"}),
        frozenset({"EHS_ESG_SAAS", "ENV_LAW", "OTHER"}),
    ),
    "ANGLE_B_INSURANCE_LAW_IED": (
        frozenset({"INSURANCE_BROKER", "ENV_LAW", "EHS_ESG_SAAS"}),
        frozenset({"REIT_LOGISTICS", "OTHER"}),
    ),
}


@runtime_checkable
class OutboundDraftSink(Protocol):
    """Pluggable draft sink protocol (Option 2A: mailto launcher; Phase B: Gmail Drafts)."""

    def prepare_draft(self, lead: OutboundLead) -> OutboundLead:
        """Prepare a human-in-the-loop outreach draft without ever auto-sending.

        Args:
            lead: Pre-linted ``OutboundLead`` ready for founder review.

        Returns:
            ``OutboundLead`` with sink-validated or enriched draft metadata.
        """
        ...


class MailtoLinkSink:
    """Default Option 2A draft sink verifying or building safe ``mailto:`` launchers."""

    def prepare_draft(self, lead: OutboundLead) -> OutboundLead:
        """Verify that ``lead.drafts.mailto_url`` is a safe ``mailto:`` URI.

        If ``mailto_url`` is empty, builds an unaddressed RFC 3986 encoded
        ``mailto:`` launcher from ``email_subject`` and ``email_t1_body``.

        Args:
            lead: Pre-linted ``OutboundLead`` instance.

        Returns:
            Validated ``OutboundLead`` ready for persistence or briefing output.

        Raises:
            OutboundPolicyError: If ``mailto_url`` contains unsafe schemes,
                whitespace, or control characters.
        """
        current_url = lead.drafts.mailto_url
        if not current_url:
            rebuilt = build_mailto_url(
                None,
                lead.drafts.email_subject,
                lead.drafts.email_t1_body,
            )
            return lead.model_copy(
                update={"drafts": lead.drafts.model_copy(update={"mailto_url": rebuilt})}
            )

        if not current_url.startswith("mailto:") or any(
            ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in current_url
        ):
            msg = "MailtoLinkSink rejected unsafe mailto_url on outbound draft."
            raise OutboundPolicyError(msg)
        return lead


class OutboundRunSummary(BaseModel):
    """Strictly non-PII structured counters returned by ``OutboundService.run_weekly_pipeline``."""

    model_config = ConfigDict(frozen=True)

    run_date: date
    period_key: str
    dry_run: bool
    total_sites_scanned: int = Field(ge=0)
    fresh_sites_in_window: int = Field(ge=0)
    signals_selected: int = Field(ge=0)
    leads_prepared: int = Field(ge=0)
    leads_persisted: int = Field(ge=0)
    leads_skipped_existing: int = Field(ge=0)
    lint_failures: int = Field(ge=0)
    suppressed_domains_count: int = Field(ge=0)
    suppressed_leads_count: int = Field(ge=0)
    accounts_matched: int = Field(ge=0)
    due_followups_count: int = Field(ge=0)
    founder_emails_sent: int = Field(ge=0)
    angle_counts: dict[str, int] = Field(default_factory=dict)
    excluded_counts: dict[str, int] = Field(default_factory=dict)


def _ensure_utc(value: datetime) -> datetime:
    """Normalize a datetime value to timezone-aware UTC."""
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _compute_weekly_period_key(ref_date: date) -> str:
    """Build deterministic ISO weekly period key ``YYYY-Www``."""
    iso_year, iso_week, _ = ref_date.isocalendar()
    return f"{iso_year}-W{iso_week:02d}"


def _collect_active_corporate_domains(tenant_repo: TenantRepository | None) -> frozenset[str]:
    """Collect normalized active corporate domains from workspaces and ``SIGNUP_PRO`` signals."""
    if tenant_repo is None:
        return frozenset()

    domains: set[str] = set()
    suspended_ws_ids: set[str] = set()

    for ws in tenant_repo.list_workspaces():
        if not ws.is_active:
            suspended_ws_ids.add(ws.workspace_id)
            continue
        normalized = normalize_domain_name(ws.domain)
        if normalized is not None and not is_freemail_domain(normalized):
            domains.add(normalized)

    for req in tenant_repo.list_canary_requests(event_type="SIGNUP_PRO"):
        if req.workspace_id in suspended_ws_ids or not req.user_email:
            continue
        _, sep, raw_domain = req.user_email.strip().lower().partition("@")
        if not sep:
            continue
        normalized = normalize_domain_name(raw_domain)
        if normalized is not None and not is_freemail_domain(normalized):
            domains.add(normalized)

    return frozenset(domains)


def _pick_account_for_angle(
    angle: OutboundAngle,
    available_accounts: list[OutboundAccount],
    used_account_ids: set[str],
) -> OutboundAccount | None:
    """Select the next uncontacted/stalest curated account matching ``angle``."""
    tiers = _ANGLE_ACCOUNT_PREFERENCES.get(angle)
    if not tiers:
        return None
    for archetype_tier in tiers:
        for account in available_accounts:
            if account.account_id in used_account_ids:
                continue
            if account.archetype in archetype_tier:
                return account
    return None


class OutboundService:
    """Orchestrator executing VigilSite's automated weekly outbound pipeline."""

    def __init__(
        self,
        outbound_repo: OutboundRepository,
        settings: Settings,
        *,
        tenant_repo: TenantRepository | None = None,
        email_sender: EmailSender | None = None,
        dinum_enricher: DinumEnricher | None = None,
        draft_sink: OutboundDraftSink | None = None,
        mx_auditor: Callable[[str | None], MxAuditResult] = audit_domain_mx_gateway,
        domain_resolver: Callable[[str | None, str], str | None] | None = None,
        native_text_provider: Callable[[str, tuple[tuple[str, str], ...]], str | None] | None = (
            None
        ),
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        """Wire persistence, enrichment, draft sink, and founder email dependencies.

        Args:
            outbound_repo: Outbound lead, account, cursor, and DINUM cache repository.
            settings: Validated runtime application settings.
            tenant_repo: Optional multi-tenant repository for closed-loop suppression.
            email_sender: Optional transactional email sender for founder briefings.
            dinum_enricher: Optional caller-owned ``DinumEnricher`` instance.
            draft_sink: Pluggable ``OutboundDraftSink`` (defaults to ``MailtoLinkSink``).
            mx_auditor: Passive MX gateway auditor callable (defaults to Cloudflare DoH).
            domain_resolver: Optional ``(siren, site_name) -> domain | None`` resolver.
            native_text_provider: Optional native inspection text provider for zero-OCR scans.
            now_fn: Optional UTC clock callable for deterministic testing.
        """
        self._outbound_repo = outbound_repo
        self._settings = settings
        self._tenant_repo = tenant_repo
        self._email_sender = email_sender
        self._dinum_enricher = dinum_enricher
        self._draft_sink: OutboundDraftSink = (
            draft_sink if draft_sink is not None else MailtoLinkSink()
        )
        self._mx_auditor = mx_auditor
        self._domain_resolver = domain_resolver
        self._native_text_provider = native_text_provider
        self._now_fn = now_fn or (lambda: datetime.now(UTC))
        self._last_prepared_leads: tuple[OutboundLead, ...] = ()
        self._last_due_followups: tuple[OutboundLead, ...] = ()

    @property
    def last_prepared_leads(self) -> tuple[OutboundLead, ...]:
        """Return the prepared leads from the most recent ``run_weekly_pipeline`` call."""
        return self._last_prepared_leads

    @property
    def last_due_followups(self) -> tuple[OutboundLead, ...]:
        """Return the due follow-ups surfaced by the most recent ``run_weekly_pipeline`` call."""
        return self._last_due_followups

    def _resolve_mx_for_target(
        self,
        *,
        signal: OutboundSignal,
        matched_account: OutboundAccount | None,
        mx_offline: bool,
        mx_cache: dict[str, MxAuditResult],
    ) -> tuple[MxGatewayType, RecommendedChannel]:
        """Resolve MX gateway and recommended outreach channel for a lead target."""
        target_domain = (
            matched_account.domain if matched_account is not None else signal.company_domain
        )
        if mx_offline:
            if matched_account is not None and matched_account.mx_gateway != "UNKNOWN":
                return (
                    matched_account.mx_gateway,
                    recommended_channel_for_mx(matched_account.mx_gateway),
                )
            return "UNKNOWN", "EMAIL_OR_LINKEDIN"

        if target_domain is None:
            return "UNKNOWN", "EMAIL_OR_LINKEDIN"

        cached = mx_cache.get(target_domain)
        if cached is None:
            cached = self._mx_auditor(target_domain)
            mx_cache[target_domain] = cached
        return cached.mx_gateway, cached.recommended_channel

    def _build_dinum_lookup(
        self,
        *,
        run_date: date,
        dry_run: bool,
        dinum_offline: bool,
        active_enricher: DinumEnricher | None,
    ) -> Callable[[str], DinumCorporateProfile | None]:
        """Build a repo-cache-backed SIREN lookup respecting ``dry_run`` and ``dinum_offline``."""

        def _lookup(siren: str) -> DinumCorporateProfile | None:
            cached_raw = self._outbound_repo.get_dinum_cache(
                siren,
                as_of_date=run_date,
                ttl_days=_DEFAULT_DINUM_CACHE_TTL_DAYS,
            )
            if isinstance(cached_raw, dict):
                try:
                    return DinumCorporateProfile.model_validate(cached_raw)
                except ValueError:
                    pass

            if dinum_offline or active_enricher is None:
                return None

            profile = active_enricher.enrich_siren(siren, as_of_date=run_date)
            if profile is not None and not dry_run:
                self._outbound_repo.set_dinum_cache(
                    profile.siren,
                    profile.model_dump(mode="json"),
                    cached_at=run_date,
                )
            return profile

        return _lookup

    def run_weekly_pipeline(
        self,
        catalog_path: Path | str,
        *,
        ref_date: date | None = None,
        dry_run: bool = False,
        send_founder_email: bool = False,
        dinum_offline: bool = False,
        mx_offline: bool = False,
    ) -> OutboundRunSummary:
        """Execute the end-to-end weekly outbound preparation and founder briefing pipeline.

        Args:
            catalog_path: Path to compiled read-only ``catalog.sqlite`` or ``catalog.sqlite.gz``.
            ref_date: Optional calendar reference date (defaults to current Europe/Paris date).
            dry_run: When True, performs zero repository writes and sends zero emails.
            send_founder_email: When True (and ``not dry_run``), dispatches a founder-only
                briefing strictly to ``settings.founder_admin_email_set``.
            dinum_offline: When True, skips live DINUM HTTP lookups (reusing repo cache only).
            mx_offline: When True, skips live Cloudflare DoH MX lookups.

        Returns:
            ``OutboundRunSummary`` containing non-PII execution counts.

        Raises:
            OutboundPolicyError: If ``send_founder_email`` is requested in a live run
                with an empty ``founder_admin_email_set`` or missing ``email_sender``,
                or if draft/email policy checks fail.
        """
        ts = _ensure_utc(self._now_fn())
        run_date = ref_date if ref_date is not None else ts.astimezone(EUROPE_PARIS_TZ).date()
        period_key = _compute_weekly_period_key(run_date)

        # Fail closed before any mutation if a founder email briefing is requested
        # without an authorized founder allowlist or email sender.
        allowed_founders = self._settings.founder_admin_email_set
        if send_founder_email and not dry_run:
            if not allowed_founders:
                msg = (
                    "Cannot send founder outbound briefing: "
                    "settings.founder_admin_emails allowlist is empty."
                )
                raise OutboundPolicyError(msg)
            if self._email_sender is None:
                msg = "Cannot send founder outbound briefing: email_sender is not configured."
                raise OutboundPolicyError(msg)

        # Step (a): Collect active corporate workspace domains & auto-suppress open leads.
        suppressed_domains = _collect_active_corporate_domains(self._tenant_repo)
        suppressed_leads_count = 0
        if not dry_run:
            for domain in sorted(suppressed_domains):
                suppressed_leads_count += self._outbound_repo.suppress_leads_by_domain(
                    domain,
                    now=ts,
                )

        # Step (b): Extract & score signals using emitted URLs + cached/rate-limited DINUM.
        emitted_urls = self._outbound_repo.get_emitted_urls()
        owns_enricher = (not dinum_offline) and (self._dinum_enricher is None)
        active_enricher: DinumEnricher | None = (
            DinumEnricher() if owns_enricher else self._dinum_enricher
        )
        try:
            dinum_lookup = self._build_dinum_lookup(
                run_date=run_date,
                dry_run=dry_run,
                dinum_offline=dinum_offline,
                active_enricher=active_enricher,
            )
            extraction = extract_outbound_signals(
                Path(catalog_path),
                config=SignalEngineConfig(run_date=run_date),
                emitted_urls=emitted_urls,
                suppressed_domains=suppressed_domains,
                dinum_enricher=dinum_lookup,
                domain_resolver=self._domain_resolver,
                native_text_provider=self._native_text_provider,
            )
        finally:
            if owns_enricher and active_enricher is not None:
                active_enricher.close()

        # Step (c) - (e): Rotate curated accounts, audit MX, synthesize + lint, run draft sink,
        # and persist non-clobberingly when not dry_run.
        active_accounts = [
            acc
            for acc in self._outbound_repo.list_accounts(status="ACTIVE")
            if not is_domain_suppressed(acc.domain, suppressed_domains)
        ]
        used_account_ids: set[str] = set()
        mx_cache: dict[str, MxAuditResult] = {}

        prepared_leads: list[OutboundLead] = []
        emitted_urls_to_record: list[str] = []
        matched_account_ids_to_mark: list[str] = []
        leads_persisted = 0
        leads_skipped_existing = 0
        lint_failures = 0

        for signal in extraction.signals:
            lead_id = compute_lead_id(signal.site_id, signal.act_date)
            existing = self._outbound_repo.get_lead(lead_id)
            if existing is not None and existing.status != "NEW":
                leads_skipped_existing += 1
                continue

            matched_account = _pick_account_for_angle(
                signal.angle,
                active_accounts,
                used_account_ids,
            )
            mx_gateway, recommended_channel = self._resolve_mx_for_target(
                signal=signal,
                matched_account=matched_account,
                mx_offline=mx_offline,
                mx_cache=mx_cache,
            )
            linkedin_search_url = resolve_linkedin_search_url(
                signal,
                matched_account=matched_account,
            )
            recipient_email = (
                matched_account.contact_email or "" if matched_account is not None else ""
            )

            drafts = generate_draft_bundle(
                signal,
                linkedin_search_url,
                matched_account=matched_account,
                recipient_email=recipient_email,
            )
            if not drafts.lint_passed:
                lint_failures += 1
                logger.warning(
                    "Excluded outbound draft failing linter_v7 for site %s: %s",
                    signal.site_id,
                    ",".join(drafts.lint_errors),
                )
                continue

            if matched_account is not None:
                used_account_ids.add(matched_account.account_id)

            candidate_lead = OutboundLead(
                lead_id=lead_id,
                period_key=period_key,
                signal=signal,
                drafts=drafts,
                mx_gateway=mx_gateway,
                recommended_channel=recommended_channel,
                status="NEW",
                matched_account_id=(
                    matched_account.account_id if matched_account is not None else None
                ),
                matched_account_name=(
                    matched_account.company_name if matched_account is not None else None
                ),
                created_at=existing.created_at if existing is not None else ts,
                updated_at=ts,
                notes=existing.notes if existing is not None else "",
            )
            prepared_lead = self._draft_sink.prepare_draft(candidate_lead)
            prepared_leads.append(prepared_lead)

            if not dry_run:
                self._outbound_repo.upsert_lead(prepared_lead)
                leads_persisted += 1
                emitted_urls_to_record.append(signal.primary_pdf_url)
                emitted_urls_to_record.extend(signal.extra_act_urls)
                if matched_account is not None:
                    matched_account_ids_to_mark.append(matched_account.account_id)

        if not dry_run:
            if emitted_urls_to_record:
                self._outbound_repo.record_emitted_urls(
                    emitted_urls_to_record,
                    run_date=run_date.isoformat(),
                )
            for account_id in matched_account_ids_to_mark:
                self._outbound_repo.mark_account_contacted(account_id, contacted_at=ts)

        # Step (f): Surface due J+4 / J+10 follow-ups.
        raw_due_followups = self._outbound_repo.list_due_followups(run_date)
        if dry_run and suppressed_domains:
            due_followups = [
                lead
                for lead in raw_due_followups
                if not is_domain_suppressed(lead.signal.company_domain, suppressed_domains)
            ]
        else:
            due_followups = raw_due_followups

        self._last_prepared_leads = tuple(prepared_leads)
        self._last_due_followups = tuple(due_followups)

        # Step (g): Send founder-only briefing strictly to allowlisted founder admin emails.
        founder_emails_sent = 0
        if send_founder_email and not dry_run:
            if self._email_sender is None:
                msg = "Cannot send founder outbound briefing: email_sender is not configured."
                raise OutboundPolicyError(msg)
            admin_outbound_url = f"{self._settings.normalized_app_base_url}/admin/outbound"
            for founder_email in sorted(allowed_founders):
                self._email_sender.send_founder_outbound_briefing(
                    founder_email,
                    allowed_founder_emails=allowed_founders,
                    run_date=run_date,
                    new_leads=prepared_leads,
                    due_followups=due_followups,
                    admin_outbound_url=admin_outbound_url,
                )
                founder_emails_sent += 1

        angle_tally = Counter(lead.signal.angle for lead in prepared_leads)
        prepared_angle_counts: dict[str, int] = {
            str(angle): count for angle, count in sorted(angle_tally.items())
        }

        return OutboundRunSummary(
            run_date=run_date,
            period_key=period_key,
            dry_run=dry_run,
            total_sites_scanned=extraction.total_sites_scanned,
            fresh_sites_in_window=extraction.fresh_sites_in_window,
            signals_selected=len(extraction.signals),
            leads_prepared=len(prepared_leads),
            leads_persisted=leads_persisted,
            leads_skipped_existing=leads_skipped_existing,
            lint_failures=lint_failures,
            suppressed_domains_count=len(suppressed_domains),
            suppressed_leads_count=suppressed_leads_count,
            accounts_matched=len(used_account_ids),
            due_followups_count=len(due_followups),
            founder_emails_sent=founder_emails_sent,
            angle_counts=prepared_angle_counts,
            excluded_counts=dict(extraction.excluded_counts),
        )


__all__ = [
    "EUROPE_PARIS_TZ",
    "MailtoLinkSink",
    "OutboundDraftSink",
    "OutboundRunSummary",
    "OutboundService",
]
