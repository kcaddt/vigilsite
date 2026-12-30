"""Workspace-scoped portfolio, dossier, search, deadline, export, and RGPD service.

Every public method accepts an ``AuthenticatedContext`` resolved server-side
from the session cookie and derives ``workspace_id`` and ``user_id`` strictly
from that context. No client-supplied workspace identifier is ever trusted, and
no user action ever triggers live scraping or on-demand OCR.
"""

from __future__ import annotations

import math
import re
import secrets
import unicodedata
from collections.abc import Sequence
from datetime import UTC, date, datetime, timedelta
from typing import Final

from pydantic import BaseModel, ConfigDict, Field

from vigilsite.domain.models import (
    GEORISQUES_PDF_URL_PREFIX,
    SIRET_PATTERN,
    SITE_ID_PATTERN,
    AuditLogEntry,
    AuthenticatedContext,
    CanaryEventType,
    CanaryRequest,
    DeadlineEntry,
    EnforcementStatusCode,
    SiteDossier,
    SiteSummary,
    SwapEvent,
    WatchlistEntry,
)
from vigilsite.domain.models import CatalogSearchHit as CatalogSearchHit
from vigilsite.domain.tiers import (
    QUOTA_ALERT_THRESHOLD_RATIO,
    SWAP_WINDOW_DAYS,
    TYPO_GRACE_SECONDS,
    TYPO_GRACE_USES_PER_WINDOW,
    TierCode,
    get_tier_spec,
)
from vigilsite.exceptions import (
    ForbiddenError,
    NotFoundError,
    ValidationError,
    WorkspaceSuspendedError,
)
from vigilsite.repositories.interfaces import CatalogRepository, TenantRepository

ACTIVE_ENFORCEMENT_STATUSES: Final[frozenset[EnforcementStatusCode]] = frozenset(
    {"OVERDUE", "OPEN", "SANCTIONED"}
)
ALLOWED_STATUS_FILTERS: Final[frozenset[str]] = frozenset(
    {
        "ALL",
        "ACTIONABLE",
        "ACTIVE_APMD",
        "OVERDUE",
        "OPEN",
        "SANCTIONED",
        "LIFTED",
        "CLEAR",
        "NONE",
        "SUSPENSION",
        "CRITICAL_30D",
    }
)
ALLOWED_SORT_KEYS: Final[frozenset[str]] = frozenset(
    {"URGENCY", "DEADLINE", "ACT_DATE", "NAME_ASC"}
)
ALLOWED_DEADLINE_HORIZONS: Final[frozenset[str]] = frozenset(
    {"ALL", "OVERDUE", "SOON_30", "SOON_90"}
)
ALLOWED_CANARY_EVENT_TYPES: Final[frozenset[str]] = frozenset(
    {
        "UPGRADE_REQUEST",
        "API_ACCESS_REQUEST",
        "TEAM_MEMBERS_REQUEST",
        "TEAM_ONBOARDING_REQUEST",
        "WORKSPACE_CLOSE_REQUEST",
        "QUOTA_80PCT",
        "SIGNUP_PRO",
    }
)
MAX_QUERY_LENGTH: Final[int] = 200
MAX_PAGE_SIZE: Final[int] = 200
MAX_SEARCH_LIMIT: Final[int] = 100
MAX_MODAL_BATCH_ADD_SITES: Final[int] = 50
MAX_CANARY_PAYLOAD_LENGTH: Final[int] = 2000
RGPD_DELETE_CONFIRMATION: Final[str] = "SUPPRIMER"

_DEPT_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[0-9A-Za-z]{1,4}$")
_CSV_FORMULA_PREFIX_RE: Final[re.Pattern[str]] = re.compile(r"^[=+\-@\t\r]")
_SIRET_IN_TEXT_PATTERNS: Final[tuple[re.Pattern[str], ...]] = (
    re.compile(r"(?<!\d)\d{14}(?!\d)"),
    re.compile(r"(?<!\d)\d{3}[\s.\-]\d{3}[\s.\-]\d{3}[\s.\-]\d{5}(?!\d)"),
    re.compile(r"(?<!\d)\d{9}[\s.\-]\d{5}(?!\d)"),
)
_URGENCY_RANK: Final[dict[EnforcementStatusCode, int]] = {
    "SANCTIONED": 0,
    "OVERDUE": 1,
    "OPEN": 2,
    "LIFTED": 3,
    "NONE": 4,
}
CATEGORY_LABELS_FR: Final[dict[str, str]] = {
    "FIRE_SAFETY_SPRINKLER": "Sécurité incendie et extinction",
    "RETENTION_CONTAINMENT": "Rétention et confinement",
    "WATER_DISCHARGE_VLE": "Rejets aqueux et eaux",
    "AIR_EMISSIONS_VLE": "Émissions atmosphériques",
    "WASTE_MANAGEMENT": "Gestion des déchets",
    "UNLABELED_OR_ILLEGAL_STORAGE": "État des stocks et entreposage",
    "ADMINISTRATIVE_DECLARATION": "Obligations déclaratives",
    "NOISE_NUISANCE": "Bruit et nuisances sonores",
    "NOISE_VIBRATION": "Bruit et vibrations",
    "PFAS_HAZARDOUS_SUBSTANCES": "Substances PFAS et produits dangereux",
    "ATEX_ELECTRICAL": "Installations électriques et ATEX",
    "SOIL_GROUNDWATER": "Sols et eaux souterraines",
    "OTHER": "Prescriptions techniques ICPE",
}
REGIME_LABELS_FR: Final[dict[str, str]] = {
    "AUTORISATION": "Autorisation",
    "ENREGISTREMENT": "Enregistrement",
    "DECLARATION": "Déclaration",
    "DECLARATION_CONTROLE": "Déclaration avec contrôle",
}
SEVESO_LABELS_FR: Final[dict[str, str]] = {
    "SEUIL_HAUT": "Seveso seuil haut",
    "SEUIL_BAS": "Seveso seuil bas",
    "NON_SEVESO": "Non Seveso",
}
STATUS_LABELS_FR: Final[dict[EnforcementStatusCode, str]] = {
    "OVERDUE": "Échéance dépassée (sans levée publiée)",
    "OPEN": "En cours (sans levée publiée)",
    "LIFTED": "Levée publiée",
    "SANCTIONED": "Sanction publiée",
    "NONE": "Aucune APMD publiée",
}


class PortfolioKpis(BaseModel):
    """Global enforcement KPI counters computed over a workspace's full watchlist."""

    model_config = ConfigDict(frozen=True)

    total_watched: int = Field(ge=0)
    active_apmd: int = Field(ge=0)
    overdue: int = Field(ge=0)
    open: int = Field(ge=0)
    sanctioned: int = Field(default=0, ge=0)
    critical_30d: int = Field(ge=0)
    suspension_risk: int = Field(ge=0)
    lifted: int = Field(ge=0)
    clear: int = Field(ge=0)


class SwapStatus(BaseModel):
    """Rolling 30-day SIRET swap consumption and typo-grace availability."""

    model_config = ConfigDict(frozen=True)

    swaps_used_30d: int = Field(ge=0)
    swap_limit_30d: int | None = Field(default=None, ge=0)
    swaps_remaining_30d: int | None = Field(default=None, ge=0)
    typo_grace_available: bool
    typo_grace_used_30d: int = Field(ge=0)
    window_days: int = SWAP_WINDOW_DAYS


class PortfolioView(BaseModel):
    """Paginated, filtered portfolio response scoped to one workspace."""

    model_config = ConfigDict(frozen=True)

    workspace_id: str
    items: tuple[SiteSummary, ...]
    kpis: PortfolioKpis
    dept_counts: dict[str, int]
    total_filtered: int = Field(ge=0)
    page: int = Field(ge=1)
    page_size: int = Field(ge=1)
    total_pages: int = Field(ge=1)
    query: str
    status_filter: str
    dept_filter: str
    sort_by: str
    siret_limit: int = Field(ge=1)
    remaining_quota: int = Field(ge=0)
    swap_status: SwapStatus
    typo_grace_eligible_site_ids: tuple[str, ...] = ()

    @property
    def swaps_used_30d(self) -> int:
        """Convenience accessor mirroring ``swap_status.swaps_used_30d``."""
        return self.swap_status.swaps_used_30d

    @property
    def swap_limit_30d(self) -> int | None:
        """Convenience accessor mirroring ``swap_status.swap_limit_30d``."""
        return self.swap_status.swap_limit_30d

    @property
    def typo_grace_available(self) -> bool:
        """Convenience accessor mirroring ``swap_status.typo_grace_available``."""
        return self.swap_status.typo_grace_available


class CatalogSearchResult(BaseModel):
    """Pre-indexed catalog search response with optional HQ-to-SIREN fallback."""

    model_config = ConfigDict(frozen=True)

    query: str
    results: tuple[CatalogSearchHit, ...]
    hq_siren: str | None = None
    hq_suggestions: tuple[CatalogSearchHit, ...] = ()


def sanitize_csv_cell(value: object) -> str:
    """Neutralize spreadsheet formula injection and format one RFC-4180 CSV cell.

    Prefixes values beginning with ``=``, ``+``, ``-``, ``@``, tab, or CR with a
    leading single quote, collapses embedded newlines to spaces to prevent row
    injection, and doubles internal double quotes.

    Args:
        value: Arbitrary cell value to serialize.

    Returns:
        Quoted, formula-safe CSV cell string.
    """
    raw = "" if value is None else str(value)
    needs_prefix = bool(_CSV_FORMULA_PREFIX_RE.match(raw))
    flattened = raw.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    if (
        needs_prefix
        or _CSV_FORMULA_PREFIX_RE.match(flattened)
        or _CSV_FORMULA_PREFIX_RE.match(flattened.lstrip(" "))
    ):
        flattened = f"'{flattened}"
    escaped = flattened.replace('"', '""')
    return f'"{escaped}"'


def _utc_now(now: datetime | None) -> datetime:
    """Return a timezone-aware UTC timestamp from ``now`` or current clock."""
    if now is None:
        return datetime.now(UTC)
    if now.tzinfo is None:
        return now.replace(tzinfo=UTC)
    return now.astimezone(UTC)


def _require_active_workspace(ctx: AuthenticatedContext) -> tuple[str, str]:
    """Verify the caller's workspace is active and return ``(workspace_id, user_id)``.

    Args:
        ctx: Server-verified authenticated context.

    Returns:
        Tuple of ``(workspace_id, user_id)`` derived strictly from ``ctx``.

    Raises:
        WorkspaceSuspendedError: If the workspace is currently suspended.
    """
    if not ctx.workspace.is_active:
        raise WorkspaceSuspendedError(ctx.workspace.workspace_id)
    return ctx.workspace.workspace_id, ctx.user.user_id


def _validate_site_id(site_id: str) -> str:
    """Validate safe ICPE site identifier syntax against path/query traversal."""
    cleaned = site_id.strip()
    if not SITE_ID_PATTERN.fullmatch(cleaned):
        msg = "Invalid ICPE site identifier format."
        raise ValidationError(msg)
    return cleaned


def _validate_query_text(query: str) -> str:
    """Validate bounded search query input without null bytes."""
    if "\x00" in query:
        msg = "Search query must not contain null bytes."
        raise ValidationError(msg)
    cleaned = query.strip()
    if len(cleaned) > MAX_QUERY_LENGTH:
        msg = f"Search query exceeds maximum length of {MAX_QUERY_LENGTH} characters."
        raise ValidationError(msg)
    return cleaned


def _validate_dept_filter(dept: str) -> str:
    """Validate department filter token against ``ALL`` or safe French dept codes."""
    cleaned = dept.strip().upper()
    if not cleaned or cleaned == "ALL":
        return "ALL"
    if not _DEPT_PATTERN.fullmatch(cleaned):
        msg = "Invalid department filter code."
        raise ValidationError(msg)
    return cleaned


def _dept_sort_key(dept: str) -> tuple[int, int, str]:
    """Order French department codes naturally (e.g., ``13``, ``2A``, ``59``)."""
    if dept.isdigit():
        return (0, int(dept), dept)
    return (1, 0, dept)


def _format_pdf_url(pdf_url: str | None, page_num: int | None = None) -> str:
    """Emit only validated Georisques HTTPS PDF URLs, optionally anchored to a page."""
    if not pdf_url or not pdf_url.startswith(GEORISQUES_PDF_URL_PREFIX):
        return ""
    if page_num is not None and page_num >= 1:
        return f"{pdf_url}#page={page_num}"
    return pdf_url


def _format_deadline_delta(days_remaining: int) -> str:
    """Format days remaining until a compliance deadline for CSV exports."""
    if days_remaining < 0:
        return f"Dépassée ({abs(days_remaining)} j)"
    if days_remaining == 0:
        return "Aujourd'hui"
    return f"J-{days_remaining}"


def _contains_siret(text: str) -> bool:
    """Return True if free text appears to embed any 14-digit SIRET identifier."""
    return any(pattern.search(text) is not None for pattern in _SIRET_IN_TEXT_PATTERNS)


def _fold_text(value: str) -> str:
    """Lowercase and strip combining diacritics for accent-tolerant French search."""
    decomposed = unicodedata.normalize("NFKD", value)
    without_marks = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    return without_marks.casefold()


def _category_label_fr(code: str) -> str:
    """Return French display label for a non-conformity category code."""
    if not code:
        return ""
    return CATEGORY_LABELS_FR.get(code.strip().upper(), code)


def _regime_label_fr(code: str) -> str:
    """Return French display label for an ICPE classification regime."""
    if not code:
        return ""
    return REGIME_LABELS_FR.get(code.strip().upper(), code)


def _seveso_label_fr(code: str) -> str:
    """Return French display label for a Seveso threshold classification."""
    if not code:
        return ""
    return SEVESO_LABELS_FR.get(code.strip().upper(), code)


def _status_label_fr(status_code: EnforcementStatusCode, raw_label: str) -> str:
    """Return French display label for an enforcement status."""
    return raw_label or STATUS_LABELS_FR.get(status_code, status_code)


def _mask_unwatched_site(site: SiteSummary) -> SiteSummary:
    """Strip sensitive enforcement and PDF metadata for unwatched catalog hits (P0-7)."""
    return site.model_copy(
        update={
            "status_code": "NONE",
            "status_label": "",
            "primary_category": "",
            "deadline_date": None,
            "suspension_risk": False,
            "pdf_url": None,
            "pdf_doc_id": None,
            "pdf_gcs_object": None,
            "pdf_pages": None,
            "is_scanned": False,
            "act_date": None,
        }
    )


def _build_search_hit(site: SiteSummary, watched_ids: set[str]) -> CatalogSearchHit:
    """Build a search hit masking enforcement details whenever the site is unwatched."""
    if site.site_id in watched_ids:
        return CatalogSearchHit(site=site, is_watched=True, status_masked=False)
    return CatalogSearchHit(
        site=_mask_unwatched_site(site),
        is_watched=False,
        status_masked=True,
    )


def _matches_site_query(site: SiteSummary, cleaned_query: str) -> bool:
    """Match a watched site against a normalized search query (including French labels)."""
    if not cleaned_query:
        return True
    q_folded = _fold_text(cleaned_query)
    q_compact = re.sub(r"[\s.\-]+", "", q_folded)
    if len(q_compact) >= 2:
        if (site.siret and q_compact in site.siret) or q_compact in site.site_id.casefold():
            return True
    haystack = _fold_text(
        " ".join(
            (
                site.name,
                site.siret or "",
                site.siren or "",
                site.site_id,
                site.city,
                site.dept,
                site.primary_category,
                _category_label_fr(site.primary_category),
                site.regime,
                _regime_label_fr(site.regime),
                site.dreal,
                site.seveso,
                _seveso_label_fr(site.seveso),
                site.status_code,
                _status_label_fr(site.status_code, site.status_label),
                "directive ied" if site.is_ied else "",
                "suspension l.171-8" if site.suspension_risk else "",
            )
        )
    )
    return q_folded in haystack


def _sort_sites(sites: list[SiteSummary], sort_by: str) -> list[SiteSummary]:
    """Return a newly sorted list of ``SiteSummary`` items for ``sort_by``."""
    if sort_by == "DEADLINE":
        return sorted(
            sites,
            key=lambda s: (
                s.deadline_date is None,
                s.deadline_date or date.max,
                s.name.casefold(),
                s.site_id,
            ),
        )
    if sort_by == "ACT_DATE":
        return sorted(
            sites,
            key=lambda s: (
                s.act_date is None,
                -(s.act_date.toordinal()) if s.act_date is not None else 0,
                s.name.casefold(),
                s.site_id,
            ),
        )
    if sort_by == "NAME_ASC":
        return sorted(sites, key=lambda s: (s.name.casefold(), s.site_id))

    # Default: URGENCY
    def _urgency_key(site: SiteSummary) -> tuple[int, int, int, str, str]:
        rank = _URGENCY_RANK.get(site.status_code, 9)
        if rank in (0, 1, 2):
            primary_date = (site.deadline_date or date.max).toordinal()
            secondary = 0 if site.suspension_risk else 1
        elif rank == 3:
            primary_date = -(site.act_date.toordinal()) if site.act_date is not None else 0
            secondary = 0
        else:
            primary_date = 0
            secondary = 0
        return (rank, primary_date, secondary, site.name.casefold(), site.site_id)

    return sorted(sites, key=_urgency_key)


class PortfolioService:
    """Workspace-isolated ICPE monitoring portfolio and export service."""

    def __init__(
        self,
        tenant_repo: TenantRepository,
        catalog_repo: CatalogRepository,
    ) -> None:
        """Initialize the portfolio service with tenant and catalog repositories.

        Args:
            tenant_repo: Multi-tenant transactional state repository.
            catalog_repo: Read-only pre-indexed ICPE catalog repository.
        """
        self._tenant_repo = tenant_repo
        self._catalog_repo = catalog_repo

    def get_portfolio_view(
        self,
        ctx: AuthenticatedContext,
        *,
        query: str = "",
        status_filter: str = "ALL",
        dept_filter: str = "ALL",
        sort_by: str = "URGENCY",
        page: int = 1,
        page_size: int = 25,
        reference_date: date | None = None,
        now: datetime | None = None,
    ) -> PortfolioView:
        """Return KPIs, filtered/sorted/paginated watched sites, and swap status.

        Args:
            ctx: Authenticated caller context.
            query: Optional search string over watched sites.
            status_filter: Allow-listed status filter key.
            dept_filter: ``"ALL"`` or French department code.
            sort_by: Allow-listed sort key (``URGENCY``, ``DEADLINE``,
                ``ACT_DATE``, ``NAME_ASC``).
            page: 1-based page number.
            page_size: Page size in ``[1, 200]``.
            reference_date: Optional UTC reference date for 30-day urgency KPIs.
            now: Optional UTC timestamp for rolling 30-day swap window checks.

        Returns:
            ``PortfolioView`` strictly scoped to ``ctx.workspace.workspace_id``.

        Raises:
            WorkspaceSuspendedError: If the caller's workspace is suspended.
            ValidationError: If any filter, sort, or pagination parameter is invalid.
        """
        workspace_id, _ = _require_active_workspace(ctx)
        cleaned_query = _validate_query_text(query)
        normalized_status = status_filter.strip().upper() or "ALL"
        if normalized_status not in ALLOWED_STATUS_FILTERS:
            msg = f"Unsupported portfolio status filter: '{status_filter}'."
            raise ValidationError(msg)
        normalized_dept = _validate_dept_filter(dept_filter)
        normalized_sort = sort_by.strip().upper() or "URGENCY"
        if normalized_sort not in ALLOWED_SORT_KEYS:
            msg = f"Unsupported portfolio sort key: '{sort_by}'."
            raise ValidationError(msg)
        if page < 1:
            msg = "page must be >= 1."
            raise ValidationError(msg)
        if not (1 <= page_size <= MAX_PAGE_SIZE):
            msg = f"page_size must be between 1 and {MAX_PAGE_SIZE}."
            raise ValidationError(msg)

        now_utc = _utc_now(now)
        ref_date = reference_date or now_utc.date()

        entries = self._tenant_repo.list_watchlist(workspace_id)
        watched_sites = self._load_watched_sites(entries)
        kpis = self._compute_kpis(watched_sites, ref_date=ref_date)
        dept_counts = self._compute_dept_counts(watched_sites)

        filtered = self._filter_and_sort_sites(
            watched_sites,
            query=cleaned_query,
            status_filter=normalized_status,
            dept_filter=normalized_dept,
            sort_by=normalized_sort,
            ref_date=ref_date,
        )
        total_filtered = len(filtered)
        total_pages = max(1, math.ceil(total_filtered / page_size))
        clamped_page = min(page, total_pages)
        start = (clamped_page - 1) * page_size
        page_items = tuple(filtered[start : start + page_size])

        swap_status = self._compute_swap_status(ctx, now_utc=now_utc)
        eligible_ids = self._compute_typo_grace_eligible_ids(
            entries, swap_status=swap_status, now_utc=now_utc
        )

        return PortfolioView(
            workspace_id=workspace_id,
            items=page_items,
            kpis=kpis,
            dept_counts=dept_counts,
            total_filtered=total_filtered,
            page=clamped_page,
            page_size=page_size,
            total_pages=total_pages,
            query=cleaned_query,
            status_filter=normalized_status,
            dept_filter=normalized_dept,
            sort_by=normalized_sort,
            siret_limit=ctx.workspace.siret_limit,
            remaining_quota=max(0, ctx.workspace.siret_limit - len(entries)),
            swap_status=swap_status,
            typo_grace_eligible_site_ids=eligible_ids,
        )

    def get_site_dossier(
        self,
        ctx: AuthenticatedContext,
        site_id: str,
        *,
        now: datetime | None = None,
        require_watched: bool = False,
    ) -> tuple[SiteDossier, bool, bool]:
        """Load a pre-indexed DREAL site dossier annotated for the caller's workspace.

        Args:
            ctx: Authenticated caller context.
            site_id: Validated ICPE establishment identifier.
            now: Optional UTC timestamp for typo-grace eligibility calculation.
            require_watched: When True, raise ``ForbiddenError`` if the site is
                not currently in the caller workspace's watchlist (P0-7).

        Returns:
            Tuple of ``(dossier, is_watched_in_workspace, eligible_for_typo_grace)``.

        Raises:
            WorkspaceSuspendedError: If the caller's workspace is suspended.
            ValidationError: If ``site_id`` has invalid syntax.
            NotFoundError: If ``site_id`` does not exist in the catalog.
            ForbiddenError: If ``require_watched`` is True and site is unwatched.
        """
        workspace_id, _ = _require_active_workspace(ctx)
        validated_id = _validate_site_id(site_id)

        dossier = self._catalog_repo.get_site_dossier(validated_id)
        if dossier is None:
            msg = f"ICPE site '{validated_id}' not found in catalog."
            raise NotFoundError(msg)

        entry = self._tenant_repo.get_watchlist_entry(workspace_id, validated_id)
        if entry is None:
            if require_watched:
                msg = (
                    "Ajoutez cet établissement à votre portefeuille pour accéder "
                    "à la fiche DREAL complète."
                )
                raise ForbiddenError(msg)
            return dossier, False, False

        now_utc = _utc_now(now)
        swap_status = self._compute_swap_status(ctx, now_utc=now_utc)
        elapsed_seconds = (now_utc - entry.added_at).total_seconds()
        eligible_for_typo_grace = (
            swap_status.typo_grace_available and elapsed_seconds <= TYPO_GRACE_SECONDS
        )
        return dossier, True, eligible_for_typo_grace

    def search_catalog_for_workspace(
        self,
        ctx: AuthenticatedContext,
        query: str,
        *,
        limit: int = 20,
    ) -> CatalogSearchResult:
        """Search the pre-indexed catalog and annotate hits watched by the workspace.

        When a 14-digit SIRET yields no direct catalog match (commonly a
        corporate headquarters SIRET), automatically looks up industrial ICPE
        sites sharing the same 9-digit SIREN without triggering live OCR.

        Args:
            ctx: Authenticated caller context.
            query: Untrusted search query string.
            limit: Maximum number of results to return (``1..100``).

        Returns:
            ``CatalogSearchResult`` with watched annotations and HQ suggestions.

        Raises:
            WorkspaceSuspendedError: If the caller's workspace is suspended.
            ValidationError: If ``query`` or ``limit`` fails validation.
        """
        workspace_id, _ = _require_active_workspace(ctx)
        cleaned_query = _validate_query_text(query)
        if not (1 <= limit <= MAX_SEARCH_LIMIT):
            msg = f"limit must be between 1 and {MAX_SEARCH_LIMIT}."
            raise ValidationError(msg)

        watched_ids = {entry.site_id for entry in self._tenant_repo.list_watchlist(workspace_id)}
        direct_sites = self._catalog_repo.search_sites(cleaned_query, limit=limit)

        compact_digits = re.sub(r"[\s.\-]+", "", cleaned_query)
        hq_siren: str | None = None
        hq_suggestions: list[CatalogSearchHit] = []

        if not direct_sites and SIRET_PATTERN.fullmatch(compact_digits):
            exact_site = self._catalog_repo.get_site_by_siret(compact_digits)
            if exact_site is not None:
                direct_sites = [exact_site]
            else:
                hq_siren = compact_digits[:9]
                siren_sites = self._catalog_repo.find_sites_by_siren(hq_siren, limit=limit)
                hq_suggestions = [_build_search_hit(site, watched_ids) for site in siren_sites]

        direct_hits = tuple(_build_search_hit(site, watched_ids) for site in direct_sites)
        return CatalogSearchResult(
            query=cleaned_query,
            results=direct_hits,
            hq_siren=hq_siren,
            hq_suggestions=tuple(hq_suggestions),
        )

    def add_site(
        self,
        ctx: AuthenticatedContext,
        site_id: str,
        *,
        now: datetime | None = None,
    ) -> tuple[WatchlistEntry, int]:
        """Add a pre-indexed ICPE site to the caller's workspace watchlist.

        Atomically enforces the workspace SIRET cap and idempotently records a
        ``QUOTA_80PCT`` founder Canary signal once when a Free workspace reaches
        at least 80% utilization (e.g. ``4 / 5`` SIRET).

        Args:
            ctx: Authenticated caller context.
            site_id: Pre-indexed ICPE site identifier.
            now: Optional UTC timestamp.

        Returns:
            Tuple of ``(watchlist_entry, new_watchlist_count)``.

        Raises:
            WorkspaceSuspendedError: If the caller's workspace is suspended.
            ValidationError: If ``site_id`` has invalid syntax.
            NotFoundError: If ``site_id`` is absent from the pre-indexed catalog.
            QuotaExceededError: If adding the site would exceed ``siret_limit``.
        """
        workspace_id, user_id = _require_active_workspace(ctx)
        validated_id = _validate_site_id(site_id)
        if not self._catalog_repo.site_exists(validated_id):
            msg = f"ICPE site '{validated_id}' does not exist in pre-indexed catalog."
            raise NotFoundError(msg)

        now_utc = _utc_now(now)
        entry, new_count = self._tenant_repo.add_watchlist_entry_atomic(
            workspace_id,
            validated_id,
            user_id,
            now=now_utc,
        )

        self._maybe_emit_quota_80pct_signal(ctx, new_count=new_count, now_utc=now_utc)
        return entry, new_count

    def add_sites_batch(
        self,
        ctx: AuthenticatedContext,
        site_ids: Sequence[str],
        *,
        now: datetime | None = None,
    ) -> tuple[list[WatchlistEntry], int]:
        """Atomically add multiple pre-indexed ICPE sites to the caller's workspace.

        Available across all tiers (including Free, subject to ``siret_limit``)
        to power multi-select addition in the catalog search modal and 0-SIRET
        onboarding without triggering live scraping or OCR.

        Args:
            ctx: Authenticated caller context.
            site_ids: Sequence of pre-indexed ICPE site identifiers to add.
            now: Optional UTC timestamp.

        Returns:
            Tuple of ``(newly_added_entries, new_watchlist_count)``.

        Raises:
            WorkspaceSuspendedError: If the caller's workspace is suspended.
            ValidationError: If ``site_ids`` is empty, exceeds
                ``MAX_MODAL_BATCH_ADD_SITES``, or contains invalid site IDs.
            NotFoundError: If any requested site is absent from the catalog.
            QuotaExceededError: If adding the batch would exceed ``siret_limit``.
        """
        workspace_id, user_id = _require_active_workspace(ctx)
        if len(site_ids) > MAX_MODAL_BATCH_ADD_SITES:
            msg = f"Cannot add more than {MAX_MODAL_BATCH_ADD_SITES} sites in a single selection."
            raise ValidationError(msg)

        unique_ids: list[str] = []
        seen: set[str] = set()
        for raw_id in site_ids:
            validated_id = _validate_site_id(raw_id)
            if validated_id not in seen:
                seen.add(validated_id)
                unique_ids.append(validated_id)

        if not unique_ids:
            msg = "At least one valid ICPE site_id is required."
            raise ValidationError(msg)

        found_sites = self._catalog_repo.get_sites_by_ids(unique_ids)
        found_ids = {site.site_id for site in found_sites}
        missing = [sid for sid in unique_ids if sid not in found_ids]
        if missing:
            msg = f"ICPE site(s) not found in pre-indexed catalog: {', '.join(missing[:5])}."
            raise NotFoundError(msg)

        now_utc = _utc_now(now)
        added_entries, new_count = self._tenant_repo.add_watchlist_entries_atomic(
            workspace_id,
            unique_ids,
            user_id,
            now=now_utc,
        )
        self._maybe_emit_quota_80pct_signal(ctx, new_count=new_count, now_utc=now_utc)
        return added_entries, new_count

    def _maybe_emit_quota_80pct_signal(
        self,
        ctx: AuthenticatedContext,
        *,
        new_count: int,
        now_utc: datetime,
    ) -> None:
        """Idempotently emit a zero-SIRET ``QUOTA_80PCT`` signal on Free workspaces."""
        workspace_id = ctx.workspace.workspace_id
        if (
            ctx.workspace.tier != "free"
            or ctx.workspace.siret_limit <= 0
            or (new_count / ctx.workspace.siret_limit) < QUOTA_ALERT_THRESHOLD_RATIO
        ):
            return
        existing = self._tenant_repo.list_canary_requests(
            event_type="QUOTA_80PCT",
            workspace_id=workspace_id,
        )
        if existing:
            return
        signal = CanaryRequest(
            request_id=f"req-{secrets.token_hex(8)}",
            workspace_id=workspace_id,
            user_email=ctx.user.email_canonical,
            user_masked_email=ctx.user.email_masked,
            event_type="QUOTA_80PCT",
            status="new",
            payload_summary=(
                f"Free workspace reached {new_count}/{ctx.workspace.siret_limit} "
                "watched SIRET quota threshold."
            ),
            suggested_tier="portfolio",
            created_at=now_utc,
        )
        self._tenant_repo.create_canary_request(signal)

    def remove_site(
        self,
        ctx: AuthenticatedContext,
        site_id: str,
        *,
        now: datetime | None = None,
    ) -> SwapEvent:
        """Remove a watched site while enforcing tier rolling 30-day swap caps.

        Args:
            ctx: Authenticated caller context.
            site_id: Watched ICPE site identifier to remove.
            now: Optional UTC timestamp.

        Returns:
            Recorded ``SwapEvent`` (indicating whether typo grace applied).

        Raises:
            WorkspaceSuspendedError: If the caller's workspace is suspended.
            ValidationError: If ``site_id`` has invalid syntax.
            NotFoundError: If ``site_id`` is not watched in the workspace.
            SwapCapExceededError: If the workspace exhausted its 30-day swap cap.
        """
        workspace_id, _ = _require_active_workspace(ctx)
        validated_id = _validate_site_id(site_id)
        now_utc = _utc_now(now)
        tier_spec = get_tier_spec(ctx.workspace.tier)
        return self._tenant_repo.remove_watchlist_entry_atomic(
            workspace_id,
            validated_id,
            swap_limit_30d=tier_spec.swap_limit_30d,
            typo_grace_seconds=TYPO_GRACE_SECONDS,
            typo_grace_uses_per_window=TYPO_GRACE_USES_PER_WINDOW,
            window_days=SWAP_WINDOW_DAYS,
            now=now_utc,
        )

    def list_deadlines(
        self,
        ctx: AuthenticatedContext,
        *,
        horizon: str = "ALL",
        dept: str = "ALL",
        query: str = "",
        reference_date: date | None = None,
    ) -> list[DeadlineEntry]:
        """List compliance deadlines strictly for the caller workspace's watched sites.

        Args:
            ctx: Authenticated caller context.
            horizon: Allow-listed horizon filter (``ALL``, ``OVERDUE``,
                ``SOON_30``, ``SOON_90``).
            dept: ``"ALL"`` or French department code.
            query: Optional search query over deadline fields.
            reference_date: Optional UTC reference date.

        Returns:
            Filtered list of ``DeadlineEntry`` objects ordered chronologically.

        Raises:
            WorkspaceSuspendedError: If the caller's workspace is suspended.
            ValidationError: If ``horizon``, ``dept``, or ``query`` is invalid.
        """
        workspace_id, _ = _require_active_workspace(ctx)
        normalized_horizon = horizon.strip().upper() or "ALL"
        if normalized_horizon not in ALLOWED_DEADLINE_HORIZONS:
            msg = f"Unsupported deadline horizon filter: '{horizon}'."
            raise ValidationError(msg)
        normalized_dept = _validate_dept_filter(dept)
        cleaned_query = _validate_query_text(query)

        watched_ids = [e.site_id for e in self._tenant_repo.list_watchlist(workspace_id)]
        if not watched_ids:
            return []

        all_deadlines = self._catalog_repo.list_deadlines_for_sites(
            watched_ids, reference_date=reference_date
        )
        return [
            entry
            for entry in all_deadlines
            if self._matches_deadline_filters(
                entry,
                horizon=normalized_horizon,
                dept=normalized_dept,
                query=cleaned_query,
            )
        ]

    def export_portfolio_csv(
        self,
        ctx: AuthenticatedContext,
        *,
        query: str = "",
        status_filter: str = "ALL",
        dept_filter: str = "ALL",
        sort_by: str = "URGENCY",
        reference_date: date | None = None,
    ) -> str:
        """Export the caller's filtered watched portfolio as formula-safe UTF-8 CSV.

        Uses UTF-8 BOM (``\\ufeff``) and semicolon (``;``) delimiter for French
        Excel compatibility while neutralizing leading spreadsheet formula chars.

        Args:
            ctx: Authenticated caller context.
            query: Optional portfolio search query.
            status_filter: Allow-listed status filter.
            dept_filter: ``"ALL"`` or department code.
            sort_by: Allow-listed sort key.
            reference_date: Optional UTC reference date.

        Returns:
            Complete CSV string beginning with UTF-8 BOM.
        """
        workspace_id, _ = _require_active_workspace(ctx)
        cleaned_query = _validate_query_text(query)
        normalized_status = status_filter.strip().upper() or "ALL"
        if normalized_status not in ALLOWED_STATUS_FILTERS:
            msg = f"Unsupported portfolio status filter: '{status_filter}'."
            raise ValidationError(msg)
        normalized_dept = _validate_dept_filter(dept_filter)
        normalized_sort = sort_by.strip().upper() or "URGENCY"
        if normalized_sort not in ALLOWED_SORT_KEYS:
            msg = f"Unsupported portfolio sort key: '{sort_by}'."
            raise ValidationError(msg)

        ref_date = reference_date or datetime.now(UTC).date()
        entries = self._tenant_repo.list_watchlist(workspace_id)
        watched_sites = self._load_watched_sites(entries)
        filtered = self._filter_and_sort_sites(
            watched_sites,
            query=cleaned_query,
            status_filter=normalized_status,
            dept_filter=normalized_dept,
            sort_by=normalized_sort,
            ref_date=ref_date,
        )

        headers = (
            "Etablissement",
            "SIRET",
            "Code_AIOT",
            "Commune",
            "Departement",
            "Regime",
            "Seveso",
            "IED",
            "Statut",
            "Motif_Principal",
            "Echeance_Principale",
            "Mention_Suspension_L171_8_II",
            "PDF_Officiel",
        )
        lines = [";".join(sanitize_csv_cell(col) for col in headers)]
        for site in filtered:
            row = (
                site.name,
                site.siret or "",
                site.site_id,
                site.city,
                site.dept,
                _regime_label_fr(site.regime),
                _seveso_label_fr(site.seveso),
                "OUI" if site.is_ied else "NON",
                _status_label_fr(site.status_code, site.status_label),
                _category_label_fr(site.primary_category),
                site.deadline_date.isoformat() if site.deadline_date is not None else "",
                "Citée au PDF" if site.suspension_risk else "Non citée",
                _format_pdf_url(site.pdf_url),
            )
            lines.append(";".join(sanitize_csv_cell(cell) for cell in row))
        return "\ufeff" + "\n".join(lines)

    def export_deadlines_csv(
        self,
        ctx: AuthenticatedContext,
        *,
        horizon: str = "ALL",
        dept: str = "ALL",
        query: str = "",
        reference_date: date | None = None,
    ) -> str:
        """Export filtered workspace compliance deadlines as formula-safe UTF-8 CSV.

        Args:
            ctx: Authenticated caller context.
            horizon: Allow-listed horizon filter.
            dept: ``"ALL"`` or department code.
            query: Optional search filter.
            reference_date: Optional UTC reference date.

        Returns:
            Complete CSV string beginning with UTF-8 BOM.
        """
        deadlines = self.list_deadlines(
            ctx,
            horizon=horizon,
            dept=dept,
            query=query,
            reference_date=reference_date,
        )
        headers = (
            "Echeance",
            "Ecart",
            "Etablissement",
            "SIRET",
            "Departement",
            "Categorie",
            "Statut",
            "Mention_Suspension_L171_8_II",
            "Base_Reglementaire",
            "Prescription",
            "Page_PDF",
            "PDF_Officiel",
        )
        lines = [";".join(sanitize_csv_cell(col) for col in headers)]
        for item in deadlines:
            row = (
                item.deadline_date.isoformat(),
                _format_deadline_delta(item.days_remaining),
                item.site_name,
                item.siret or "",
                item.dept,
                _category_label_fr(item.primary_category),
                _status_label_fr(item.status_code, item.status_label),
                "Citée au PDF" if item.suspension_risk else "Non citée",
                item.referenced_article or "",
                item.summary,
                str(item.source_pdf_page) if item.source_pdf_page is not None else "",
                _format_pdf_url(item.pdf_url, item.source_pdf_page),
            )
            lines.append(";".join(sanitize_csv_cell(cell) for cell in row))
        return "\ufeff" + "\n".join(lines)

    def submit_canary_request(
        self,
        ctx: AuthenticatedContext,
        *,
        event_type: CanaryEventType,
        payload_summary: str,
        suggested_tier: TierCode | None = None,
        now: datetime | None = None,
    ) -> CanaryRequest:
        """Record a commercial or operational Canary signal without SIRET lists.

        Args:
            ctx: Authenticated caller context.
            event_type: Validated Canary event category.
            payload_summary: Concise request summary (must not contain SIRETs).
            suggested_tier: Optional Scenario R tier requested by the workspace.
            now: Optional UTC timestamp.

        Returns:
            Persisted ``CanaryRequest`` bound to ``ctx.workspace.workspace_id``.

        Raises:
            WorkspaceSuspendedError: If the caller's workspace is suspended.
            ValidationError: If inputs fail length, type, or zero-SIRET checks.
        """
        workspace_id, _ = _require_active_workspace(ctx)
        if event_type not in ALLOWED_CANARY_EVENT_TYPES:
            msg = f"Unsupported Canary event type: '{event_type}'."
            raise ValidationError(msg)
        if "\x00" in payload_summary:
            msg = "Canary request payload must not contain null bytes."
            raise ValidationError(msg)
        cleaned_summary = payload_summary.strip()
        if not cleaned_summary or len(cleaned_summary) > MAX_CANARY_PAYLOAD_LENGTH:
            msg = (
                "Canary request payload_summary must be between 1 and "
                f"{MAX_CANARY_PAYLOAD_LENGTH} characters."
            )
            raise ValidationError(msg)
        # Prevent confidential customer SIRET watchlists from leaking into admin queues.
        if _contains_siret(cleaned_summary):
            msg = "Canary request payload must not include 14-digit SIRET identifiers."
            raise ValidationError(msg)
        if suggested_tier is not None:
            get_tier_spec(suggested_tier)

        now_utc = _utc_now(now)
        request = CanaryRequest(
            request_id=f"req-{secrets.token_hex(8)}",
            workspace_id=workspace_id,
            user_email=ctx.user.email_canonical,
            user_masked_email=ctx.user.email_masked,
            event_type=event_type,
            status="new",
            payload_summary=cleaned_summary,
            suggested_tier=suggested_tier,
            created_at=now_utc,
        )
        return self._tenant_repo.create_canary_request(request)

    def delete_own_free_workspace(
        self,
        ctx: AuthenticatedContext,
        *,
        confirm_text: str,
        now: datetime | None = None,
    ) -> int:
        """Delete the caller's own Free workspace (RGPD self-serve purge).

        Restricted strictly to ``tier == "free"`` workspaces and requires exact
        uppercase ``"SUPPRIMER"`` confirmation to avoid accidental deletion of
        shared team workspaces.

        Args:
            ctx: Authenticated caller context.
            confirm_text: User-typed confirmation token (must equal ``SUPPRIMER``).
            now: Optional UTC timestamp.

        Returns:
            Number of active sessions revoked during atomic workspace deletion.

        Raises:
            WorkspaceSuspendedError: If the workspace is suspended.
            ForbiddenError: If the workspace is on a paid or OEM tier.
            ValidationError: If ``confirm_text.strip() != "SUPPRIMER"``.
        """
        workspace_id, user_id = _require_active_workspace(ctx)
        if ctx.workspace.tier != "free":
            msg = "Self-serve RGPD deletion is restricted to free workspaces."
            raise ForbiddenError(msg)
        if confirm_text.strip() != RGPD_DELETE_CONFIRMATION:
            msg = f"Confirmation text must strictly match '{RGPD_DELETE_CONFIRMATION}'."
            raise ValidationError(msg)

        now_utc = _utc_now(now)
        revoked_count = self._tenant_repo.delete_free_workspace_atomic(workspace_id, now=now_utc)
        # Purge workspace product events outside the atomic transaction in bounded batches.
        self._tenant_repo.delete_workspace_product_events(workspace_id)
        audit = AuditLogEntry(
            entry_id=f"aud-{secrets.token_hex(8)}",
            actor_user_id=user_id,
            actor_masked_email=ctx.user.email_masked,
            workspace_id=workspace_id,
            action="SELF_SERVE_DELETE_FREE_WORKSPACE",
            summary=(
                f"Free workspace deleted via RGPD self-serve confirmation "
                f"(revoked_sessions={revoked_count})."
            ),
            created_at=now_utc,
        )
        self._tenant_repo.append_audit_log(audit)
        return revoked_count

    # --- Internal helpers ---

    def _load_watched_sites(self, entries: list[WatchlistEntry]) -> list[SiteSummary]:
        """Batch-resolve pre-indexed ``SiteSummary`` objects for watched entries."""
        if not entries:
            return []
        site_ids = [entry.site_id for entry in entries]
        return self._catalog_repo.get_sites_by_ids(site_ids)

    def _compute_kpis(
        self,
        watched_sites: list[SiteSummary],
        *,
        ref_date: date,
    ) -> PortfolioKpis:
        """Compute global KPI counters across all watched sites in the workspace."""
        overdue = 0
        open_count = 0
        sanctioned = 0
        critical_30d = 0
        suspension_risk = 0
        lifted = 0
        clear = 0

        for site in watched_sites:
            if site.status_code == "OVERDUE":
                overdue += 1
            elif site.status_code == "OPEN":
                open_count += 1
            elif site.status_code == "SANCTIONED":
                sanctioned += 1
            elif site.status_code == "LIFTED":
                lifted += 1
            else:
                clear += 1

            if site.suspension_risk:
                suspension_risk += 1

            if (
                site.status_code in ACTIVE_ENFORCEMENT_STATUSES
                and site.deadline_date is not None
                and (site.deadline_date - ref_date).days <= 30
            ):
                critical_30d += 1

        return PortfolioKpis(
            total_watched=len(watched_sites),
            active_apmd=overdue + open_count + sanctioned,
            overdue=overdue,
            open=open_count,
            sanctioned=sanctioned,
            critical_30d=critical_30d,
            suspension_risk=suspension_risk,
            lifted=lifted,
            clear=clear,
        )

    def _compute_dept_counts(self, watched_sites: list[SiteSummary]) -> dict[str, int]:
        """Count watched sites per French department code in deterministic order."""
        counts: dict[str, int] = {}
        for site in watched_sites:
            dept = site.dept.strip().upper()
            if dept:
                counts[dept] = counts.get(dept, 0) + 1
        return {dept: counts[dept] for dept in sorted(counts, key=_dept_sort_key)}

    def _filter_and_sort_sites(
        self,
        watched_sites: list[SiteSummary],
        *,
        query: str,
        status_filter: str,
        dept_filter: str,
        sort_by: str,
        ref_date: date,
    ) -> list[SiteSummary]:
        """Apply status, department, and text filters, then sort watched sites."""
        filtered: list[SiteSummary] = []
        for site in watched_sites:
            if not self._matches_status_filter(
                site, status_filter=status_filter, ref_date=ref_date
            ):
                continue
            if dept_filter != "ALL" and site.dept.strip().upper() != dept_filter:
                continue
            if not _matches_site_query(site, query):
                continue
            filtered.append(site)
        return _sort_sites(filtered, sort_by)

    def _matches_status_filter(
        self,
        site: SiteSummary,
        *,
        status_filter: str,
        ref_date: date,
    ) -> bool:
        """Evaluate allow-listed portfolio status filter predicates."""
        if status_filter == "ALL":
            return True
        if status_filter in ("ACTIONABLE", "ACTIVE_APMD"):
            return site.status_code in ACTIVE_ENFORCEMENT_STATUSES
        if status_filter in ("CLEAR", "NONE"):
            return site.status_code == "NONE"
        if status_filter == "SUSPENSION":
            return site.suspension_risk
        if status_filter == "CRITICAL_30D":
            return (
                site.status_code in ACTIVE_ENFORCEMENT_STATUSES
                and site.deadline_date is not None
                and (site.deadline_date - ref_date).days <= 30
            )
        return site.status_code == status_filter

    def _matches_deadline_filters(
        self,
        entry: DeadlineEntry,
        *,
        horizon: str,
        dept: str,
        query: str,
    ) -> bool:
        """Evaluate horizon, department, and text filters on one deadline row."""
        if horizon == "OVERDUE" and not entry.is_overdue:
            return False
        if horizon == "SOON_30" and entry.days_remaining > 30:
            return False
        if horizon == "SOON_90" and entry.days_remaining > 90:
            return False
        if dept != "ALL" and entry.dept.strip().upper() != dept:
            return False
        if not query:
            return True
        q_folded = _fold_text(query)
        q_compact = re.sub(r"[\s.\-]+", "", q_folded)
        if len(q_compact) >= 2:
            if (entry.siret and q_compact in entry.siret) or q_compact in entry.site_id.casefold():
                return True
        haystack = _fold_text(
            " ".join(
                (
                    entry.site_name,
                    entry.siret or "",
                    entry.site_id,
                    entry.city,
                    entry.dept,
                    entry.primary_category,
                    _category_label_fr(entry.primary_category),
                    entry.status_code,
                    _status_label_fr(entry.status_code, entry.status_label),
                    entry.summary,
                    entry.referenced_article or "",
                )
            )
        )
        return q_folded in haystack

    def _compute_swap_status(
        self,
        ctx: AuthenticatedContext,
        *,
        now_utc: datetime,
    ) -> SwapStatus:
        """Compute rolling 30-day swap usage and typo-grace availability."""
        window_start = now_utc - timedelta(days=SWAP_WINDOW_DAYS)
        recent = self._tenant_repo.list_recent_swap_events(
            ctx.workspace.workspace_id,
            since=window_start,
        )
        swaps_used = sum(1 for ev in recent if not ev.is_typo_grace)
        grace_used = sum(1 for ev in recent if ev.is_typo_grace)
        swap_limit = get_tier_spec(ctx.workspace.tier).swap_limit_30d
        remaining = None if swap_limit is None else max(0, swap_limit - swaps_used)
        return SwapStatus(
            swaps_used_30d=swaps_used,
            swap_limit_30d=swap_limit,
            swaps_remaining_30d=remaining,
            typo_grace_available=grace_used < TYPO_GRACE_USES_PER_WINDOW,
            typo_grace_used_30d=grace_used,
            window_days=SWAP_WINDOW_DAYS,
        )

    def _compute_typo_grace_eligible_ids(
        self,
        entries: list[WatchlistEntry],
        *,
        swap_status: SwapStatus,
        now_utc: datetime,
    ) -> tuple[str, ...]:
        """Return watched ``site_id`` values currently eligible for 2-minute typo grace."""
        if not swap_status.typo_grace_available:
            return ()
        eligible = [
            entry.site_id
            for entry in entries
            if (now_utc - entry.added_at).total_seconds() <= TYPO_GRACE_SECONDS
        ]
        return tuple(sorted(eligible))
