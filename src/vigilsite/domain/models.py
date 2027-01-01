"""Frozen Pydantic v2 domain models for tenant state and ICPE catalog DTOs.

Separates private multi-tenant Firestore entities from read-only public
Géorisques catalog data transfer objects (CQRS-lite). Security validators
enforce SHA-256 token digests, safe ``site_id`` syntax, and strict
``https://www.georisques.gouv.fr/`` PDF link origins.
"""

from __future__ import annotations

import hashlib
import re
from datetime import UTC, datetime
from datetime import date as CalendarDate
from typing import Annotated, Final, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, model_validator

from vigilsite.domain.tiers import TierCode

GEORISQUES_PDF_URL_PREFIX: Final[str] = "https://www.georisques.gouv.fr/"
SITE_ID_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[0-9A-Za-z._-]{4,32}$")
SHA256_HEX_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{64}$")
PDF_DOC_ID_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{16,64}$")
PDF_GCS_OBJECT_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"^pdfs/[a-z0-9_]{2,32}/\d{4}/[0-9a-f]{64}\.pdf$"
)
SIRET_PATTERN: Final[re.Pattern[str]] = re.compile(r"^\d{14}$")
SIREN_PATTERN: Final[re.Pattern[str]] = re.compile(r"^\d{9}$")
DIAGNOSTIC_RUN_ID_PATTERN: Final[re.Pattern[str]] = re.compile(r"^diag_[0-9a-f]{16}$")
PRODUCT_EVENT_ID_PATTERN: Final[re.Pattern[str]] = re.compile(r"^evt_[0-9a-f]{16}$")
AUTH_SOURCE_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[a-z0-9_-]{1,48}$")
ALLOWED_AUTH_NEXT_ACTIONS: Final[frozenset[str]] = frozenset({"diagnostic"})

ProductEventName = Literal[
    "auth_login_viewed",
    "auth_magic_requested",
    "auth_blocked_freemail",
    "auth_domain_cap_hit",
    "auth_login_succeeded",
    "indep_access_requested",
    "catalog_searched",
    "site_added",
    "site_removed",
    "dossier_viewed",
    "pdf_opened",
    "csv_exported",
    "diagnostic_completed",
    "digest_settings_updated",
    "extension_viewed",
    "connectors_viewed",
    "upgrade_request_submitted",
    "quota_limit_hit",
    "swap_cap_hit",
]
ProductRouteTemplate = Literal[
    "/connexion",
    "/connexion/demande-independant",
    "/auth/verify",
    "/",
    "/api/catalog/search",
    "/watchlist/add",
    "/api/watchlist/add-batch",
    "/watchlist/remove",
    "/dossier/{site_id}",
    "/dossier/{site_id}/pdf/{doc_id}",
    "/echeances",
    "/exports/sites.csv",
    "/exports/echeances.csv",
    "/diagnostic",
    "/api/csv/diagnostic",
    "/api/csv/confirm",
    "/alertes",
    "/connecteurs",
    "/offres",
    "/membres",
]
ProductEventReason = Literal[
    "quota",
    "swap_cap",
    "csv_batch",
    "daily_digest",
    "daily_alerts",
    "connectors",
    "members",
    "domain_cap",
    "oem",
    "sites",
    "deadlines",
    "single",
    "batch",
    "typo_grace",
    "weekly",
    "daily",
    "paused",
    "api",
    "team",
    "pilot_60d",
    "disposable",
    "freemail",
    "restricted",
]
CountBucket = Literal["0", "1", "2_5", "6_25", "26_100", "101_plus"]

WorkspaceStatus = Literal["active", "suspended"]
DigestFrequency = Literal["weekly", "daily"]
AuthNextAction = Literal["diagnostic"]
CanaryEventType = Literal[
    "UPGRADE_REQUEST",
    "API_ACCESS_REQUEST",
    "TEAM_MEMBERS_REQUEST",
    "TEAM_ONBOARDING_REQUEST",
    "WORKSPACE_CLOSE_REQUEST",
    "INDEPENDENT_ACCESS_REQUEST",
    "QUOTA_80PCT",
    "SIGNUP_PRO",
]
CanaryRequestStatus = Literal["new", "done"]
EnforcementStatusCode = Literal["OVERDUE", "OPEN", "LIFTED", "SANCTIONED", "NONE"]
CsvRowStatus = Literal["READY", "HQ_MATCH", "DUPLICATE", "INVALID", "UNKNOWN"]


def _ensure_utc(value: datetime) -> datetime:
    """Normalize a datetime value to timezone-aware UTC."""
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _validate_sha256_hex(value: str) -> str:
    """Ensure a token or session digest is a 64-character lowercase hex SHA-256."""
    if not SHA256_HEX_PATTERN.fullmatch(value):
        msg = "Hash field must be a 64-character lowercase hexadecimal SHA-256 digest."
        raise ValueError(msg)
    return value


def _validate_site_id(value: str) -> str:
    """Validate safe AIOT/ICPE site identifier format."""
    if not SITE_ID_PATTERN.fullmatch(value):
        msg = "site_id must match ^[0-9A-Za-z._-]{4,32}$."
        raise ValueError(msg)
    return value


def _validate_diagnostic_run_id(value: str) -> str:
    """Validate safe diagnostic run identifier format."""
    if not DIAGNOSTIC_RUN_ID_PATTERN.fullmatch(value):
        msg = "run_id must match ^diag_[0-9a-f]{16}$."
        raise ValueError(msg)
    return value


def _validate_product_event_id(value: str) -> str:
    """Validate safe first-party product telemetry event identifier format."""
    if not PRODUCT_EVENT_ID_PATTERN.fullmatch(value):
        msg = "event_id must match ^evt_[0-9a-f]{16}$."
        raise ValueError(msg)
    return value


def _validate_georisques_url(value: str | None) -> str | None:
    """Restrict official PDF URLs strictly to the Géorisques HTTPS origin."""
    if value is None or value == "":
        return None
    if not value.startswith(GEORISQUES_PDF_URL_PREFIX):
        msg = f"PDF URL must start with '{GEORISQUES_PDF_URL_PREFIX}'."
        raise ValueError(msg)
    return value


def _validate_email_canonical(value: str) -> str:
    """Ensure canonical emails are stripped, lowercase, and structurally valid."""
    cleaned = value.strip().lower()
    local, sep, domain = cleaned.partition("@")
    if not sep or not local or "." not in domain or any(ch.isspace() for ch in cleaned):
        msg = "email_canonical must be a valid canonical email address."
        raise ValueError(msg)
    return cleaned


def _validate_siret(value: str | None) -> str | None:
    """Validate optional 14-digit SIRET identifier."""
    if value is None or value == "":
        return None
    if not SIRET_PATTERN.fullmatch(value):
        msg = "siret must be a 14-digit string."
        raise ValueError(msg)
    return value


def _validate_siren(value: str | None) -> str | None:
    """Validate optional 9-digit SIREN identifier."""
    if value is None or value == "":
        return None
    if not SIREN_PATTERN.fullmatch(value):
        msg = "siren must be a 9-digit string."
        raise ValueError(msg)
    return value


def _validate_pdf_doc_id(value: str | None) -> str | None:
    """Validate an opaque hexadecimal PDF document identifier."""
    if value is None or value == "":
        return None
    if not PDF_DOC_ID_PATTERN.fullmatch(value):
        msg = "pdf_doc_id must match ^[0-9a-f]{16,64}$."
        raise ValueError(msg)
    return value


def _validate_pdf_gcs_object(value: str | None) -> str | None:
    """Validate a canonical immutable GCS PDF object path."""
    if value is None or value == "":
        return None
    if not PDF_GCS_OBJECT_PATTERN.fullmatch(value):
        msg = "pdf_gcs_object must match ^pdfs/[a-z0-9_]{2,32}/\\d{4}/[0-9a-f]{64}\\.pdf$."
        raise ValueError(msg)
    return value


def normalize_auth_source(value: str | None) -> str | None:
    """Normalize an optional login attribution source against the strict allowlist.

    Args:
        value: Untrusted query or form attribution string.

    Returns:
        Lowercase allow-listed source slug matching ``^[a-z0-9_-]{1,48}$``,
        or ``None`` if absent or invalid.
    """
    if value is None:
        return None
    cleaned = value.strip().lower()
    if not cleaned or AUTH_SOURCE_PATTERN.fullmatch(cleaned) is None:
        return None
    return cleaned


def normalize_auth_next(value: str | None) -> AuthNextAction | None:
    """Normalize an optional post-login deep-link action against a closed allowlist.

    Strictly prevents Open Redirect (CWE-601) by accepting only explicitly
    allow-listed internal UI actions (currently ``"diagnostic"``).

    Args:
        value: Untrusted query or form ``next`` parameter.

    Returns:
        Validated :data:`AuthNextAction` literal, or ``None`` if absent/invalid.
    """
    if value is None:
        return None
    cleaned = value.strip().lower()
    if cleaned == "diagnostic":
        return "diagnostic"
    return None


def _validate_auth_source(value: str | None) -> str | None:
    """Validate optional magic-link attribution source slug."""
    if value is None or value == "":
        return None
    cleaned = value.strip().lower()
    if AUTH_SOURCE_PATTERN.fullmatch(cleaned) is None:
        msg = "source must match ^[a-z0-9_-]{1,48}$."
        raise ValueError(msg)
    return cleaned


def compute_pdf_doc_id(source_pdf_url: str) -> str:
    """Compute a deterministic 24-hex opaque identifier for an official PDF URL.

    Args:
        source_pdf_url: Canonical HTTPS Géorisques PDF URL.

    Returns:
        24-character lowercase hexadecimal identifier.
    """
    return hashlib.sha256(source_pdf_url.strip().encode("utf-8")).hexdigest()[:24]


UtcDateTime = Annotated[datetime, AfterValidator(_ensure_utc)]
Sha256Hex = Annotated[str, AfterValidator(_validate_sha256_hex)]
SiteIdStr = Annotated[str, AfterValidator(_validate_site_id)]
GeorisquesUrl = Annotated[str | None, AfterValidator(_validate_georisques_url)]
CanonicalEmail = Annotated[str, AfterValidator(_validate_email_canonical)]
SiretStr = Annotated[str | None, AfterValidator(_validate_siret)]
SirenStr = Annotated[str | None, AfterValidator(_validate_siren)]
PdfDocId = Annotated[str | None, AfterValidator(_validate_pdf_doc_id)]
PdfGcsObject = Annotated[str | None, AfterValidator(_validate_pdf_gcs_object)]
AuthSourceStr = Annotated[str | None, AfterValidator(_validate_auth_source)]


# ---------------------------------------------------------------------------
# Private Multi-Tenant Firestore Entities
# ---------------------------------------------------------------------------


class Workspace(BaseModel):
    """Isolated B2B tenant workspace owning a confidential SIRET watchlist."""

    model_config = ConfigDict(frozen=True)

    workspace_id: str = Field(min_length=1, max_length=128)
    name: str = Field(min_length=1, max_length=200)
    domain: str = Field(min_length=1, max_length=255)
    tier: TierCode = "free"
    siret_limit: int = Field(default=5, ge=1)
    member_limit: int = Field(default=1, ge=1)
    status: WorkspaceStatus = "active"
    digest_enabled: bool = True
    digest_freq: DigestFrequency = "weekly"
    gate_j90_qualified: bool = False
    internal_note: str = Field(default="", max_length=1000)
    created_at: UtcDateTime
    updated_at: UtcDateTime

    @model_validator(mode="after")
    def _enforce_tier_digest_invariant(self) -> Workspace:
        """Prevent free workspaces from enabling daily email digests."""
        if self.tier == "free" and self.digest_freq == "daily":
            msg = "Free workspaces only support weekly email digests."
            raise ValueError(msg)
        return self

    @property
    def is_active(self) -> bool:
        """Return True when the workspace is not suspended."""
        return self.status == "active"

    @property
    def is_paid(self) -> bool:
        """Return True when the workspace is on any paid or OEM tier."""
        return self.tier != "free"


class User(BaseModel):
    """B2B corporate user (or founder-approved independent) authenticated via Magic Link."""

    model_config = ConfigDict(frozen=True)

    user_id: str = Field(min_length=1, max_length=128)
    email_canonical: CanonicalEmail = Field(min_length=3, max_length=254)
    email_masked: str = Field(min_length=3, max_length=254)
    domain: str = Field(min_length=1, max_length=255)
    freemail_approved: bool = False
    created_at: UtcDateTime
    last_login_at: UtcDateTime | None = None


class MemberSpec(BaseModel):
    """Validated member identity tuple passed to workspace admin updates."""

    model_config = ConfigDict(frozen=True)

    email_canonical: CanonicalEmail = Field(min_length=3, max_length=254)
    email_masked: str = Field(min_length=3, max_length=254)
    domain: str = Field(min_length=1, max_length=255)


class WorkspaceMember(BaseModel):
    """Association authorizing a user to access a workspace (zero RBAC in v1)."""

    model_config = ConfigDict(frozen=True)

    workspace_id: str = Field(min_length=1, max_length=128)
    user_id: str = Field(min_length=1, max_length=128)
    email_canonical: CanonicalEmail = Field(min_length=3, max_length=254)
    email_masked: str = Field(min_length=3, max_length=254)
    added_at: UtcDateTime


class WatchlistEntry(BaseModel):
    """Single watched ICPE establishment scoped to one workspace."""

    model_config = ConfigDict(frozen=True)

    workspace_id: str = Field(min_length=1, max_length=128)
    site_id: SiteIdStr
    added_by_user_id: str = Field(min_length=1, max_length=128)
    added_at: UtcDateTime


class SwapEvent(BaseModel):
    """Recorded watchlist removal used to enforce rolling 30-day swap caps."""

    model_config = ConfigDict(frozen=True)

    event_id: str = Field(min_length=1, max_length=128)
    workspace_id: str = Field(min_length=1, max_length=128)
    site_id: SiteIdStr
    is_typo_grace: bool = False
    created_at: UtcDateTime
    expires_at: UtcDateTime


class MagicTokenRecord(BaseModel):
    """Single-use Magic Link token record stored strictly as a SHA-256 hash."""

    model_config = ConfigDict(frozen=True)

    token_sha256: Sha256Hex
    email_canonical: CanonicalEmail = Field(min_length=3, max_length=254)
    created_at: UtcDateTime
    expires_at: UtcDateTime
    consumed_at: UtcDateTime | None = None
    request_ip_hash: str = Field(default="", max_length=128)
    source: AuthSourceStr = None
    next_action: AuthNextAction | None = None


class SessionRecord(BaseModel):
    """Server-side opaque session record stored strictly as a SHA-256 hash."""

    model_config = ConfigDict(frozen=True)

    session_id_hash: Sha256Hex
    user_id: str = Field(min_length=1, max_length=128)
    workspace_id: str = Field(min_length=1, max_length=128)
    csrf_secret: str = Field(min_length=1, max_length=256, repr=False)
    created_at: UtcDateTime
    expires_at: UtcDateTime
    revoked_at: UtcDateTime | None = None

    def is_valid_at(self, now: datetime) -> bool:
        """Return True when the session is unrevoked and unexpired at ``now``.

        Args:
            now: Reference timestamp (naive values are interpreted as UTC).

        Returns:
            True if the session is active at ``now``.
        """
        reference = _ensure_utc(now)
        return self.revoked_at is None and self.expires_at > reference


class CanaryRequest(BaseModel):
    """Founder Canary signal or commercial request (never contains SIRET lists)."""

    model_config = ConfigDict(frozen=True)

    request_id: str = Field(min_length=1, max_length=128)
    workspace_id: str = Field(min_length=1, max_length=128)
    user_masked_email: str = Field(min_length=3, max_length=254)
    user_email: str | None = Field(default=None, max_length=254)
    event_type: CanaryEventType
    status: CanaryRequestStatus = "new"
    payload_summary: str = Field(min_length=1, max_length=2000)
    requested_workspace_name: str | None = Field(default=None, max_length=120)
    suggested_tier: TierCode | None = None
    created_at: UtcDateTime
    updated_at: UtcDateTime | None = None

    @property
    def display_email(self) -> str:
        """Return clear email for founder admin views, falling back to masked email."""
        return self.user_email or self.user_masked_email


class AuditLogEntry(BaseModel):
    """Immutable audit trail record for privileged admin and RGPD actions."""

    model_config = ConfigDict(frozen=True)

    entry_id: str = Field(min_length=1, max_length=128)
    actor_user_id: str = Field(min_length=1, max_length=128)
    actor_masked_email: str = Field(min_length=3, max_length=254)
    workspace_id: str | None = Field(default=None, max_length=128)
    action: str = Field(min_length=1, max_length=128)
    summary: str = Field(min_length=1, max_length=1000)
    created_at: UtcDateTime


class AuthenticatedContext(BaseModel):
    """Verified server-side principal resolved exclusively from ``__Host-session``."""

    model_config = ConfigDict(frozen=True)

    user: User
    workspace: Workspace
    session: SessionRecord
    is_founder_admin: bool = False
    post_login_action: AuthNextAction | None = None
    login_source: AuthSourceStr = None


# ---------------------------------------------------------------------------
# Read-Only Pre-Indexed ICPE Catalog DTOs
# ---------------------------------------------------------------------------


class NonConformity(BaseModel):
    """Single non-conformity prescription extracted from an APMD prefectural PDF."""

    model_config = ConfigDict(frozen=True)

    category: str = Field(min_length=1, max_length=128)
    severity: str = Field(default="MAJOR", max_length=32)
    summary: str = Field(default="", max_length=4000)
    compliance_deadline_date: CalendarDate | None = None
    compliance_deadline_months: int | None = Field(default=None, ge=0)
    referenced_article: str | None = Field(default=None, max_length=500)
    source_pdf_page: int | None = Field(default=None, ge=1)


class RubriqueDetail(BaseModel):
    """ICPE nomenclature rubrique entry attached to an establishment."""

    model_config = ConfigDict(frozen=True)

    code: str = Field(min_length=1, max_length=32)
    alinea: str | None = Field(default=None, max_length=64)
    nature: str = Field(default="", max_length=1000)
    regime: str = Field(default="", max_length=64)
    quantity: float | None = None
    unit: str | None = Field(default=None, max_length=64)
    status_date: CalendarDate | None = None


class TimelineEvent(BaseModel):
    """Chronological inspection or prefectural act entry on a site dossier."""

    model_config = ConfigDict(frozen=True)

    date: CalendarDate
    act_type: str = Field(min_length=1, max_length=64)
    title: str | None = Field(default=None, max_length=500)
    source_pdf_url: GeorisquesUrl = None
    pdf_doc_id: PdfDocId = None
    pdf_gcs_object: PdfGcsObject = None
    ocr_status: str | None = Field(default=None, max_length=64)
    source_pdf_pages: int | None = Field(default=None, ge=1)
    source_pdf_is_scanned: bool | None = None
    summary: str | None = Field(default=None, max_length=4000)
    major_non_conformities_count: int | None = Field(default=None, ge=0)
    minor_observations_count: int | None = Field(default=None, ge=0)
    inspector_followup: str | None = Field(default=None, max_length=128)
    themes: tuple[str, ...] = ()
    source_pdf_page: int | None = Field(default=None, ge=1)
    lifted_apmd_date: CalendarDate | None = None


class SiteStats(BaseModel):
    """Aggregate inspection and prefectural act counters for an establishment."""

    model_config = ConfigDict(frozen=True)

    inspections_total: int = Field(default=0, ge=0)
    inspections_2025_2026: int = Field(default=0, ge=0)
    acts_total: int = Field(default=0, ge=0)
    apmd_total: int = Field(default=0, ge=0)
    lifting_total: int = Field(default=0, ge=0)
    sanction_total: int = Field(default=0, ge=0)
    apc_total: int = Field(default=0, ge=0)
    last_inspection_date: CalendarDate | None = None
    first_record_date: CalendarDate | None = None
    ocr_documents_count: int = Field(default=0, ge=0)
    latest_inspection_major_nc: int | None = Field(default=None, ge=0)


class SiteSummary(BaseModel):
    """Compact ICPE establishment record used in portfolio tables and search."""

    model_config = ConfigDict(frozen=True)

    site_id: SiteIdStr
    siret: SiretStr = None
    siren: SirenStr = None
    name: str = Field(min_length=1, max_length=300)
    city: str = Field(default="", max_length=200)
    dept: str = Field(default="", max_length=16)
    regime: str = Field(default="", max_length=64)
    seveso: str = Field(default="NON_SEVESO", max_length=64)
    is_ied: bool = False
    dreal: str = Field(default="", max_length=128)
    act_date: CalendarDate | None = None
    status_code: EnforcementStatusCode = "NONE"
    status_label: str = Field(default="", max_length=200)
    deadline_date: CalendarDate | None = None
    suspension_risk: bool = False
    primary_category: str = Field(default="", max_length=128)
    pdf_url: GeorisquesUrl = None
    pdf_doc_id: PdfDocId = None
    pdf_gcs_object: PdfGcsObject = None
    pdf_pages: int | None = Field(default=None, ge=1)
    is_scanned: bool = False


class SiteDossier(SiteSummary):
    """Full DREAL establishment dossier rendered on ``/dossier/{site_id}``."""

    model_config = ConfigDict(frozen=True)

    address: str = Field(default="", max_length=500)
    postal_code: str = Field(default="", max_length=16)
    activity_status: str = Field(default="", max_length=200)
    is_national_priority: bool = False
    naf_code: str | None = Field(default=None, max_length=16)
    verbatim_excerpt: str = Field(default="", max_length=4000)
    ai_summary: str = Field(default="", max_length=4000)
    ai_summary_generated_at: UtcDateTime | None = None
    ai_summary_model: str = Field(default="deterministic", max_length=64)
    ai_summary_fingerprint: str | None = Field(default=None, max_length=64)
    georisques_date_maj: CalendarDate | None = None
    lifted_date: CalendarDate | None = None
    sanction_date: CalendarDate | None = None
    has_fine_or_astreinte: bool = False
    administrative_fine_eur: float | None = Field(default=None, ge=0.0)
    daily_astreinte_eur: float | None = Field(default=None, ge=0.0)
    stats: SiteStats = Field(default_factory=SiteStats)
    rubriques: tuple[RubriqueDetail, ...] = ()
    non_conformities: tuple[NonConformity, ...] = ()
    timeline: tuple[TimelineEvent, ...] = ()


class DeadlineEntry(BaseModel):
    """Scheduled or overdue compliance deadline row for ``/echeances`` and exports."""

    model_config = ConfigDict(frozen=True)

    site_id: SiteIdStr
    siret: SiretStr = None
    site_name: str = Field(min_length=1, max_length=300)
    city: str = Field(default="", max_length=200)
    dept: str = Field(default="", max_length=16)
    status_code: EnforcementStatusCode
    status_label: str = Field(default="", max_length=200)
    act_date: CalendarDate | None = None
    deadline_date: CalendarDate
    days_remaining: int
    is_overdue: bool
    suspension_risk: bool = False
    primary_category: str = Field(default="", max_length=128)
    summary: str = Field(default="", max_length=4000)
    referenced_article: str | None = Field(default=None, max_length=500)
    pdf_url: GeorisquesUrl = None
    pdf_doc_id: PdfDocId = None
    source_pdf_page: int | None = Field(default=None, ge=1)


class CatalogMeta(BaseModel):
    """Operational metadata about the loaded read-only SQLite ICPE catalog."""

    model_config = ConfigDict(frozen=True)

    synced_at: UtcDateTime | None = None
    synced_at_raw: str = ""
    source_count: int = Field(default=0, ge=0)
    mirrored_pdf_count: int = Field(default=0, ge=0)
    georisques_upstream_ok: bool = True
    schema_version: str = "1"
    source_attribution: str = (
        "Données publiques MTE / DREAL — API Géorisques (Licence Ouverte Etalab v2.0)"
    )


class CsvRowPreview(BaseModel):
    """Per-line classification result produced by step 1 of batch CSV import."""

    model_config = ConfigDict(frozen=True)

    line_number: int = Field(ge=1)
    raw_siret: str = Field(max_length=128)
    normalized_siret: SiretStr = None
    label_from_csv: str = Field(default="", max_length=300)
    status: CsvRowStatus
    reason: str = Field(default="", max_length=500)
    matched_site: SiteSummary | None = None
    siren_candidates: tuple[SiteSummary, ...] = ()


class CsvPreviewReport(BaseModel):
    """Summary and line-level validation payload for step 2 of batch CSV import."""

    model_config = ConfigDict(frozen=True)

    filename: str = Field(default="", max_length=255)
    total_rows: int = Field(ge=0)
    ready_count: int = Field(ge=0)
    hq_match_count: int = Field(ge=0)
    duplicate_count: int = Field(ge=0)
    invalid_count: int = Field(ge=0)
    unknown_count: int = Field(ge=0)
    remaining_quota: int = Field(ge=0)
    rows: tuple[CsvRowPreview, ...] = ()


class CatalogSearchHit(BaseModel):
    """Catalog search hit annotated with workspace watch and masking status."""

    model_config = ConfigDict(frozen=True)

    site: SiteSummary
    is_watched: bool
    status_masked: bool = False


class FreeCsvDiagnosticReport(BaseModel):
    """Read-only aggregate CSV diagnostic report guarded by k-anonymity (k >= 10).

    Never exposes per-row site details. When ``matched_icpe_count`` is below
    ``min_batch_threshold`` (default 10), all enforcement risk counters MUST
    be ``None`` and ``risk_suppressed_below_min_batch`` MUST be ``True`` to
    prevent single-SIRET oracle attacks against the Free 5-SIRET cap.
    """

    model_config = ConfigDict(frozen=True)

    run_id: Annotated[str, AfterValidator(_validate_diagnostic_run_id)] | None = None
    label: str = Field(default="", max_length=120)
    created_at: UtcDateTime | None = None
    filename: str = Field(default="", max_length=255)
    total_rows: int = Field(ge=0)
    valid_sirets_count: int = Field(ge=0)
    matched_icpe_count: int = Field(ge=0)
    hq_siren_detected_count: int = Field(ge=0)
    invalid_count: int = Field(ge=0)
    unknown_count: int = Field(ge=0)
    min_batch_threshold: int = Field(default=10, ge=1)
    risk_suppressed_below_min_batch: bool
    apmd_active_count: int | None = Field(default=None, ge=0)
    overdue_count: int | None = Field(default=None, ge=0)
    suspension_risk_count: int | None = Field(default=None, ge=0)
    lifted_count: int | None = Field(default=None, ge=0)

    @model_validator(mode="after")
    def _enforce_k_anonymity_invariant(self) -> FreeCsvDiagnosticReport:
        """Fail closed if enforcement risk counters are exposed below k-anonymity threshold."""
        if self.matched_icpe_count < self.min_batch_threshold:
            if not self.risk_suppressed_below_min_batch or any(
                val is not None
                for val in (
                    self.apmd_active_count,
                    self.overdue_count,
                    self.suspension_risk_count,
                    self.lifted_count,
                )
            ):
                msg = (
                    "Risk counters must be suppressed (None) when matched_icpe_count "
                    "is below min_batch_threshold."
                )
                raise ValueError(msg)
        return self


class DiagnosticRunRecord(BaseModel):
    """Persisted workspace-scoped aggregate diagnostic snapshot (zero SIRET stored)."""

    model_config = ConfigDict(frozen=True)

    run_id: Annotated[str, AfterValidator(_validate_diagnostic_run_id)]
    workspace_id: str = Field(min_length=1, max_length=128)
    created_by_user_id: str = Field(min_length=1, max_length=128)
    created_at: UtcDateTime
    label: str = Field(min_length=1, max_length=120)
    filename: str = Field(min_length=1, max_length=255)
    total_rows: int = Field(ge=0)
    valid_sirets_count: int = Field(ge=0)
    matched_icpe_count: int = Field(ge=0)
    hq_siren_detected_count: int = Field(ge=0)
    invalid_count: int = Field(ge=0)
    unknown_count: int = Field(ge=0)
    min_batch_threshold: int = Field(default=10, ge=1)
    risk_suppressed_below_min_batch: bool
    apmd_active_count: int | None = Field(default=None, ge=0)
    overdue_count: int | None = Field(default=None, ge=0)
    suspension_risk_count: int | None = Field(default=None, ge=0)
    lifted_count: int | None = Field(default=None, ge=0)

    @model_validator(mode="after")
    def _enforce_k_anonymity_invariant(self) -> DiagnosticRunRecord:
        """Fail closed if enforcement risk counters are stored below k-anonymity threshold."""
        if self.matched_icpe_count < self.min_batch_threshold:
            if not self.risk_suppressed_below_min_batch or any(
                val is not None
                for val in (
                    self.apmd_active_count,
                    self.overdue_count,
                    self.suspension_risk_count,
                    self.lifted_count,
                )
            ):
                msg = (
                    "Risk counters must be suppressed (None) when matched_icpe_count "
                    "is below min_batch_threshold."
                )
                raise ValueError(msg)
        return self


class ProductEvent(BaseModel):
    """Strictly sanitized server-side product telemetry event (zero SIRET/PII).

    Forbids arbitrary fields (``extra="forbid"``) and locks ``event_name``,
    ``route_template``, ``reason``, and ``count_bucket`` to closed allowlists so
    client SIRETs, ``site_id`` values, search strings, filenames, and emails
    can never be persisted in telemetry storage.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    event_id: Annotated[str, AfterValidator(_validate_product_event_id)]
    event_name: ProductEventName
    route_template: ProductRouteTemplate
    workspace_id: str | None = Field(default=None, min_length=1, max_length=128)
    tier: TierCode | Literal["anon"] = "anon"
    is_founder: bool = False
    source: AuthSourceStr = None
    reason: ProductEventReason | None = None
    count_bucket: CountBucket | None = None
    created_at: UtcDateTime
    # Kept optional strictly for backward compatibility with pre-existing docs;
    # new events never set an expiration TTL.
    expires_at: UtcDateTime | None = None
