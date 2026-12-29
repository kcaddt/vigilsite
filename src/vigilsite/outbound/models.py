"""Frozen Pydantic v2 domain models for VigilSite's automated outbound engine.

Defines immutable data contracts shared across signal extraction, enrichment,
copy synthesis, QA linting, persistence, and founder admin views. Enforces
strict Géorisques PDF origin allow-listing, domain normalization, UTC
timestamps, and deterministic lead ID derivation.
"""

from __future__ import annotations

import hashlib
import re
from datetime import date
from typing import Annotated, Final, Literal
from urllib.parse import urlsplit

from pydantic import AfterValidator, BaseModel, ConfigDict, Field

from vigilsite.domain.models import SirenStr, SiretStr, UtcDateTime
from vigilsite.exceptions import VigilSiteError
from vigilsite.security.email_policy import is_valid_email_syntax

ALLOWED_GEORISQUES_PDF_HOSTS: Final[frozenset[str]] = frozenset(
    {"www.georisques.gouv.fr", "georisques.gouv.fr"}
)
DOMAIN_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
MAX_CONTACT_NAME_LENGTH: Final[int] = 120
MAX_LINKEDIN_URL_LENGTH: Final[int] = 500

OutboundAngle = Literal[
    "ANGLE_A_MULTI_SITE_HQ",
    "ANGLE_B_REIT_INSURANCE_1510",
    "ANGLE_B_INSURANCE_LAW_IED",
    "ANGLE_C_SSP_DEMAND",
    "WATCHLIST_OTHER",
]
LeadStatus = Literal[
    "NEW",
    "SENT_T1",
    "FOLLOWUP_DUE",
    "SENT_R1",
    "BREAKUP_DUE",
    "REPLIED",
    "CONVERTED",
    "DISMISSED",
    "SUPPRESSED_SIGNUP",
]
MxGatewayType = Literal[
    "GOOGLE",
    "MICROSOFT_365",
    "MAILINBLACK",
    "PROOFPOINT",
    "MIMECAST",
    "OTHER",
    "UNKNOWN",
]
AccountArchetype = Literal[
    "SSP",
    "INSURANCE_BROKER",
    "REIT_LOGISTICS",
    "EHS_ESG_SAAS",
    "ENV_LAW",
    "OTHER",
]
RecommendedChannel = Literal["EMAIL_OR_LINKEDIN", "LINKEDIN_FIRST"]
AccountStatus = Literal["ACTIVE", "PAUSED", "CONVERTED", "DO_NOT_CONTACT"]


class OutboundPolicyError(VigilSiteError):
    """Raised when an outbound operation violates a safety, AUP, or policy boundary."""

    error_code: str = "OUTBOUND_POLICY_ERROR"
    http_status: int = 403


def _validate_required_georisques_url(value: str) -> str:
    """Restrict official PDF URLs strictly to allow-listed Géorisques HTTPS hosts."""
    cleaned = value.strip()
    if not cleaned or any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        msg = "Official PDF URL must not be empty or contain whitespace/control characters."
        raise ValueError(msg)
    parsed = urlsplit(cleaned)
    if (
        parsed.scheme != "https"
        or parsed.hostname is None
        or parsed.hostname.lower() not in ALLOWED_GEORISQUES_PDF_HOSTS
        or parsed.username is not None
        or parsed.password is not None
        or parsed.port is not None
    ):
        msg = (
            "Official PDF URL must use HTTPS on an allow-listed Géorisques host "
            "(www.georisques.gouv.fr or georisques.gouv.fr)."
        )
        raise ValueError(msg)
    return cleaned


def _validate_domain(value: str) -> str:
    """Normalize and validate a lowercase corporate hostname (no scheme or path)."""
    cleaned = value.strip().lower().rstrip(".")
    if not DOMAIN_PATTERN.fullmatch(cleaned):
        msg = f"Invalid corporate domain name: '{value}'."
        raise ValueError(msg)
    return cleaned


def _validate_optional_domain(value: str | None) -> str | None:
    """Validate an optional corporate domain name, mapping empty strings to None."""
    if value is None or not value.strip():
        return None
    return _validate_domain(value)


def _has_control_chars(value: str) -> bool:
    """Return True if ``value`` contains any ASCII control character (including CR/LF/NUL/DEL)."""
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _validate_optional_contact_name(value: str | None) -> str | None:
    """Validate an optional Firestore-only contact display name."""
    if value is None:
        return None
    if _has_control_chars(value):
        msg = "contact_name must not contain control characters."
        raise ValueError(msg)
    cleaned = value.strip()
    if not cleaned:
        return None
    if len(cleaned) > MAX_CONTACT_NAME_LENGTH:
        msg = f"contact_name must not exceed {MAX_CONTACT_NAME_LENGTH} characters."
        raise ValueError(msg)
    if "@" in cleaned:
        msg = "contact_name must not contain '@' (store email addresses in contact_email)."
        raise ValueError(msg)
    return cleaned


def _validate_optional_contact_email(value: str | None) -> str | None:
    """Validate and normalize an optional Firestore-only contact email address."""
    if value is None:
        return None
    if _has_control_chars(value):
        msg = "contact_email must not contain CR/LF or control characters."
        raise ValueError(msg)
    cleaned = value.strip(" ").lower()
    if not cleaned:
        return None
    if any(ch.isspace() for ch in cleaned) or not is_valid_email_syntax(cleaned):
        msg = "contact_email must be a valid single email address without whitespace."
        raise ValueError(msg)
    return cleaned


def _validate_optional_linkedin_url(value: str | None) -> str | None:
    """Validate an optional LinkedIn profile/search HTTPS URL strictly on linkedin.com."""
    if value is None:
        return None
    if _has_control_chars(value):
        msg = "contact_linkedin_url must not contain control characters."
        raise ValueError(msg)
    cleaned = value.strip(" ")
    if not cleaned:
        return None
    if (
        len(cleaned) > MAX_LINKEDIN_URL_LENGTH
        or any(ch.isspace() for ch in cleaned)
        or "\\" in cleaned
        or not cleaned.startswith("https://")
    ):
        msg = "contact_linkedin_url must be a valid https:// LinkedIn URL without whitespace."
        raise ValueError(msg)
    parsed = urlsplit(cleaned)
    host = parsed.hostname.lower() if parsed.hostname is not None else ""
    if (
        parsed.scheme != "https"
        or not host
        or DOMAIN_PATTERN.fullmatch(host) is None
        or (host != "linkedin.com" and not host.endswith(".linkedin.com"))
        or parsed.username is not None
        or parsed.password is not None
        or parsed.port is not None
    ):
        msg = (
            "contact_linkedin_url must use https:// on linkedin.com or *.linkedin.com "
            "without embedded credentials or custom ports."
        )
        raise ValueError(msg)
    return cleaned


def is_safe_linkedin_url(value: str | None) -> bool:
    """Return True when ``value`` is a non-empty strict HTTPS LinkedIn URL.

    Args:
        value: Untrusted candidate URL string.

    Returns:
        True iff ``value`` passes strict ``linkedin.com`` HTTPS validation.
    """
    if value is None or not value.strip(" "):
        return False
    try:
        return _validate_optional_linkedin_url(value) is not None
    except ValueError:
        return False


RequiredGeorisquesUrl = Annotated[str, AfterValidator(_validate_required_georisques_url)]
DomainStr = Annotated[str, AfterValidator(_validate_domain)]
OptionalDomainStr = Annotated[str | None, AfterValidator(_validate_optional_domain)]
OptionalContactNameStr = Annotated[str | None, AfterValidator(_validate_optional_contact_name)]
OptionalContactEmailStr = Annotated[str | None, AfterValidator(_validate_optional_contact_email)]
OptionalLinkedInUrlStr = Annotated[str | None, AfterValidator(_validate_optional_linkedin_url)]


def compute_lead_id(site_id: str, act_date: date) -> str:
    """Compute a deterministic 16-hex lead identifier from ``site_id`` and ``act_date``.

    Args:
        site_id: Official AIOT / ICPE site identifier.
        act_date: Prefectural act signature calendar date.

    Returns:
        16-character lowercase hexadecimal SHA-256 prefix.

    Raises:
        ValueError: If ``site_id`` is empty after stripping whitespace.
    """
    cleaned_site_id = site_id.strip()
    if not cleaned_site_id:
        msg = "site_id must not be empty when computing lead_id."
        raise ValueError(msg)
    payload = f"{cleaned_site_id}:{act_date.isoformat()}".encode()
    return hashlib.sha256(payload).hexdigest()[:16]


class OutboundSignal(BaseModel):
    """Normalized, enriched, and scored ICPE enforcement signal for founder outbound.

    Preserves both the current Géorisques establishment name (``catalog_site_name``)
    and any DINUM legal name (``dinum_legal_name``) alongside ``operator_mismatch``
    so closed legacy SIRET owners are never misattributed to active site operators.
    """

    model_config = ConfigDict(frozen=True)

    site_id: str = Field(min_length=1, max_length=64)
    siret: SiretStr = None
    siren: SirenStr = None
    catalog_site_name: str = Field(min_length=1, max_length=300)
    dinum_legal_name: str | None = Field(default=None, max_length=300)
    operator_mismatch: bool = False
    parent_company_name: str | None = Field(default=None, max_length=300)
    company_size: str | None = Field(default=None, max_length=32)
    open_establishments: int | None = Field(default=None, ge=0)
    company_domain: OptionalDomainStr = None
    municipality: str = Field(default="", max_length=200)
    department_code: str = Field(default="UNKNOWN", max_length=16)
    is_metropolitan: bool = True
    regime: str = Field(default="AUTORISATION", max_length=64)
    is_seveso: bool = False
    seveso_status: str = Field(default="NON_SEVESO", max_length=64)
    is_ied: bool = False
    priorite_nationale: bool = False
    rubriques: tuple[str, ...] = ()
    enforcement_kind: str = Field(default="APMD", max_length=32)
    act_date: date
    primary_pdf_url: RequiredGeorisquesUrl
    extra_act_urls: tuple[RequiredGeorisquesUrl, ...] = ()
    primary_category: str = Field(default="OTHER", max_length=128)
    deadline_date: date | None = None
    suspension_risk: bool = False
    nc_count: int = Field(default=0, ge=0)
    top_nc_summary: str = Field(default="", max_length=4000)
    ai_summary: str = Field(default="", max_length=4000)
    be_command_required: bool = False
    be_command_excerpt: str | None = Field(default=None, max_length=500)
    private_named_consultancies: tuple[str, ...] = ()
    siren_distinct_sites_in_history: int = Field(default=1, ge=0)
    score: int = Field(default=0, ge=0)
    reasons: tuple[str, ...] = ()
    angle: OutboundAngle = "WATCHLIST_OTHER"


class OutboundDraftBundle(BaseModel):
    """Pre-linted French outbound message drafts and safe launcher links."""

    model_config = ConfigDict(frozen=True)

    email_subject: str
    email_t1_body: str
    linkedin_dm_t1: str
    followup_r1_body: str
    breakup_body: str
    mailto_url: str
    linkedin_search_url: str
    lint_passed: bool
    lint_errors: tuple[str, ...] = ()


class OutboundLead(BaseModel):
    """Persisted founder outbound lead joining signal, linted drafts, and follow-up state."""

    model_config = ConfigDict(frozen=True)

    lead_id: str = Field(min_length=1, max_length=64)
    period_key: str = Field(min_length=1, max_length=32)
    signal: OutboundSignal
    drafts: OutboundDraftBundle
    mx_gateway: MxGatewayType = "UNKNOWN"
    recommended_channel: RecommendedChannel = "EMAIL_OR_LINKEDIN"
    status: LeadStatus = "NEW"
    matched_account_id: str | None = Field(default=None, max_length=64)
    matched_account_name: str | None = Field(default=None, max_length=250)
    created_at: UtcDateTime
    updated_at: UtcDateTime
    sent_t1_at: UtcDateTime | None = None
    sent_r1_at: UtcDateTime | None = None
    next_followup_date: date | None = None
    notes: str = Field(default="", max_length=2000)


class OutboundAccount(BaseModel):
    """Curated corporate target account used for Angle B/C weekly rotation.

    Optional contact fields (``contact_name``, ``contact_email``,
    ``contact_linkedin_url``) are strictly Firestore-only founder metadata and
    must never be committed to Git.
    """

    model_config = ConfigDict(frozen=True)

    account_id: str = Field(min_length=1, max_length=64)
    company_name: str = Field(min_length=1, max_length=250)
    domain: DomainStr
    archetype: AccountArchetype
    target_role: str = Field(min_length=1, max_length=200)
    contact_name: OptionalContactNameStr = None
    contact_email: OptionalContactEmailStr = None
    contact_linkedin_url: OptionalLinkedInUrlStr = None
    mx_gateway: MxGatewayType = "UNKNOWN"
    status: AccountStatus = "ACTIVE"
    last_contacted_at: UtcDateTime | None = None
    created_at: UtcDateTime


__all__ = [
    "ALLOWED_GEORISQUES_PDF_HOSTS",
    "DOMAIN_PATTERN",
    "MAX_CONTACT_NAME_LENGTH",
    "MAX_LINKEDIN_URL_LENGTH",
    "AccountArchetype",
    "AccountStatus",
    "LeadStatus",
    "MxGatewayType",
    "OptionalContactEmailStr",
    "OptionalContactNameStr",
    "OptionalLinkedInUrlStr",
    "OutboundAccount",
    "OutboundAngle",
    "OutboundDraftBundle",
    "OutboundLead",
    "OutboundPolicyError",
    "OutboundSignal",
    "RecommendedChannel",
    "compute_lead_id",
    "is_safe_linkedin_url",
]
