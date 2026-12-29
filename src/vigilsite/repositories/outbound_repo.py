"""Persistence protocol and Memory / Firestore backends for VigilSite outbound automation.

Defines the runtime-checkable ``OutboundRepository`` protocol along with two
contract-equivalent implementations:
- ``MemoryOutboundRepository``: thread-safe in-memory backend protected by a
  reentrant lock, storing frozen Pydantic DTOs and deep-copied cache entries.
- ``FirestoreOutboundRepository``: production Firestore Native backend writing
  to ``outbound_leads``, ``outbound_accounts``, ``outbound_state`` (document
  ``weekly_cursor``), and ``outbound_dinum_cache`` (keyed by 9-digit SIREN)
  with strict document-ID path-traversal guards, transactional read-before-write
  mutations, and lazy client initialization.
"""

from __future__ import annotations

import copy
import logging
import re
import threading
from collections.abc import Callable, Iterable
from datetime import UTC, date, datetime
from typing import Any, Final, Protocol, TypeVar, cast, runtime_checkable

from google.cloud import firestore
from google.cloud.firestore_v1.base_query import FieldFilter
from pydantic import ValidationError as PydanticValidationError

from vigilsite.exceptions import ValidationError, VigilSiteError
from vigilsite.outbound.models import (
    AccountArchetype,
    LeadStatus,
    OutboundAccount,
    OutboundAngle,
    OutboundLead,
)

logger = logging.getLogger(__name__)

_T = TypeVar("_T")

COL_OUTBOUND_LEADS: Final[str] = "outbound_leads"
COL_OUTBOUND_ACCOUNTS: Final[str] = "outbound_accounts"
COL_OUTBOUND_STATE: Final[str] = "outbound_state"
COL_OUTBOUND_DINUM_CACHE: Final[str] = "outbound_dinum_cache"
DOC_WEEKLY_CURSOR: Final[str] = "weekly_cursor"

MAX_DOC_ID_LENGTH: Final[int] = 128
SAFE_DOC_ID_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[0-9A-Za-z][0-9A-Za-z._:-]{0,127}$")
SIREN_PATTERN: Final[re.Pattern[str]] = re.compile(r"^\d{9}$")
ISO_DATE_PATTERN: Final[re.Pattern[str]] = re.compile(r"^\d{4}-\d{2}-\d{2}$")

DUE_FOLLOWUP_STATUSES: Final[frozenset[LeadStatus]] = frozenset({"SENT_T1", "SENT_R1"})
TERMINAL_LEAD_STATUSES: Final[frozenset[LeadStatus]] = frozenset(
    {"REPLIED", "CONVERTED", "DISMISSED", "SUPPRESSED_SIGNUP"}
)
VALID_LEAD_STATUSES: Final[frozenset[str]] = frozenset(
    {
        "NEW",
        "SENT_T1",
        "FOLLOWUP_DUE",
        "SENT_R1",
        "BREAKUP_DUE",
        "REPLIED",
        "CONVERTED",
        "DISMISSED",
        "SUPPRESSED_SIGNUP",
    }
)


def _ensure_utc(value: datetime) -> datetime:
    """Normalize a datetime value to timezone-aware UTC."""
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _to_calendar_date(value: date) -> date:
    """Normalize a ``date`` (or ``datetime`` subclass) strictly to ``datetime.date``."""
    if isinstance(value, datetime):
        return value.date()
    return value


def _validate_doc_id(value: str, *, field_name: str) -> str:
    """Validate a safe Firestore document identifier, blocking path traversal.

    Rejects empty values, leading/trailing whitespace, slashes, backslashes,
    ``..`` segments, Firestore reserved ``__...__`` names, control characters,
    and identifiers exceeding ``MAX_DOC_ID_LENGTH``.

    Args:
        value: Untrusted document identifier.
        field_name: Logical field label used in safe validation error messages.

    Returns:
        The validated identifier string.

    Raises:
        ValidationError: If ``value`` violates Firestore document ID safety rules.
    """
    if (
        not isinstance(value, str)
        or not value
        or len(value) > MAX_DOC_ID_LENGTH
        or ".." in value
        or SAFE_DOC_ID_PATTERN.fullmatch(value) is None
    ):
        raise ValidationError(f"Invalid {field_name}: forbidden characters or path traversal.")
    return value


def _validate_siren(siren: str) -> str:
    """Validate a 9-digit French SIREN used as a Firestore document key.

    Args:
        siren: Candidate 9-digit SIREN string.

    Returns:
        Validated 9-digit numeric SIREN.

    Raises:
        ValidationError: If ``siren`` is not strictly 9 ASCII digits.
    """
    if not isinstance(siren, str) or SIREN_PATTERN.fullmatch(siren) is None:
        raise ValidationError("Invalid SIREN: must be a 9-digit numeric identifier.")
    return siren


def _validate_run_date(run_date: str) -> str:
    """Validate an ISO ``YYYY-MM-DD`` run date string.

    Args:
        run_date: Candidate ISO calendar date string.

    Returns:
        Normalized ``YYYY-MM-DD`` string.

    Raises:
        ValidationError: If ``run_date`` is not a valid ISO calendar date.
    """
    if not isinstance(run_date, str):
        raise ValidationError("Invalid run_date: expected ISO YYYY-MM-DD format.")
    cleaned = run_date.strip()
    if ISO_DATE_PATTERN.fullmatch(cleaned) is None:
        raise ValidationError("Invalid run_date: expected ISO YYYY-MM-DD format.")
    try:
        date.fromisoformat(cleaned)
    except ValueError as exc:
        raise ValidationError("Invalid run_date: calendar date does not exist.") from exc
    return cleaned


def _normalize_domain(domain: str | None) -> str | None:
    """Normalize a corporate hostname for case-insensitive suppression matching.

    Strips whitespace, lowercases, removes a trailing dot, and strips a leading
    ``www.`` subdomain when a registrable remainder follows.

    Args:
        domain: Optional raw corporate domain string.

    Returns:
        Normalized domain string or ``None`` if empty.
    """
    if domain is None:
        return None
    cleaned = domain.strip().lower().rstrip(".")
    if not cleaned:
        return None
    if cleaned.startswith("www.") and "." in cleaned[4:]:
        cleaned = cleaned[4:]
    return cleaned


def _to_firestore_value(value: Any) -> Any:
    """Recursively encode Python values into Firestore Native wire-safe primitives.

    Firestore accepts native timezone-aware ``datetime`` timestamps and JSON
    primitives, but raises ``TypeError`` on bare ``datetime.date`` instances.
    Calendar dates are therefore serialized as ISO ``YYYY-MM-DD`` strings while
    ``datetime`` values remain native UTC timestamps and tuples become lists.

    Args:
        value: Arbitrary Python value from a Pydantic model dump or cache dict.

    Returns:
        Firestore-compatible representation.

    Raises:
        ValidationError: If an unsupported object type is encountered.
    """
    if value is None or isinstance(value, (bool, int, float, str, bytes)):
        return value
    if isinstance(value, datetime):
        return _ensure_utc(value)
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, dict):
        return {str(k): _to_firestore_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_to_firestore_value(item) for item in value]
    raise ValidationError(f"Unsupported Firestore value type: {type(value).__name__}.")


def _lead_to_firestore_dict(lead: OutboundLead) -> dict[str, Any]:
    """Serialize an ``OutboundLead`` into a Firestore-safe document dictionary."""
    encoded = _to_firestore_value(lead.model_dump(mode="python"))
    return cast(dict[str, Any], encoded)


def _account_to_firestore_dict(account: OutboundAccount) -> dict[str, Any]:
    """Serialize an ``OutboundAccount`` into a Firestore-safe document dictionary."""
    encoded = _to_firestore_value(account.model_dump(mode="python"))
    return cast(dict[str, Any], encoded)


def _lead_sort_key(lead: OutboundLead) -> tuple[datetime, int, str]:
    """Return deterministic descending sort key for lead listings."""
    return (lead.created_at, lead.signal.score, lead.lead_id)


def _due_followup_sort_key(lead: OutboundLead) -> tuple[date, int, str]:
    """Return deterministic ascending sort key prioritizing oldest due follow-ups."""
    due_date = lead.next_followup_date or date.max
    return (due_date, -lead.signal.score, lead.lead_id)


def _account_sort_key(account: OutboundAccount) -> tuple[int, datetime, datetime, str]:
    """Return deterministic rotation sort key (uncontacted first, then stalest)."""
    never_contacted_rank = 0 if account.last_contacted_at is None else 1
    contacted_ts = account.last_contacted_at or datetime.min.replace(tzinfo=UTC)
    return (never_contacted_rank, contacted_ts, account.created_at, account.account_id)


def _apply_lead_status_transition(
    existing: OutboundLead,
    status: LeadStatus,
    *,
    now: datetime,
    sent_t1_at: datetime | None,
    sent_r1_at: datetime | None,
    next_followup_date: date | None,
    notes: str | None,
) -> OutboundLead:
    """Compute a validated updated ``OutboundLead`` for ``update_lead_status``.

    Historical send timestamps (``sent_t1_at``, ``sent_r1_at``) and ``notes``
    are preserved when omitted (``None``). Terminal statuses always clear
    ``next_followup_date`` to close the follow-up loop; non-terminal statuses
    set ``next_followup_date`` explicitly to the caller-supplied calendar date
    (or ``None`` when no follow-up is scheduled).

    Args:
        existing: Previously persisted ``OutboundLead``.
        status: Target ``LeadStatus`` value.
        now: Current UTC timestamp written to ``updated_at``.
        sent_t1_at: Optional Touch #1 send timestamp to record.
        sent_r1_at: Optional Relance #1 send timestamp to record.
        next_followup_date: Optional calendar date for the next scheduled action.
        notes: Optional founder notes override (``None`` keeps existing notes).

    Returns:
        Validated immutable ``OutboundLead`` reflecting the transition.

    Raises:
        ValidationError: If ``status`` or updated fields fail domain validation.
    """
    if status not in VALID_LEAD_STATUSES:
        raise ValidationError("Invalid outbound lead status.")

    ts = _ensure_utc(now)
    resolved_t1 = _ensure_utc(sent_t1_at) if sent_t1_at is not None else existing.sent_t1_at
    resolved_r1 = _ensure_utc(sent_r1_at) if sent_r1_at is not None else existing.sent_r1_at
    resolved_followup = (
        None
        if status in TERMINAL_LEAD_STATUSES
        else (_to_calendar_date(next_followup_date) if next_followup_date is not None else None)
    )
    resolved_notes = notes if notes is not None else existing.notes

    payload = existing.model_dump(mode="python")
    payload.update(
        {
            "status": status,
            "updated_at": ts,
            "sent_t1_at": resolved_t1,
            "sent_r1_at": resolved_r1,
            "next_followup_date": resolved_followup,
            "notes": resolved_notes,
        }
    )
    try:
        return OutboundLead.model_validate(payload)
    except PydanticValidationError as exc:
        raise ValidationError("Updated outbound lead failed validation.") from exc


def _parse_cached_date(raw_value: Any) -> date | None:
    """Parse a stored DINUM cache date from ISO string, ``date``, or ``datetime``."""
    if isinstance(raw_value, datetime):
        return raw_value.date()
    if isinstance(raw_value, date):
        return raw_value
    if isinstance(raw_value, str) and ISO_DATE_PATTERN.fullmatch(raw_value.strip()):
        try:
            return date.fromisoformat(raw_value.strip())
        except ValueError:
            return None
    return None


@runtime_checkable
class OutboundRepository(Protocol):
    """Persistence contract for founder outbound leads, accounts, cursor state, and DINUM cache."""

    def upsert_lead(self, lead: OutboundLead) -> OutboundLead:
        """Create or replace an outbound lead keyed by ``lead.lead_id``.

        Args:
            lead: Frozen ``OutboundLead`` DTO to persist.

        Returns:
            The persisted ``OutboundLead``.

        Raises:
            ValidationError: If ``lead.lead_id`` fails Firestore ID safety checks.
        """
        ...

    def get_lead(self, lead_id: str) -> OutboundLead | None:
        """Fetch a single outbound lead by its deterministic identifier.

        Args:
            lead_id: Validated lead document identifier.

        Returns:
            Matching ``OutboundLead`` if found, otherwise ``None``.

        Raises:
            ValidationError: If ``lead_id`` contains forbidden characters or traversal tokens.
        """
        ...

    def list_leads(
        self,
        *,
        status: LeadStatus | None = None,
        angle: OutboundAngle | None = None,
        limit: int = 100,
    ) -> list[OutboundLead]:
        """List persisted outbound leads filtered by optional status and angle.

        Args:
            status: Optional ``LeadStatus`` equality filter.
            angle: Optional ``OutboundAngle`` equality filter on ``signal.angle``.
            limit: Maximum number of leads to return (newest/highest-score first).

        Returns:
            Deterministically ordered list of matching ``OutboundLead`` records.
        """
        ...

    def update_lead_status(
        self,
        lead_id: str,
        status: LeadStatus,
        *,
        now: datetime,
        sent_t1_at: datetime | None = None,
        sent_r1_at: datetime | None = None,
        next_followup_date: date | None = None,
        notes: str | None = None,
    ) -> OutboundLead | None:
        """Atomically transition a lead's workflow status and follow-up metadata.

        Args:
            lead_id: Target lead identifier.
            status: New ``LeadStatus`` value.
            now: Current UTC timestamp written to ``updated_at``.
            sent_t1_at: Optional Touch #1 timestamp (preserved if omitted).
            sent_r1_at: Optional Relance #1 timestamp (preserved if omitted).
            next_followup_date: Scheduled follow-up date (always cleared on terminal statuses).
            notes: Optional founder notes override (preserved if ``None``).

        Returns:
            Updated ``OutboundLead``, or ``None`` if ``lead_id`` does not exist.

        Raises:
            ValidationError: If ``lead_id`` or updated fields are invalid.
        """
        ...

    def list_due_followups(self, as_of_date: date) -> list[OutboundLead]:
        """List leads due for follow-up on or before ``as_of_date``.

        Returns leads in ``SENT_T1`` or ``SENT_R1`` whose ``next_followup_date``
        is non-null and ``<= as_of_date``, ordered oldest due date first.

        Args:
            as_of_date: Inclusive calendar date cutoff.

        Returns:
            Ordered list of due ``OutboundLead`` records.
        """
        ...

    def suppress_leads_by_domain(self, domain: str, *, now: datetime) -> int:
        """Mark all non-terminal leads matching ``domain`` as ``SUPPRESSED_SIGNUP``.

        Clears ``next_followup_date`` and updates ``updated_at`` on each
        suppressed lead while leaving terminal leads untouched.

        Args:
            domain: Corporate domain name (normalized case-insensitively).
            now: Current UTC timestamp.

        Returns:
            Count of leads transitioned to ``SUPPRESSED_SIGNUP``.
        """
        ...

    def delete_lead(self, lead_id: str) -> bool:
        """Permanently hard-delete a lead record for RGPD hygiene.

        Args:
            lead_id: Validated lead identifier.

        Returns:
            ``True`` if an existing lead was deleted, ``False`` if not found.

        Raises:
            ValidationError: If ``lead_id`` fails path-traversal checks.
        """
        ...

    def upsert_account(self, account: OutboundAccount) -> OutboundAccount:
        """Create or replace a curated corporate target account for Angle B/C rotation.

        Args:
            account: Frozen ``OutboundAccount`` DTO to persist.

        Returns:
            The persisted ``OutboundAccount``.

        Raises:
            ValidationError: If ``account.account_id`` fails ID safety checks.
        """
        ...

    def list_accounts(
        self,
        *,
        archetype: AccountArchetype | None = None,
        status: str | None = None,
        limit: int = 200,
    ) -> list[OutboundAccount]:
        """List curated target accounts ordered for fair weekly rotation.

        Args:
            archetype: Optional ``AccountArchetype`` filter.
            status: Optional account status filter (e.g. ``"ACTIVE"``).
            limit: Maximum number of accounts to return.

        Returns:
            Deterministically ordered list of ``OutboundAccount`` records
            (uncontacted first, then least recently contacted).
        """
        ...

    def mark_account_contacted(
        self,
        account_id: str,
        *,
        contacted_at: datetime,
    ) -> OutboundAccount | None:
        """Atomically record ``last_contacted_at`` on an existing target account.

        Args:
            account_id: Validated target account identifier.
            contacted_at: UTC timestamp of the outreach touch.

        Returns:
            Updated ``OutboundAccount``, or ``None`` if ``account_id`` does not exist.

        Raises:
            ValidationError: If ``account_id`` fails path-traversal checks.
        """
        ...

    def get_emitted_urls(self) -> frozenset[str]:
        """Return the deduplicated set of Géorisques PDF URLs emitted in prior runs.

        Returns:
            Immutable ``frozenset`` of previously emitted PDF URLs.
        """
        ...

    def record_emitted_urls(self, urls: Iterable[str], *, run_date: str) -> None:
        """Idempotently merge newly emitted PDF URLs into the weekly cursor state.

        Args:
            urls: Iterable of official PDF URLs emitted during the run.
            run_date: ISO ``YYYY-MM-DD`` execution date recorded as ``last_run_date``.

        Raises:
            ValidationError: If ``run_date`` is not a valid ISO calendar date.
        """
        ...

    def get_dinum_cache(
        self,
        siren: str,
        *,
        as_of_date: date,
        ttl_days: int = 30,
    ) -> dict[str, Any] | None:
        """Fetch a cached DINUM corporate profile when still within ``ttl_days``.

        Args:
            siren: Validated 9-digit French SIREN.
            as_of_date: Reference calendar date for TTL expiration check.
            ttl_days: Maximum cache age in calendar days (inclusive).

        Returns:
            Deep-copied cached profile dictionary if present and fresh, else ``None``.

        Raises:
            ValidationError: If ``siren`` is not 9 digits or ``ttl_days < 0``.
        """
        ...

    def set_dinum_cache(
        self,
        siren: str,
        profile: dict[str, Any],
        *,
        cached_at: date,
    ) -> None:
        """Store or overwrite a cached DINUM corporate profile for ``siren``.

        Args:
            siren: Validated 9-digit French SIREN.
            profile: JSON/Firestore-serializable DINUM profile dictionary.
            cached_at: Calendar date when the profile was fetched.

        Raises:
            ValidationError: If ``siren`` is invalid or ``profile`` contains
                non-serializable values.
        """
        ...


class MemoryOutboundRepository:
    """Thread-safe in-memory implementation of ``OutboundRepository``.

    Protects all reads and mutations with a reentrant lock (``threading.RLock``),
    stores immutable frozen Pydantic models directly, and deep-copies mutable
    DINUM cache dictionaries on both write and read boundaries.
    """

    def __init__(self) -> None:
        """Initialize empty thread-safe in-memory outbound collections."""
        self._lock = threading.RLock()
        self._leads: dict[str, OutboundLead] = {}
        self._accounts: dict[str, OutboundAccount] = {}
        self._emitted_urls: set[str] = set()
        self._last_run_date: str | None = None
        self._dinum_cache: dict[str, tuple[date, dict[str, Any]]] = {}

    def upsert_lead(self, lead: OutboundLead) -> OutboundLead:
        """Create or replace a frozen ``OutboundLead`` keyed by ``lead.lead_id``."""
        clean_id = _validate_doc_id(lead.lead_id, field_name="lead_id")
        with self._lock:
            self._leads[clean_id] = lead
            return lead

    def get_lead(self, lead_id: str) -> OutboundLead | None:
        """Fetch an outbound lead by identifier."""
        clean_id = _validate_doc_id(lead_id, field_name="lead_id")
        with self._lock:
            return self._leads.get(clean_id)

    def list_leads(
        self,
        *,
        status: LeadStatus | None = None,
        angle: OutboundAngle | None = None,
        limit: int = 100,
    ) -> list[OutboundLead]:
        """List outbound leads filtered by optional status and angle."""
        capped = max(0, limit)
        if capped == 0:
            return []
        with self._lock:
            matches = [
                lead
                for lead in self._leads.values()
                if (status is None or lead.status == status)
                and (angle is None or lead.signal.angle == angle)
            ]
            matches.sort(key=_lead_sort_key, reverse=True)
            return matches[:capped]

    def update_lead_status(
        self,
        lead_id: str,
        status: LeadStatus,
        *,
        now: datetime,
        sent_t1_at: datetime | None = None,
        sent_r1_at: datetime | None = None,
        next_followup_date: date | None = None,
        notes: str | None = None,
    ) -> OutboundLead | None:
        """Atomically transition an existing lead's status and follow-up schedule."""
        clean_id = _validate_doc_id(lead_id, field_name="lead_id")
        with self._lock:
            existing = self._leads.get(clean_id)
            if existing is None:
                return None
            updated = _apply_lead_status_transition(
                existing,
                status,
                now=now,
                sent_t1_at=sent_t1_at,
                sent_r1_at=sent_r1_at,
                next_followup_date=next_followup_date,
                notes=notes,
            )
            self._leads[clean_id] = updated
            return updated

    def list_due_followups(self, as_of_date: date) -> list[OutboundLead]:
        """Return ``SENT_T1`` / ``SENT_R1`` leads due on or before ``as_of_date``."""
        cutoff = _to_calendar_date(as_of_date)
        with self._lock:
            due = [
                lead
                for lead in self._leads.values()
                if lead.status in DUE_FOLLOWUP_STATUSES
                and lead.next_followup_date is not None
                and lead.next_followup_date <= cutoff
            ]
            due.sort(key=_due_followup_sort_key)
            return due

    def suppress_leads_by_domain(self, domain: str, *, now: datetime) -> int:
        """Suppress all non-terminal leads matching normalized ``domain``."""
        target_domain = _normalize_domain(domain)
        if target_domain is None:
            return 0
        ts = _ensure_utc(now)
        suppressed = 0
        with self._lock:
            for lead_id, lead in list(self._leads.items()):
                if lead.status in TERMINAL_LEAD_STATUSES:
                    continue
                if _normalize_domain(lead.signal.company_domain) != target_domain:
                    continue
                self._leads[lead_id] = lead.model_copy(
                    update={
                        "status": "SUPPRESSED_SIGNUP",
                        "next_followup_date": None,
                        "updated_at": ts,
                    }
                )
                suppressed += 1
        return suppressed

    def delete_lead(self, lead_id: str) -> bool:
        """Hard-delete a lead record for RGPD compliance."""
        clean_id = _validate_doc_id(lead_id, field_name="lead_id")
        with self._lock:
            return self._leads.pop(clean_id, None) is not None

    def upsert_account(self, account: OutboundAccount) -> OutboundAccount:
        """Create or replace a frozen ``OutboundAccount`` keyed by ``account_id``."""
        clean_id = _validate_doc_id(account.account_id, field_name="account_id")
        with self._lock:
            self._accounts[clean_id] = account
            return account

    def list_accounts(
        self,
        *,
        archetype: AccountArchetype | None = None,
        status: str | None = None,
        limit: int = 200,
    ) -> list[OutboundAccount]:
        """List curated accounts filtered by optional archetype and status."""
        capped = max(0, limit)
        if capped == 0:
            return []
        with self._lock:
            matches = [
                acc
                for acc in self._accounts.values()
                if (archetype is None or acc.archetype == archetype)
                and (status is None or acc.status == status)
            ]
            matches.sort(key=_account_sort_key)
            return matches[:capped]

    def mark_account_contacted(
        self,
        account_id: str,
        *,
        contacted_at: datetime,
    ) -> OutboundAccount | None:
        """Atomically record ``last_contacted_at`` on an existing target account."""
        clean_id = _validate_doc_id(account_id, field_name="account_id")
        ts = _ensure_utc(contacted_at)
        with self._lock:
            existing = self._accounts.get(clean_id)
            if existing is None:
                return None
            updated = existing.model_copy(update={"last_contacted_at": ts})
            self._accounts[clean_id] = updated
            return updated

    def get_emitted_urls(self) -> frozenset[str]:
        """Return an immutable snapshot of previously emitted PDF URLs."""
        with self._lock:
            return frozenset(self._emitted_urls)

    def record_emitted_urls(self, urls: Iterable[str], *, run_date: str) -> None:
        """Idempotently merge newly emitted PDF URLs and update ``last_run_date``."""
        clean_run_date = _validate_run_date(run_date)
        cleaned_urls = {url.strip() for url in urls if isinstance(url, str) and url.strip()}
        with self._lock:
            self._emitted_urls.update(cleaned_urls)
            self._last_run_date = clean_run_date

    def get_dinum_cache(
        self,
        siren: str,
        *,
        as_of_date: date,
        ttl_days: int = 30,
    ) -> dict[str, Any] | None:
        """Return a deep copy of a fresh DINUM profile, or ``None`` if absent/expired."""
        clean_siren = _validate_siren(siren)
        if ttl_days < 0:
            raise ValidationError("ttl_days must be non-negative.")
        ref_date = _to_calendar_date(as_of_date)
        with self._lock:
            entry = self._dinum_cache.get(clean_siren)
            if entry is None:
                return None
            cached_at, profile = entry
            if (ref_date - cached_at).days > ttl_days:
                return None
            return copy.deepcopy(profile)

    def set_dinum_cache(
        self,
        siren: str,
        profile: dict[str, Any],
        *,
        cached_at: date,
    ) -> None:
        """Store a deep-copied, Firestore-compatible DINUM profile for ``siren``."""
        clean_siren = _validate_siren(siren)
        cached_date = _to_calendar_date(cached_at)
        encoded_profile = cast(dict[str, Any], _to_firestore_value(profile))
        with self._lock:
            self._dinum_cache[clean_siren] = (cached_date, copy.deepcopy(encoded_profile))


class FirestoreOutboundRepository:
    """Firestore Native transactional implementation of ``OutboundRepository``.

    Persists outbound entities across four dedicated top-level collections:
    ``outbound_leads``, ``outbound_accounts``, ``outbound_state`` (fixed
    ``weekly_cursor`` document), and ``outbound_dinum_cache`` (keyed by 9-digit
    SIREN). Initializes ``google.cloud.firestore.Client`` lazily on first use
    unless an explicit client/fake is injected.
    """

    def __init__(
        self,
        *,
        project: str | None = None,
        database: str = "(default)",
        client: Any | None = None,
    ) -> None:
        """Initialize the Firestore outbound repository without eager I/O.

        Args:
            project: GCP project ID (e.g. ``marble-fund``). Ignored if ``client`` is given.
            database: Firestore database name (default ``(default)``).
            client: Optional pre-built ``google.cloud.firestore.Client`` or test fake.
        """
        self._project = project
        self._database = database
        self._client: Any | None = client
        self._client_lock = threading.RLock()

    def _get_client(self) -> Any:
        """Return the Firestore client, constructing it lazily on first access."""
        if self._client is None:
            with self._client_lock:
                if self._client is None:
                    self._client = firestore.Client(
                        project=self._project,
                        database=self._database,
                    )
        return self._client

    def _col(self, name: str) -> Any:
        """Return a Firestore CollectionReference."""
        return self._get_client().collection(name)

    def _run_transaction(self, operation: Callable[[Any], _T]) -> _T:
        """Execute ``operation`` inside a Firestore transaction with safe error wrapping."""
        try:
            transaction = self._get_client().transaction()
            runner = firestore.transactional(operation)
            return cast(_T, runner(transaction))
        except VigilSiteError:
            raise
        except Exception as exc:
            logger.error("Firestore outbound transaction failed (%s).", type(exc).__name__)
            raise VigilSiteError("Outbound persistence transaction failed.") from exc

    def _run_op(self, operation: Callable[[], _T]) -> _T:
        """Execute a non-transactional Firestore operation with safe error wrapping."""
        try:
            return operation()
        except VigilSiteError:
            raise
        except Exception as exc:
            logger.error("Firestore outbound operation failed (%s).", type(exc).__name__)
            raise VigilSiteError("Outbound persistence operation failed.") from exc

    def upsert_lead(self, lead: OutboundLead) -> OutboundLead:
        """Create or replace an outbound lead in ``outbound_leads/{lead_id}``."""
        clean_id = _validate_doc_id(lead.lead_id, field_name="lead_id")
        payload = _lead_to_firestore_dict(lead)

        def _op() -> OutboundLead:
            self._col(COL_OUTBOUND_LEADS).document(clean_id).set(payload)
            return lead

        return self._run_op(_op)

    def get_lead(self, lead_id: str) -> OutboundLead | None:
        """Fetch an outbound lead from ``outbound_leads/{lead_id}``."""
        clean_id = _validate_doc_id(lead_id, field_name="lead_id")

        def _op() -> OutboundLead | None:
            snap = self._col(COL_OUTBOUND_LEADS).document(clean_id).get()
            if not snap.exists:
                return None
            return OutboundLead.model_validate(snap.to_dict())

        return self._run_op(_op)

    def list_leads(
        self,
        *,
        status: LeadStatus | None = None,
        angle: OutboundAngle | None = None,
        limit: int = 100,
    ) -> list[OutboundLead]:
        """List outbound leads from ``outbound_leads`` with single-field index queries."""
        capped = max(0, limit)
        if capped == 0:
            return []

        def _op() -> list[OutboundLead]:
            query: Any = self._col(COL_OUTBOUND_LEADS)
            if status is not None:
                query = query.where(filter=FieldFilter("status", "==", status))
            leads = [
                lead
                for lead in (OutboundLead.model_validate(snap.to_dict()) for snap in query.stream())
                if angle is None or lead.signal.angle == angle
            ]
            leads.sort(key=_lead_sort_key, reverse=True)
            return leads[:capped]

        return self._run_op(_op)

    def update_lead_status(
        self,
        lead_id: str,
        status: LeadStatus,
        *,
        now: datetime,
        sent_t1_at: datetime | None = None,
        sent_r1_at: datetime | None = None,
        next_followup_date: date | None = None,
        notes: str | None = None,
    ) -> OutboundLead | None:
        """Atomically transition an outbound lead's status inside a Firestore transaction."""
        clean_id = _validate_doc_id(lead_id, field_name="lead_id")

        def _txn(transaction: Any) -> OutboundLead | None:
            doc_ref = self._col(COL_OUTBOUND_LEADS).document(clean_id)
            snap = doc_ref.get(transaction=transaction)
            if not snap.exists:
                return None
            existing = OutboundLead.model_validate(snap.to_dict())
            updated = _apply_lead_status_transition(
                existing,
                status,
                now=now,
                sent_t1_at=sent_t1_at,
                sent_r1_at=sent_r1_at,
                next_followup_date=next_followup_date,
                notes=notes,
            )
            transaction.update(
                doc_ref,
                {
                    "status": updated.status,
                    "updated_at": updated.updated_at,
                    "sent_t1_at": updated.sent_t1_at,
                    "sent_r1_at": updated.sent_r1_at,
                    "next_followup_date": (
                        updated.next_followup_date.isoformat()
                        if updated.next_followup_date is not None
                        else None
                    ),
                    "notes": updated.notes,
                },
            )
            return updated

        return self._run_transaction(_txn)

    def list_due_followups(self, as_of_date: date) -> list[OutboundLead]:
        """List ``SENT_T1`` and ``SENT_R1`` leads with ``next_followup_date <= as_of_date``."""
        cutoff = _to_calendar_date(as_of_date)

        def _op() -> list[OutboundLead]:
            query = self._col(COL_OUTBOUND_LEADS).where(
                filter=FieldFilter("status", "in", sorted(DUE_FOLLOWUP_STATUSES))
            )
            due = [
                lead
                for lead in (OutboundLead.model_validate(snap.to_dict()) for snap in query.stream())
                if lead.status in DUE_FOLLOWUP_STATUSES
                and lead.next_followup_date is not None
                and lead.next_followup_date <= cutoff
            ]
            due.sort(key=_due_followup_sort_key)
            return due

        return self._run_op(_op)

    def suppress_leads_by_domain(self, domain: str, *, now: datetime) -> int:
        """Atomically suppress all non-terminal leads matching normalized ``domain``."""
        target_domain = _normalize_domain(domain)
        if target_domain is None:
            return 0
        ts = _ensure_utc(now)

        def _txn(transaction: Any) -> int:
            # Phase 1: perform all reads before writes.
            snaps = list(self._col(COL_OUTBOUND_LEADS).stream(transaction=transaction))
            refs_to_suppress: list[Any] = []
            for snap in snaps:
                lead = OutboundLead.model_validate(snap.to_dict())
                if lead.status in TERMINAL_LEAD_STATUSES:
                    continue
                if _normalize_domain(lead.signal.company_domain) != target_domain:
                    continue
                refs_to_suppress.append(snap.reference)

            # Phase 2: perform all transactional writes.
            for ref in refs_to_suppress:
                transaction.update(
                    ref,
                    {
                        "status": "SUPPRESSED_SIGNUP",
                        "next_followup_date": None,
                        "updated_at": ts,
                    },
                )
            return len(refs_to_suppress)

        return self._run_transaction(_txn)

    def delete_lead(self, lead_id: str) -> bool:
        """Atomically hard-delete ``outbound_leads/{lead_id}`` for RGPD hygiene."""
        clean_id = _validate_doc_id(lead_id, field_name="lead_id")

        def _txn(transaction: Any) -> bool:
            doc_ref = self._col(COL_OUTBOUND_LEADS).document(clean_id)
            snap = doc_ref.get(transaction=transaction)
            if not snap.exists:
                return False
            transaction.delete(doc_ref)
            return True

        return self._run_transaction(_txn)

    def upsert_account(self, account: OutboundAccount) -> OutboundAccount:
        """Create or replace a curated target account in ``outbound_accounts/{account_id}``."""
        clean_id = _validate_doc_id(account.account_id, field_name="account_id")
        payload = _account_to_firestore_dict(account)

        def _op() -> OutboundAccount:
            self._col(COL_OUTBOUND_ACCOUNTS).document(clean_id).set(payload)
            return account

        return self._run_op(_op)

    def list_accounts(
        self,
        *,
        archetype: AccountArchetype | None = None,
        status: str | None = None,
        limit: int = 200,
    ) -> list[OutboundAccount]:
        """List curated accounts from ``outbound_accounts`` ordered for weekly rotation."""
        capped = max(0, limit)
        if capped == 0:
            return []

        def _op() -> list[OutboundAccount]:
            query: Any = self._col(COL_OUTBOUND_ACCOUNTS)
            if archetype is not None:
                query = query.where(filter=FieldFilter("archetype", "==", archetype))
            elif status is not None:
                query = query.where(filter=FieldFilter("status", "==", status))
            accounts = [
                acc
                for acc in (
                    OutboundAccount.model_validate(snap.to_dict()) for snap in query.stream()
                )
                if (archetype is None or acc.archetype == archetype)
                and (status is None or acc.status == status)
            ]
            accounts.sort(key=_account_sort_key)
            return accounts[:capped]

        return self._run_op(_op)

    def mark_account_contacted(
        self,
        account_id: str,
        *,
        contacted_at: datetime,
    ) -> OutboundAccount | None:
        """Atomically update ``last_contacted_at`` on ``outbound_accounts/{account_id}``."""
        clean_id = _validate_doc_id(account_id, field_name="account_id")
        ts = _ensure_utc(contacted_at)

        def _txn(transaction: Any) -> OutboundAccount | None:
            doc_ref = self._col(COL_OUTBOUND_ACCOUNTS).document(clean_id)
            snap = doc_ref.get(transaction=transaction)
            if not snap.exists:
                return None
            existing = OutboundAccount.model_validate(snap.to_dict())
            updated = existing.model_copy(update={"last_contacted_at": ts})
            transaction.update(doc_ref, {"last_contacted_at": ts})
            return updated

        return self._run_transaction(_txn)

    def get_emitted_urls(self) -> frozenset[str]:
        """Read the deduplicated set of emitted PDF URLs from ``outbound_state/weekly_cursor``."""

        def _op() -> frozenset[str]:
            snap = self._col(COL_OUTBOUND_STATE).document(DOC_WEEKLY_CURSOR).get()
            if not snap.exists:
                return frozenset()
            data = snap.to_dict() or {}
            raw_urls = data.get("emitted_urls")
            if not isinstance(raw_urls, list):
                return frozenset()
            return frozenset(u for u in raw_urls if isinstance(u, str) and u.strip())

        return self._run_op(_op)

    def record_emitted_urls(self, urls: Iterable[str], *, run_date: str) -> None:
        """Atomically merge emitted PDF URLs into ``outbound_state/weekly_cursor``."""
        clean_run_date = _validate_run_date(run_date)
        cleaned_urls = {url.strip() for url in urls if isinstance(url, str) and url.strip()}

        def _txn(transaction: Any) -> None:
            doc_ref = self._col(COL_OUTBOUND_STATE).document(DOC_WEEKLY_CURSOR)
            snap = doc_ref.get(transaction=transaction)
            existing_urls: set[str] = set()
            if snap.exists:
                data = snap.to_dict() or {}
                raw_urls = data.get("emitted_urls")
                if isinstance(raw_urls, list):
                    existing_urls = {u for u in raw_urls if isinstance(u, str) and u.strip()}
            merged = sorted(existing_urls | cleaned_urls)
            transaction.set(
                doc_ref,
                {
                    "emitted_urls": merged,
                    "last_run_date": clean_run_date,
                    "updated_at": datetime.now(UTC),
                },
            )

        self._run_transaction(_txn)

    def get_dinum_cache(
        self,
        siren: str,
        *,
        as_of_date: date,
        ttl_days: int = 30,
    ) -> dict[str, Any] | None:
        """Read a cached DINUM profile from ``outbound_dinum_cache/{siren}`` if within TTL."""
        clean_siren = _validate_siren(siren)
        if ttl_days < 0:
            raise ValidationError("ttl_days must be non-negative.")
        ref_date = _to_calendar_date(as_of_date)

        def _op() -> dict[str, Any] | None:
            snap = self._col(COL_OUTBOUND_DINUM_CACHE).document(clean_siren).get()
            if not snap.exists:
                return None
            data = snap.to_dict() or {}
            cached_at = _parse_cached_date(data.get("cached_at"))
            profile = data.get("profile")
            if cached_at is None or not isinstance(profile, dict):
                return None
            if (ref_date - cached_at).days > ttl_days:
                return None
            return copy.deepcopy(profile)

        return self._run_op(_op)

    def set_dinum_cache(
        self,
        siren: str,
        profile: dict[str, Any],
        *,
        cached_at: date,
    ) -> None:
        """Write a cached DINUM profile into ``outbound_dinum_cache/{siren}``."""
        clean_siren = _validate_siren(siren)
        cached_date = _to_calendar_date(cached_at)
        encoded_profile = cast(dict[str, Any], _to_firestore_value(profile))

        def _op() -> None:
            self._col(COL_OUTBOUND_DINUM_CACHE).document(clean_siren).set(
                {
                    "siren": clean_siren,
                    "cached_at": cached_date.isoformat(),
                    "profile": encoded_profile,
                }
            )

        self._run_op(_op)


__all__ = [
    "COL_OUTBOUND_ACCOUNTS",
    "COL_OUTBOUND_DINUM_CACHE",
    "COL_OUTBOUND_LEADS",
    "COL_OUTBOUND_STATE",
    "DOC_WEEKLY_CURSOR",
    "DUE_FOLLOWUP_STATUSES",
    "TERMINAL_LEAD_STATUSES",
    "FirestoreOutboundRepository",
    "MemoryOutboundRepository",
    "OutboundRepository",
]
