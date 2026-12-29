"""Read-only SQLite FTS5 repository for pre-indexed public ICPE dossiers.

Security guarantees:
- Always opens SQLite in read-only URI mode (``?mode=ro``) plus
  ``PRAGMA query_only = ON``.
- 100% static SQL strings with strictly parameterized ``?`` placeholders
  (batch ``IN`` filters use ``json_each(?)`` so no dynamic SQL string
  interpolation is ever performed).
- Untrusted FTS5 search queries are tokenized into Unicode word terms and
  wrapped as quoted prefix literals (``"token"*``) to neutralize FTS5 syntax
  and injection payloads.
- GCS loader enforces path-traversal rejection, byte size caps (including
  decompressed gzip-bomb caps), ``PRAGMA quick_check``, and atomic ``os.replace``.
"""

from __future__ import annotations

import calendar
import gzip
import io
import json
import logging
import os
import re
import sqlite3
import tempfile
import threading
import time
from collections.abc import Sequence
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any, Final, cast
from urllib.parse import quote

import google.cloud.storage as gcs_storage

from vigilsite.catalog.builder import DEFAULT_SOURCE_ATTRIBUTION, VALID_STATUS_CODES
from vigilsite.domain.models import (
    PDF_DOC_ID_PATTERN,
    PDF_GCS_OBJECT_PATTERN,
    SIREN_PATTERN,
    SIRET_PATTERN,
    SITE_ID_PATTERN,
    CatalogMeta,
    DeadlineEntry,
    EnforcementStatusCode,
    NonConformity,
    RubriqueDetail,
    SiteDossier,
    SiteStats,
    SiteSummary,
    TimelineEvent,
)
from vigilsite.exceptions import CatalogUnavailableError, NotFoundError, ValidationError

logger = logging.getLogger(__name__)

MAX_FTS_TOKENS: Final[int] = 16
MAX_FTS_TOKEN_LEN: Final[int] = 64
MAX_SEARCH_LIMIT: Final[int] = 100
MAX_MIRROR_PDF_BYTES: Final[int] = 15 * 1024 * 1024
DEFAULT_MAX_CATALOG_BYTES: Final[int] = 450 * 1024 * 1024
PDF_MAGIC_BYTES: Final[bytes] = b"%PDF-"
GZIP_MAGIC_BYTES: Final[bytes] = b"\x1f\x8b"
ACTIVE_DEADLINE_STATUSES: Final[frozenset[str]] = frozenset({"OVERDUE", "OPEN", "SANCTIONED"})
REQUIRED_CATALOG_TABLES: Final[frozenset[str]] = frozenset({"sites", "sites_fts", "catalog_meta"})

_SQL_GET_META: Final[str] = "SELECT key, value FROM catalog_meta"
_SQL_HEALTH_CHECK: Final[str] = "SELECT COUNT(*) FROM sites"
_SQL_SITE_EXISTS: Final[str] = "SELECT 1 FROM sites WHERE site_id = ? LIMIT 1"

_SQL_SUMMARY_BY_ID: Final[str] = (
    "SELECT s.site_id, s.siret, s.siren, s.name, s.city, s.dept, s.regime, s.seveso, "
    "s.is_ied, s.dreal, s.act_date, s.status_code, s.status_label, s.deadline_date, "
    "s.suspension_risk, s.primary_category, s.pdf_url, s.pdf_doc_id, s.pdf_gcs_object, "
    "s.pdf_pages, s.is_scanned "
    "FROM sites s WHERE s.site_id = ?"
)

_SQL_DOSSIER_BY_ID: Final[str] = (
    "SELECT s.site_id, s.siret, s.siren, s.name, s.city, s.dept, s.regime, s.seveso, "
    "s.is_ied, s.dreal, s.act_date, s.status_code, s.status_label, s.deadline_date, "
    "s.suspension_risk, s.primary_category, s.pdf_url, s.pdf_doc_id, s.pdf_gcs_object, "
    "s.pdf_pages, s.is_scanned, "
    "s.address, s.postal_code, s.activity_status, s.is_national_priority, s.naf_code, "
    "s.verbatim_excerpt, s.ai_summary, s.ai_summary_generated_at, s.ai_summary_model, "
    "s.ai_summary_fingerprint, s.georisques_date_maj, s.lifted_date, "
    "s.sanction_date, s.has_fine_or_astreinte, s.administrative_fine_eur, "
    "s.daily_astreinte_eur, s.stats_json, s.rubriques_json, s.ncs_json, s.timeline_json "
    "FROM sites s WHERE s.site_id = ?"
)

_SQL_SUMMARIES_BY_IDS: Final[str] = (
    "SELECT s.site_id, s.siret, s.siren, s.name, s.city, s.dept, s.regime, s.seveso, "
    "s.is_ied, s.dreal, s.act_date, s.status_code, s.status_label, s.deadline_date, "
    "s.suspension_risk, s.primary_category, s.pdf_url, s.pdf_doc_id, s.pdf_gcs_object, "
    "s.pdf_pages, s.is_scanned "
    "FROM sites s WHERE s.site_id IN (SELECT value FROM json_each(?))"
)

_SQL_DOSSIERS_BY_IDS: Final[str] = (
    "SELECT s.site_id, s.siret, s.siren, s.name, s.city, s.dept, s.regime, s.seveso, "
    "s.is_ied, s.dreal, s.act_date, s.status_code, s.status_label, s.deadline_date, "
    "s.suspension_risk, s.primary_category, s.pdf_url, s.pdf_doc_id, s.pdf_gcs_object, "
    "s.pdf_pages, s.is_scanned, "
    "s.address, s.postal_code, s.activity_status, s.is_national_priority, s.naf_code, "
    "s.verbatim_excerpt, s.ai_summary, s.ai_summary_generated_at, s.ai_summary_model, "
    "s.ai_summary_fingerprint, s.georisques_date_maj, s.lifted_date, "
    "s.sanction_date, s.has_fine_or_astreinte, s.administrative_fine_eur, "
    "s.daily_astreinte_eur, s.stats_json, s.rubriques_json, s.ncs_json, s.timeline_json "
    "FROM sites s WHERE s.site_id IN (SELECT value FROM json_each(?))"
)

_SQL_SUMMARY_BY_SIRET: Final[str] = (
    "SELECT s.site_id, s.siret, s.siren, s.name, s.city, s.dept, s.regime, s.seveso, "
    "s.is_ied, s.dreal, s.act_date, s.status_code, s.status_label, s.deadline_date, "
    "s.suspension_risk, s.primary_category, s.pdf_url, s.pdf_doc_id, s.pdf_gcs_object, "
    "s.pdf_pages, s.is_scanned "
    "FROM sites s WHERE s.siret = ? LIMIT 1"
)

_SQL_SUMMARIES_BY_SIRETS: Final[str] = (
    "SELECT s.site_id, s.siret, s.siren, s.name, s.city, s.dept, s.regime, s.seveso, "
    "s.is_ied, s.dreal, s.act_date, s.status_code, s.status_label, s.deadline_date, "
    "s.suspension_risk, s.primary_category, s.pdf_url, s.pdf_doc_id, s.pdf_gcs_object, "
    "s.pdf_pages, s.is_scanned "
    "FROM sites s WHERE s.siret IN (SELECT value FROM json_each(?))"
)

_SQL_SUMMARIES_BY_SIREN: Final[str] = (
    "SELECT s.site_id, s.siret, s.siren, s.name, s.city, s.dept, s.regime, s.seveso, "
    "s.is_ied, s.dreal, s.act_date, s.status_code, s.status_label, s.deadline_date, "
    "s.suspension_risk, s.primary_category, s.pdf_url, s.pdf_doc_id, s.pdf_gcs_object, "
    "s.pdf_pages, s.is_scanned "
    "FROM sites s WHERE s.siren = ? "
    "ORDER BY CASE s.status_code WHEN 'OVERDUE' THEN 0 WHEN 'SANCTIONED' THEN 1 "
    "WHEN 'OPEN' THEN 2 WHEN 'LIFTED' THEN 3 ELSE 4 END, s.name ASC LIMIT ?"
)

_SQL_SUMMARIES_BY_SIRENS: Final[str] = (
    "SELECT s.site_id, s.siret, s.siren, s.name, s.city, s.dept, s.regime, s.seveso, "
    "s.is_ied, s.dreal, s.act_date, s.status_code, s.status_label, s.deadline_date, "
    "s.suspension_risk, s.primary_category, s.pdf_url, s.pdf_doc_id, s.pdf_gcs_object, "
    "s.pdf_pages, s.is_scanned "
    "FROM sites s WHERE s.siren IN (SELECT value FROM json_each(?)) "
    "ORDER BY s.siren ASC, CASE s.status_code WHEN 'OVERDUE' THEN 0 WHEN 'SANCTIONED' THEN 1 "
    "WHEN 'OPEN' THEN 2 WHEN 'LIFTED' THEN 3 ELSE 4 END, s.name ASC"
)

_SQL_LIST_DEFAULT: Final[str] = (
    "SELECT s.site_id, s.siret, s.siren, s.name, s.city, s.dept, s.regime, s.seveso, "
    "s.is_ied, s.dreal, s.act_date, s.status_code, s.status_label, s.deadline_date, "
    "s.suspension_risk, s.primary_category, s.pdf_url, s.pdf_doc_id, s.pdf_gcs_object, "
    "s.pdf_pages, s.is_scanned "
    "FROM sites s "
    "WHERE (? IS NULL OR s.dept = ?) AND (? IS NULL OR s.status_code = ?) "
    "ORDER BY CASE s.status_code WHEN 'OVERDUE' THEN 0 WHEN 'SANCTIONED' THEN 1 "
    "WHEN 'OPEN' THEN 2 WHEN 'LIFTED' THEN 3 ELSE 4 END, "
    "s.deadline_date IS NULL, s.deadline_date ASC, s.name ASC LIMIT ?"
)

_SQL_SEARCH_EXACT_ID: Final[str] = (
    "SELECT s.site_id, s.siret, s.siren, s.name, s.city, s.dept, s.regime, s.seveso, "
    "s.is_ied, s.dreal, s.act_date, s.status_code, s.status_label, s.deadline_date, "
    "s.suspension_risk, s.primary_category, s.pdf_url, s.pdf_doc_id, s.pdf_gcs_object, "
    "s.pdf_pages, s.is_scanned "
    "FROM sites s WHERE s.site_id = ? "
    "AND (? IS NULL OR s.dept = ?) AND (? IS NULL OR s.status_code = ?) LIMIT 1"
)

_SQL_SEARCH_EXACT_SIRET: Final[str] = (
    "SELECT s.site_id, s.siret, s.siren, s.name, s.city, s.dept, s.regime, s.seveso, "
    "s.is_ied, s.dreal, s.act_date, s.status_code, s.status_label, s.deadline_date, "
    "s.suspension_risk, s.primary_category, s.pdf_url, s.pdf_doc_id, s.pdf_gcs_object, "
    "s.pdf_pages, s.is_scanned "
    "FROM sites s WHERE s.siret = ? "
    "AND (? IS NULL OR s.dept = ?) AND (? IS NULL OR s.status_code = ?) LIMIT ?"
)

_SQL_SEARCH_NUMERIC_PREFIX: Final[str] = (
    "SELECT s.site_id, s.siret, s.siren, s.name, s.city, s.dept, s.regime, s.seveso, "
    "s.is_ied, s.dreal, s.act_date, s.status_code, s.status_label, s.deadline_date, "
    "s.suspension_risk, s.primary_category, s.pdf_url, s.pdf_doc_id, s.pdf_gcs_object, "
    "s.pdf_pages, s.is_scanned "
    "FROM sites s "
    "WHERE (s.siret LIKE ? ESCAPE '\\' OR s.siren LIKE ? ESCAPE '\\' "
    "OR s.site_id LIKE ? ESCAPE '\\') "
    "AND (? IS NULL OR s.dept = ?) AND (? IS NULL OR s.status_code = ?) "
    "ORDER BY CASE s.status_code WHEN 'OVERDUE' THEN 0 WHEN 'SANCTIONED' THEN 1 "
    "WHEN 'OPEN' THEN 2 WHEN 'LIFTED' THEN 3 ELSE 4 END, s.name ASC LIMIT ?"
)

_SQL_SEARCH_FTS: Final[str] = (
    "SELECT s.site_id, s.siret, s.siren, s.name, s.city, s.dept, s.regime, s.seveso, "
    "s.is_ied, s.dreal, s.act_date, s.status_code, s.status_label, s.deadline_date, "
    "s.suspension_risk, s.primary_category, s.pdf_url, s.pdf_doc_id, s.pdf_gcs_object, "
    "s.pdf_pages, s.is_scanned "
    "FROM sites s JOIN sites_fts f ON s.site_id = f.site_id "
    "WHERE sites_fts MATCH ? "
    "AND (? IS NULL OR s.dept = ?) AND (? IS NULL OR s.status_code = ?) "
    "ORDER BY bm25(sites_fts), CASE s.status_code WHEN 'OVERDUE' THEN 0 "
    "WHEN 'SANCTIONED' THEN 1 WHEN 'OPEN' THEN 2 WHEN 'LIFTED' THEN 3 ELSE 4 END, "
    "s.name ASC LIMIT ?"
)


def build_safe_fts5_query(raw_query: str) -> str:
    """Convert an untrusted search query into a safe quoted-prefix FTS5 query.

    Strips all FTS5 operators, quotes, column filters, wildcards, and SQL
    punctuation by extracting Unicode word tokens and quoting each token as a
    literal prefix match (``"token"*``).

    Args:
        raw_query: Untrusted search input from the client.

    Returns:
        Safe FTS5 ``MATCH`` expression, or ``""`` if no alphanumeric tokens exist.
    """
    raw_tokens = re.findall(r"[\w]+", raw_query, flags=re.UNICODE)
    safe_terms: list[str] = []
    for token in raw_tokens:
        cleaned = token.strip("_")[:MAX_FTS_TOKEN_LEN]
        if not cleaned or not any(ch.isalnum() for ch in cleaned):
            continue
        safe_terms.append(f'"{cleaned}"*')
        if len(safe_terms) >= MAX_FTS_TOKENS:
            break
    return " ".join(safe_terms)


def _escape_like_prefix(raw_prefix: str) -> str:
    """Escape SQLite LIKE wildcards before appending a trailing ``%``."""
    escaped = raw_prefix.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"{escaped}%"


def _parse_iso_date(value: Any) -> date | None:
    """Parse an optional ISO date string stored in SQLite."""
    if not isinstance(value, str) or not value:
        return None
    try:
        return date.fromisoformat(value[:10])
    except ValueError:
        return None


def _parse_iso_utc(value: str) -> datetime | None:
    """Parse an ISO-8601 UTC timestamp string from ``catalog_meta``."""
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _add_months(base_date: date, months: int) -> date:
    """Add calendar months to ``base_date``, clamping day to target month end."""
    zero_based_month = (base_date.month - 1) + months
    target_year = base_date.year + (zero_based_month // 12)
    target_month = (zero_based_month % 12) + 1
    last_day = calendar.monthrange(target_year, target_month)[1]
    return date(target_year, target_month, min(base_date.day, last_day))


def _row_to_summary(row: sqlite3.Row) -> SiteSummary:
    """Map a SQLite row onto an immutable ``SiteSummary`` DTO."""
    return SiteSummary(
        site_id=row["site_id"],
        siret=row["siret"],
        siren=row["siren"],
        name=row["name"],
        city=row["city"],
        dept=row["dept"],
        regime=row["regime"],
        seveso=row["seveso"],
        is_ied=bool(row["is_ied"]),
        dreal=row["dreal"],
        act_date=_parse_iso_date(row["act_date"]),
        status_code=cast(EnforcementStatusCode, row["status_code"]),
        status_label=row["status_label"],
        deadline_date=_parse_iso_date(row["deadline_date"]),
        suspension_risk=bool(row["suspension_risk"]),
        primary_category=row["primary_category"],
        pdf_url=row["pdf_url"],
        pdf_doc_id=row["pdf_doc_id"],
        pdf_gcs_object=row["pdf_gcs_object"],
        pdf_pages=row["pdf_pages"],
        is_scanned=bool(row["is_scanned"]),
    )


def _row_to_dossier(row: sqlite3.Row) -> SiteDossier:
    """Map a full SQLite row onto an immutable ``SiteDossier`` DTO."""
    stats_raw = json.loads(row["stats_json"]) if row["stats_json"] else {}
    rubriques_raw = json.loads(row["rubriques_json"]) if row["rubriques_json"] else []
    ncs_raw = json.loads(row["ncs_json"]) if row["ncs_json"] else []
    timeline_raw = json.loads(row["timeline_json"]) if row["timeline_json"] else []

    return SiteDossier(
        site_id=row["site_id"],
        siret=row["siret"],
        siren=row["siren"],
        name=row["name"],
        city=row["city"],
        dept=row["dept"],
        address=row["address"],
        postal_code=row["postal_code"],
        regime=row["regime"],
        seveso=row["seveso"],
        is_ied=bool(row["is_ied"]),
        dreal=row["dreal"],
        activity_status=row["activity_status"],
        is_national_priority=bool(row["is_national_priority"]),
        naf_code=row["naf_code"],
        act_date=_parse_iso_date(row["act_date"]),
        status_code=cast(EnforcementStatusCode, row["status_code"]),
        status_label=row["status_label"],
        deadline_date=_parse_iso_date(row["deadline_date"]),
        lifted_date=_parse_iso_date(row["lifted_date"]),
        sanction_date=_parse_iso_date(row["sanction_date"]),
        suspension_risk=bool(row["suspension_risk"]),
        has_fine_or_astreinte=bool(row["has_fine_or_astreinte"]),
        administrative_fine_eur=row["administrative_fine_eur"],
        daily_astreinte_eur=row["daily_astreinte_eur"],
        primary_category=row["primary_category"],
        pdf_url=row["pdf_url"],
        pdf_doc_id=row["pdf_doc_id"],
        pdf_gcs_object=row["pdf_gcs_object"],
        pdf_pages=row["pdf_pages"],
        is_scanned=bool(row["is_scanned"]),
        verbatim_excerpt=row["verbatim_excerpt"],
        ai_summary=row["ai_summary"],
        ai_summary_generated_at=_parse_iso_utc(row["ai_summary_generated_at"] or ""),
        ai_summary_model=(
            str(row["ai_summary_model"]).strip() or "deterministic"
            if row["ai_summary_model"] is not None
            else "deterministic"
        ),
        ai_summary_fingerprint=row["ai_summary_fingerprint"],
        georisques_date_maj=_parse_iso_date(row["georisques_date_maj"]),
        stats=SiteStats.model_validate(stats_raw),
        rubriques=tuple(RubriqueDetail.model_validate(r) for r in rubriques_raw),
        non_conformities=tuple(NonConformity.model_validate(n) for n in ncs_raw),
        timeline=tuple(TimelineEvent.model_validate(t) for t in timeline_raw),
    )


def _validate_sqlite_integrity(sqlite_path: Path) -> None:
    """Open ``sqlite_path`` read-only and verify quick_check and required tables."""
    resolved = sqlite_path.resolve()
    uri = f"file:{quote(str(resolved), safe='/')}?mode=ro"
    conn: sqlite3.Connection | None = None
    try:
        conn = sqlite3.connect(uri, uri=True)
        conn.execute("PRAGMA query_only = ON")
        quick = conn.execute("PRAGMA quick_check").fetchall()
        if quick != [("ok",)]:
            msg = "Downloaded catalog failed SQLite PRAGMA quick_check."
            raise CatalogUnavailableError(msg)
        rows = conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
        table_names = {str(r[0]) for r in rows}
        if not REQUIRED_CATALOG_TABLES.issubset(table_names):
            msg = "Downloaded catalog is missing required ICPE tables."
            raise CatalogUnavailableError(msg)
    except CatalogUnavailableError:
        raise
    except sqlite3.Error as exc:
        msg = "Downloaded catalog is not a valid SQLite database."
        raise CatalogUnavailableError(msg) from exc
    finally:
        if conn is not None:
            conn.close()


def _validate_dest_path(dest_path: Path, allowed_dir: Path | None) -> Path:
    """Reject path traversal segments and verify optional directory sandbox."""
    raw_str = str(dest_path)
    if "\x00" in raw_str or ".." in dest_path.parts:
        msg = "Destination catalog path contains forbidden traversal segments."
        raise ValidationError(msg)
    resolved = dest_path.resolve()
    if allowed_dir is not None:
        base = allowed_dir.resolve()
        if not resolved.is_relative_to(base):
            msg = "Destination catalog path escapes the allowed directory."
            raise ValidationError(msg)
    return resolved


class _BoundedWriter:
    """File-like wrapper enforcing a strict ceiling on written bytes during GCS downloads."""

    def __init__(self, wrapped: Any, max_bytes: int) -> None:
        self._wrapped = wrapped
        self._max_bytes = max_bytes
        self._written = 0

    def write(self, data: bytes) -> int:
        """Write ``data`` to the wrapped stream unless it would exceed ``max_bytes``."""
        self._written += len(data)
        if self._written > self._max_bytes:
            msg = "Downloaded catalog payload exceeds configured max_bytes limit."
            raise CatalogUnavailableError(msg)
        return int(self._wrapped.write(data))

    def flush(self) -> None:
        """Flush the wrapped stream."""
        self._wrapped.flush()


def _sanitize_generation_suffix(generation: str | None, *, fallback: str = "boot") -> str:
    """Return a safe filename suffix derived from a GCS blob generation."""
    if not generation:
        return fallback
    cleaned = re.sub(r"[^0-9A-Za-z_-]+", "", generation)[:32]
    return cleaned or fallback


def build_versioned_catalog_path(
    base_path: Path,
    generation: str | None,
    *,
    fallback: str = "boot",
) -> Path:
    """Build a generation-suffixed sibling path (e.g. ``vigilsite-catalog.<gen>.sqlite``)."""
    suffix_token = _sanitize_generation_suffix(generation, fallback=fallback)
    return base_path.with_name(f"{base_path.stem}.{suffix_token}{base_path.suffix}")


def download_catalog_from_gcs_with_generation(
    bucket_name: str,
    object_name: str,
    dest_path: Path | str,
    *,
    max_bytes: int = DEFAULT_MAX_CATALOG_BYTES,
    allowed_dir: Path | None = None,
    storage_client: Any | None = None,
    append_generation_suffix: bool = False,
) -> tuple[Path, str | None]:
    """Atomically download, verify, and install ``catalog.sqlite`` returning GCS generation.

    Args:
        bucket_name: GCS bucket hosting the pre-indexed catalog.
        object_name: Object key (``.sqlite`` or ``.sqlite.gz``).
        dest_path: Local target file path for the read-only SQLite database.
        max_bytes: Maximum allowed compressed and decompressed payload size.
        allowed_dir: Optional directory boundary that ``dest_path`` must stay within.
        storage_client: Optional injected ``google.cloud.storage.Client`` for testing.
        append_generation_suffix: When True, installs the verified file to a
            generation-suffixed sibling path so future hot-reloads cleanly
            unlink the initial boot copy.

    Returns:
        Tuple of ``(resolved_sqlite_path, gcs_generation_str_or_none)``.
    """
    if max_bytes <= 0:
        msg = "max_bytes must be a positive integer."
        raise ValidationError(msg)
    if not bucket_name.strip() or not object_name.strip():
        msg = "bucket_name and object_name must be non-empty."
        raise ValidationError(msg)
    if (
        "\x00" in bucket_name
        or "\x00" in object_name
        or ".." in Path(object_name).parts
        or object_name.startswith("/")
    ):
        msg = "Invalid GCS bucket or object name."
        raise ValidationError(msg)

    resolved_dest = _validate_dest_path(Path(dest_path), allowed_dir)
    resolved_dest.parent.mkdir(parents=True, exist_ok=True)

    raw_tmp: Path | None = None
    sqlite_tmp: Path | None = None
    try:
        client = storage_client if storage_client is not None else gcs_storage.Client()
        blob = client.bucket(bucket_name).blob(object_name)
        if hasattr(blob, "reload"):
            blob.reload()
        raw_generation = getattr(blob, "generation", None)
        generation_str = str(raw_generation) if raw_generation is not None else None
        blob_size = getattr(blob, "size", None)
        if isinstance(blob_size, int) and blob_size > max_bytes:
            msg = "Remote catalog blob exceeds configured max_bytes limit."
            raise CatalogUnavailableError(msg)

        final_dest = resolved_dest
        if append_generation_suffix:
            final_dest = _validate_dest_path(
                build_versioned_catalog_path(resolved_dest, generation_str),
                allowed_dir,
            )

        with tempfile.NamedTemporaryFile(
            dir=final_dest.parent,
            prefix=".gcs-raw-",
            suffix=".tmp",
            delete=False,
        ) as raw_handle:
            raw_tmp = Path(raw_handle.name)
            bounded = _BoundedWriter(raw_handle, max_bytes)
            blob.download_to_file(bounded)
            bounded.flush()

        if raw_tmp.stat().st_size > max_bytes:
            msg = "Downloaded catalog payload exceeds configured max_bytes limit."
            raise CatalogUnavailableError(msg)

        with raw_tmp.open("rb") as probe:
            magic = probe.read(2)

        is_gzipped = object_name.endswith(".gz") or magic == GZIP_MAGIC_BYTES
        if is_gzipped:
            with tempfile.NamedTemporaryFile(
                dir=final_dest.parent,
                prefix=".gcs-sqlite-",
                suffix=".tmp",
                delete=False,
            ) as out_handle:
                sqlite_tmp = Path(out_handle.name)
                total_written = 0
                with gzip.open(raw_tmp, "rb") as gz_in:
                    while chunk := gz_in.read(65536):
                        total_written += len(chunk)
                        if total_written > max_bytes:
                            msg = "Decompressed catalog exceeds max_bytes limit."
                            raise CatalogUnavailableError(msg)
                        out_handle.write(chunk)
            raw_tmp.unlink(missing_ok=True)
            raw_tmp = None
        else:
            sqlite_tmp = raw_tmp
            raw_tmp = None

        _validate_sqlite_integrity(sqlite_tmp)
        os.replace(sqlite_tmp, final_dest)
        sqlite_tmp = None
        return final_dest, generation_str
    except (ValidationError, CatalogUnavailableError):
        raise
    except Exception as exc:
        logger.warning("Failed to download ICPE catalog from GCS.")
        msg = "Unable to download and verify ICPE catalog from GCS."
        raise CatalogUnavailableError(msg) from exc
    finally:
        if raw_tmp is not None and raw_tmp.exists():
            raw_tmp.unlink(missing_ok=True)
        if sqlite_tmp is not None and sqlite_tmp.exists():
            sqlite_tmp.unlink(missing_ok=True)


def download_catalog_from_gcs(
    bucket_name: str,
    object_name: str,
    dest_path: Path | str,
    *,
    max_bytes: int = DEFAULT_MAX_CATALOG_BYTES,
    allowed_dir: Path | None = None,
    storage_client: Any | None = None,
) -> Path:
    """Atomically download, decompress, verify, and install ``catalog.sqlite`` from GCS."""
    installed_path, _ = download_catalog_from_gcs_with_generation(
        bucket_name,
        object_name,
        dest_path,
        max_bytes=max_bytes,
        allowed_dir=allowed_dir,
        storage_client=storage_client,
    )
    return installed_path


def read_pdf_from_gcs(
    bucket_name: str,
    object_name: str,
    *,
    max_bytes: int = MAX_MIRROR_PDF_BYTES,
    storage_client: Any | None = None,
) -> bytes:
    """Read and validate a mirrored official PDF blob strictly under ``pdfs/``.

    Enforces canonical GCS object regex validation, declared and streamed byte
    ceilings, and ``%PDF-`` magic bytes verification before returning bytes.

    Args:
        bucket_name: Private GCS lakehouse bucket name.
        object_name: Canonical object path matching ``PDF_GCS_OBJECT_PATTERN``.
        max_bytes: Hard upper bound in bytes (default 15 MiB).
        storage_client: Optional injected ``google.cloud.storage.Client``.

    Returns:
        Validated raw PDF bytes.

    Raises:
        ValidationError: If bucket or object path violates strict allowlist.
        NotFoundError: If the mirrored PDF object is missing in GCS.
        CatalogUnavailableError: If size cap, magic bytes, or GCS read fails.
    """
    if max_bytes <= 0 or not bucket_name.strip() or "\x00" in bucket_name:
        msg = "Invalid GCS bucket or byte cap for PDF mirror read."
        raise ValidationError(msg)
    if not PDF_GCS_OBJECT_PATTERN.fullmatch(object_name):
        msg = "Refused non-canonical GCS PDF object path."
        raise ValidationError(msg)

    try:
        client = storage_client if storage_client is not None else gcs_storage.Client()
        blob = client.bucket(bucket_name).blob(object_name)
        if hasattr(blob, "reload"):
            blob.reload()
        blob_size = getattr(blob, "size", None)
        if isinstance(blob_size, int) and blob_size > max_bytes:
            msg = "Mirrored PDF blob exceeds configured byte cap."
            raise CatalogUnavailableError(msg)

        buf = io.BytesIO()
        bounded = _BoundedWriter(buf, max_bytes)
        blob.download_to_file(bounded)
        payload = buf.getvalue()
    except (ValidationError, NotFoundError, CatalogUnavailableError):
        raise
    except FileNotFoundError as exc:
        raise NotFoundError("Mirrored PDF object was not found.") from exc
    except Exception as exc:
        if getattr(exc, "code", None) == 404 or type(exc).__name__ == "NotFound":
            raise NotFoundError("Mirrored PDF object was not found.") from exc
        logger.warning("Failed to read mirrored PDF blob from GCS.")
        msg = "Unable to read mirrored PDF from private archive."
        raise CatalogUnavailableError(msg) from exc

    if not payload.startswith(PDF_MAGIC_BYTES):
        msg = "Mirrored PDF payload failed %PDF- magic-byte validation."
        raise CatalogUnavailableError(msg)
    return payload


def _open_readonly_sqlite(db_path: Path) -> sqlite3.Connection:
    """Open a verified SQLite database strictly in read-only mode."""
    resolved = db_path.resolve()
    if not resolved.is_file():
        msg = "Pre-indexed ICPE catalog file is unavailable."
        raise CatalogUnavailableError(msg)
    uri = f"file:{quote(str(resolved), safe='/')}?mode=ro"
    try:
        conn = sqlite3.connect(uri, uri=True, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only = ON")
        return conn
    except sqlite3.Error as exc:
        msg = "Unable to open pre-indexed ICPE catalog in read-only mode."
        raise CatalogUnavailableError(msg) from exc


class SqliteCatalogRepository:
    """Thread-safe, read-only SQLite FTS5 implementation of ``CatalogRepository``."""

    def __init__(
        self,
        db_path: Path | str,
        *,
        base_db_path: Path | str | None = None,
        gcs_bucket: str | None = None,
        gcs_object: str | None = None,
        refresh_interval_seconds: int = 0,
        storage_client: Any | None = None,
        initial_generation: str | None = None,
    ) -> None:
        """Open a pre-indexed ICPE SQLite database strictly in read-only mode.

        Args:
            db_path: Path to an existing ``catalog.sqlite`` file.
            base_db_path: Optional unsuffixed base path used to derive clean
                generation-suffixed filenames across consecutive hot-reloads.
            gcs_bucket: Optional GCS bucket for periodic generation-based hot-reload.
            gcs_object: Optional GCS object path (e.g. ``catalog/catalog.sqlite.gz``).
            refresh_interval_seconds: Minimum seconds between GCS metadata probes
                (``0`` disables automatic background checks).
            storage_client: Optional injected GCS client for hot-reload tests.
            initial_generation: Initial GCS blob generation loaded at boot.

        Raises:
            CatalogUnavailableError: If the database file does not exist or
                cannot be opened read-only.
        """
        resolved = Path(db_path).resolve()
        self._base_db_path = Path(base_db_path).resolve() if base_db_path is not None else resolved
        self._active_db_path = resolved
        self._lock = threading.RLock()
        self._refresh_lock = threading.Lock()
        self._refresh_thread_lock = threading.Lock()
        self._refresh_in_progress = False
        self._refresh_thread: threading.Thread | None = None
        self._closed = False
        self._reload_seq = 0
        self._gcs_bucket = gcs_bucket.strip() if isinstance(gcs_bucket, str) else ""
        self._gcs_object = gcs_object.strip() if isinstance(gcs_object, str) else ""
        self._refresh_interval_seconds = max(0, refresh_interval_seconds)
        self._storage_client = storage_client
        self._loaded_generation = initial_generation
        self._last_refresh_check = time.monotonic()
        self._conn = _open_readonly_sqlite(resolved)

    def trigger_background_refresh(self, *, force: bool = False) -> bool:
        """Schedule a non-blocking GCS catalog hot-reload on a single daemon thread.

        Guarantees zero request-path blocking during 5–10 s GCS downloads and
        prevents duplicate concurrent refresh threads via ``_refresh_thread_lock``.

        Args:
            force: When True, bypasses the refresh interval timer.

        Returns:
            True if a background refresh thread was spawned, False otherwise.
        """
        if not self._gcs_bucket or not self._gcs_object or self._closed:
            return False
        now_mono = time.monotonic()
        if not force:
            if self._refresh_interval_seconds <= 0:
                return False
            if (now_mono - self._last_refresh_check) < self._refresh_interval_seconds:
                return False

        with self._refresh_thread_lock:
            if self._closed or self._refresh_in_progress:
                return False
            now_mono = time.monotonic()
            if (
                not force
                and self._refresh_interval_seconds > 0
                and (now_mono - self._last_refresh_check) < self._refresh_interval_seconds
            ):
                return False
            self._refresh_in_progress = True

            def _worker() -> None:
                try:
                    if not self._closed:
                        self.maybe_refresh_from_gcs(force=force)
                finally:
                    with self._refresh_thread_lock:
                        self._refresh_in_progress = False

            thread = threading.Thread(
                target=_worker,
                name="vigilsite-catalog-refresh",
                daemon=True,
            )
            self._refresh_thread = thread
            thread.start()
            return True

    def maybe_refresh_from_gcs(self, *, force: bool = False) -> bool:
        """Hot-reload the read-only SQLite catalog when GCS generation changes.

        Uses a lightweight monotonic clock fast-path so normal requests incur
        zero I/O or lock contention. On refresh, downloads into a versioned
        sibling file, verifies ``PRAGMA quick_check``, swaps the read-only
        connection atomically under ``self._lock``, closes the old handle, and
        immediately unlinks the replaced file to prevent Cloud Run tmpfs leaks.

        Args:
            force: When True, bypasses the refresh interval timer.

        Returns:
            True if a newer catalog generation was loaded and swapped in.
        """
        if not self._gcs_bucket or not self._gcs_object or self._closed:
            return False
        now_mono = time.monotonic()
        if not force:
            if self._refresh_interval_seconds <= 0:
                return False
            if (now_mono - self._last_refresh_check) < self._refresh_interval_seconds:
                return False

        if not self._refresh_lock.acquire(blocking=force):
            return False
        try:
            if self._closed:
                return False
            now_mono = time.monotonic()
            if (
                not force
                and self._refresh_interval_seconds > 0
                and (now_mono - self._last_refresh_check) < self._refresh_interval_seconds
            ):
                return False
            self._last_refresh_check = now_mono

            client = (
                self._storage_client if self._storage_client is not None else gcs_storage.Client()
            )
            blob = client.bucket(self._gcs_bucket).blob(self._gcs_object)
            if hasattr(blob, "reload"):
                blob.reload()
            raw_gen = getattr(blob, "generation", None)
            remote_gen = str(raw_gen) if raw_gen is not None else None
            if remote_gen is not None and remote_gen == self._loaded_generation:
                return False

            self._reload_seq += 1
            safe_gen_suffix = _sanitize_generation_suffix(
                remote_gen,
                fallback=f"gen{self._reload_seq}",
            )
            candidate_path = self._base_db_path.with_name(
                f"{self._base_db_path.stem}.{safe_gen_suffix}{self._base_db_path.suffix}"
            )
            if candidate_path == self._active_db_path:
                candidate_path = self._base_db_path.with_name(
                    f"{self._base_db_path.stem}.{safe_gen_suffix}-{self._reload_seq}"
                    f"{self._base_db_path.suffix}"
                )

            installed_path, downloaded_gen = download_catalog_from_gcs_with_generation(
                self._gcs_bucket,
                self._gcs_object,
                candidate_path,
                allowed_dir=self._base_db_path.parent,
                storage_client=client,
            )
            new_conn = _open_readonly_sqlite(installed_path)

            old_conn: sqlite3.Connection
            old_path: Path
            with self._lock:
                if self._closed:
                    new_conn.close()
                    if installed_path != self._active_db_path:
                        installed_path.unlink(missing_ok=True)
                    return False
                old_conn = self._conn
                old_path = self._active_db_path
                self._conn = new_conn
                self._active_db_path = installed_path
                self._loaded_generation = downloaded_gen or remote_gen

            try:
                old_conn.close()
            except sqlite3.Error:
                logger.warning("Failed to close previous SQLite catalog connection after swap.")
            # Always unlink the superseded SQLite copy so Cloud Run /tmp (RAM-backed tmpfs)
            # never retains a stale 250+ MiB catalog file across reloads.
            if old_path != installed_path:
                old_path.unlink(missing_ok=True)

            logger.info(
                "Hot-reloaded pre-indexed SQLite catalog from GCS (generation=%s).",
                self._loaded_generation,
            )
            return True
        except Exception:
            logger.warning("GCS catalog hot-reload skipped due to upstream or integrity error.")
            return False
        finally:
            self._refresh_lock.release()

    def close(self) -> None:
        """Close the underlying read-only SQLite connection."""
        with self._refresh_thread_lock:
            self._closed = True
        with self._lock:
            self._conn.close()

    def __enter__(self) -> SqliteCatalogRepository:
        """Enter context manager."""
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        """Close connection on context exit."""
        self.close()

    def _fetchall(self, sql: str, params: tuple[Any, ...] = ()) -> list[sqlite3.Row]:
        """Execute a strictly parameterized read query and return all rows."""
        try:
            with self._lock:
                cursor = self._conn.execute(sql, params)
                return cursor.fetchall()
        except sqlite3.Error as exc:
            logger.warning("SQLite catalog read query failed.")
            msg = "ICPE catalog query failed."
            raise CatalogUnavailableError(msg) from exc

    def _fetchone(self, sql: str, params: tuple[Any, ...] = ()) -> sqlite3.Row | None:
        """Execute a strictly parameterized read query and return one row."""
        try:
            with self._lock:
                cursor = self._conn.execute(sql, params)
                row: sqlite3.Row | None = cursor.fetchone()
                return row
        except sqlite3.Error as exc:
            logger.warning("SQLite catalog read query failed.")
            msg = "ICPE catalog query failed."
            raise CatalogUnavailableError(msg) from exc

    def get_meta(self) -> CatalogMeta:
        """Return sync timestamp, record count, mirror stats, and attribution metadata."""
        rows = self._fetchall(_SQL_GET_META)
        meta_map = {str(r["key"]): str(r["value"]) for r in rows}
        synced_raw = meta_map.get("synced_at", "")
        count_str = meta_map.get("source_count", "0")
        mirrored_str = meta_map.get("mirrored_pdf_count", "0")
        upstream_raw = meta_map.get("georisques_upstream_ok", "true").strip().lower()
        try:
            source_count = max(0, int(count_str))
        except ValueError:
            source_count = 0
        try:
            mirrored_pdf_count = max(0, int(mirrored_str))
        except ValueError:
            mirrored_pdf_count = 0
        return CatalogMeta(
            synced_at=_parse_iso_utc(synced_raw),
            synced_at_raw=synced_raw,
            source_count=source_count,
            mirrored_pdf_count=mirrored_pdf_count,
            georisques_upstream_ok=upstream_raw != "false",
            schema_version=meta_map.get("schema_version", "1"),
            source_attribution=meta_map.get("source_attribution", DEFAULT_SOURCE_ATTRIBUTION),
        )

    def get_site_summary(self, site_id: str) -> SiteSummary | None:
        """Fetch a single establishment summary by ``site_id``."""
        if not SITE_ID_PATTERN.fullmatch(site_id):
            return None
        row = self._fetchone(_SQL_SUMMARY_BY_ID, (site_id,))
        return _row_to_summary(row) if row is not None else None

    def get_site_dossier(self, site_id: str) -> SiteDossier | None:
        """Fetch the complete DREAL establishment dossier by ``site_id``."""
        if not SITE_ID_PATTERN.fullmatch(site_id):
            return None
        row = self._fetchone(_SQL_DOSSIER_BY_ID, (site_id,))
        return _row_to_dossier(row) if row is not None else None

    def get_sites_by_ids(self, site_ids: Sequence[str]) -> list[SiteSummary]:
        """Batch-fetch establishment summaries for a workspace watchlist."""
        valid_ids = list(dict.fromkeys(sid for sid in site_ids if SITE_ID_PATTERN.fullmatch(sid)))
        if not valid_ids:
            return []
        rows = self._fetchall(_SQL_SUMMARIES_BY_IDS, (json.dumps(valid_ids),))
        by_id = {str(r["site_id"]): _row_to_summary(r) for r in rows}
        return [by_id[sid] for sid in valid_ids if sid in by_id]

    def get_dossiers_by_ids(self, site_ids: Sequence[str]) -> list[SiteDossier]:
        """Batch-fetch full establishment dossiers for exports and digests."""
        valid_ids = list(dict.fromkeys(sid for sid in site_ids if SITE_ID_PATTERN.fullmatch(sid)))
        if not valid_ids:
            return []
        rows = self._fetchall(_SQL_DOSSIERS_BY_IDS, (json.dumps(valid_ids),))
        by_id = {str(r["site_id"]): _row_to_dossier(r) for r in rows}
        return [by_id[sid] for sid in valid_ids if sid in by_id]

    def get_site_by_siret(self, siret: str) -> SiteSummary | None:
        """Look up a pre-indexed ICPE establishment by exact 14-digit SIRET."""
        digits = re.sub(r"[\s.\-]", "", siret)
        if not SIRET_PATTERN.fullmatch(digits):
            return None
        row = self._fetchone(_SQL_SUMMARY_BY_SIRET, (digits,))
        return _row_to_summary(row) if row is not None else None

    def get_sites_by_sirets(self, sirets: Sequence[str]) -> dict[str, SiteSummary]:
        """Batch-lookup pre-indexed establishments by exact 14-digit SIRETs."""
        cleaned = list(
            dict.fromkeys(
                digits
                for raw in sirets
                if SIRET_PATTERN.fullmatch(digits := re.sub(r"[\s.\-]", "", raw))
            )
        )
        if not cleaned:
            return {}
        rows = self._fetchall(_SQL_SUMMARIES_BY_SIRETS, (json.dumps(cleaned),))
        result: dict[str, SiteSummary] = {}
        for row in rows:
            summary = _row_to_summary(row)
            if summary.siret is not None:
                result[summary.siret] = summary
        return result

    def find_sites_by_siren(self, siren: str, *, limit: int = 25) -> list[SiteSummary]:
        """Find ICPE establishments sharing a 9-digit SIREN (HQ fallback)."""
        digits = re.sub(r"[\s.\-]", "", siren)
        if not SIREN_PATTERN.fullmatch(digits):
            return []
        capped_limit = max(1, min(limit, MAX_SEARCH_LIMIT))
        rows = self._fetchall(_SQL_SUMMARIES_BY_SIREN, (digits, capped_limit))
        return [_row_to_summary(r) for r in rows]

    def find_sites_by_sirens(
        self,
        sirens: Sequence[str],
    ) -> dict[str, list[SiteSummary]]:
        """Batch-lookup ICPE establishments by 9-digit SIREN for CSV HQ detection."""
        cleaned = list(
            dict.fromkeys(
                digits
                for raw in sirens
                if SIREN_PATTERN.fullmatch(digits := re.sub(r"[\s.\-]", "", raw))
            )
        )
        if not cleaned:
            return {}
        rows = self._fetchall(_SQL_SUMMARIES_BY_SIRENS, (json.dumps(cleaned),))
        grouped: dict[str, list[SiteSummary]] = {}
        for row in rows:
            summary = _row_to_summary(row)
            if summary.siren is not None:
                grouped.setdefault(summary.siren, []).append(summary)
        return grouped

    def search_sites(
        self,
        query: str,
        *,
        limit: int = 20,
        dept: str | None = None,
        status_code: EnforcementStatusCode | None = None,
    ) -> list[SiteSummary]:
        """Search pre-indexed sites by SIRET, SIREN, AIOT, name, city, or theme."""
        capped_limit = max(1, min(limit, MAX_SEARCH_LIMIT))
        dept_filter = dept.strip() if isinstance(dept, str) and dept.strip() else None
        status_filter: str | None = None
        if status_code is not None:
            if status_code not in VALID_STATUS_CODES:
                msg = f"Invalid enforcement status filter: '{status_code}'."
                raise ValidationError(msg)
            status_filter = status_code

        cleaned_query = query.strip()
        if not cleaned_query:
            rows = self._fetchall(
                _SQL_LIST_DEFAULT,
                (dept_filter, dept_filter, status_filter, status_filter, capped_limit),
            )
            return [_row_to_summary(r) for r in rows]

        results: list[SiteSummary] = []
        seen_ids: set[str] = set()

        def _append_rows(rows_to_add: list[sqlite3.Row]) -> None:
            for row in rows_to_add:
                sid = str(row["site_id"])
                if sid in seen_ids:
                    continue
                seen_ids.add(sid)
                results.append(_row_to_summary(row))
                if len(results) >= capped_limit:
                    break

        # 1. Exact AIOT site_id fast-path.
        if SITE_ID_PATTERN.fullmatch(cleaned_query):
            exact_row = self._fetchone(
                _SQL_SEARCH_EXACT_ID,
                (cleaned_query, dept_filter, dept_filter, status_filter, status_filter),
            )
            if exact_row is not None:
                _append_rows([exact_row])

        # 2. Exact / prefix SIRET, SIREN, or numeric AIOT fast-path.
        compact_digits = re.sub(r"[\s.\-]", "", cleaned_query)
        if len(results) < capped_limit and compact_digits.isdigit():
            if SIRET_PATTERN.fullmatch(compact_digits):
                siret_rows = self._fetchall(
                    _SQL_SEARCH_EXACT_SIRET,
                    (
                        compact_digits,
                        dept_filter,
                        dept_filter,
                        status_filter,
                        status_filter,
                        capped_limit,
                    ),
                )
                _append_rows(siret_rows)
            if len(results) < capped_limit and len(compact_digits) >= 3:
                prefix = _escape_like_prefix(compact_digits)
                prefix_rows = self._fetchall(
                    _SQL_SEARCH_NUMERIC_PREFIX,
                    (
                        prefix,
                        prefix,
                        prefix,
                        dept_filter,
                        dept_filter,
                        status_filter,
                        status_filter,
                        capped_limit,
                    ),
                )
                _append_rows(prefix_rows)

        # 3. Parameterized, sanitized FTS5 prefix search.
        if len(results) < capped_limit:
            fts_expr = build_safe_fts5_query(cleaned_query)
            if fts_expr:
                fts_rows = self._fetchall(
                    _SQL_SEARCH_FTS,
                    (
                        fts_expr,
                        dept_filter,
                        dept_filter,
                        status_filter,
                        status_filter,
                        capped_limit,
                    ),
                )
                _append_rows(fts_rows)

        return results[:capped_limit]

    def list_deadlines_for_sites(
        self,
        site_ids: Sequence[str],
        *,
        reference_date: date | None = None,
    ) -> list[DeadlineEntry]:
        """Return sorted active compliance deadlines for the given watched sites."""
        ref_date = reference_date if reference_date is not None else datetime.now(UTC).date()
        dossiers = self.get_dossiers_by_ids(site_ids)
        entries: list[DeadlineEntry] = []

        for dossier in dossiers:
            if dossier.status_code not in ACTIVE_DEADLINE_STATUSES:
                continue

            emitted_for_site = False
            for nc in dossier.non_conformities:
                effective_date = nc.compliance_deadline_date
                if (
                    effective_date is None
                    and nc.compliance_deadline_months is not None
                    and dossier.act_date is not None
                ):
                    effective_date = _add_months(dossier.act_date, nc.compliance_deadline_months)
                if effective_date is None:
                    effective_date = dossier.deadline_date
                if effective_date is None:
                    continue

                days_remaining = (effective_date - ref_date).days
                entries.append(
                    DeadlineEntry(
                        site_id=dossier.site_id,
                        siret=dossier.siret,
                        site_name=dossier.name,
                        city=dossier.city,
                        dept=dossier.dept,
                        status_code=dossier.status_code,
                        status_label=dossier.status_label,
                        act_date=dossier.act_date,
                        deadline_date=effective_date,
                        days_remaining=days_remaining,
                        is_overdue=days_remaining < 0,
                        suspension_risk=dossier.suspension_risk,
                        primary_category=nc.category or dossier.primary_category,
                        summary=nc.summary,
                        referenced_article=nc.referenced_article,
                        pdf_url=dossier.pdf_url,
                        pdf_doc_id=dossier.pdf_doc_id,
                        source_pdf_page=nc.source_pdf_page,
                    )
                )
                emitted_for_site = True

            if not emitted_for_site and dossier.deadline_date is not None:
                days_remaining = (dossier.deadline_date - ref_date).days
                entries.append(
                    DeadlineEntry(
                        site_id=dossier.site_id,
                        siret=dossier.siret,
                        site_name=dossier.name,
                        city=dossier.city,
                        dept=dossier.dept,
                        status_code=dossier.status_code,
                        status_label=dossier.status_label,
                        act_date=dossier.act_date,
                        deadline_date=dossier.deadline_date,
                        days_remaining=days_remaining,
                        is_overdue=days_remaining < 0,
                        suspension_risk=dossier.suspension_risk,
                        primary_category=dossier.primary_category,
                        summary="",
                        referenced_article=None,
                        pdf_url=dossier.pdf_url,
                        pdf_doc_id=dossier.pdf_doc_id,
                        source_pdf_page=None,
                    )
                )

        entries.sort(
            key=lambda e: (
                e.deadline_date,
                not e.suspension_risk,
                e.site_name.casefold(),
                e.site_id,
            )
        )
        return entries

    def site_exists(self, site_id: str) -> bool:
        """Return True if ``site_id`` exists in the pre-indexed catalog."""
        if not SITE_ID_PATTERN.fullmatch(site_id):
            return False
        return self._fetchone(_SQL_SITE_EXISTS, (site_id,)) is not None

    def resolve_site_pdf(self, site_id: str, doc_id: str) -> tuple[str, str] | None:
        """Resolve a mirrored GCS PDF path strictly belonging to ``site_id``.

        Never constructs GCS object paths from user input; only returns paths
        pre-validated and stored inside the read-only SQLite dossier.

        Args:
            site_id: Validated ICPE establishment identifier.
            doc_id: Opaque hexadecimal PDF document identifier.

        Returns:
            Tuple of ``(gcs_object_path, safe_download_filename)`` or ``None``.
        """
        if not SITE_ID_PATTERN.fullmatch(site_id) or not PDF_DOC_ID_PATTERN.fullmatch(doc_id):
            return None
        dossier = self.get_site_dossier(site_id)
        if dossier is None:
            return None

        if (
            dossier.pdf_doc_id == doc_id
            and dossier.pdf_gcs_object
            and PDF_GCS_OBJECT_PATTERN.fullmatch(dossier.pdf_gcs_object)
        ):
            return (dossier.pdf_gcs_object, f"arrete-{site_id}.pdf")

        for ev in dossier.timeline:
            if (
                ev.pdf_doc_id == doc_id
                and ev.pdf_gcs_object
                and PDF_GCS_OBJECT_PATTERN.fullmatch(ev.pdf_gcs_object)
            ):
                return (ev.pdf_gcs_object, f"arrete-{site_id}-{ev.date.isoformat()}.pdf")

        return None

    def health_check(self) -> bool:
        """Verify the read-only SQLite catalog is readable and intact."""
        try:
            row = self._fetchone(_SQL_HEALTH_CHECK)
            return row is not None
        except CatalogUnavailableError:
            return False
