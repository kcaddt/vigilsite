"""Two-step paid batch CSV SIRET import and free aggregate diagnostic service.

Uploads are never written to disk, never redistributed, and never trigger live
Georisques scraping or OCR. Paid batch import inputs are strictly capped at
512 KiB and 500 rows; read-only aggregate diagnostic inputs are capped at
2 MiB and 5 000 rows, decoded as strict UTF-8 text, and matched exclusively
against the pre-indexed ICPE catalog via batched SIRET/SIREN queries.

TODO(security): External antivirus scanning of uploaded CSV files is deferred
post-GO_GRADUATE. Risk is minimized in Canary v1 because files are never saved
to disk or served back to users: they are parsed strictly in memory as UTF-8
text (<= 512 KiB / 500 lines for paid import; <= 2 MiB / 5 000 lines for
read-only aggregate diagnostic) solely to extract 14-digit integers matching
``^\\d{14}$``.
"""

from __future__ import annotations

import csv
import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path, PureWindowsPath
from typing import Final
from uuid import uuid4

from vigilsite.domain.models import (
    DIAGNOSTIC_RUN_ID_PATTERN,
    SIRET_PATTERN,
    SITE_ID_PATTERN,
    AuthenticatedContext,
    CsvPreviewReport,
    CsvRowPreview,
    DiagnosticRunRecord,
    FreeCsvDiagnosticReport,
    SiteSummary,
    WatchlistEntry,
)
from vigilsite.domain.tiers import get_tier_spec
from vigilsite.exceptions import (
    ForbiddenError,
    NotFoundError,
    ValidationError,
    WorkspaceSuspendedError,
)
from vigilsite.repositories.interfaces import CatalogRepository, TenantRepository

MAX_CSV_BYTES: Final[int] = 512 * 1024
MAX_CSV_ROWS: Final[int] = 500
MAX_DIAGNOSTIC_CSV_BYTES: Final[int] = 2 * 1024 * 1024
MAX_DIAGNOSTIC_CSV_ROWS: Final[int] = 5_000
MIN_FREE_DIAGNOSTIC_MATCHED_SITES: Final[int] = 10
ALLOWED_EXTENSIONS: Final[frozenset[str]] = frozenset({".csv", ".txt"})
_ACTIVE_APMD_STATUSES: Final[frozenset[str]] = frozenset({"OVERDUE", "OPEN", "SANCTIONED"})

_HEADER_SIRET_RE: Final[re.Pattern[str]] = re.compile(r"^siret$", re.IGNORECASE)
_DISALLOWED_CONTROL_RE: Final[re.Pattern[str]] = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
_MAX_FILENAME_LENGTH: Final[int] = 255
_MAX_DIAGNOSTIC_LABEL_LEN: Final[int] = 120
_MAX_RAW_SIRET_LEN: Final[int] = 128
_MAX_LABEL_LEN: Final[int] = 300


def _sanitize_diagnostic_label(label: str | None, fallback_filename: str) -> str:
    """Clean an optional diagnostic batch label, rejecting control characters."""
    if label is not None:
        if "\x00" in label or _DISALLOWED_CONTROL_RE.search(label):
            msg = "Diagnostic label contains disallowed control characters."
            raise ValidationError(msg)
        cleaned = " ".join(label.strip().split())
        if cleaned:
            return cleaned[:_MAX_DIAGNOSTIC_LABEL_LEN]
    return fallback_filename[:_MAX_DIAGNOSTIC_LABEL_LEN]


@dataclass(frozen=True)
class _ParsedCsvRow:
    """Intermediate representation of one non-empty CSV line prior to lookup."""

    line_number: int
    raw_siret: str
    normalized_siret: str | None
    label: str
    is_in_file_duplicate: bool


def _utc_now(now: datetime | None) -> datetime:
    """Return a timezone-aware UTC timestamp."""
    if now is None:
        return datetime.now(UTC)
    if now.tzinfo is None:
        return now.replace(tzinfo=UTC)
    return now.astimezone(UTC)


def _require_active_workspace(ctx: AuthenticatedContext) -> tuple[str, str]:
    """Verify the workspace is active (any tier, including Free)."""
    if not ctx.workspace.is_active:
        raise WorkspaceSuspendedError(ctx.workspace.workspace_id)
    return ctx.workspace.workspace_id, ctx.user.user_id


def _require_paid_batch_csv(ctx: AuthenticatedContext) -> tuple[str, str]:
    """Verify the workspace is active and entitled to paid batch CSV import.

    Args:
        ctx: Server-verified authenticated context.

    Returns:
        Tuple of ``(workspace_id, user_id)`` derived strictly from ``ctx``.

    Raises:
        WorkspaceSuspendedError: If the workspace is suspended.
        ForbiddenError: If the workspace tier does not include batch CSV import.
    """
    if not ctx.workspace.is_active:
        raise WorkspaceSuspendedError(ctx.workspace.workspace_id)
    tier_spec = get_tier_spec(ctx.workspace.tier)
    if not ctx.workspace.is_paid or not tier_spec.batch_csv_allowed:
        msg = "Batch CSV import is available exclusively on paid workspaces."
        raise ForbiddenError(msg)
    return ctx.workspace.workspace_id, ctx.user.user_id


def _sanitize_and_validate_filename(filename: str) -> str:
    """Strip POSIX and Windows traversal paths and validate allowed extensions.

    Filenames are never written to disk; sanitization prevents path traversal
    artifacts from leaking into display payloads or logs.

    Args:
        filename: Untrusted client-provided filename.

    Returns:
        Safe basename with an allow-listed ``.csv`` or ``.txt`` extension.

    Raises:
        ValidationError: If the filename is empty, contains null bytes, exceeds
            length limits, or has a disallowed extension.
    """
    if "\x00" in filename:
        msg = "Filename must not contain null bytes."
        raise ValidationError(msg)

    # Strip Windows backslashes first, then POSIX path segments.
    win_base = PureWindowsPath(filename.strip()).name
    safe_name = Path(win_base).name.strip()
    if not safe_name or safe_name in {".", ".."}:
        msg = "A valid CSV or TXT filename is required."
        raise ValidationError(msg)
    if len(safe_name) > _MAX_FILENAME_LENGTH:
        msg = f"Filename exceeds maximum length of {_MAX_FILENAME_LENGTH} characters."
        raise ValidationError(msg)
    if Path(safe_name).suffix.lower() not in ALLOWED_EXTENSIONS:
        msg = "Only .csv and .txt files are allowed for batch SIRET import."
        raise ValidationError(msg)
    return safe_name


def _split_csv_line(line: str) -> list[str]:
    """Split one CSV line using ``;``, ``\\t``, or ``,`` delimiter."""
    delimiter: str | None = None
    for candidate in (";", "\t", ","):
        if candidate in line:
            delimiter = candidate
            break
    if delimiter is None:
        return [line.strip().strip('"')]
    try:
        return next(csv.reader([line], delimiter=delimiter))
    except csv.Error:
        return line.split(delimiter)


class CsvImportService:
    """Two-step paid batch SIRET CSV preview and atomic import service."""

    def __init__(
        self,
        tenant_repo: TenantRepository,
        catalog_repo: CatalogRepository,
    ) -> None:
        """Initialize the CSV import service.

        Args:
            tenant_repo: Multi-tenant transactional state repository.
            catalog_repo: Read-only pre-indexed ICPE catalog repository.
        """
        self._tenant_repo = tenant_repo
        self._catalog_repo = catalog_repo

    def preview_upload(
        self,
        ctx: AuthenticatedContext,
        *,
        filename: str,
        raw_bytes: bytes,
    ) -> CsvPreviewReport:
        """Validate and preview an uploaded CSV/TXT byte payload in memory.

        Args:
            ctx: Authenticated caller context (must belong to a paid workspace).
            filename: Untrusted client-supplied filename.
            raw_bytes: Raw file content capped at ``MAX_CSV_BYTES`` (512 KiB).

        Returns:
            Line-by-line ``CsvPreviewReport`` with zero live OCR calls.

        Raises:
            WorkspaceSuspendedError: If the workspace is suspended.
            ForbiddenError: If the workspace is on the free tier.
            ValidationError: If size, extension, null-byte, UTF-8, or row limits fail.
        """
        _require_paid_batch_csv(ctx)
        safe_name = _sanitize_and_validate_filename(filename)

        if len(raw_bytes) > MAX_CSV_BYTES:
            msg = f"CSV upload exceeds maximum size of {MAX_CSV_BYTES} bytes."
            raise ValidationError(msg)
        if b"\x00" in raw_bytes:
            msg = "Binary or null-byte payloads are not accepted in CSV uploads."
            raise ValidationError(msg)

        try:
            text = raw_bytes.decode("utf-8-sig", errors="strict")
        except UnicodeDecodeError as exc:
            msg = "CSV file must be valid UTF-8 encoded text."
            raise ValidationError(msg) from exc

        return self._parse_and_classify(ctx, safe_name=safe_name, text=text)

    def preview_text(
        self,
        ctx: AuthenticatedContext,
        *,
        text: str,
        filename: str = "saisie_siret.csv",
    ) -> CsvPreviewReport:
        """Validate and preview pasted or decoded CSV text in memory.

        Args:
            ctx: Authenticated caller context (must belong to a paid workspace).
            filename: Logical display filename with ``.csv`` or ``.txt`` extension.
            text: UTF-8 text payload.

        Returns:
            Line-by-line ``CsvPreviewReport`` scoped to ``ctx.workspace``.

        Raises:
            WorkspaceSuspendedError: If the workspace is suspended.
            ForbiddenError: If the workspace is on the free tier.
            ValidationError: If size, control chars, extension, or row caps fail.
        """
        _require_paid_batch_csv(ctx)
        safe_name = _sanitize_and_validate_filename(filename)

        if "\x00" in text:
            msg = "Null bytes are not accepted in CSV text."
            raise ValidationError(msg)
        if len(text.encode("utf-8")) > MAX_CSV_BYTES:
            msg = f"CSV content exceeds maximum size of {MAX_CSV_BYTES} bytes."
            raise ValidationError(msg)

        # Strip optional leading BOM when text was decoded without utf-8-sig.
        cleaned_text = text.removeprefix("\ufeff")
        return self._parse_and_classify(ctx, safe_name=safe_name, text=cleaned_text)

    def diagnostic_free_upload(
        self,
        ctx: AuthenticatedContext,
        *,
        filename: str,
        raw_bytes: bytes,
        label: str | None = None,
        now: datetime | None = None,
    ) -> FreeCsvDiagnosticReport:
        """Run a memory-only aggregate CSV diagnostic and persist scalar counters only.

        Never persists raw CSV files or SIRET numbers and never triggers live OCR.
        Enforces the k-anonymity threshold (``matched_icpe_count >= 10``) before
        revealing or persisting aggregate enforcement risk counters.

        Args:
            ctx: Authenticated caller context (active Free or paid workspace).
            filename: Untrusted client-supplied filename.
            raw_bytes: Raw UTF-8 file payload capped at ``MAX_DIAGNOSTIC_CSV_BYTES`` (2 MiB).
            label: Optional human-readable batch label for diagnostic history.
            now: Optional UTC timestamp override.

        Returns:
            ``FreeCsvDiagnosticReport`` with aggregate coverage, guarded risk counts,
            and persisted ``run_id``.

        Raises:
            WorkspaceSuspendedError: If the workspace is suspended.
            ValidationError: If size, extension, null-byte, UTF-8, or row limits fail.
        """
        _require_active_workspace(ctx)
        safe_name = _sanitize_and_validate_filename(filename)
        safe_label = _sanitize_diagnostic_label(label, safe_name)

        if len(raw_bytes) > MAX_DIAGNOSTIC_CSV_BYTES:
            msg = f"CSV upload exceeds maximum size of {MAX_DIAGNOSTIC_CSV_BYTES} bytes."
            raise ValidationError(msg)
        if b"\x00" in raw_bytes:
            msg = "Binary or null-byte payloads are not accepted in CSV uploads."
            raise ValidationError(msg)

        try:
            text = raw_bytes.decode("utf-8-sig", errors="strict")
        except UnicodeDecodeError as exc:
            msg = "CSV file must be valid UTF-8 encoded text."
            raise ValidationError(msg) from exc

        report = self._parse_and_diagnose(safe_name=safe_name, text=text)
        return self._persist_diagnostic_run(ctx, report=report, label=safe_label, now=now)

    def diagnostic_free_text(
        self,
        ctx: AuthenticatedContext,
        *,
        text: str,
        filename: str = "diagnostic_siret.csv",
        label: str | None = None,
        now: datetime | None = None,
    ) -> FreeCsvDiagnosticReport:
        """Run a memory-only aggregate CSV diagnostic on pasted text and persist summary.

        Args:
            ctx: Authenticated caller context (active Free or paid workspace).
            text: UTF-8 CSV/SIRET text payload capped at ``MAX_DIAGNOSTIC_CSV_BYTES`` (2 MiB).
            filename: Logical display filename with ``.csv`` or ``.txt`` extension.
            label: Optional human-readable batch label for diagnostic history.
            now: Optional UTC timestamp override.

        Returns:
            ``FreeCsvDiagnosticReport`` with zero per-row details, k >= 10 guard,
            and persisted ``run_id``.

        Raises:
            WorkspaceSuspendedError: If the workspace is suspended.
            ValidationError: If size, control chars, extension, or row limits fail.
        """
        _require_active_workspace(ctx)
        safe_name = _sanitize_and_validate_filename(filename)
        safe_label = _sanitize_diagnostic_label(label, safe_name)

        if "\x00" in text:
            msg = "Null bytes are not accepted in CSV text."
            raise ValidationError(msg)
        if len(text.encode("utf-8")) > MAX_DIAGNOSTIC_CSV_BYTES:
            msg = f"CSV content exceeds maximum size of {MAX_DIAGNOSTIC_CSV_BYTES} bytes."
            raise ValidationError(msg)

        cleaned_text = text.removeprefix("\ufeff")
        report = self._parse_and_diagnose(safe_name=safe_name, text=cleaned_text)
        return self._persist_diagnostic_run(ctx, report=report, label=safe_label, now=now)

    def list_diagnostic_runs(
        self,
        ctx: AuthenticatedContext,
        *,
        limit: int = 50,
    ) -> list[DiagnosticRunRecord]:
        """List persisted aggregate diagnostic snapshots for the caller's workspace."""
        workspace_id, _ = _require_active_workspace(ctx)
        return self._tenant_repo.list_diagnostic_runs(workspace_id, limit=limit)

    def get_diagnostic_run(
        self,
        ctx: AuthenticatedContext,
        run_id: str,
    ) -> DiagnosticRunRecord | None:
        """Fetch one persisted diagnostic snapshot strictly scoped to caller's workspace."""
        workspace_id, _ = _require_active_workspace(ctx)
        cleaned = run_id.strip()
        if not DIAGNOSTIC_RUN_ID_PATTERN.fullmatch(cleaned):
            return None
        return self._tenant_repo.get_diagnostic_run(workspace_id, cleaned)

    def delete_diagnostic_run(
        self,
        ctx: AuthenticatedContext,
        run_id: str,
    ) -> None:
        """Delete one persisted diagnostic snapshot strictly owned by caller's workspace."""
        workspace_id, _ = _require_active_workspace(ctx)
        cleaned = run_id.strip()
        if not DIAGNOSTIC_RUN_ID_PATTERN.fullmatch(cleaned):
            raise NotFoundError("Diagnostic run not found.")
        self._tenant_repo.delete_diagnostic_run(workspace_id, cleaned)

    def _persist_diagnostic_run(
        self,
        ctx: AuthenticatedContext,
        *,
        report: FreeCsvDiagnosticReport,
        label: str,
        now: datetime | None = None,
    ) -> FreeCsvDiagnosticReport:
        """Persist scalar-only diagnostic snapshot and return annotated report."""
        ts = _utc_now(now)
        run_id = f"diag_{uuid4().hex[:16]}"
        record = DiagnosticRunRecord(
            run_id=run_id,
            workspace_id=ctx.workspace.workspace_id,
            created_by_user_id=ctx.user.user_id,
            created_at=ts,
            label=label,
            filename=report.filename,
            total_rows=report.total_rows,
            valid_sirets_count=report.valid_sirets_count,
            matched_icpe_count=report.matched_icpe_count,
            hq_siren_detected_count=report.hq_siren_detected_count,
            invalid_count=report.invalid_count,
            unknown_count=report.unknown_count,
            min_batch_threshold=report.min_batch_threshold,
            risk_suppressed_below_min_batch=report.risk_suppressed_below_min_batch,
            apmd_active_count=report.apmd_active_count,
            overdue_count=report.overdue_count,
            suspension_risk_count=report.suspension_risk_count,
            lifted_count=report.lifted_count,
        )
        self._tenant_repo.create_diagnostic_run(record)
        return report.model_copy(
            update={
                "run_id": run_id,
                "label": label,
                "created_at": ts,
            }
        )

    def confirm_import(
        self,
        ctx: AuthenticatedContext,
        *,
        site_ids: Sequence[str],
        now: datetime | None = None,
    ) -> tuple[list[WatchlistEntry], int]:
        """Atomically add validated pre-indexed sites selected in step 2 of CSV import.

        Args:
            ctx: Authenticated caller context (must belong to a paid workspace).
            site_ids: Sequence of ICPE site identifiers selected by the user.
            now: Optional UTC timestamp.

        Returns:
            Tuple of ``(newly_added_entries, new_watchlist_count)``.

        Raises:
            WorkspaceSuspendedError: If the workspace is suspended.
            ForbiddenError: If the workspace is on the free tier.
            ValidationError: If ``site_ids`` is empty, oversized, or contains malformed IDs.
            NotFoundError: If any requested ``site_id`` does not exist in the catalog.
            QuotaExceededError: If adding the batch would exceed ``siret_limit``.
        """
        workspace_id, user_id = _require_paid_batch_csv(ctx)
        if len(site_ids) > MAX_CSV_ROWS:
            msg = f"Cannot confirm more than {MAX_CSV_ROWS} sites per batch import."
            raise ValidationError(msg)

        unique_ids: list[str] = []
        seen: set[str] = set()
        for raw_id in site_ids:
            cleaned = raw_id.strip()
            if not SITE_ID_PATTERN.fullmatch(cleaned):
                msg = "Invalid ICPE site identifier in CSV confirmation payload."
                raise ValidationError(msg)
            if cleaned not in seen:
                seen.add(cleaned)
                unique_ids.append(cleaned)

        if not unique_ids:
            msg = "At least one site_id is required to confirm CSV import."
            raise ValidationError(msg)

        found_sites = self._catalog_repo.get_sites_by_ids(unique_ids)
        found_ids = {site.site_id for site in found_sites}
        missing = [sid for sid in unique_ids if sid not in found_ids]
        if missing:
            msg = f"Unknown pre-indexed ICPE site_id(s): {', '.join(missing[:5])}."
            raise NotFoundError(msg)

        return self._tenant_repo.add_watchlist_entries_atomic(
            workspace_id,
            unique_ids,
            user_id,
            now=_utc_now(now),
        )

    # --- Internal parsing and batch lookup ---

    def _parse_and_classify(
        self,
        ctx: AuthenticatedContext,
        *,
        safe_name: str,
        text: str,
    ) -> CsvPreviewReport:
        """Parse lines, enforce row limit, batch-query catalog, and classify rows."""
        if _DISALLOWED_CONTROL_RE.search(text):
            msg = "CSV payload contains disallowed binary control characters."
            raise ValidationError(msg)

        parsed_rows, valid_sirets = self._extract_rows(text)
        workspace_id = ctx.workspace.workspace_id
        watched_entries = self._tenant_repo.list_watchlist(workspace_id)
        watched_site_ids = {entry.site_id for entry in watched_entries}
        remaining_quota = max(0, ctx.workspace.siret_limit - len(watched_entries))

        exact_by_siret: dict[str, SiteSummary] = (
            self._catalog_repo.get_sites_by_sirets(valid_sirets) if valid_sirets else {}
        )
        missing_sirens = sorted(
            {siret[:9] for siret in valid_sirets if siret not in exact_by_siret}
        )
        candidates_by_siren: dict[str, list[SiteSummary]] = (
            self._catalog_repo.find_sites_by_sirens(missing_sirens) if missing_sirens else {}
        )

        classified: list[CsvRowPreview] = []
        counts = {"READY": 0, "HQ_MATCH": 0, "DUPLICATE": 0, "INVALID": 0, "UNKNOWN": 0}
        for parsed in parsed_rows:
            preview_row = self._classify_row(
                parsed,
                watched_site_ids=watched_site_ids,
                exact_by_siret=exact_by_siret,
                candidates_by_siren=candidates_by_siren,
            )
            counts[preview_row.status] += 1
            classified.append(preview_row)

        return CsvPreviewReport(
            filename=safe_name,
            total_rows=len(classified),
            ready_count=counts["READY"],
            hq_match_count=counts["HQ_MATCH"],
            duplicate_count=counts["DUPLICATE"],
            invalid_count=counts["INVALID"],
            unknown_count=counts["UNKNOWN"],
            remaining_quota=remaining_quota,
            rows=tuple(classified),
        )

    def _parse_and_diagnose(
        self,
        *,
        safe_name: str,
        text: str,
    ) -> FreeCsvDiagnosticReport:
        """Parse rows in memory, deduplicate matched ICPE sites, and enforce k >= 10."""
        if _DISALLOWED_CONTROL_RE.search(text):
            msg = "CSV payload contains disallowed binary control characters."
            raise ValidationError(msg)

        parsed_rows, valid_sirets = self._extract_rows(text, max_rows=MAX_DIAGNOSTIC_CSV_ROWS)
        invalid_count = sum(1 for row in parsed_rows if row.normalized_siret is None)

        exact_by_siret: dict[str, SiteSummary] = (
            self._catalog_repo.get_sites_by_sirets(valid_sirets) if valid_sirets else {}
        )
        missing_sirens = sorted(
            {siret[:9] for siret in valid_sirets if siret not in exact_by_siret}
        )
        candidates_by_siren: dict[str, list[SiteSummary]] = (
            self._catalog_repo.find_sites_by_sirens(missing_sirens) if missing_sirens else {}
        )

        # Deduplicate matched ICPE establishments by site_id across exact SIRET and
        # SIREN HQ hits so repeated lines cannot inflate matched_icpe_count to bypass k >= 10.
        matched_sites_by_id: dict[str, SiteSummary] = {}
        hq_siren_detected_count = 0
        unknown_count = 0

        for siret in valid_sirets:
            exact_site = exact_by_siret.get(siret)
            if exact_site is not None:
                matched_sites_by_id[exact_site.site_id] = exact_site
                continue

            siren_candidates = candidates_by_siren.get(siret[:9], ())
            if siren_candidates:
                hq_siren_detected_count += 1
                for candidate in siren_candidates:
                    matched_sites_by_id[candidate.site_id] = candidate
            else:
                unknown_count += 1

        matched_icpe_count = len(matched_sites_by_id)
        if matched_icpe_count < MIN_FREE_DIAGNOSTIC_MATCHED_SITES:
            return FreeCsvDiagnosticReport(
                filename=safe_name,
                total_rows=len(parsed_rows),
                valid_sirets_count=len(valid_sirets),
                matched_icpe_count=matched_icpe_count,
                hq_siren_detected_count=hq_siren_detected_count,
                invalid_count=invalid_count,
                unknown_count=unknown_count,
                min_batch_threshold=MIN_FREE_DIAGNOSTIC_MATCHED_SITES,
                risk_suppressed_below_min_batch=True,
                apmd_active_count=None,
                overdue_count=None,
                suspension_risk_count=None,
                lifted_count=None,
            )

        sites = matched_sites_by_id.values()
        apmd_active_count = sum(1 for site in sites if site.status_code in _ACTIVE_APMD_STATUSES)
        overdue_count = sum(1 for site in sites if site.status_code == "OVERDUE")
        suspension_risk_count = sum(1 for site in sites if site.suspension_risk)
        lifted_count = sum(1 for site in sites if site.status_code == "LIFTED")

        return FreeCsvDiagnosticReport(
            filename=safe_name,
            total_rows=len(parsed_rows),
            valid_sirets_count=len(valid_sirets),
            matched_icpe_count=matched_icpe_count,
            hq_siren_detected_count=hq_siren_detected_count,
            invalid_count=invalid_count,
            unknown_count=unknown_count,
            min_batch_threshold=MIN_FREE_DIAGNOSTIC_MATCHED_SITES,
            risk_suppressed_below_min_batch=False,
            apmd_active_count=apmd_active_count,
            overdue_count=overdue_count,
            suspension_risk_count=suspension_risk_count,
            lifted_count=lifted_count,
        )

    def _extract_rows(
        self,
        text: str,
        *,
        max_rows: int = MAX_CSV_ROWS,
    ) -> tuple[list[_ParsedCsvRow], list[str]]:
        """Extract data rows, skip optional SIRET header, and enforce ``max_rows`` cap."""
        non_empty: list[tuple[int, str]] = [
            (line_num, raw_line)
            for line_num, raw_line in enumerate(text.splitlines(), start=1)
            if raw_line.strip()
        ]
        if not non_empty:
            return [], []

        first_cells = _split_csv_line(non_empty[0][1])
        start_idx = 1 if first_cells and _HEADER_SIRET_RE.fullmatch(first_cells[0].strip()) else 0
        data_lines = non_empty[start_idx:]

        if len(data_lines) > max_rows:
            msg = f"CSV exceeds maximum allowed limit of {max_rows} data rows."
            raise ValidationError(msg)

        parsed_rows: list[_ParsedCsvRow] = []
        valid_sirets: list[str] = []
        seen_sirets: set[str] = set()

        for line_num, raw_line in data_lines:
            cells = _split_csv_line(raw_line)
            first_cell = cells[0].strip() if cells else ""
            label_cell = cells[1].strip()[:_MAX_LABEL_LEN] if len(cells) >= 2 else ""
            raw_siret = first_cell[:_MAX_RAW_SIRET_LEN]
            compact = re.sub(r"[\s.\-]+", "", first_cell)

            if not SIRET_PATTERN.fullmatch(compact):
                parsed_rows.append(
                    _ParsedCsvRow(
                        line_number=line_num,
                        raw_siret=raw_siret,
                        normalized_siret=None,
                        label=label_cell,
                        is_in_file_duplicate=False,
                    )
                )
                continue

            is_dup = compact in seen_sirets
            if not is_dup:
                seen_sirets.add(compact)
                valid_sirets.append(compact)
            parsed_rows.append(
                _ParsedCsvRow(
                    line_number=line_num,
                    raw_siret=raw_siret,
                    normalized_siret=compact,
                    label=label_cell,
                    is_in_file_duplicate=is_dup,
                )
            )

        return parsed_rows, valid_sirets

    def _classify_row(
        self,
        parsed: _ParsedCsvRow,
        *,
        watched_site_ids: set[str],
        exact_by_siret: dict[str, SiteSummary],
        candidates_by_siren: dict[str, list[SiteSummary]],
    ) -> CsvRowPreview:
        """Classify a single parsed CSV row against pre-indexed catalog matches."""
        if parsed.normalized_siret is None:
            return CsvRowPreview(
                line_number=parsed.line_number,
                raw_siret=parsed.raw_siret,
                normalized_siret=None,
                label_from_csv=parsed.label,
                status="INVALID",
                reason="Format SIRET invalide (14 chiffres attendus).",
            )

        siret = parsed.normalized_siret
        exact_site = exact_by_siret.get(siret)

        if parsed.is_in_file_duplicate:
            return CsvRowPreview(
                line_number=parsed.line_number,
                raw_siret=parsed.raw_siret,
                normalized_siret=siret,
                label_from_csv=parsed.label,
                status="DUPLICATE",
                reason="Doublon dans le fichier importé.",
                matched_site=exact_site,
            )

        if exact_site is not None:
            if exact_site.site_id in watched_site_ids:
                return CsvRowPreview(
                    line_number=parsed.line_number,
                    raw_siret=parsed.raw_siret,
                    normalized_siret=siret,
                    label_from_csv=parsed.label,
                    status="DUPLICATE",
                    reason="Établissement déjà suivi dans votre espace.",
                    matched_site=exact_site,
                )
            return CsvRowPreview(
                line_number=parsed.line_number,
                raw_siret=parsed.raw_siret,
                normalized_siret=siret,
                label_from_csv=parsed.label,
                status="READY",
                reason="Établissement ICPE pré-indexé prêt à importer.",
                matched_site=exact_site,
            )

        siren = siret[:9]
        all_candidates = candidates_by_siren.get(siren, ())
        if all_candidates:
            unwatched_candidates = tuple(
                site for site in all_candidates if site.site_id not in watched_site_ids
            )
            if not unwatched_candidates:
                return CsvRowPreview(
                    line_number=parsed.line_number,
                    raw_siret=parsed.raw_siret,
                    normalized_siret=siret,
                    label_from_csv=parsed.label,
                    status="DUPLICATE",
                    reason=(
                        f"SIRET siège · tous les établissements ICPE du SIREN {siren} "
                        "sont déjà suivis dans votre espace."
                    ),
                    matched_site=all_candidates[0] if len(all_candidates) == 1 else None,
                )
            site_label = (
                "1 établissement industriel trouvé"
                if len(unwatched_candidates) == 1
                else f"{len(unwatched_candidates)} établissements industriels trouvés"
            )
            return CsvRowPreview(
                line_number=parsed.line_number,
                raw_siret=parsed.raw_siret,
                normalized_siret=siret,
                label_from_csv=parsed.label,
                status="HQ_MATCH",
                reason=(
                    f"SIRET siège absent de la base ICPE · {site_label} sous le SIREN {siren}."
                ),
                siren_candidates=unwatched_candidates,
            )

        return CsvRowPreview(
            line_number=parsed.line_number,
            raw_siret=parsed.raw_siret,
            normalized_siret=siret,
            label_from_csv=parsed.label,
            status="UNKNOWN",
            reason="Absent de la base ICPE Géorisques (Autorisation et Enregistrement).",
        )
