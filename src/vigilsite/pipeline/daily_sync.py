"""Daily Cloud Run Job orchestrating Géorisques sync, GCS PDF mirroring & Helium OCR.

Entrypoint: ``python -m vigilsite.pipeline.daily_sync``

Modes:
- ``seed-from-sample``: Bootstraps ``state/``, archives existing S1 PDFs into
  private GCS (reusing local ``data/pdfs`` caches first), and publishes a
  mirrored ``catalog/catalog.sqlite.gz``.
- ``incremental``: Daily cron (05:30 Europe/Paris) using native Géorisques v1
  ``dateMaj=last_successful_sync_date - 3d`` (~30-90 s/day), mirroring new S1
  PDFs, running budget-capped ``gemini-helium`` (``thinkingLevel=LOW``) OCR on
  uncached acts, and atomically publishing ``catalog/catalog.sqlite.gz``.
- ``reconcile``: Weekly Sunday full ``A+E`` sweep without ``dateMaj`` to catch
  backdated publications or silent removals.
"""

from __future__ import annotations

import argparse
import calendar
import gzip
import hashlib
import json
import logging
import os
import tempfile
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any, Final, Literal
from urllib.parse import urlparse

import google.cloud.storage as gcs_storage

from vigilsite.catalog.builder import (
    DEFAULT_STATUS_LABELS_FR,
    build_catalog_from_records,
)
from vigilsite.domain.models import SITE_ID_PATTERN, EnforcementStatusCode
from vigilsite.pipeline.georisques_client import (
    MAX_PDF_DOWNLOAD_BYTES,
    PDF_MAGIC_BYTES,
    GeorisquesClient,
    GeorisquesUpstreamError,
    PdfValidationError,
    parse_georisques_date,
    validate_georisques_pdf_url,
)
from vigilsite.pipeline.ocr_extractor import (
    DEFAULT_GEMINI_MODEL,
    DEFAULT_SUMMARY_THINKING_LEVEL,
    DEFAULT_THINKING_LEVEL,
    DEFAULT_VERTEX_LOCATION,
    MAX_OCR_PAGES,
    BudgetExhaustedError,
    OcrExtractionError,
    VertexGeminiOcrClient,
    build_helium_ocr_payload,
    compute_site_history_fingerprint,
    inspect_pdf_bytes,
    is_site_eligible_for_llm_summary,
)
from vigilsite.pipeline.pdf_mirror import (
    DEFAULT_MIN_ENFORCEMENT_YEAR,
    ENFORCEMENT_KINDS,
    DocumentKind,
    GcsPdfMirror,
    MirrorScope,
    OcrScope,
    SiteDocumentRef,
    classify_georisques_document,
    extract_site_documents,
    should_mirror_document,
    should_ocr_document,
)

logger = logging.getLogger(__name__)

SyncMode = Literal[
    "incremental",
    "reconcile",
    "seed-from-sample",
    "crawl-metadata",
    "mirror-pdfs",
    "rebuild-catalog",
]

STATE_SYNC_OBJECT: Final[str] = "state/sync_state.json"
STATE_SITES_OBJECT: Final[str] = "state/sites_state.json.gz"
STATE_PDF_INDEX_OBJECT: Final[str] = "state/pdf_index.json"
EXTRACTIONS_PREFIX: Final[str] = "extractions/"
SUMMARIES_PREFIX: Final[str] = "summaries/"
CATALOG_GCS_OBJECT: Final[str] = "catalog/catalog.sqlite.gz"

DEFAULT_OVERLAP_DAYS: Final[int] = 3
DEFAULT_INITIAL_LOOKBACK_DAYS: Final[int] = 7
DEFAULT_MIN_INSPECTION_YEAR: Final[int] = 2025
LIFTED_APMD_DATE_TOLERANCE_DAYS: Final[int] = 14


@dataclass(frozen=True)
class DailySyncConfig:
    """Runtime configuration for one VigilSite sync job execution."""

    mode: SyncMode = "incremental"
    gcs_bucket: str = "vigilsite-lakehouse"
    gcp_project_id: str = "marble-fund"
    vertex_location: str = DEFAULT_VERTEX_LOCATION
    gemini_model: str = DEFAULT_GEMINI_MODEL
    thinking_level: str = DEFAULT_THINKING_LEVEL
    summary_thinking_level: str = DEFAULT_SUMMARY_THINKING_LEVEL
    endpoint_mode: Literal["vertex-adc", "vertex-express"] = "vertex-adc"
    mirror_scope: MirrorScope = "s1"
    ocr_scope: OcrScope = "enforcement-only"
    min_enforcement_year: int = DEFAULT_MIN_ENFORCEMENT_YEAR
    max_timeline_entries: int = 25
    checkpoint_every: int = 250
    max_cost_usd: float = 2.0
    max_summary_calls: int = 100
    summary_workers: int = 4
    max_pages_per_regime: int | None = None
    regimes: tuple[str, ...] = ("A", "E")
    sample_path: Path | None = None
    local_pdf_dirs: tuple[Path, ...] = ()
    download_missing_pdfs: bool = True
    enable_ocr: bool = True
    enable_ai_summaries: bool = True
    dry_run: bool = False
    work_dir: Path | None = None


@dataclass(frozen=True)
class DailySyncResult:
    """Structured execution summary returned by ``run_daily_sync``."""

    mode: SyncMode
    georisques_upstream_ok: bool
    sites_crawled: int
    sites_total: int
    mirrored_pdfs_uploaded: int
    mirrored_pdfs_total: int
    ocr_calls_made: int
    ocr_cost_usd: float
    budget_exhausted: bool
    catalog_published: bool
    summaries_generated: int = 0


class SyncStateStore:
    """GCS-backed durable state store for cursors, site records, and OCR caches."""

    def __init__(
        self,
        bucket_name: str,
        *,
        storage_client: Any | None = None,
    ) -> None:
        """Initialize the GCS state store."""
        self._bucket_name = bucket_name
        self._client = storage_client if storage_client is not None else gcs_storage.Client()

    def _download_optional_bytes(self, object_name: str) -> bytes | None:
        """Read bytes from GCS or return ``None`` when the blob does not yet exist."""
        blob = self._client.bucket(self._bucket_name).blob(object_name)
        if hasattr(blob, "exists") and not blob.exists():
            return None
        try:
            return bytes(blob.download_as_bytes())
        except FileNotFoundError:
            return None
        except Exception as exc:
            if getattr(exc, "code", None) == 404 or type(exc).__name__ == "NotFound":
                return None
            raise

    def _upload_bytes(self, object_name: str, data: bytes, *, content_type: str) -> None:
        """Upload raw bytes to GCS."""
        blob = self._client.bucket(self._bucket_name).blob(object_name)
        blob.upload_from_string(data, content_type=content_type)

    def load_sync_state(self) -> dict[str, Any]:
        """Load persisted sync cursor metadata (or an empty dict on first run)."""
        raw = self._download_optional_bytes(STATE_SYNC_OBJECT)
        if not raw:
            return {}
        parsed = json.loads(raw.decode("utf-8"))
        return parsed if isinstance(parsed, dict) else {}

    def save_sync_state(self, state: dict[str, Any]) -> None:
        """Persist sync cursor metadata atomically."""
        payload = json.dumps(state, indent=2, ensure_ascii=False).encode("utf-8")
        self._upload_bytes(STATE_SYNC_OBJECT, payload, content_type="application/json")

    def load_sites_state(self) -> dict[str, dict[str, Any]]:
        """Load canonical site records keyed by ``site_id``."""
        raw = self._download_optional_bytes(STATE_SITES_OBJECT)
        if not raw:
            return {}
        text = gzip.decompress(raw).decode("utf-8")
        parsed = json.loads(text)
        if not isinstance(parsed, list):
            return {}
        sites: dict[str, dict[str, Any]] = {}
        for item in parsed:
            if isinstance(item, dict):
                sid = str(item.get("site_id") or "").strip()
                if sid:
                    sites[sid] = item
        return sites

    def save_sites_state(self, sites_by_id: dict[str, dict[str, Any]]) -> None:
        """Persist canonical site records as compact gzipped JSON."""
        ordered = [sites_by_id[k] for k in sorted(sites_by_id)]
        raw_json = json.dumps(ordered, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        compressed = gzip.compress(raw_json, compresslevel=6, mtime=0)
        self._upload_bytes(STATE_SITES_OBJECT, compressed, content_type="application/gzip")

    def load_pdf_index(self) -> dict[str, str]:
        """Load canonical ``source_pdf_url -> gcs_object_path`` index."""
        raw = self._download_optional_bytes(STATE_PDF_INDEX_OBJECT)
        if not raw:
            return {}
        parsed = json.loads(raw.decode("utf-8"))
        if not isinstance(parsed, dict):
            return {}
        return {
            str(k): str(v) for k, v in parsed.items() if isinstance(k, str) and isinstance(v, str)
        }

    def save_pdf_index(self, pdf_index: dict[str, str]) -> None:
        """Persist canonical PDF URL -> GCS object path mapping."""
        payload = json.dumps(pdf_index, sort_keys=True, ensure_ascii=False).encode("utf-8")
        self._upload_bytes(STATE_PDF_INDEX_OBJECT, payload, content_type="application/json")

    def load_cached_extraction(self, url_sha256: str) -> dict[str, Any] | None:
        """Load cached OCR extraction JSON for one PDF URL digest, if present."""
        raw = self._download_optional_bytes(f"{EXTRACTIONS_PREFIX}{url_sha256}.json")
        if not raw:
            return None
        parsed = json.loads(raw.decode("utf-8"))
        return parsed if isinstance(parsed, dict) else None

    def save_cached_extraction(self, url_sha256: str, extraction: dict[str, Any]) -> None:
        """Persist immutable OCR extraction JSON keyed by PDF URL SHA-256."""
        payload = json.dumps(extraction, ensure_ascii=False, indent=2).encode("utf-8")
        self._upload_bytes(
            f"{EXTRACTIONS_PREFIX}{url_sha256}.json",
            payload,
            content_type="application/json",
        )

    def load_cached_summary(self, site_id: str) -> dict[str, Any] | None:
        """Load cached event-fingerprinted AI summary JSON for ``site_id``."""
        if not SITE_ID_PATTERN.fullmatch(site_id):
            return None
        raw = self._download_optional_bytes(f"{SUMMARIES_PREFIX}{site_id}.json")
        if not raw:
            return None
        parsed = json.loads(raw.decode("utf-8"))
        return parsed if isinstance(parsed, dict) else None

    def save_cached_summary(self, site_id: str, summary_doc: dict[str, Any]) -> None:
        """Persist durable AI summary + fingerprint + timestamp for ``site_id``."""
        if not SITE_ID_PATTERN.fullmatch(site_id):
            return
        payload = json.dumps(summary_doc, ensure_ascii=False, indent=2).encode("utf-8")
        self._upload_bytes(
            f"{SUMMARIES_PREFIX}{site_id}.json",
            payload,
            content_type="application/json",
        )

    def upload_catalog_gzip(self, gz_path: Path) -> None:
        """Upload compiled ``catalog.sqlite.gz`` to GCS."""
        blob = self._client.bucket(self._bucket_name).blob(CATALOG_GCS_OBJECT)
        blob.upload_from_filename(str(gz_path), content_type="application/gzip")


def compute_incremental_since_date(
    last_successful_sync_date: str | None,
    *,
    today: date | None = None,
    overlap_days: int = DEFAULT_OVERLAP_DAYS,
    initial_lookback_days: int = DEFAULT_INITIAL_LOOKBACK_DAYS,
) -> str:
    """Compute the ``dateMaj`` cursor with overlap so outage windows are recovered."""
    ref_today = today if today is not None else datetime.now(UTC).date()
    if isinstance(last_successful_sync_date, str) and last_successful_sync_date.strip():
        try:
            cursor = date.fromisoformat(last_successful_sync_date.strip()[:10])
            return (cursor - timedelta(days=max(0, overlap_days))).isoformat()
        except ValueError:
            pass
    return (ref_today - timedelta(days=max(1, initial_lookback_days))).isoformat()


def _index_local_pdfs(local_dirs: Sequence[Path]) -> dict[str, Path]:
    """Build a lookup index of local seed PDFs by leaf stem and trailing hash token."""
    indexed: dict[str, Path] = {}
    for directory in local_dirs:
        if not directory.is_dir():
            continue
        for pdf_file in directory.iterdir():
            if not pdf_file.is_file() or pdf_file.suffix.lower() != ".pdf":
                continue
            stem = pdf_file.stem
            indexed[stem] = pdf_file
            if "_" in stem:
                tail = stem.rsplit("_", 1)[-1]
                if len(tail) >= 8:
                    indexed.setdefault(tail, pdf_file)
    return indexed


def _find_local_seed_pdf(canonical_url: str, local_index: dict[str, Path]) -> Path | None:
    """Match a canonical Géorisques URL against previously downloaded local seed PDFs."""
    if not local_index:
        return None
    leaf = Path(urlparse(canonical_url).path).name
    leaf_stem = leaf[:-4] if leaf.lower().endswith(".pdf") else leaf
    if leaf_stem and leaf_stem in local_index:
        return local_index[leaf_stem]
    url_hash12 = hashlib.sha256(canonical_url.encode("utf-8")).hexdigest()[:12]
    if url_hash12 in local_index:
        return local_index[url_hash12]
    for stem, path in local_index.items():
        if leaf_stem and len(leaf_stem) >= 6 and stem.endswith(leaf_stem):
            return path
    return None


def _normalize_regime(raw: Any) -> str:
    """Normalize Géorisques regime labels to VigilSite enum values."""
    text = str(raw or "").strip().lower()
    if "autorisation" in text or text == "a":
        return "AUTORISATION"
    if "enregistrement" in text or text == "e":
        return "ENREGISTREMENT"
    if "declaration" in text or "déclaration" in text or text in {"d", "dc"}:
        return "DECLARATION"
    return "UNKNOWN"


def _normalize_seveso(raw: Any) -> str:
    """Normalize Géorisques Seveso status labels."""
    text = str(raw or "").strip().lower()
    if "haut" in text:
        return "SEUIL_HAUT"
    if "bas" in text:
        return "SEUIL_BAS"
    return "NON_SEVESO"


def _add_months(base_date: date, months: int) -> date:
    """Add calendar months clamping to the last valid day of the target month."""
    zero_month = (base_date.month - 1) + months
    year = base_date.year + (zero_month // 12)
    month = (zero_month % 12) + 1
    last_day = calendar.monthrange(year, month)[1]
    return date(year, month, min(base_date.day, last_day))


def _parse_iso_date_safe(raw: Any) -> date | None:
    """Parse an ISO date prefix ``YYYY-MM-DD`` or return ``None``."""
    if not isinstance(raw, str) or len(raw.strip()) < 10:
        return None
    try:
        return date.fromisoformat(raw.strip()[:10])
    except ValueError:
        return None


def _lifting_matches_apmd(ev: dict[str, Any], parsed_act_date: date | None) -> bool:
    """Return True when a ``LIFTING_ORDER`` applies to the site's primary APMD.

    Mirrors ``sample/enrich_history.py``: when OCR extracted ``lifted_apmd_date``,
    requires it to match ``parsed_act_date`` within ``±14`` days so a lifting of
    an older APMD published on or after a newer APMD never falsely marks the new
    APMD as ``LIFTED``.
    """
    ev_date = _parse_iso_date_safe(ev.get("date"))
    ocr_summary = ev.get("ocr_summary")
    raw_lifted_ref = (
        ocr_summary.get("lifted_apmd_date")
        if isinstance(ocr_summary, dict)
        else ev.get("lifted_apmd_date")
    )
    lifted_ref = _parse_iso_date_safe(raw_lifted_ref)

    if parsed_act_date is None:
        return ev_date is not None or lifted_ref is not None
    if lifted_ref is not None:
        return abs((lifted_ref - parsed_act_date).days) <= LIFTED_APMD_DATE_TOLERANCE_DAYS
    return ev_date is not None and ev_date >= parsed_act_date


def _extract_year_prefix(raw: Any) -> int | None:
    """Return 4-digit integer year from an ISO date prefix or ``None``."""
    if not isinstance(raw, str) or len(raw.strip()) < 4:
        return None
    head = raw.strip()[:4]
    return int(head) if head.isdigit() else None


def _compact_timeline_entries(
    entries: Sequence[dict[str, Any]],
    *,
    min_enforcement_year: int = DEFAULT_MIN_ENFORCEMENT_YEAR,
    max_entries: int = 25,
) -> list[dict[str, Any]]:
    """Keep all recent enforcement acts first, then newest remaining events up to cap."""
    if max_entries <= 0 or len(entries) <= max_entries:
        return sorted(
            entries,
            key=lambda ev: (str(ev.get("date") or ""), str(ev.get("act_type") or "")),
            reverse=True,
        )

    enf_types = {"APMD_FORMAL_NOTICE", "SANCTION_FINE_OR_SUSPENSION", "LIFTING_ORDER"}
    priority: list[dict[str, Any]] = []
    other: list[dict[str, Any]] = []
    for ev in entries:
        yr = _extract_year_prefix(ev.get("date"))
        if (
            str(ev.get("act_type") or "") in enf_types
            and yr is not None
            and yr >= min_enforcement_year
        ):
            priority.append(ev)
        else:
            other.append(ev)

    priority.sort(key=lambda ev: str(ev.get("date") or ""), reverse=True)
    other.sort(key=lambda ev: str(ev.get("date") or ""), reverse=True)
    kept = priority[:max_entries] + other[: max(0, max_entries - len(priority))]
    kept.sort(
        key=lambda ev: (str(ev.get("date") or ""), str(ev.get("act_type") or "")),
        reverse=True,
    )
    return kept


def _compute_enforcement_status(
    *,
    act_date: str | None,
    non_conformities: Sequence[dict[str, Any]],
    timeline: Sequence[dict[str, Any]],
    today: date,
    min_enforcement_year: int = DEFAULT_MIN_ENFORCEMENT_YEAR,
) -> dict[str, Any]:
    """Deterministically compute ``SANCTIONED > LIFTED > OVERDUE > OPEN > NONE``.

    Restricts active status calculation strictly to enforcement acts dated
    ``>= min_enforcement_year`` so resolved pre-2025 acts remain visible in the
    historical timeline without generating false-positive ``OVERDUE`` alerts.
    """
    parsed_act_date = _parse_iso_date_safe(act_date)
    if parsed_act_date is not None and parsed_act_date.year < min_enforcement_year:
        parsed_act_date = None
        active_act_date: str | None = None
    else:
        active_act_date = act_date

    recent_timeline = [
        ev for ev in timeline if (_extract_year_prefix(ev.get("date")) or 0) >= min_enforcement_year
    ]

    sanction_dates = sorted(
        str(ev["date"])
        for ev in recent_timeline
        if ev.get("act_type") == "SANCTION_FINE_OR_SUSPENSION"
        and isinstance(ev.get("date"), str)
        and (active_act_date is None or str(ev["date"]) >= active_act_date)
    )
    lifted_dates = sorted(
        str(ev["date"])
        for ev in recent_timeline
        if ev.get("act_type") == "LIFTING_ORDER"
        and isinstance(ev.get("date"), str)
        and _lifting_matches_apmd(ev, parsed_act_date)
    )

    active_ncs = non_conformities if (active_act_date is not None or not act_date) else ()
    deadlines: list[date] = []
    for nc in active_ncs:
        raw_dl = nc.get("compliance_deadline_date")
        parsed_dl = _parse_iso_date_safe(raw_dl)
        if parsed_dl is not None:
            deadlines.append(parsed_dl)
            continue
        raw_months = nc.get("compliance_deadline_months")
        if (
            parsed_act_date is not None
            and isinstance(raw_months, int)
            and not isinstance(raw_months, bool)
            and raw_months >= 0
        ):
            deadlines.append(_add_months(parsed_act_date, raw_months))

    earliest_dl = min(deadlines) if deadlines else None
    has_apmd = any(ev.get("act_type") == "APMD_FORMAL_NOTICE" for ev in recent_timeline)

    code: EnforcementStatusCode
    if sanction_dates and (not lifted_dates or lifted_dates[-1] <= sanction_dates[-1]):
        code = "SANCTIONED"
    elif lifted_dates:
        code = "LIFTED"
    elif has_apmd or active_ncs:
        if earliest_dl is not None and earliest_dl < today:
            code = "OVERDUE"
        else:
            code = "OPEN"
    else:
        code = "NONE"

    return {
        "code": code,
        "label_fr": DEFAULT_STATUS_LABELS_FR[code],
        "earliest_deadline_date": earliest_dl.isoformat() if earliest_dl else None,
        "lifted_date": lifted_dates[-1] if lifted_dates else None,
        "sanction_date": sanction_dates[-1] if sanction_dates else None,
    }


def _site_has_recent_enforcement(
    docs: Sequence[SiteDocumentRef],
    *,
    min_year: int = DEFAULT_MIN_INSPECTION_YEAR,
) -> bool:
    """Return True if any enforcement act on the site is dated ``>= min_year``."""
    for doc in docs:
        if doc.kind not in ENFORCEMENT_KINDS:
            continue
        if doc.act_date and len(doc.act_date) >= 4 and doc.act_date[:4].isdigit():
            if int(doc.act_date[:4]) >= min_year:
                return True
    return False


def _merge_raw_georisques_site(
    raw_site: dict[str, Any],
    existing: dict[str, Any] | None,
    *,
    mirror: GcsPdfMirror,
    georisques_client: GeorisquesClient,
    ocr_client: VertexGeminiOcrClient | None,
    state_store: SyncStateStore,
    pdf_index: dict[str, str],
    config: DailySyncConfig,
    today: date,
) -> tuple[dict[str, Any] | None, int, bool]:
    """Merge one API Géorisques v1 site record, mirroring PDFs and running Helium OCR.

    Returns:
        Tuple of ``(merged_record_or_none, newly_uploaded_pdfs, budget_exhausted)``.
    """
    site_id = str(raw_site.get("codeAIOT") or "").strip()
    if not SITE_ID_PATTERN.fullmatch(site_id):
        return None, 0, False

    docs = extract_site_documents(raw_site)
    has_recent_enf = _site_has_recent_enforcement(docs, min_year=config.min_enforcement_year)

    uploaded_count = 0
    budget_exhausted = False
    pdf_bytes_cache: dict[str, bytes] = {}
    ocr_by_url: dict[str, dict[str, Any]] = {}
    allow_download = config.download_missing_pdfs and config.mode != "crawl-metadata"
    allow_ocr = (
        config.enable_ocr
        and config.mode != "crawl-metadata"
        and ocr_client is not None
        and not config.dry_run
    )

    for doc in docs:
        if not should_mirror_document(
            doc,
            scope=config.mirror_scope,
            site_has_recent_enforcement=has_recent_enf,
            min_enforcement_year=config.min_enforcement_year,
        ):
            continue

        mirror_res = None
        if allow_download:

            def _make_provider(url: str) -> Any:
                def _fetch() -> bytes:
                    if url not in pdf_bytes_cache:
                        pdf_bytes_cache[url] = georisques_client.download_pdf_bytes(url)
                    return pdf_bytes_cache[url]

                return _fetch

            try:
                mirror_res = mirror.ensure_mirrored(
                    doc.canonical_url,
                    kind=doc.kind,
                    act_date=doc.act_date,
                    pdf_bytes_provider=_make_provider(doc.canonical_url),
                    dry_run=config.dry_run,
                )
                if mirror_res.status == "uploaded":
                    uploaded_count += 1
                if mirror_res.status != "dry_run":
                    pdf_index[doc.canonical_url] = mirror_res.gcs_object
            except (PdfValidationError, GeorisquesUpstreamError) as exc:
                logger.warning("Skipping PDF mirror for %s (%s): %s", site_id, doc.identifiant, exc)
                continue

        # Run or load cached Gemini Helium OCR for mirrored documents allowed by ocr_scope.
        if allow_ocr and should_ocr_document(doc, ocr_scope=config.ocr_scope):
            url_sha256 = hashlib.sha256(doc.canonical_url.encode("utf-8")).hexdigest()
            cached = state_store.load_cached_extraction(url_sha256)
            if cached is not None:
                ocr_by_url[doc.canonical_url] = cached
                continue
            if budget_exhausted or mirror_res is None or ocr_client is None:
                continue

            try:
                pdf_bytes = pdf_bytes_cache.get(doc.canonical_url)
                if pdf_bytes is None:
                    blob = mirror._client.bucket(config.gcs_bucket).blob(mirror_res.gcs_object)
                    pdf_bytes = bytes(blob.download_as_bytes())
                inspection = inspect_pdf_bytes(pdf_bytes)
                if inspection.page_count > MAX_OCR_PAGES:
                    continue
                ocr_mode: Literal["primary", "l2"] = (
                    "primary"
                    if doc.kind in {"apmd", "sanction", "urgence", "conservatoire"}
                    else "l2"
                )
                payload = build_helium_ocr_payload(
                    site_name=str(raw_site.get("raisonSociale") or site_id),
                    site_id=site_id,
                    act_type=doc.act_type,
                    act_date=doc.act_date,
                    page_count=inspection.page_count,
                    native_text=inspection.native_text,
                    pdf_bytes=None if inspection.use_native_text else pdf_bytes,
                    use_native_text=inspection.use_native_text,
                    thinking_level=config.thinking_level,
                    mode=ocr_mode,
                )
                extracted = ocr_client.extract_json(payload, mode=ocr_mode)
                extracted["_meta"] = {
                    "mode": ocr_mode,
                    "pages": inspection.page_count,
                    "is_scanned": inspection.is_scanned,
                    "model": config.gemini_model,
                    "thinking_level": config.thinking_level,
                }
                state_store.save_cached_extraction(url_sha256, extracted)
                ocr_by_url[doc.canonical_url] = extracted
            except BudgetExhaustedError:
                budget_exhausted = True
                logger.warning("OCR budget ceiling reached; deferring remaining PDFs to next run.")
            except (OcrExtractionError, Exception) as exc:
                logger.warning("OCR failed for %s (%s): %s", site_id, doc.identifiant, exc)

    # Preserve existing record fields while refreshing upstream metadata & timeline.
    base: dict[str, Any] = dict(existing) if existing is not None else {"site_id": site_id}
    siret_raw = str(raw_site.get("siret") or "").strip()
    if len(siret_raw) == 14 and siret_raw.isdigit():
        base["siret"] = siret_raw
        base["siren"] = siret_raw[:9]
    base["establishment_name"] = str(
        raw_site.get("raisonSociale") or base.get("establishment_name") or site_id
    ).strip()

    postal = str(raw_site.get("codePostal") or "").strip()
    insee = str(raw_site.get("codeInsee") or "").strip().upper()
    if insee.startswith(("2A", "2B")):
        dept = insee[:2]
    elif postal.startswith("20") and len(postal) == 5 and postal.isdigit():
        dept = "2A" if int(postal) < 20200 else "2B"
    elif len(postal) >= 2 and postal[:2].isdigit():
        dept = postal[:2]
    else:
        dept = str((base.get("location") or {}).get("department") or "")
    base["location"] = {
        "municipality": str(raw_site.get("commune") or "").strip(),
        "department": dept,
        "postal_code": postal,
        "address": str(raw_site.get("adresse1") or "").strip(),
    }

    rubriques_raw = raw_site.get("rubriques") or []
    rubrique_codes: list[str] = []
    rubriques_detailed: list[dict[str, Any]] = []
    for item in rubriques_raw:
        if not isinstance(item, dict):
            continue
        code = str(item.get("numeroRubrique") or "").strip()
        if not code:
            continue
        if code not in rubrique_codes:
            rubrique_codes.append(code)
        rubriques_detailed.append(
            {
                "code": code,
                "alinea": item.get("alinea"),
                "nature": item.get("nature") or "",
                "regime": _normalize_regime(item.get("regimeAutoriseAlinea") or item.get("regime")),
                "quantity": item.get("quantiteTotale"),
                "unit": item.get("unite"),
                "status_date": parse_georisques_date(
                    item.get("dateMotif") or item.get("dateDebutExploitation")
                ),
            }
        )

    base["classification"] = {
        "regime": _normalize_regime(raw_site.get("regime")),
        "seveso_status": _normalize_seveso(raw_site.get("statutSeveso")),
        "is_ied": bool(raw_site.get("ied")),
        "rubriques": rubrique_codes,
    }
    base["rubriques_detailed"] = rubriques_detailed
    base["site_profile"] = {
        "activity_status": raw_site.get("etatActivite"),
        "is_national_priority": bool(raw_site.get("prioriteNationale")),
        "dreal_service": raw_site.get("serviceAIOT"),
        "naf_code": raw_site.get("codeNaf"),
    }
    base["georisques_date_maj"] = parse_georisques_date(raw_site.get("date_maj"))

    # Preserve prior L2 OCR annotations from existing timeline entries during metadata crawls.
    existing_timeline_by_url: dict[str, dict[str, Any]] = {}
    for prev_ev in base.get("timeline") or []:
        if isinstance(prev_ev, dict) and isinstance(prev_ev.get("source_pdf_url"), str):
            existing_timeline_by_url[prev_ev["source_pdf_url"]] = prev_ev

    # Merge timeline entries from upstream docs and cached OCR.
    full_timeline: list[dict[str, Any]] = []
    primary_doc: SiteDocumentRef | None = None
    for doc in docs:
        doc_year = _extract_year_prefix(doc.act_date)
        if (
            doc.kind in {"apmd", "sanction", "urgence", "conservatoire"}
            and doc_year is not None
            and doc_year >= config.min_enforcement_year
        ):
            if primary_doc is None or (doc.act_date or "") > (primary_doc.act_date or ""):
                primary_doc = doc
        prev_ev = existing_timeline_by_url.get(doc.canonical_url)
        ev_entry: dict[str, Any] = {
            "date": doc.act_date,
            "act_type": doc.act_type,
            "title": doc.type_fichier or None,
            "source_pdf_url": doc.canonical_url,
            "ocr_status": "EXTRACTED" if doc.canonical_url in ocr_by_url else "NOT_SELECTED",
        }
        ext = ocr_by_url.get(doc.canonical_url)
        if ext and ext.get("_meta", {}).get("mode") == "l2":
            ev_entry["ocr_summary"] = ext
            ev_entry["source_pdf_pages"] = ext.get("_meta", {}).get("pages")
            ev_entry["source_pdf_is_scanned"] = ext.get("_meta", {}).get("is_scanned")
        elif prev_ev is not None and isinstance(prev_ev.get("ocr_summary"), dict):
            ev_entry["ocr_status"] = str(prev_ev.get("ocr_status") or "EXTRACTED")
            ev_entry["ocr_summary"] = prev_ev["ocr_summary"]
            if prev_ev.get("source_pdf_pages") is not None:
                ev_entry["source_pdf_pages"] = prev_ev["source_pdf_pages"]
            if prev_ev.get("source_pdf_is_scanned") is not None:
                ev_entry["source_pdf_is_scanned"] = prev_ev["source_pdf_is_scanned"]
        if doc.act_date:
            full_timeline.append(ev_entry)

    if primary_doc is not None:
        base["act_type"] = primary_doc.act_type
        base["act_date"] = primary_doc.act_date
        base["source_pdf_url"] = primary_doc.canonical_url
        primary_ext = ocr_by_url.get(primary_doc.canonical_url)
        if primary_ext and primary_ext.get("_meta", {}).get("mode") == "primary":
            base["non_conformities"] = primary_ext.get("non_conformities") or []
            base["financial_exposure"] = primary_ext.get("financial_exposure") or {}
            base["verbatim_excerpt"] = primary_ext.get("verbatim_excerpt") or ""
            base["source_pdf_pages"] = primary_ext.get("_meta", {}).get("pages")
            base["source_pdf_is_scanned"] = primary_ext.get("_meta", {}).get("is_scanned")
    else:
        for stale_key in (
            "act_type",
            "act_date",
            "source_pdf_url",
            "non_conformities",
            "financial_exposure",
            "verbatim_excerpt",
        ):
            base.pop(stale_key, None)

    stats_timeline = full_timeline if full_timeline else (base.get("timeline") or [])
    if full_timeline or not base.get("timeline"):
        base["timeline"] = _compact_timeline_entries(
            full_timeline,
            min_enforcement_year=config.min_enforcement_year,
            max_entries=config.max_timeline_entries,
        )

    # Recompute full multi-year site_stats; active status uses >= min_enforcement_year only.
    insp_total = sum(1 for ev in stats_timeline if ev.get("act_type") == "INSPECTION_REPORT")
    apmd_total = sum(1 for ev in stats_timeline if ev.get("act_type") == "APMD_FORMAL_NOTICE")
    lift_total = sum(1 for ev in stats_timeline if ev.get("act_type") == "LIFTING_ORDER")
    sanc_total = sum(
        1 for ev in stats_timeline if ev.get("act_type") == "SANCTION_FINE_OR_SUSPENSION"
    )
    apc_total = sum(1 for ev in stats_timeline if ev.get("act_type") == "APC_COMPLEMENTARY_ORDER")
    base["site_stats"] = {
        "inspections_total": insp_total,
        "acts_total": max(0, len(stats_timeline) - insp_total),
        "apmd_total": apmd_total,
        "lifting_total": lift_total,
        "sanction_total": sanc_total,
        "apc_total": apc_total,
    }
    base["enforcement_status"] = _compute_enforcement_status(
        act_date=base.get("act_date"),
        non_conformities=base.get("non_conformities") or [],
        timeline=base.get("timeline") or [],
        today=today,
        min_enforcement_year=config.min_enforcement_year,
    )
    return base, uploaded_count, budget_exhausted


def _classify_sample_entry(act_type: str, title: str) -> DocumentKind:
    """Map an existing sample_250.json record or timeline entry to ``DocumentKind``."""
    upper = act_type.strip().upper()
    if upper == "APMD_FORMAL_NOTICE":
        return "apmd"
    if upper == "LIFTING_ORDER":
        return "levee"
    if upper == "INSPECTION_REPORT":
        return "inspection"
    if upper == "SANCTION_FINE_OR_SUSPENSION":
        folded = title.lower()
        if "urgence" in folded:
            return "urgence"
        if "conservatoire" in folded:
            return "conservatoire"
        return "sanction"
    return classify_georisques_document(title, "", source_kind="document_hors_inspection")


def _refresh_summaries_for_sites(
    sites: Sequence[dict[str, Any]],
    *,
    ocr_client: VertexGeminiOcrClient | None,
    state_store: SyncStateStore,
    config: DailySyncConfig,
    now_iso: str,
) -> tuple[int, bool]:
    """Refresh Option-A Gemini Helium (MINIMAL) syntheses only when history changes.

    Checks ``compute_site_history_fingerprint`` against both the in-memory site
    record and the durable GCS ``summaries/{site_id}.json`` cache before issuing
    any LLM call. Respects ``config.max_summary_calls`` and shared ``max_cost_usd``.

    Returns:
        Tuple of ``(summaries_generated_count, budget_exhausted)``.
    """
    to_generate: list[tuple[dict[str, Any], str]] = []
    for rec in sites:
        site_id = str(rec.get("site_id") or "").strip()
        if not SITE_ID_PATTERN.fullmatch(site_id):
            continue

        if not is_site_eligible_for_llm_summary(
            rec,
            min_enforcement_year=config.min_enforcement_year,
        ):
            rec.pop("ai_summary", None)
            rec.pop("ai_summary_generated_at", None)
            rec.pop("ai_summary_fingerprint", None)
            rec["ai_summary_model"] = "deterministic"
            continue

        fp = compute_site_history_fingerprint(rec)
        if rec.get("ai_summary") and rec.get("ai_summary_fingerprint") == fp:
            continue

        cached = state_store.load_cached_summary(site_id)
        if cached and cached.get("fingerprint") == fp and cached.get("summary"):
            rec["ai_summary"] = str(cached["summary"])
            rec["ai_summary_generated_at"] = cached.get("generated_at")
            rec["ai_summary_model"] = str(cached.get("model") or config.gemini_model)
            rec["ai_summary_fingerprint"] = fp
            continue

        if config.enable_ai_summaries and ocr_client is not None and not config.dry_run:
            to_generate.append((rec, fp))

    if not to_generate or ocr_client is None:
        return 0, False

    capped = to_generate[: max(0, config.max_summary_calls)]
    generated = 0
    budget_exhausted = False
    workers = max(1, min(config.summary_workers, len(capped)))

    def _run_one(item: tuple[dict[str, Any], str]) -> tuple[dict[str, Any], str, str]:
        rec_obj, fingerprint = item
        text = ocr_client.generate_site_summary(
            rec_obj,
            thinking_level=config.summary_thinking_level,
        )
        return rec_obj, fingerprint, text

    if workers == 1:
        for item in capped:
            try:
                rec_obj, fingerprint, text = _run_one(item)
            except BudgetExhaustedError:
                budget_exhausted = True
                break
            except OcrExtractionError as exc:
                logger.warning(
                    "AI summary generation failed for %s: %s",
                    item[0].get("site_id"),
                    exc,
                )
                continue
            model_tag = f"{config.gemini_model}:{config.summary_thinking_level.lower()}"
            rec_obj["ai_summary"] = text
            rec_obj["ai_summary_generated_at"] = now_iso
            rec_obj["ai_summary_model"] = model_tag
            rec_obj["ai_summary_fingerprint"] = fingerprint
            state_store.save_cached_summary(
                str(rec_obj["site_id"]),
                {
                    "site_id": str(rec_obj["site_id"]),
                    "summary": text,
                    "generated_at": now_iso,
                    "model": model_tag,
                    "fingerprint": fingerprint,
                },
            )
            generated += 1
        return generated, budget_exhausted

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(_run_one, item): item for item in capped}
        for fut in as_completed(futures):
            item = futures[fut]
            try:
                rec_obj, fingerprint, text = fut.result()
            except BudgetExhaustedError:
                budget_exhausted = True
                continue
            except OcrExtractionError as exc:
                logger.warning(
                    "AI summary generation failed for %s: %s",
                    item[0].get("site_id"),
                    exc,
                )
                continue
            model_tag = f"{config.gemini_model}:{config.summary_thinking_level.lower()}"
            rec_obj["ai_summary"] = text
            rec_obj["ai_summary_generated_at"] = now_iso
            rec_obj["ai_summary_model"] = model_tag
            rec_obj["ai_summary_fingerprint"] = fingerprint
            state_store.save_cached_summary(
                str(rec_obj["site_id"]),
                {
                    "site_id": str(rec_obj["site_id"]),
                    "summary": text,
                    "generated_at": now_iso,
                    "model": model_tag,
                    "fingerprint": fingerprint,
                },
            )
            generated += 1
    return generated, budget_exhausted


def _run_seed_from_sample(
    config: DailySyncConfig,
    *,
    state_store: SyncStateStore,
    mirror: GcsPdfMirror,
    georisques_client: GeorisquesClient,
    ocr_client: VertexGeminiOcrClient | None,
    today: date,
) -> DailySyncResult:
    """Seed GCS state, mirror S1 PDFs (local cache first), and publish catalog.

    When ``config.sample_path`` is omitted, operates on the existing GCS
    ``state/sites_state.json.gz`` snapshot (useful for running one-shot summary
    backfills and catalog rebuilds natively inside Cloud Run Jobs).
    """
    sites_by_id = state_store.load_sites_state()
    if config.sample_path is not None:
        if not config.sample_path.is_file():
            raise FileNotFoundError(f"Sample JSON file not found: {config.sample_path}")
        raw_payload = json.loads(config.sample_path.read_text(encoding="utf-8"))
        raw_records: list[dict[str, Any]] = (
            raw_payload["records"]
            if isinstance(raw_payload, dict) and isinstance(raw_payload.get("records"), list)
            else raw_payload
        )
    else:
        raw_records = list(sites_by_id.values())

    pdf_index = state_store.load_pdf_index()
    local_pdf_index = _index_local_pdfs(config.local_pdf_dirs)
    uploaded = 0

    for rec in raw_records:
        if not isinstance(rec, dict):
            continue
        site_id = str(rec.get("site_id") or "").strip()
        if not SITE_ID_PATTERN.fullmatch(site_id):
            continue
        sites_by_id[site_id] = rec

        # Collect S1-eligible PDFs (primary act + timeline enforcement/recent inspections).
        candidates: list[tuple[str, DocumentKind, str | None]] = []
        primary_url = rec.get("source_pdf_url")
        if isinstance(primary_url, str) and primary_url.strip():
            kind = _classify_sample_entry(str(rec.get("act_type") or "APMD_FORMAL_NOTICE"), "")
            candidates.append((primary_url, kind, rec.get("act_date")))

        for ev in rec.get("timeline") or []:
            if not isinstance(ev, dict):
                continue
            ev_url = ev.get("source_pdf_url")
            if not isinstance(ev_url, str) or not ev_url.strip():
                continue
            ev_kind = _classify_sample_entry(
                str(ev.get("act_type") or ""),
                str(ev.get("title") or ""),
            )
            ev_ref = SiteDocumentRef(
                identifiant="seed",
                kind=ev_kind,
                act_type=str(ev.get("act_type") or ""),
                type_fichier=str(ev.get("title") or ""),
                act_date=ev.get("date"),
                canonical_url=ev_url,
                source_kind="inspection" if ev_kind == "inspection" else "document_hors_inspection",
            )
            if should_mirror_document(
                ev_ref,
                scope=config.mirror_scope,
                site_has_recent_enforcement=True,
            ):
                candidates.append((ev_url, ev_kind, ev.get("date")))

        for raw_url, kind, act_date in candidates:
            try:
                canonical_url = validate_georisques_pdf_url(raw_url)
            except PdfValidationError:
                continue

            local_match = _find_local_seed_pdf(canonical_url, local_pdf_index)
            if local_match is None and not config.download_missing_pdfs:
                continue

            def _make_seed_provider(url: str, local_file: Path | None) -> Any:
                def _provide() -> bytes:
                    if local_file is not None and local_file.is_file():
                        data = local_file.read_bytes()
                        if data.startswith(PDF_MAGIC_BYTES) and len(data) <= MAX_PDF_DOWNLOAD_BYTES:
                            return data
                    return georisques_client.download_pdf_bytes(url)

                return _provide

            try:
                res = mirror.ensure_mirrored(
                    canonical_url,
                    kind=kind,
                    act_date=act_date,
                    pdf_bytes_provider=_make_seed_provider(canonical_url, local_match),
                    dry_run=config.dry_run,
                )
                if res.status == "uploaded":
                    uploaded += 1
                if res.status != "dry_run":
                    pdf_index[canonical_url] = res.gcs_object
            except (PdfValidationError, GeorisquesUpstreamError) as exc:
                logger.warning("Seed mirror skipped for %s: %s", site_id, exc)

    now_iso = datetime.now(UTC).isoformat().replace("+00:00", "Z")
    summaries_generated, budget_exhausted = _refresh_summaries_for_sites(
        list(sites_by_id.values()),
        ocr_client=ocr_client,
        state_store=state_store,
        config=config,
        now_iso=now_iso,
    )

    catalog_published = False
    if not config.dry_run:
        _publish_state_and_catalog(
            sites_by_id=sites_by_id,
            pdf_index=pdf_index,
            state_store=state_store,
            sync_state={
                "last_successful_sync_date": today.isoformat(),
                "last_run_at": now_iso,
                "georisques_upstream_ok": True,
                "mode": config.mode,
                "sites_total": len(sites_by_id),
                "mirrored_pdfs_total": len(pdf_index),
                "summaries_generated": summaries_generated,
                "ocr_cost_usd": round(ocr_client.total_cost_usd, 6) if ocr_client else 0.0,
            },
            georisques_upstream_ok=True,
            work_dir=config.work_dir,
        )
        catalog_published = True

    return DailySyncResult(
        mode=config.mode,
        georisques_upstream_ok=True,
        sites_crawled=len(raw_records),
        sites_total=len(sites_by_id),
        mirrored_pdfs_uploaded=uploaded,
        mirrored_pdfs_total=len(pdf_index),
        ocr_calls_made=ocr_client.calls_made if ocr_client else 0,
        ocr_cost_usd=round(ocr_client.total_cost_usd, 6) if ocr_client else 0.0,
        budget_exhausted=budget_exhausted,
        catalog_published=catalog_published,
        summaries_generated=summaries_generated,
    )


def _publish_state_and_catalog(
    *,
    sites_by_id: dict[str, dict[str, Any]],
    pdf_index: dict[str, str],
    state_store: SyncStateStore,
    sync_state: dict[str, Any],
    georisques_upstream_ok: bool,
    work_dir: Path | None,
) -> None:
    """Compile catalog.sqlite.gz atomically, verify quick_check, and upload to GCS."""
    state_store.save_sites_state(sites_by_id)
    state_store.save_pdf_index(pdf_index)
    state_store.save_sync_state(sync_state)

    if work_dir is not None:
        work_dir.mkdir(parents=True, exist_ok=True)
        out_sqlite = work_dir / "catalog.sqlite"
        build_catalog_from_records(
            list(sites_by_id.values()),
            out_sqlite,
            synced_at_raw=str(sync_state.get("last_run_at") or ""),
            georisques_upstream_ok=georisques_upstream_ok,
            pdf_index=pdf_index,
            write_gzip=True,
        )
        state_store.upload_catalog_gzip(out_sqlite.with_suffix(".sqlite.gz"))
        logger.info(
            "Published catalog: uncompressed=%d bytes (%.2f MiB), gzipped=%d bytes (%.2f MiB)",
            out_sqlite.stat().st_size,
            out_sqlite.stat().st_size / (1024 * 1024),
            out_sqlite.with_suffix(".sqlite.gz").stat().st_size,
            out_sqlite.with_suffix(".sqlite.gz").stat().st_size / (1024 * 1024),
        )
    else:
        with tempfile.TemporaryDirectory(prefix="vigilsite-sync-") as tmp_dir:
            out_sqlite = Path(tmp_dir) / "catalog.sqlite"
            build_catalog_from_records(
                list(sites_by_id.values()),
                out_sqlite,
                synced_at_raw=str(sync_state.get("last_run_at") or ""),
                georisques_upstream_ok=georisques_upstream_ok,
                pdf_index=pdf_index,
                write_gzip=True,
            )
            gz_path = out_sqlite.with_suffix(".sqlite.gz")
            logger.info(
                "Published catalog: uncompressed=%d bytes (%.2f MiB), gzipped=%d bytes (%.2f MiB)",
                out_sqlite.stat().st_size,
                out_sqlite.stat().st_size / (1024 * 1024),
                gz_path.stat().st_size,
                gz_path.stat().st_size / (1024 * 1024),
            )
            state_store.upload_catalog_gzip(gz_path)


def _site_docs_from_timeline(rec: dict[str, Any]) -> list[SiteDocumentRef]:
    """Reconstruct validated ``SiteDocumentRef`` objects from a stored site record."""
    refs: list[SiteDocumentRef] = []
    seen: set[str] = set()
    for ev in rec.get("timeline") or []:
        if not isinstance(ev, dict):
            continue
        raw_url = ev.get("source_pdf_url")
        if not isinstance(raw_url, str) or not raw_url.strip():
            continue
        try:
            canonical = validate_georisques_pdf_url(raw_url)
        except PdfValidationError:
            continue
        if canonical in seen:
            continue
        seen.add(canonical)
        act_type = str(ev.get("act_type") or "")
        title = str(ev.get("title") or "")
        kind = _classify_sample_entry(act_type, title)
        refs.append(
            SiteDocumentRef(
                identifiant="state",
                kind=kind,
                act_type=act_type or "OTHER",
                type_fichier=title,
                act_date=str(ev.get("date")) if isinstance(ev.get("date"), str) else None,
                canonical_url=canonical,
                source_kind="inspection" if kind == "inspection" else "document_hors_inspection",
            )
        )
    return refs


def _run_mirror_pdfs(
    config: DailySyncConfig,
    *,
    state_store: SyncStateStore,
    mirror: GcsPdfMirror,
    georisques_client: GeorisquesClient,
    today: date,
) -> DailySyncResult:
    """Download and mirror all eligible ``>= min_enforcement_year`` S1 PDFs from GCS state."""
    sites_by_id = state_store.load_sites_state()
    pdf_index = state_store.load_pdf_index()

    candidates: list[tuple[str, SiteDocumentRef]] = []
    seen_urls: set[str] = set()
    for site_id, rec in sites_by_id.items():
        docs = _site_docs_from_timeline(rec)
        has_recent = _site_has_recent_enforcement(docs, min_year=config.min_enforcement_year)
        for doc in docs:
            if doc.canonical_url in seen_urls or doc.canonical_url in pdf_index:
                continue
            if not should_mirror_document(
                doc,
                scope=config.mirror_scope,
                site_has_recent_enforcement=has_recent,
                min_enforcement_year=config.min_enforcement_year,
            ):
                continue
            seen_urls.add(doc.canonical_url)
            candidates.append((site_id, doc))

    if config.ocr_scope == "enforcement-only":
        candidates = [(sid, doc) for sid, doc in candidates if doc.kind in ENFORCEMENT_KINDS]
    else:
        candidates.sort(key=lambda pair: 0 if pair[1].kind in ENFORCEMENT_KINDS else 1)

    logger.info(
        "mirror-pdfs: total_sites=%d already_indexed=%d candidates_to_mirror=%d ocr_scope=%s",
        len(sites_by_id),
        len(pdf_index),
        len(candidates),
        config.ocr_scope,
    )

    uploaded = 0
    errors = 0
    checkpoint_every = max(1, config.checkpoint_every)
    for idx, (site_id, doc) in enumerate(candidates, start=1):

        def _make_provider(url: str) -> Any:
            def _fetch() -> bytes:
                return georisques_client.download_pdf_bytes(url)

            return _fetch

        try:
            res = mirror.ensure_mirrored(
                doc.canonical_url,
                kind=doc.kind,
                act_date=doc.act_date,
                pdf_bytes_provider=_make_provider(doc.canonical_url),
                dry_run=config.dry_run,
            )
            if res.status == "uploaded":
                uploaded += 1
            if res.status != "dry_run":
                pdf_index[doc.canonical_url] = res.gcs_object
        except (PdfValidationError, GeorisquesUpstreamError) as exc:
            errors += 1
            logger.warning("mirror-pdfs skipped %s (%s): %s", site_id, doc.kind, exc)

        if not config.dry_run and idx % checkpoint_every == 0:
            state_store.save_pdf_index(pdf_index)
            logger.info(
                "mirror-pdfs checkpoint %d/%d: uploaded=%d indexed=%d errors=%d",
                idx,
                len(candidates),
                uploaded,
                len(pdf_index),
                errors,
            )

    if not config.dry_run:
        state_store.save_pdf_index(pdf_index)

    return DailySyncResult(
        mode=config.mode,
        georisques_upstream_ok=True,
        sites_crawled=0,
        sites_total=len(sites_by_id),
        mirrored_pdfs_uploaded=uploaded,
        mirrored_pdfs_total=len(pdf_index),
        ocr_calls_made=0,
        ocr_cost_usd=0.0,
        budget_exhausted=False,
        catalog_published=False,
        summaries_generated=0,
    )


def _run_rebuild_catalog(
    config: DailySyncConfig,
    *,
    state_store: SyncStateStore,
    today: date,
) -> DailySyncResult:
    """Apply cached GCS extractions & summaries to ``sites_state`` and publish catalog."""
    prev_state = state_store.load_sync_state()
    sites_by_id = state_store.load_sites_state()
    pdf_index = state_store.load_pdf_index()
    now_iso = datetime.now(UTC).isoformat().replace("+00:00", "Z")

    ocr_applied = 0
    summaries_applied = 0
    for site_id, rec in sites_by_id.items():
        docs = _site_docs_from_timeline(rec)
        has_recent = _site_has_recent_enforcement(docs, min_year=config.min_enforcement_year)

        if has_recent:
            primary_doc: SiteDocumentRef | None = None
            for doc in docs:
                yr = _extract_year_prefix(doc.act_date)
                if (
                    doc.kind in {"apmd", "sanction", "urgence", "conservatoire"}
                    and yr is not None
                    and yr >= config.min_enforcement_year
                ):
                    if primary_doc is None or (doc.act_date or "") > (primary_doc.act_date or ""):
                        primary_doc = doc

            ocr_by_url: dict[str, dict[str, Any]] = {}
            for doc in docs:
                if not should_mirror_document(
                    doc,
                    scope=config.mirror_scope,
                    site_has_recent_enforcement=True,
                    min_enforcement_year=config.min_enforcement_year,
                ):
                    continue
                url_sha = hashlib.sha256(doc.canonical_url.encode("utf-8")).hexdigest()
                cached_ext = state_store.load_cached_extraction(url_sha)
                if cached_ext is not None:
                    ocr_by_url[doc.canonical_url] = cached_ext

            for ev in rec.get("timeline") or []:
                if not isinstance(ev, dict):
                    continue
                ev_url = ev.get("source_pdf_url")
                if not isinstance(ev_url, str):
                    continue
                try:
                    canonical = validate_georisques_pdf_url(ev_url)
                except PdfValidationError:
                    continue
                ext = ocr_by_url.get(canonical)
                if ext is not None and ext.get("_meta", {}).get("mode") == "l2":
                    ev["ocr_status"] = "EXTRACTED"
                    ev["ocr_summary"] = {k: v for k, v in ext.items() if k != "_meta"}
                    if ext.get("_meta", {}).get("pages") is not None:
                        ev["source_pdf_pages"] = ext["_meta"]["pages"]
                    if ext.get("_meta", {}).get("is_scanned") is not None:
                        ev["source_pdf_is_scanned"] = ext["_meta"]["is_scanned"]

            if primary_doc is not None:
                rec["act_type"] = primary_doc.act_type
                rec["act_date"] = primary_doc.act_date
                rec["source_pdf_url"] = primary_doc.canonical_url
                p_ext = ocr_by_url.get(primary_doc.canonical_url)
                if p_ext is not None and p_ext.get("_meta", {}).get("mode") == "primary":
                    rec["non_conformities"] = p_ext.get("non_conformities") or []
                    rec["financial_exposure"] = p_ext.get("financial_exposure") or {}
                    rec["verbatim_excerpt"] = p_ext.get("verbatim_excerpt") or ""
                    if p_ext.get("_meta", {}).get("pages") is not None:
                        rec["source_pdf_pages"] = p_ext["_meta"]["pages"]
                    if p_ext.get("_meta", {}).get("is_scanned") is not None:
                        rec["source_pdf_is_scanned"] = p_ext["_meta"]["is_scanned"]
                    ocr_applied += 1

            rec["enforcement_status"] = _compute_enforcement_status(
                act_date=rec.get("act_date"),
                non_conformities=rec.get("non_conformities") or [],
                timeline=rec.get("timeline") or [],
                today=today,
                min_enforcement_year=config.min_enforcement_year,
            )

            cached_sum = state_store.load_cached_summary(site_id)
            if cached_sum and cached_sum.get("summary"):
                rec["ai_summary"] = str(cached_sum["summary"])
                rec["ai_summary_generated_at"] = cached_sum.get("generated_at") or now_iso
                rec["ai_summary_model"] = str(cached_sum.get("model") or "gemini-helium:minimal")
                rec["ai_summary_fingerprint"] = str(cached_sum.get("fingerprint") or "")
                summaries_applied += 1
        else:
            rec["enforcement_status"] = _compute_enforcement_status(
                act_date=None,
                non_conformities=[],
                timeline=rec.get("timeline") or [],
                today=today,
                min_enforcement_year=config.min_enforcement_year,
            )
            rec.pop("ai_summary", None)
            rec.pop("ai_summary_generated_at", None)
            rec.pop("ai_summary_fingerprint", None)
            rec["ai_summary_model"] = "deterministic"

    new_state = dict(prev_state)
    new_state.update(
        {
            "last_successful_sync_date": prev_state.get("last_successful_sync_date")
            or today.isoformat(),
            "last_run_at": now_iso,
            "georisques_upstream_ok": True,
            "mode": config.mode,
            "sites_total": len(sites_by_id),
            "mirrored_pdfs_total": len(pdf_index),
            "ocr_applied_count": ocr_applied,
            "summaries_applied_count": summaries_applied,
        }
    )
    catalog_published = False
    if not config.dry_run and sites_by_id:
        _publish_state_and_catalog(
            sites_by_id=sites_by_id,
            pdf_index=pdf_index,
            state_store=state_store,
            sync_state=new_state,
            georisques_upstream_ok=True,
            work_dir=config.work_dir,
        )
        catalog_published = True

    return DailySyncResult(
        mode=config.mode,
        georisques_upstream_ok=True,
        sites_crawled=0,
        sites_total=len(sites_by_id),
        mirrored_pdfs_uploaded=0,
        mirrored_pdfs_total=len(pdf_index),
        ocr_calls_made=0,
        ocr_cost_usd=0.0,
        budget_exhausted=False,
        catalog_published=catalog_published,
        summaries_generated=summaries_applied,
    )


def run_daily_sync(
    config: DailySyncConfig,
    *,
    storage_client: Any | None = None,
    georisques_client: GeorisquesClient | None = None,
    ocr_client: VertexGeminiOcrClient | None = None,
    today: date | None = None,
) -> DailySyncResult:
    """Execute one VigilSite daily sync, weekly reconcile, or sample seed run."""
    ref_today = today if today is not None else datetime.now(UTC).date()
    resolved_storage = storage_client if storage_client is not None else gcs_storage.Client()
    state_store = SyncStateStore(config.gcs_bucket, storage_client=resolved_storage)
    mirror = GcsPdfMirror(config.gcs_bucket, storage_client=resolved_storage)

    owns_geo = georisques_client is None
    geo = georisques_client if georisques_client is not None else GeorisquesClient()

    owns_ocr = False
    resolved_ocr = ocr_client
    no_llm_modes = {"crawl-metadata", "mirror-pdfs", "rebuild-catalog"}
    needs_llm = config.mode not in no_llm_modes and (
        (config.enable_ocr and config.mode != "seed-from-sample") or config.enable_ai_summaries
    )
    if resolved_ocr is None and needs_llm and not config.dry_run:
        resolved_ocr = VertexGeminiOcrClient(
            project_id=config.gcp_project_id,
            location=config.vertex_location,
            model=config.gemini_model,
            thinking_level=config.thinking_level,
            endpoint_mode=config.endpoint_mode,
            max_cost_usd=config.max_cost_usd,
        )
        owns_ocr = True

    try:
        if config.mode == "seed-from-sample":
            return _run_seed_from_sample(
                config,
                state_store=state_store,
                mirror=mirror,
                georisques_client=geo,
                ocr_client=resolved_ocr,
                today=ref_today,
            )
        if config.mode == "mirror-pdfs":
            return _run_mirror_pdfs(
                config,
                state_store=state_store,
                mirror=mirror,
                georisques_client=geo,
                today=ref_today,
            )
        if config.mode == "rebuild-catalog":
            return _run_rebuild_catalog(
                config,
                state_store=state_store,
                today=ref_today,
            )

        prev_state = state_store.load_sync_state()
        sites_by_id = state_store.load_sites_state()
        pdf_index = state_store.load_pdf_index()

        date_maj = (
            compute_incremental_since_date(
                prev_state.get("last_successful_sync_date"),
                today=ref_today,
            )
            if config.mode == "incremental"
            else None
        )

        try:
            crawled = geo.crawl_modified_sites(
                regimes=config.regimes,
                date_maj=date_maj,
                max_pages_per_regime=config.max_pages_per_regime,
            )
        except GeorisquesUpstreamError as exc:
            logger.error("Géorisques upstream unavailable during %s sync: %s", config.mode, exc)
            degraded_state = dict(prev_state)
            degraded_state.update(
                {
                    "last_run_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
                    "georisques_upstream_ok": False,
                    "mode": config.mode,
                    "sites_total": len(sites_by_id),
                    "mirrored_pdfs_total": len(pdf_index),
                }
            )
            catalog_published = False
            if not config.dry_run and sites_by_id:
                _publish_state_and_catalog(
                    sites_by_id=sites_by_id,
                    pdf_index=pdf_index,
                    state_store=state_store,
                    sync_state=degraded_state,
                    georisques_upstream_ok=False,
                    work_dir=config.work_dir,
                )
                catalog_published = True
            elif not config.dry_run:
                state_store.save_sync_state(degraded_state)

            return DailySyncResult(
                mode=config.mode,
                georisques_upstream_ok=False,
                sites_crawled=0,
                sites_total=len(sites_by_id),
                mirrored_pdfs_uploaded=0,
                mirrored_pdfs_total=len(pdf_index),
                ocr_calls_made=0,
                ocr_cost_usd=0.0,
                budget_exhausted=False,
                catalog_published=catalog_published,
            )

        uploaded_total = 0
        budget_exhausted = False
        touched_records: list[dict[str, Any]] = []
        for raw_site in crawled:
            site_id = str(raw_site.get("codeAIOT") or "").strip()
            merged, uploaded_now, hit_budget = _merge_raw_georisques_site(
                raw_site,
                sites_by_id.get(site_id),
                mirror=mirror,
                georisques_client=geo,
                ocr_client=resolved_ocr,
                state_store=state_store,
                pdf_index=pdf_index,
                config=config,
                today=ref_today,
            )
            uploaded_total += uploaded_now
            budget_exhausted = budget_exhausted or hit_budget
            if merged is not None:
                sites_by_id[site_id] = merged
                touched_records.append(merged)

        now_iso = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        summaries_generated = 0
        summary_budget_hit = False
        if config.mode != "crawl-metadata":
            summaries_generated, summary_budget_hit = _refresh_summaries_for_sites(
                touched_records,
                ocr_client=resolved_ocr,
                state_store=state_store,
                config=config,
                now_iso=now_iso,
            )
        budget_exhausted = budget_exhausted or summary_budget_hit

        new_state = {
            "last_successful_sync_date": ref_today.isoformat(),
            "last_run_at": now_iso,
            "georisques_upstream_ok": True,
            "mode": config.mode,
            "date_maj_cursor": date_maj,
            "sites_crawled": len(crawled),
            "sites_total": len(sites_by_id),
            "mirrored_pdfs_total": len(pdf_index),
            "ocr_model": config.gemini_model,
            "ocr_thinking_level": config.thinking_level,
            "summary_thinking_level": config.summary_thinking_level,
            "summaries_generated": summaries_generated,
            "ocr_calls_made": resolved_ocr.calls_made if resolved_ocr else 0,
            "ocr_cost_usd": round(resolved_ocr.total_cost_usd, 6) if resolved_ocr else 0.0,
        }

        catalog_published = False
        if not config.dry_run and sites_by_id:
            _publish_state_and_catalog(
                sites_by_id=sites_by_id,
                pdf_index=pdf_index,
                state_store=state_store,
                sync_state=new_state,
                georisques_upstream_ok=True,
                work_dir=config.work_dir,
            )
            catalog_published = True

        return DailySyncResult(
            mode=config.mode,
            georisques_upstream_ok=True,
            sites_crawled=len(crawled),
            sites_total=len(sites_by_id),
            mirrored_pdfs_uploaded=uploaded_total,
            mirrored_pdfs_total=len(pdf_index),
            ocr_calls_made=resolved_ocr.calls_made if resolved_ocr else 0,
            ocr_cost_usd=round(resolved_ocr.total_cost_usd, 6) if resolved_ocr else 0.0,
            budget_exhausted=budget_exhausted,
            catalog_published=catalog_published,
            summaries_generated=summaries_generated,
        )
    finally:
        if owns_geo:
            geo.close()
        if owns_ocr and resolved_ocr is not None:
            resolved_ocr.close()


def _parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments for the daily sync Cloud Run Job."""
    parser = argparse.ArgumentParser(
        description="VigilSite daily Géorisques sync, GCS PDF mirror, and Gemini Helium OCR."
    )
    parser.add_argument(
        "--mode",
        choices=(
            "incremental",
            "reconcile",
            "seed-from-sample",
            "crawl-metadata",
            "mirror-pdfs",
            "rebuild-catalog",
        ),
        default=os.environ.get("SYNC_MODE", "incremental"),
    )
    parser.add_argument(
        "--bucket",
        default=os.environ.get("CATALOG_GCS_BUCKET", "vigilsite-lakehouse"),
    )
    parser.add_argument(
        "--project",
        default=os.environ.get("GCP_PROJECT_ID", "marble-fund"),
    )
    parser.add_argument(
        "--vertex-location",
        default=os.environ.get("VERTEX_LOCATION", DEFAULT_VERTEX_LOCATION),
    )
    parser.add_argument(
        "--model",
        default=os.environ.get("GEMINI_MODEL", DEFAULT_GEMINI_MODEL),
    )
    parser.add_argument(
        "--thinking-level",
        default=os.environ.get("GEMINI_THINKING_LEVEL", DEFAULT_THINKING_LEVEL),
    )
    parser.add_argument(
        "--summary-thinking-level",
        default=os.environ.get("GEMINI_SUMMARY_THINKING_LEVEL", DEFAULT_SUMMARY_THINKING_LEVEL),
    )
    parser.add_argument(
        "--endpoint-mode",
        choices=("vertex-adc", "vertex-express"),
        default=os.environ.get("GEMINI_ENDPOINT_MODE", "vertex-adc"),
    )
    parser.add_argument(
        "--scope",
        choices=("s1", "s2"),
        default=os.environ.get("MIRROR_SCOPE", "s1"),
    )
    parser.add_argument(
        "--ocr-scope",
        choices=("enforcement-only", "s1-full"),
        default=os.environ.get("OCR_SCOPE", "enforcement-only"),
    )
    parser.add_argument(
        "--min-enforcement-year",
        type=int,
        default=int(os.environ.get("MIN_ENFORCEMENT_YEAR", str(DEFAULT_MIN_ENFORCEMENT_YEAR))),
    )
    parser.add_argument(
        "--max-timeline-entries",
        type=int,
        default=int(os.environ.get("MAX_TIMELINE_ENTRIES", "25")),
    )
    parser.add_argument(
        "--checkpoint-every",
        type=int,
        default=int(os.environ.get("CHECKPOINT_EVERY", "250")),
    )
    parser.add_argument(
        "--max-cost-usd",
        type=float,
        default=float(os.environ.get("MAX_OCR_COST_USD", "2.0")),
    )
    parser.add_argument(
        "--max-summary-calls",
        type=int,
        default=int(os.environ.get("MAX_SUMMARY_CALLS", "100")),
    )
    parser.add_argument(
        "--summary-workers",
        type=int,
        default=int(os.environ.get("SUMMARY_WORKERS", "4")),
    )
    parser.add_argument(
        "--max-pages-per-regime",
        type=int,
        default=None,
    )
    parser.add_argument("--sample-path", type=Path, default=None)
    parser.add_argument("--local-pdf-dir", type=Path, action="append", default=[])
    parser.add_argument("--no-download-missing", action="store_true")
    parser.add_argument("--no-ocr", action="store_true")
    parser.add_argument("--no-summaries", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for Cloud Run Job ``vigilsite-sync-job``."""
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s"
    )
    args = _parse_args(argv)
    config = DailySyncConfig(
        mode=args.mode,
        gcs_bucket=args.bucket,
        gcp_project_id=args.project,
        vertex_location=args.vertex_location,
        gemini_model=args.model,
        thinking_level=args.thinking_level,
        summary_thinking_level=args.summary_thinking_level,
        endpoint_mode=args.endpoint_mode,
        mirror_scope=args.scope,
        ocr_scope=args.ocr_scope,
        min_enforcement_year=args.min_enforcement_year,
        max_timeline_entries=args.max_timeline_entries,
        checkpoint_every=args.checkpoint_every,
        max_cost_usd=args.max_cost_usd,
        max_summary_calls=args.max_summary_calls,
        summary_workers=args.summary_workers,
        max_pages_per_regime=args.max_pages_per_regime,
        sample_path=args.sample_path,
        local_pdf_dirs=tuple(args.local_pdf_dir),
        download_missing_pdfs=not args.no_download_missing,
        enable_ocr=not args.no_ocr,
        enable_ai_summaries=not args.no_summaries,
        dry_run=bool(args.dry_run),
    )
    result = run_daily_sync(config)
    logger.info(
        "Sync complete: mode=%s upstream_ok=%s crawled=%d total_sites=%d "
        "uploaded_pdfs=%d total_mirrored=%d ocr_calls=%d summaries=%d "
        "ocr_cost_usd=%.4f published=%s",
        result.mode,
        result.georisques_upstream_ok,
        result.sites_crawled,
        result.sites_total,
        result.mirrored_pdfs_uploaded,
        result.mirrored_pdfs_total,
        result.ocr_calls_made,
        result.summaries_generated,
        result.ocr_cost_usd,
        result.catalog_published,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
