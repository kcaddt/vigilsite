"""Level 1 and Level 2 longitudinal ICPE history enrichment pipeline for VigilSite.

Enriches an existing VigilSite sandbox bundle (e.g., 250 APMD/sanction SIRET
records) strictly using official API Georisques v1 metadata and PDFs:

1. Level 1 (Native API Georisques v1 — 0 USD OCR cost):
   - Fetches per-site history via ``?codeAIOT={site_id}&page_size=5`` with
     idempotent on-disk caching under ``<data-dir>/history_raw/{site_id}.json``.
   - Extracts ``site_profile``, quantified ``rubriques_detailed``, full
     reverse-chronological deduplicated ``timeline``, and ``site_stats``.
   - Strictly enforces HTTPS Georisques host allow-listing on every PDF URL.

2. Level 2 (Bounded Gemini 3.5 Flash OCR — default Option L2-A):
   - Skips the primary APMD already extracted in ``rec["source_pdf_url"]``.
   - Selects all post-2024/post-APMD ``LIFTING_ORDER`` and
     ``SANCTION_FINE_OR_SUSPENSION`` orders plus up to ``N`` (default 2) most
     recent ``2025-2026`` ``INSPECTION_REPORT`` PDFs per SIRET.
   - Skips oversized PDFs (> 15 MB or > 40 pages), uses native ``pdftotext``
     first with scanned inline-PDF fallback, checkpoints OCR results to disk
     every 25 calls, strips incidental PII from all free-text fields, and
     writes an exact token/USD usage report.

3. Deterministic Lifecycle Resolver:
   - Computes factual publication-grounded ``enforcement_status`` with
     precedence ``SANCTIONED`` > ``LIFTED`` > ``OVERDUE`` > ``OPEN``.
"""

from __future__ import annotations

import argparse
import base64
import calendar
import hashlib
import json
import math
import os
import re
import time
import unicodedata
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any, TypeGuard

from extract_sample import (
    DEFAULT_GEMINI_ENDPOINT,
    DEFAULT_GEMINI_MODEL,
    ENDPOINT_BASES,
    MAX_NATIVE_TEXT_CHARS,
    VALID_ACT_TYPES,
    GeminiExtractionError,
    SchemaValidationError,
    _extract_native_pdf_text,
    annotate_pdf_pages,
    call_gemini_api_with_usage,
    load_api_key,
    strip_pii,
    validate_record,
)
from probe_and_fetch import (
    ALLOWED_PDF_HOSTS,
    GEORISQUES_V1_URL,
    PdfInspectionError,
    PdfMetrics,
    SelectedDocument,
    UpstreamApiError,
    _extract_site_documents,
    _http_get_json,
    _normalize_regime,
    classify_act_type,
    download_pdf,
    inspect_pdf,
    parse_georisques_date,
    safe_resolve_under,
    sanitize_identifier,
    validate_pdf_url,
)

MAX_L2_PDF_BYTES = 15 * 1024 * 1024
MAX_L2_PDF_PAGES = 40
L2_MIN_DATE = "2025-01-01"
MIN_READABLE_NATIVE_CHARS = 100
MIN_READABLE_ALPHA_RATIO = 0.50
MAX_OCR_SUMMARY_CHARS = 240
MAX_OCR_THEMES = 3
MAX_NATURE_CHARS = 240
MAX_TITLE_CHARS = 100
CACHE_CHECKPOINT_INTERVAL = 25
LIFTED_APMD_DATE_TOLERANCE_DAYS = 14

VALID_ENFORCEMENT_CODES = frozenset({"OPEN", "OVERDUE", "LIFTED", "SANCTIONED"})
VALID_OCR_STATUSES = frozenset(
    {"PRIMARY_APMD", "EXTRACTED", "NOT_SELECTED", "SKIPPED_OVERSIZED", "FAILED"}
)
VALID_INSPECTOR_FOLLOWUPS = frozenset({"PROPOSED_APMD", "ADMIN_FOLLOWUP", "COMPLIANT", "UNKNOWN"})
VALID_RUBRIQUE_REGIMES = frozenset({"AUTORISATION", "ENREGISTREMENT", "DECLARATION", "UNKNOWN"})

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

_REGIME_SORT_RANK: dict[str | None, int] = {
    "AUTORISATION": 0,
    "ENREGISTREMENT": 1,
    "DECLARATION": 2,
    "UNKNOWN": 3,
    None: 4,
}
_TIMELINE_ACT_SORT_RANK: dict[str, int] = {
    "SANCTION_FINE_OR_SUSPENSION": 0,
    "LIFTING_ORDER": 1,
    "APMD_FORMAL_NOTICE": 2,
    "INSPECTION_REPORT": 3,
    "APC_COMPLEMENTARY_ORDER": 4,
    "AUTHORIZATION_ORDER": 5,
}
_GENERIC_DOC_TYPES_FOLDED = frozenset(
    {
        "",
        "autre",
        "autre document",
        "rapport d'inspection",
        "rapport d'inspection publiable",
    }
)
# Localized French administrative act titles for the FR sandbox UI.
_DEFAULT_ACT_TITLES_FR: dict[str, str] = {
    "INSPECTION_REPORT": "Rapport d'inspection DREAL",
    "APMD_FORMAL_NOTICE": "Arrêté de mise en demeure",
    "LIFTING_ORDER": "Arrêté de levée de mise en demeure",
    "SANCTION_FINE_OR_SUSPENSION": "Arrêté de sanction / astreinte",
    "APC_COMPLEMENTARY_ORDER": "Arrêté de prescriptions complémentaires",
    "AUTHORIZATION_ORDER": "Arrêté d'autorisation / enregistrement",
}
# Folded generic titles that duplicate act_type and can be omitted losslessly on static export.
_GENERIC_TIMELINE_TITLES_FOLDED = frozenset(
    {
        "rapport d'inspection dreal",
        "rapport d'inspection",
        "rapport d'inspection publiable",
        "arrete prefectoral",
        "ap mise en demeure",
        "arrete de mise en demeure",
        "ap prescriptions complementaires",
        "arrete de prescriptions complementaires",
        "ap levee de mise en demeure",
        "arrete de levee de mise en demeure",
        "ap d'autorisation",
        "ap autorisation",
        "arrete d'autorisation",
        "ap enregistrement",
        "arrete d'enregistrement",
        "arrete d'autorisation / enregistrement",
        "arrete de sanction / astreinte",
        "autres",
        "autre",
        "autre document",
    }
)

_L2_SYSTEM_PROMPT = """You extract concise structured metadata from a French ICPE document.
Return ONLY a single JSON object with these exact keys:
{
  "summary": concise factual French summary (<= 240 chars), ZERO personal names/emails/phones,
  "major_non_conformities_count": integer >= 0 or null,
  "minor_observations_count": integer >= 0 or null,
  "inspector_followup": one of ["PROPOSED_APMD", "ADMIN_FOLLOWUP", "COMPLIANT", "UNKNOWN"],
  "themes": up to 3 short French themes (e.g. "Incendie / APSAD", "Eau / Piézomètres", "Déchets"),
  "lifted_apmd_date": "YYYY-MM-DD" or null,
  "sanction_amount_eur": number or null,
  "daily_astreinte_eur": number or null,
  "source_pdf_page": integer >= 1 or null
}
Rules:
- Never hallucinate counts, dates, fines, or follow-up proposals not stated in the PDF.
- For INSPECTION_REPORT: count explicit major non-conformities ("non-conformités majeures" /
  "constats notables") and minor observations; set inspector_followup to PROPOSED_APMD if a
  mise en demeure is proposed, ADMIN_FOLLOWUP if administrative follow-up/sanction/APC is
  proposed, COMPLIANT if compliant / aucune suite, else UNKNOWN. Leave lifted_apmd_date,
  sanction_amount_eur, and daily_astreinte_eur as null.
- For LIFTING_ORDER: extract lifted_apmd_date ("YYYY-MM-DD") if the order explicitly names
  the date of the lifted mise en demeure, set inspector_followup to COMPLIANT, and summarize
  the lifted obligations in French (<= 240 chars).
- For SANCTION_FINE_OR_SUSPENSION: extract explicit administrative fine / consignation
  (sanction_amount_eur) and/or daily astreinte (daily_astreinte_eur), set inspector_followup
  to ADMIN_FOLLOWUP, and summarize the sanction in French (<= 240 chars).
- Strictly strip all personal names (inspectors, prefects, operators, residents), emails,
  and phone numbers.
"""


class HistoryEnrichmentError(Exception):
    """Raised when Level 1/2 enrichment inputs or pipeline invariants fail."""


def _fold_ascii(text: str) -> str:
    """Fold accented text to lowercase ASCII for deterministic matching."""
    decomposed = unicodedata.normalize("NFKD", text)
    return decomposed.encode("ascii", "ignore").decode("ascii").lower()


def _clean_text(raw: Any, max_len: int | None = None) -> str | None:
    """Collapse whitespace, redact PII, and optionally truncate a text field."""
    if raw is None:
        return None
    collapsed = " ".join(str(raw).split())
    if not collapsed:
        return None
    cleaned = strip_pii(collapsed)
    if max_len is not None and len(cleaned) > max_len:
        return _truncate_clean(cleaned, max_len)
    return cleaned


def _truncate_clean(text: str, max_len: int) -> str:
    """Truncate text cleanly to at most max_len characters."""
    if len(text) <= max_len:
        return text
    if max_len <= 1:
        return text[:max_len]
    cut = text[: max_len - 1].rstrip()
    if " " in cut and len(cut) > max_len // 2:
        word_cut = cut.rsplit(" ", 1)[0].rstrip(" ,;:-")
        if word_cut:
            cut = word_cut
    return f"{cut}…"


def _parse_strict_iso_date(raw: Any) -> date | None:
    """Parse a strict YYYY-MM-DD date string into a datetime.date object."""
    if not isinstance(raw, str) or not _ISO_DATE_RE.match(raw):
        return None
    try:
        return date.fromisoformat(raw)
    except ValueError:
        return None


def _is_non_negative_int(value: Any) -> TypeGuard[int]:
    """Return True when value is a non-negative integer (excluding booleans)."""
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _is_finite_number(value: Any) -> TypeGuard[int | float]:
    """Return True when value is a finite int or float (excluding booleans)."""
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(float(value))
    )


def _write_json_atomic(path: Path, payload: Any, pretty: bool = True) -> None:
    """Write JSON atomically via a sibling temp file to prevent partial writes."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(f"{path.suffix}.tmp")
    if pretty:
        serialized = json.dumps(payload, indent=2, ensure_ascii=False)
    else:
        serialized = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    tmp_path.write_text(serialized, encoding="utf-8")
    tmp_path.replace(path)


def _select_site_from_payload(payload: dict[str, Any], site_id: str) -> dict[str, Any] | None:
    """Extract the matching establishment dict from a Georisques v1 response."""
    if "codeAIOT" in payload and "data" not in payload:
        return payload
    rows = payload.get("data")
    if not isinstance(rows, list) or not rows:
        return None
    for row in rows:
        if isinstance(row, dict) and str(row.get("codeAIOT") or "").strip() == site_id:
            return row
    first = rows[0]
    return first if isinstance(first, dict) else None


def fetch_site_history_by_aiot(
    site_id: str,
    cache_dir: Path,
    timeout: float = 20.0,
    delay_seconds: float = 0.22,
    use_cache: bool = True,
) -> dict[str, Any] | None:
    """Fetch full establishment history from API Georisques v1 with disk caching.

    Args:
        site_id: Canonical French Code AIOT identifier.
        cache_dir: Gitignored directory storing raw per-site JSON responses.
        timeout: HTTP request timeout in seconds.
        delay_seconds: Polite delay after a live network request.
        use_cache: When True, reuse an existing cached JSON file on disk.

    Returns:
        Matched Georisques establishment dictionary, or None if not found.

    Raises:
        UpstreamApiError: If the live Georisques API request fails.
        PdfInspectionError: If site_id cannot be safely sanitized for caching.
    """
    cache_dir.mkdir(parents=True, exist_ok=True)
    cache_path = safe_resolve_under(cache_dir, f"{sanitize_identifier(site_id)}.json")

    if use_cache and cache_path.is_file():
        cached_payload = json.loads(cache_path.read_text(encoding="utf-8"))
        if isinstance(cached_payload, dict):
            return _select_site_from_payload(cached_payload, site_id)

    params = urllib.parse.urlencode({"codeAIOT": site_id, "page_size": 5})
    payload = _http_get_json(f"{GEORISQUES_V1_URL}?{params}", timeout=timeout)
    _write_json_atomic(cache_path, payload, pretty=True)
    if delay_seconds > 0:
        time.sleep(delay_seconds)
    return _select_site_from_payload(payload, site_id)


def parse_site_profile(site: dict[str, Any] | None) -> dict[str, Any]:
    """Extract normalized site_profile metadata from a Georisques payload.

    Args:
        site: Raw Georisques establishment dict or None.

    Returns:
        Normalized site_profile dictionary with PII-stripped string fields.
    """
    if not site:
        return {
            "activity_status": None,
            "is_national_priority": False,
            "dreal_service": None,
            "naf_code": None,
        }

    raw_priority = site.get("prioriteNationale")
    if isinstance(raw_priority, bool):
        is_priority = raw_priority
    elif isinstance(raw_priority, str):
        is_priority = raw_priority.strip().lower() in {"true", "oui", "1"}
    else:
        is_priority = bool(raw_priority)

    return {
        "activity_status": _clean_text(site.get("etatActivite"), max_len=120),
        "is_national_priority": is_priority,
        "dreal_service": _clean_text(site.get("serviceAIOT"), max_len=120),
        "naf_code": _clean_text(site.get("codeNaf"), max_len=24),
    }


def parse_quantity(raw: Any) -> float | None:
    """Parse a Georisques numeric rubrique capacity into a finite float.

    Handles string decimals, French comma separators, thousands spaces,
    and numeric primitives while rejecting booleans and non-finite values.

    Args:
        raw: Raw quantiteTotale field value.

    Returns:
        Parsed float rounded to 3 decimal places, or None when absent/invalid.
    """
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float)):
        val = float(raw)
        return round(val, 3) if math.isfinite(val) else None
    if isinstance(raw, str):
        cleaned = (
            raw.strip()
            .replace("\u00a0", "")
            .replace("\u202f", "")
            .replace(" ", "")
            .replace(",", ".")
        )
        if not cleaned:
            return None
        try:
            val = float(cleaned)
        except ValueError:
            return None
        return round(val, 3) if math.isfinite(val) else None
    return None


def _normalize_rubrique_regime(raw: Any) -> str | None:
    """Map Georisques rubrique regime labels or short codes to schema enums."""
    if raw is None:
        return None
    text = str(raw).strip()
    if not text:
        return None
    folded = _fold_ascii(text)
    short_map = {
        "a": "AUTORISATION",
        "e": "ENREGISTREMENT",
        "d": "DECLARATION",
        "dc": "DECLARATION",
        "nc": "UNKNOWN",
    }
    if folded in short_map:
        return short_map[folded]
    return _normalize_regime(text)


def parse_rubriques_detailed(site: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Extract, deduplicate, and sort quantified ICPE rubriques from Georisques.

    Args:
        site: Raw Georisques establishment dictionary or None.

    Returns:
        Sorted list of rubriques_detailed dictionaries.
    """
    if not site:
        return []
    raw_rubriques = site.get("rubriques")
    if not isinstance(raw_rubriques, list):
        return []

    dedup: dict[tuple[str, str | None, str | None, float | None, str | None], dict[str, Any]] = {}
    for item in raw_rubriques:
        if not isinstance(item, dict):
            continue
        code = str(item.get("numeroRubrique") or "").strip()
        if not code:
            continue
        alinea = _clean_text(item.get("alinea"), max_len=40)
        nature = _clean_text(item.get("nature"), max_len=MAX_NATURE_CHARS)
        regime = _normalize_rubrique_regime(item.get("regimeAutoriseAlinea") or item.get("regime"))
        quantity = parse_quantity(item.get("quantiteTotale"))
        unit = _clean_text(item.get("unite"), max_len=40)
        status_date = parse_georisques_date(
            item.get("dateMotif") or item.get("dateDebutExploitation")
        )
        parsed: dict[str, Any] = {
            "code": code,
            "alinea": alinea,
            "nature": nature,
            "regime": regime,
            "quantity": quantity,
            "unit": unit,
            "status_date": status_date,
        }
        key = (code, alinea, regime, quantity, unit)
        existing = dedup.get(key)
        if existing is None:
            dedup[key] = parsed
            continue
        # Keep the richer duplicate (prefer non-null nature and newer status_date).
        existing_score = (1 if existing["nature"] else 0, existing["status_date"] or "")
        candidate_score = (1 if parsed["nature"] else 0, parsed["status_date"] or "")
        if candidate_score > existing_score:
            dedup[key] = parsed

    rows = list(dedup.values())
    rows.sort(
        key=lambda row: (
            _REGIME_SORT_RANK.get(row["regime"], 4),
            row["code"],
            row["alinea"] or "",
            -(row["quantity"] if row["quantity"] is not None else -1.0),
        )
    )
    return rows


def _resolve_timeline_act_type(doc: SelectedDocument) -> str:
    """Resolve safe act_type preventing inspection filenames from triggering order enums."""
    # Georisques inspections[] entries are always DREAL inspection reports even
    # when their filename references a formal notice ("suivi_levee_MED.pdf").
    if doc.source_kind == "inspection":
        return "INSPECTION_REPORT"

    act_type = classify_act_type(doc.type_fichier, doc.nom_fichier)
    # Prevent unmatched prefectural orders in documentsHorsInspection (e.g.
    # "AP mesures conservatoires") from falling back to INSPECTION_REPORT.
    if act_type == "INSPECTION_REPORT":
        folded = _fold_ascii(f"{doc.type_fichier} {doc.nom_fichier}")
        if "inspection" not in folded and "rapport" not in folded:
            return "APC_COMPLEMENTARY_ORDER"
    return act_type


def _build_timeline_title(act_type: str, doc_type: str) -> str:
    """Build a concise, PII-stripped French title for one timeline entry."""
    cleaned_type = _clean_text(doc_type, max_len=MAX_TITLE_CHARS)
    if cleaned_type and _fold_ascii(cleaned_type) not in _GENERIC_DOC_TYPES_FOLDED:
        return cleaned_type
    return _DEFAULT_ACT_TITLES_FR.get(act_type, "Acte réglementaire ICPE")


def _timeline_sort_key(item: dict[str, Any]) -> tuple[int, str, int, str]:
    """Return reverse-chronological sort key with deterministic tie-breakers."""
    raw_date = item.get("date")
    has_date = 0 if isinstance(raw_date, str) and _ISO_DATE_RE.match(raw_date) else 1
    date_str = raw_date if has_date == 0 and isinstance(raw_date, str) else "0000-00-00"
    inverted_date = "".join(str(9 - int(ch)) if ch.isdigit() else ch for ch in date_str)
    act_rank = _TIMELINE_ACT_SORT_RANK.get(str(item.get("act_type") or ""), 99)
    return (has_date, inverted_date, act_rank, str(item.get("source_pdf_url") or ""))


def build_level1_timeline(
    rec: dict[str, Any],
    site: dict[str, Any] | None,
) -> list[dict[str, Any]]:
    """Build a reverse-chronological deduplicated Level 1 timeline for a site.

    Validates every document URL strictly against HTTPS Georisques allow-listed
    hosts, flags the primary APMD/sanction without duplicating it, and ensures
    the primary record is always present even if upstream metadata lags.

    Args:
        rec: Existing validated VigilSite record dictionary.
        site: Raw Georisques establishment dict or None.

    Returns:
        Reverse-chronological list of timeline item dictionaries.
    """
    primary_url = str(rec.get("source_pdf_url") or "")
    primary_act_type = str(rec.get("act_type") or "APMD_FORMAL_NOTICE")
    primary_date = parse_georisques_date(rec.get("act_date"))

    by_url: dict[str, dict[str, Any]] = {}
    if site is not None:
        for doc in _extract_site_documents(site):
            try:
                valid_url = validate_pdf_url(doc.url)
            except UpstreamApiError:
                continue

            act_type = _resolve_timeline_act_type(doc)
            entry: dict[str, Any] = {
                "date": doc.act_date,
                "act_type": act_type,
                "title": _build_timeline_title(act_type, doc.type_fichier),
                "source_pdf_url": valid_url,
                "ocr_status": "NOT_SELECTED",
            }
            existing = by_url.get(valid_url)
            if existing is None:
                by_url[valid_url] = entry
            elif not existing.get("date") and entry.get("date"):
                by_url[valid_url] = entry

    # Ensure primary APMD/sanction entry is flagged as PRIMARY_APMD and retains
    # already-verified page/scan metadata without paying for duplicate OCR.
    if primary_url:
        try:
            validated_primary = validate_pdf_url(primary_url)
        except UpstreamApiError:
            validated_primary = ""
        if validated_primary:
            primary_entry = by_url.get(validated_primary)
            if primary_entry is None:
                primary_entry = {
                    "date": primary_date,
                    "act_type": primary_act_type,
                    "title": _DEFAULT_ACT_TITLES_FR.get(
                        primary_act_type, "Arrêté de mise en demeure"
                    ),
                    "source_pdf_url": validated_primary,
                    "ocr_status": "PRIMARY_APMD",
                }
                by_url[validated_primary] = primary_entry
            else:
                primary_entry["ocr_status"] = "PRIMARY_APMD"
                primary_entry["act_type"] = primary_act_type
                if primary_date:
                    primary_entry["date"] = primary_date

            pages = rec.get("source_pdf_pages")
            if isinstance(pages, int) and not isinstance(pages, bool) and pages >= 1:
                primary_entry["source_pdf_pages"] = pages
            is_scanned = rec.get("source_pdf_is_scanned")
            if isinstance(is_scanned, bool):
                primary_entry["source_pdf_is_scanned"] = is_scanned

    timeline = list(by_url.values())
    timeline.sort(key=_timeline_sort_key)
    return timeline


def select_l2_documents(
    rec: dict[str, Any],
    timeline: list[dict[str, Any]],
    max_inspections_per_site: int = 2,
    min_date: str = L2_MIN_DATE,
) -> list[dict[str, Any]]:
    """Select Level 2 OCR candidates for a site under Option L2-A rules.

    Excludes the primary APMD already extracted in ``rec["source_pdf_url"]``.
    Selects ALL ``LIFTING_ORDER`` and ``SANCTION_FINE_OR_SUSPENSION`` orders
    dated ``>= min_date`` or ``>= rec["act_date"]``, plus up to
    ``max_inspections_per_site`` most recent ``INSPECTION_REPORT`` PDFs dated
    ``>= min_date``.

    Args:
        rec: Existing VigilSite record dictionary.
        timeline: Reverse-chronological Level 1 timeline entries.
        max_inspections_per_site: Maximum recent inspection PDFs per site.
        min_date: Lower ISO date bound for routine inspections (default 2025-01-01).

    Returns:
        Deduplicated list of selected timeline entry dictionaries.
    """
    primary_url = str(rec.get("source_pdf_url") or "")
    rec_act_date = parse_georisques_date(rec.get("act_date"))
    insp_cap = max(0, max_inspections_per_site)

    sorted_timeline = sorted(timeline, key=_timeline_sort_key)
    selected: list[dict[str, Any]] = []
    seen_urls: set[str] = set()
    inspections_picked = 0

    for item in sorted_timeline:
        url = str(item.get("source_pdf_url") or "")
        if not url or url == primary_url or url in seen_urls:
            continue
        if item.get("ocr_status") == "PRIMARY_APMD":
            continue

        act_type = str(item.get("act_type") or "")
        doc_date = item.get("date")
        if not isinstance(doc_date, str) or not _ISO_DATE_RE.match(doc_date):
            continue

        if act_type in {"LIFTING_ORDER", "SANCTION_FINE_OR_SUSPENSION"}:
            if doc_date >= min_date or (rec_act_date is not None and doc_date >= rec_act_date):
                selected.append(item)
                seen_urls.add(url)
        elif act_type == "INSPECTION_REPORT":
            if doc_date >= min_date and inspections_picked < insp_cap:
                selected.append(item)
                seen_urls.add(url)
                inspections_picked += 1

    return selected


def is_oversized_pdf(metrics: PdfMetrics) -> bool:
    """Return True when a PDF exceeds Level 2 size (> 15 MB) or page (> 40) caps."""
    return metrics.size_bytes > MAX_L2_PDF_BYTES or metrics.page_count > MAX_L2_PDF_PAGES


def is_readable_native_text(
    text: str,
    min_chars: int = MIN_READABLE_NATIVE_CHARS,
    min_alpha_ratio: float = MIN_READABLE_ALPHA_RATIO,
) -> bool:
    """Return True when pdftotext output is readable prose rather than broken CMap soup.

    Some French DREAL PDFs embed fonts with broken ToUnicode CMaps so ``pdftotext``
    emits thousands of punctuation/symbol characters (alphabetic ratio 0.05-0.20 vs
    >= 0.85 on readable native PDFs). Rejecting unreadable text forces safe fallback
    to multimodal inline PDF OCR.

    Args:
        text: Raw text extracted by pdftotext.
        min_chars: Minimum non-whitespace character count required for native prose.
        min_alpha_ratio: Minimum ratio of Unicode alphabetic characters to non-whitespace chars.

    Returns:
        True when the extracted text layer is safe to send directly to Gemini.
    """
    non_ws = "".join(text.split())
    if len(non_ws) < min_chars:
        return False
    alpha_chars = sum(1 for ch in non_ws if ch.isalpha())
    return (alpha_chars / len(non_ws)) >= min_alpha_ratio


def build_l2_gemini_payload(
    establishment_name: str,
    site_id: str,
    timeline_item: dict[str, Any],
    is_scanned: bool,
    page_count: int,
    pdf_text: str | None,
    pdf_bytes: bytes | None,
    thinking_budget: int | None = 256,
) -> dict[str, Any]:
    """Build a Gemini generateContent request body for one Level 2 PDF.

    Sends annotated plain text for readable native PDFs to cut token spend and
    latency, falling back to inline base64 PDF bytes when the PDF is scanned or
    its embedded text layer fails readability checks (e.g., broken ToUnicode CMap).

    Args:
        establishment_name: Establishment name for extraction context.
        site_id: Canonical French Code AIOT identifier.
        timeline_item: Timeline item metadata for the target document.
        is_scanned: Whether poppler detected the PDF as image-only/scanned.
        page_count: Measured PDF page count.
        pdf_text: Native text layer extracted by pdftotext (may be empty).
        pdf_bytes: Raw PDF bytes used when scanned or native text is unreadable.
        thinking_budget: Optional Gemini thinkingBudget token cap.

    Returns:
        JSON-serializable request dictionary for Gemini generateContent.

    Raises:
        GeminiExtractionError: If scanned upload lacks bytes or exceeds 15 MB.
    """
    context_header = (
        f"Site: {establishment_name} (AIOT: {site_id})\n"
        f"Document act_type: {timeline_item.get('act_type')}, "
        f"date: {timeline_item.get('date')}, "
        f"title: {timeline_item.get('title')}, "
        f"pages: {page_count}\n"
        "Extract compact structured metadata according to the system instructions."
    )
    parts: list[dict[str, Any]] = [{"text": context_header}]
    if not is_scanned and pdf_text and is_readable_native_text(pdf_text):
        annotated = annotate_pdf_pages(pdf_text)
        parts.append({"text": f"--- PDF TEXT ---\n{annotated[:MAX_NATIVE_TEXT_CHARS]}"})
    else:
        if not pdf_bytes:
            raise GeminiExtractionError("Scanned Level 2 PDF requires raw bytes for inline OCR.")
        if len(pdf_bytes) > MAX_L2_PDF_BYTES:
            raise GeminiExtractionError(
                f"Level 2 PDF exceeds inline cap ({len(pdf_bytes)} > {MAX_L2_PDF_BYTES} bytes)."
            )
        encoded = base64.b64encode(pdf_bytes).decode("ascii")
        parts.append({"inlineData": {"mimeType": "application/pdf", "data": encoded}})

    generation_config: dict[str, Any] = {
        "temperature": 0.0,
        "responseMimeType": "application/json",
    }
    if thinking_budget is not None:
        generation_config["thinkingConfig"] = {"thinkingBudget": thinking_budget}

    return {
        "systemInstruction": {"parts": [{"text": _L2_SYSTEM_PROMPT}]},
        "contents": [{"role": "user", "parts": parts}],
        "generationConfig": generation_config,
    }


def sanitize_l2_ocr_summary(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize, bound, and PII-redact a Level 2 Gemini OCR summary dictionary.

    Args:
        raw: Unsanitized JSON dictionary returned by Gemini.

    Returns:
        Validated compact ocr_summary dictionary with zero incidental PII.
    """
    summary = _clean_text(raw.get("summary"), max_len=MAX_OCR_SUMMARY_CHARS) or ""

    raw_major = raw.get("major_non_conformities_count")
    major_nc = raw_major if _is_non_negative_int(raw_major) else None

    raw_minor = raw.get("minor_observations_count")
    minor_obs = raw_minor if _is_non_negative_int(raw_minor) else None

    raw_followup = str(raw.get("inspector_followup") or "UNKNOWN").strip().upper()
    followup = raw_followup if raw_followup in VALID_INSPECTOR_FOLLOWUPS else "UNKNOWN"

    themes: list[str] = []
    seen_themes: set[str] = set()
    raw_themes = raw.get("themes")
    if isinstance(raw_themes, list):
        for entry in raw_themes:
            cleaned_theme = _clean_text(entry, max_len=60)
            if not cleaned_theme:
                continue
            key = cleaned_theme.lower()
            if key in seen_themes:
                continue
            seen_themes.add(key)
            themes.append(cleaned_theme)
            if len(themes) >= MAX_OCR_THEMES:
                break

    raw_lifted = raw.get("lifted_apmd_date")
    lifted_iso = parse_georisques_date(str(raw_lifted)) if raw_lifted else None
    if lifted_iso is not None and _parse_strict_iso_date(lifted_iso) is None:
        lifted_iso = None

    raw_fine = raw.get("sanction_amount_eur")
    sanction_eur = (
        round(float(raw_fine), 2) if _is_finite_number(raw_fine) and float(raw_fine) >= 0 else None
    )

    raw_astreinte = raw.get("daily_astreinte_eur")
    astreinte_eur = (
        round(float(raw_astreinte), 2)
        if _is_finite_number(raw_astreinte) and float(raw_astreinte) >= 0
        else None
    )

    raw_page = raw.get("source_pdf_page")
    page_num = (
        raw_page
        if isinstance(raw_page, int) and not isinstance(raw_page, bool) and raw_page >= 1
        else None
    )

    return {
        "summary": summary,
        "major_non_conformities_count": major_nc,
        "minor_observations_count": minor_obs,
        "inspector_followup": followup,
        "themes": themes,
        "lifted_apmd_date": lifted_iso,
        "sanction_amount_eur": sanction_eur,
        "daily_astreinte_eur": astreinte_eur,
        "source_pdf_page": page_num,
    }


def _add_months(base: date, months: float) -> date:
    """Add integer or fractional months to an ISO date accurately."""
    whole_months = int(math.floor(months))
    frac_months = months - whole_months
    total_months = (base.month - 1) + whole_months
    target_year = base.year + (total_months // 12)
    target_month = (total_months % 12) + 1
    last_day = calendar.monthrange(target_year, target_month)[1]
    shifted = date(target_year, target_month, min(base.day, last_day))
    if frac_months > 0:
        shifted += timedelta(days=round(frac_months * 30))
    return shifted


def _compute_earliest_deadline(rec: dict[str, Any]) -> date | None:
    """Compute earliest explicit or derived (act_date + months) compliance deadline."""
    act_date = _parse_strict_iso_date(rec.get("act_date"))
    deadlines: list[date] = []
    for nc in rec.get("non_conformities") or []:
        if not isinstance(nc, dict):
            continue
        explicit = _parse_strict_iso_date(nc.get("compliance_deadline_date"))
        if explicit is not None:
            deadlines.append(explicit)
            continue
        raw_months = nc.get("compliance_deadline_months")
        if act_date is not None and _is_finite_number(raw_months) and float(raw_months) > 0:
            deadlines.append(_add_months(act_date, float(raw_months)))
    return min(deadlines) if deadlines else None


def _lifting_matches_record(item: dict[str, Any], rec_date: date | None) -> bool:
    """Return True when a LIFTING_ORDER applies to the record's primary APMD."""
    item_date = _parse_strict_iso_date(item.get("date"))
    ocr_summary = item.get("ocr_summary")
    lifted_ref = (
        _parse_strict_iso_date(ocr_summary.get("lifted_apmd_date"))
        if isinstance(ocr_summary, dict)
        else None
    )

    if rec_date is None:
        return item_date is not None or lifted_ref is not None

    # If OCR explicitly extracted the lifted APMD date, verify it matches the
    # primary APMD (within tolerance for signature vs publication lag) rather
    # than lifting a different APMD from another date.
    if lifted_ref is not None:
        return abs((lifted_ref - rec_date).days) <= LIFTED_APMD_DATE_TOLERANCE_DAYS

    return item_date is not None and item_date >= rec_date


def compute_enforcement_status(
    rec: dict[str, Any],
    timeline: list[dict[str, Any]],
    reference_date: date | str,
) -> dict[str, Any]:
    """Deterministically resolve the factual publication-grounded enforcement status.

    Precedence:
      1. ``SANCTIONED`` ("Sanction / Astreinte"): a sanction order exists on or
         after ``rec["act_date"]`` with no strictly subsequent lifting order.
      2. ``LIFTED`` ("Levée publiée le YYYY-MM-DD"): a relevant lifting order
         exists on or after ``rec["act_date"]`` (or OCR confirms lifting).
      3. ``OVERDUE`` ("Échéance dépassée (sans levée publiée)"): earliest
         compliance deadline is strictly before ``reference_date``.
      4. ``OPEN`` ("En cours (sans levée publiée)"): otherwise.

    Args:
        rec: VigilSite record dictionary.
        timeline: Site timeline items (after Level 2 OCR if available).
        reference_date: Date (or ISO string) used to compare overdue deadlines.

    Returns:
        Structured enforcement_status dictionary.

    Raises:
        HistoryEnrichmentError: If reference_date is not a valid date/ISO string.
    """
    if isinstance(reference_date, date):
        ref_date = reference_date
    else:
        parsed_ref = _parse_strict_iso_date(reference_date)
        if parsed_ref is None:
            raise HistoryEnrichmentError(f"Invalid reference_date: {reference_date!r}")
        ref_date = parsed_ref

    rec_date = _parse_strict_iso_date(rec.get("act_date"))
    earliest_deadline = _compute_earliest_deadline(rec)
    earliest_iso = earliest_deadline.isoformat() if earliest_deadline else None
    primary_url = str(rec.get("source_pdf_url") or "") or None

    sanctions: list[tuple[date, str]] = []
    if rec.get("act_type") == "SANCTION_FINE_OR_SUSPENSION" and rec_date is not None:
        sanctions.append((rec_date, primary_url or ""))

    liftings: list[tuple[date, date | None, str]] = []
    for item in timeline:
        act_type = str(item.get("act_type") or "")
        item_url = str(item.get("source_pdf_url") or "")
        item_date = _parse_strict_iso_date(item.get("date"))
        if act_type == "SANCTION_FINE_OR_SUSPENSION" and item_date is not None:
            if rec_date is None or item_date >= rec_date:
                sanctions.append((item_date, item_url))
        elif act_type == "LIFTING_ORDER" and _lifting_matches_record(item, rec_date):
            sort_date = item_date or date.min
            liftings.append((sort_date, item_date, item_url))

    latest_sanction = max(sanctions, key=lambda pair: pair[0]) if sanctions else None
    latest_lifting = max(liftings, key=lambda triple: triple[0]) if liftings else None

    sanction_iso = latest_sanction[0].isoformat() if latest_sanction else None
    lifted_iso = (
        latest_lifting[1].isoformat()
        if latest_lifting is not None and latest_lifting[1] is not None
        else None
    )

    # Precedence 1: SANCTIONED unless a lifting order was published strictly after the sanction.
    if latest_sanction is not None and (
        latest_lifting is None
        or latest_lifting[1] is None
        or latest_lifting[1] <= latest_sanction[0]
    ):
        return {
            "code": "SANCTIONED",
            "label_fr": "Sanction / Astreinte",
            "earliest_deadline_date": earliest_iso,
            "lifted_date": lifted_iso,
            "sanction_date": sanction_iso,
            "evidence_pdf_url": latest_sanction[1] or primary_url,
        }

    # Precedence 2: LIFTED.
    if latest_lifting is not None:
        lifted_label = f"Levée publiée le {lifted_iso}" if lifted_iso else "Levée publiée"
        return {
            "code": "LIFTED",
            "label_fr": lifted_label,
            "earliest_deadline_date": earliest_iso,
            "lifted_date": lifted_iso,
            "sanction_date": sanction_iso,
            "evidence_pdf_url": latest_lifting[2] or primary_url,
        }

    # Precedence 3: OVERDUE.
    if earliest_deadline is not None and earliest_deadline < ref_date:
        return {
            "code": "OVERDUE",
            "label_fr": "Échéance dépassée (sans levée publiée)",
            "earliest_deadline_date": earliest_iso,
            "lifted_date": None,
            "sanction_date": None,
            "evidence_pdf_url": primary_url,
        }

    # Precedence 4: OPEN.
    return {
        "code": "OPEN",
        "label_fr": "En cours (sans levée publiée)",
        "earliest_deadline_date": earliest_iso,
        "lifted_date": None,
        "sanction_date": None,
        "evidence_pdf_url": primary_url,
    }


def compute_site_stats(timeline: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute longitudinal site_stats counters and summary dates from a timeline.

    Args:
        timeline: Site timeline entries (post-Level 2 OCR).

    Returns:
        Populated site_stats dictionary matching schema.json.
    """
    sorted_timeline = sorted(timeline, key=_timeline_sort_key)
    inspections_total = 0
    inspections_2025_2026 = 0
    acts_total = 0
    apmd_total = 0
    lifting_total = 0
    sanction_total = 0
    apc_total = 0
    ocr_documents_count = 0
    inspection_dates: list[str] = []
    all_dates: list[str] = []
    latest_inspection_major_nc: int | None = None

    for item in sorted_timeline:
        act_type = str(item.get("act_type") or "")
        item_date = item.get("date")
        valid_date = (
            item_date
            if isinstance(item_date, str) and _parse_strict_iso_date(item_date) is not None
            else None
        )
        if valid_date is not None:
            all_dates.append(valid_date)

        if item.get("ocr_status") in {"PRIMARY_APMD", "EXTRACTED"}:
            ocr_documents_count += 1

        if act_type == "INSPECTION_REPORT":
            inspections_total += 1
            if valid_date is not None:
                inspection_dates.append(valid_date)
                if valid_date[:4] in {"2025", "2026"}:
                    inspections_2025_2026 += 1
            if latest_inspection_major_nc is None and item.get("ocr_status") == "EXTRACTED":
                ocr_summary = item.get("ocr_summary")
                if isinstance(ocr_summary, dict):
                    major = ocr_summary.get("major_non_conformities_count")
                    if _is_non_negative_int(major):
                        latest_inspection_major_nc = int(major)
        else:
            acts_total += 1
            if act_type == "APMD_FORMAL_NOTICE":
                apmd_total += 1
            elif act_type == "LIFTING_ORDER":
                lifting_total += 1
            elif act_type == "SANCTION_FINE_OR_SUSPENSION":
                sanction_total += 1
            elif act_type == "APC_COMPLEMENTARY_ORDER":
                apc_total += 1

    return {
        "inspections_total": inspections_total,
        "inspections_2025_2026": inspections_2025_2026,
        "acts_total": acts_total,
        "apmd_total": apmd_total,
        "lifting_total": lifting_total,
        "sanction_total": sanction_total,
        "apc_total": apc_total,
        "last_inspection_date": max(inspection_dates) if inspection_dates else None,
        "first_record_date": min(all_dates) if all_dates else None,
        "ocr_documents_count": ocr_documents_count,
        "latest_inspection_major_nc": latest_inspection_major_nc,
    }


def _validate_ocr_summary(summary: Any, idx: int) -> list[str]:
    """Validate one timeline item's ocr_summary object."""
    errors: list[str] = []
    if not isinstance(summary, dict):
        return [f"timeline[{idx}].ocr_summary must be a dict when ocr_status is EXTRACTED"]

    text = summary.get("summary")
    if not isinstance(text, str) or len(text) > MAX_OCR_SUMMARY_CHARS:
        errors.append(f"timeline[{idx}].ocr_summary.summary invalid or > 240 chars")

    for count_key in ("major_non_conformities_count", "minor_observations_count"):
        val = summary.get(count_key)
        if val is not None and not _is_non_negative_int(val):
            errors.append(f"timeline[{idx}].ocr_summary.{count_key} must be int >= 0 or None")

    if summary.get("inspector_followup") not in VALID_INSPECTOR_FOLLOWUPS:
        errors.append(
            f"timeline[{idx}].ocr_summary.inspector_followup invalid: "
            f"{summary.get('inspector_followup')!r}"
        )

    themes = summary.get("themes")
    if (
        not isinstance(themes, list)
        or len(themes) > MAX_OCR_THEMES
        or not all(isinstance(t, str) and t.strip() for t in themes)
    ):
        errors.append(f"timeline[{idx}].ocr_summary.themes must be <= 3 non-empty strings")

    lifted = summary.get("lifted_apmd_date")
    if lifted is not None and _parse_strict_iso_date(lifted) is None:
        errors.append(f"timeline[{idx}].ocr_summary.lifted_apmd_date invalid: {lifted!r}")

    for eur_key in ("sanction_amount_eur", "daily_astreinte_eur"):
        eur = summary.get(eur_key)
        if eur is not None and (not _is_finite_number(eur) or float(eur) < 0):
            errors.append(f"timeline[{idx}].ocr_summary.{eur_key} invalid: {eur!r}")

    page = summary.get("source_pdf_page")
    if page is not None and (not isinstance(page, int) or isinstance(page, bool) or page < 1):
        errors.append(f"timeline[{idx}].ocr_summary.source_pdf_page invalid: {page!r}")

    return errors


def validate_enriched_record(record: dict[str, Any]) -> list[str]:
    """Validate both core v1 schema fields and Level 1/2 enriched fields.

    Args:
        record: Enriched VigilSite record dictionary.

    Returns:
        List of validation error strings (empty when fully compliant).
    """
    errors = list(validate_record(record))

    profile = record.get("site_profile")
    if not isinstance(profile, dict):
        errors.append("Missing or invalid site_profile object")
    else:
        if not isinstance(profile.get("is_national_priority"), bool):
            errors.append("site_profile.is_national_priority must be boolean")
        for key in ("activity_status", "dreal_service", "naf_code"):
            val = profile.get(key)
            if val is not None and not isinstance(val, str):
                errors.append(f"site_profile.{key} must be string or None")

    rubriques = record.get("rubriques_detailed")
    if not isinstance(rubriques, list):
        errors.append("Missing or invalid rubriques_detailed list")
    else:
        for idx, rub in enumerate(rubriques):
            if not isinstance(rub, dict) or not str(rub.get("code") or "").strip():
                errors.append(f"rubriques_detailed[{idx}] missing code")
                continue
            regime = rub.get("regime")
            if regime is not None and regime not in VALID_RUBRIQUE_REGIMES:
                errors.append(f"rubriques_detailed[{idx}].regime invalid: {regime!r}")
            qty = rub.get("quantity")
            if qty is not None and not _is_finite_number(qty):
                errors.append(f"rubriques_detailed[{idx}].quantity invalid: {qty!r}")
            s_date = rub.get("status_date")
            if s_date is not None and _parse_strict_iso_date(s_date) is None:
                errors.append(f"rubriques_detailed[{idx}].status_date invalid: {s_date!r}")

    stats = record.get("site_stats")
    if not isinstance(stats, dict):
        errors.append("Missing or invalid site_stats object")
    else:
        for int_key in (
            "inspections_total",
            "inspections_2025_2026",
            "acts_total",
            "apmd_total",
            "lifting_total",
            "sanction_total",
            "apc_total",
            "ocr_documents_count",
        ):
            if not _is_non_negative_int(stats.get(int_key)):
                errors.append(f"site_stats.{int_key} must be int >= 0")
        for date_key in ("last_inspection_date", "first_record_date"):
            d_val = stats.get(date_key)
            if d_val is not None and _parse_strict_iso_date(d_val) is None:
                errors.append(f"site_stats.{date_key} invalid ISO date: {d_val!r}")
        latest_nc = stats.get("latest_inspection_major_nc")
        if latest_nc is not None and not _is_non_negative_int(latest_nc):
            errors.append("site_stats.latest_inspection_major_nc must be int >= 0 or None")

    status = record.get("enforcement_status")
    if not isinstance(status, dict):
        errors.append("Missing or invalid enforcement_status object")
    else:
        if status.get("code") not in VALID_ENFORCEMENT_CODES:
            errors.append(f"enforcement_status.code invalid: {status.get('code')!r}")
        if not isinstance(status.get("label_fr"), str) or not status["label_fr"].strip():
            errors.append("enforcement_status.label_fr must be a non-empty string")
        for date_key in ("earliest_deadline_date", "lifted_date", "sanction_date"):
            d_val = status.get(date_key)
            if d_val is not None and _parse_strict_iso_date(d_val) is None:
                errors.append(f"enforcement_status.{date_key} invalid ISO date: {d_val!r}")
        ev_url = status.get("evidence_pdf_url")
        if ev_url is not None:
            try:
                validate_pdf_url(str(ev_url))
            except UpstreamApiError:
                errors.append(f"enforcement_status.evidence_pdf_url untrusted: {ev_url!r}")

    timeline = record.get("timeline")
    if not isinstance(timeline, list) or len(timeline) < 1:
        errors.append("timeline must be a non-empty list")
    else:
        for idx, item in enumerate(timeline):
            if not isinstance(item, dict):
                errors.append(f"timeline[{idx}] must be a dict")
                continue
            if item.get("act_type") not in VALID_ACT_TYPES:
                errors.append(f"timeline[{idx}].act_type invalid: {item.get('act_type')!r}")
            item_date = item.get("date")
            if item_date is not None and _parse_strict_iso_date(item_date) is None:
                errors.append(f"timeline[{idx}].date invalid: {item_date!r}")
            item_title = item.get("title")
            if item_title is not None and (
                not isinstance(item_title, str) or not item_title.strip()
            ):
                errors.append(f"timeline[{idx}].title must be non-empty when present")
            url = str(item.get("source_pdf_url") or "")
            try:
                validate_pdf_url(url)
            except UpstreamApiError:
                errors.append(f"timeline[{idx}].source_pdf_url untrusted: {url!r}")
            ocr_status = item.get("ocr_status", "NOT_SELECTED")
            if ocr_status not in VALID_OCR_STATUSES:
                errors.append(f"timeline[{idx}].ocr_status invalid: {ocr_status!r}")
            pages = item.get("source_pdf_pages")
            if pages is not None and (
                not isinstance(pages, int) or isinstance(pages, bool) or pages < 1
            ):
                errors.append(f"timeline[{idx}].source_pdf_pages invalid: {pages!r}")
            scanned = item.get("source_pdf_is_scanned")
            if scanned is not None and not isinstance(scanned, bool):
                errors.append(f"timeline[{idx}].source_pdf_is_scanned must be bool or None")
            if ocr_status == "EXTRACTED":
                errors.extend(_validate_ocr_summary(item.get("ocr_summary"), idx))

    # Guard against incidental email PII leaks anywhere in enriched fields.
    enriched_subset = {
        "site_profile": profile,
        "rubriques_detailed": rubriques,
        "enforcement_status": status,
        "timeline": timeline,
    }
    leaked_emails = _EMAIL_RE.findall(json.dumps(enriched_subset, ensure_ascii=False))
    if leaked_emails:
        errors.append(f"PII email leaked in enriched fields ({len(leaked_emails)} hit(s))")

    return errors


def _make_l2_pdf_stem(site_id: str, url: str) -> str:
    """Create a collision-free filesystem-safe stem for a Level 2 PDF."""
    url_hash = hashlib.sha256(url.encode("utf-8")).hexdigest()[:12]
    return f"l2_{sanitize_identifier(site_id)}_{url_hash}"


def _process_l2_candidate(
    site_id: str,
    establishment_name: str,
    timeline_item: dict[str, Any],
    pdfs_l2_dir: Path,
    api_key: str,
    model: str,
    endpoint: str,
    thinking_budget: int | None,
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Download, inspect, and OCR one Level 2 PDF candidate.

    Returns:
        Tuple of (cache_entry_dict, usage_row_or_None).
    """
    url = str(timeline_item["source_pdf_url"])
    safe_stem = _make_l2_pdf_stem(site_id, url)
    try:
        pdf_path = download_pdf(url, pdfs_l2_dir, safe_stem, overwrite=False)
    except PdfInspectionError as exc:
        if "exceeded" in str(exc).lower():
            return (
                {
                    "ocr_status": "SKIPPED_OVERSIZED",
                    "source_pdf_pages": None,
                    "source_pdf_is_scanned": None,
                    "ocr_summary": None,
                },
                None,
            )
        raise

    metrics = inspect_pdf(pdf_path)
    if is_oversized_pdf(metrics):
        return (
            {
                "ocr_status": "SKIPPED_OVERSIZED",
                "source_pdf_pages": metrics.page_count,
                "source_pdf_is_scanned": metrics.is_scanned,
                "ocr_summary": None,
            },
            None,
        )

    pdf_text = "" if metrics.is_scanned else _extract_native_pdf_text(pdf_path)
    use_inline = metrics.is_scanned or not is_readable_native_text(pdf_text)
    pdf_bytes = pdf_path.read_bytes() if use_inline else None
    payload = build_l2_gemini_payload(
        establishment_name=establishment_name,
        site_id=site_id,
        timeline_item=timeline_item,
        is_scanned=use_inline,
        page_count=metrics.page_count,
        pdf_text=pdf_text,
        pdf_bytes=pdf_bytes,
        thinking_budget=thinking_budget,
    )
    raw_extracted, usage = call_gemini_api_with_usage(
        payload=payload,
        api_key=api_key,
        model=model,
        endpoint=endpoint,
    )
    cleaned_summary = sanitize_l2_ocr_summary(raw_extracted)
    usage_tokens: dict[str, int] = {
        "promptTokenCount": int(usage.get("promptTokenCount") or 0),
        "candidatesTokenCount": int(usage.get("candidatesTokenCount") or 0),
        "thoughtsTokenCount": int(usage.get("thoughtsTokenCount") or 0),
    }
    cache_entry: dict[str, Any] = {
        "ocr_status": "EXTRACTED",
        "source_pdf_pages": metrics.page_count,
        "source_pdf_is_scanned": use_inline,
        "ocr_summary": cleaned_summary,
        "usage": usage_tokens,
    }
    usage_row: dict[str, Any] = {
        "site_id": site_id,
        "act_type": timeline_item.get("act_type"),
        "url": url,
        "pages": metrics.page_count,
        "is_scanned": use_inline,
        **usage_tokens,
    }
    return cache_entry, usage_row


def _load_l2_cache(cache_path: Path) -> dict[str, dict[str, Any]]:
    """Load an existing l2_ocr_cache.json file keyed by source_pdf_url."""
    if not cache_path.is_file():
        return {}
    raw = json.loads(cache_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        return {}
    loaded: dict[str, dict[str, Any]] = {}
    for url, entry in raw.items():
        if not isinstance(url, str) or not isinstance(entry, dict):
            continue
        status = entry.get("ocr_status")
        if status not in {"EXTRACTED", "SKIPPED_OVERSIZED"}:
            continue
        if status == "EXTRACTED":
            raw_summary = entry.get("ocr_summary")
            if not isinstance(raw_summary, dict):
                continue
            cached_item: dict[str, Any] = {
                "ocr_status": "EXTRACTED",
                "source_pdf_pages": entry.get("source_pdf_pages"),
                "source_pdf_is_scanned": entry.get("source_pdf_is_scanned"),
                "ocr_summary": sanitize_l2_ocr_summary(raw_summary),
            }
            raw_usage = entry.get("usage")
            if isinstance(raw_usage, dict):
                cached_item["usage"] = {
                    "promptTokenCount": int(raw_usage.get("promptTokenCount") or 0),
                    "candidatesTokenCount": int(raw_usage.get("candidatesTokenCount") or 0),
                    "thoughtsTokenCount": int(raw_usage.get("thoughtsTokenCount") or 0),
                }
            loaded[url] = cached_item
        else:
            loaded[url] = {
                "ocr_status": "SKIPPED_OVERSIZED",
                "source_pdf_pages": entry.get("source_pdf_pages"),
                "source_pdf_is_scanned": entry.get("source_pdf_is_scanned"),
                "ocr_summary": None,
            }
    return loaded


def _apply_l2_entry_to_item(item: dict[str, Any], cached: dict[str, Any]) -> None:
    """Apply a cached or freshly extracted Level 2 OCR result to a timeline item."""
    status = str(cached["ocr_status"])
    item["ocr_status"] = status
    pages = cached.get("source_pdf_pages")
    if isinstance(pages, int) and not isinstance(pages, bool) and pages >= 1:
        item["source_pdf_pages"] = pages
    is_scanned = cached.get("source_pdf_is_scanned")
    if isinstance(is_scanned, bool):
        item["source_pdf_is_scanned"] = is_scanned
    if status == "EXTRACTED" and isinstance(cached.get("ocr_summary"), dict):
        item["ocr_summary"] = sanitize_l2_ocr_summary(cached["ocr_summary"])


def _run_l2_batch(
    pending_tasks: dict[str, tuple[str, str, dict[str, Any]]],
    l2_cache: dict[str, dict[str, Any]],
    l2_cache_path: Path,
    pdfs_l2_dir: Path,
    api_key: str,
    model: str,
    endpoint: str,
    thinking_budget: int | None,
    max_workers: int,
) -> tuple[list[dict[str, Any]], list[dict[str, str]], int]:
    """Execute uncached Level 2 OCR tasks with bounded concurrency and checkpointing."""
    usage_rows: list[dict[str, Any]] = []
    l2_errors: list[dict[str, str]] = []
    skipped_live = 0
    completed_live = 0
    workers = max(1, max_workers)

    def _record_outcome(
        url: str,
        site_id: str,
        cache_entry: dict[str, Any] | None,
        usage_row: dict[str, Any] | None,
        err_msg: str | None,
    ) -> None:
        nonlocal completed_live, skipped_live
        if err_msg is not None:
            l2_errors.append({"site_id": site_id, "url": url, "error": err_msg})
        elif cache_entry is not None:
            l2_cache[url] = cache_entry
            if cache_entry["ocr_status"] == "SKIPPED_OVERSIZED":
                skipped_live += 1
            if usage_row is not None:
                usage_rows.append(usage_row)
        completed_live += 1
        if completed_live % CACHE_CHECKPOINT_INTERVAL == 0:
            _write_json_atomic(l2_cache_path, l2_cache, pretty=True)
            print(
                f"[l2-ocr] done={completed_live}/{len(pending_tasks)} "
                f"extracted={len(usage_rows)} skipped={skipped_live} errors={len(l2_errors)}",
                flush=True,
            )

    if workers == 1:
        for url, (site_id, est_name, item) in pending_tasks.items():
            try:
                entry, u_row = _process_l2_candidate(
                    site_id=site_id,
                    establishment_name=est_name,
                    timeline_item=item,
                    pdfs_l2_dir=pdfs_l2_dir,
                    api_key=api_key,
                    model=model,
                    endpoint=endpoint,
                    thinking_budget=thinking_budget,
                )
                _record_outcome(url, site_id, entry, u_row, None)
            except (UpstreamApiError, PdfInspectionError, GeminiExtractionError, OSError) as exc:
                _record_outcome(url, site_id, None, None, str(exc))
    else:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            future_map = {
                pool.submit(
                    _process_l2_candidate,
                    site_id,
                    est_name,
                    item,
                    pdfs_l2_dir,
                    api_key,
                    model,
                    endpoint,
                    thinking_budget,
                ): (url, site_id)
                for url, (site_id, est_name, item) in pending_tasks.items()
            }
            for future in as_completed(future_map):
                url, site_id = future_map[future]
                try:
                    entry, u_row = future.result()
                    _record_outcome(url, site_id, entry, u_row, None)
                except (
                    UpstreamApiError,
                    PdfInspectionError,
                    GeminiExtractionError,
                    OSError,
                ) as exc:
                    _record_outcome(url, site_id, None, None, str(exc))

    _write_json_atomic(l2_cache_path, l2_cache, pretty=True)
    return usage_rows, l2_errors, skipped_live


def compact_record_for_export(
    record: dict[str, Any],
    max_timeline_items: int | None = None,
) -> dict[str, Any]:
    """Compact an enriched record for static web delivery without losing analytical data.

    Strips optional ``None`` keys from repeated ``rubriques_detailed`` and
    ``ocr_summary`` entries, omits default ``ocr_status="NOT_SELECTED"``, and
    omits generic boilerplate timeline titles that merely duplicate ``act_type``
    (preserving all specialized titles such as ``AP mesures conservatoires`` or
    ``Fiche Seveso``). When ``max_timeline_items`` is None (default), 100% of
    historical timeline events are preserved.

    Args:
        record: Validated enriched VigilSite record dictionary.
        max_timeline_items: Optional explicit cap on exported timeline entries
            (always keeping PRIMARY_APMD, EXTRACTED, lifting/sanction orders,
            and enforcement evidence links).

    Returns:
        Compacted shallow copy of the enriched record ready for static export.
    """
    compacted = dict(record)

    raw_rubriques = record.get("rubriques_detailed")
    if isinstance(raw_rubriques, list):
        compacted["rubriques_detailed"] = [
            {k: v for k, v in rub.items() if v is not None}
            for rub in raw_rubriques
            if isinstance(rub, dict)
        ]

    raw_timeline = record.get("timeline")
    if isinstance(raw_timeline, list):
        selected_timeline = [item for item in raw_timeline if isinstance(item, dict)]
        if max_timeline_items is not None and max_timeline_items > 0:
            ev_url = (
                record["enforcement_status"].get("evidence_pdf_url")
                if isinstance(record.get("enforcement_status"), dict)
                else None
            )
            must_keep = [
                item
                for item in selected_timeline
                if item.get("ocr_status") in {"PRIMARY_APMD", "EXTRACTED"}
                or item.get("act_type") in {"LIFTING_ORDER", "SANCTION_FINE_OR_SUSPENSION"}
                or (ev_url is not None and item.get("source_pdf_url") == ev_url)
            ]
            must_urls = {str(item.get("source_pdf_url") or "") for item in must_keep}
            remaining = [
                item
                for item in selected_timeline
                if str(item.get("source_pdf_url") or "") not in must_urls
            ]
            slots = max(0, max_timeline_items - len(must_keep))
            keep_urls = must_urls | {
                str(item.get("source_pdf_url") or "") for item in remaining[:slots]
            }
            selected_timeline = [
                item
                for item in selected_timeline
                if str(item.get("source_pdf_url") or "") in keep_urls
            ]

        compact_timeline: list[dict[str, Any]] = []
        for item in selected_timeline:
            clean_item = {k: v for k, v in item.items() if v is not None}
            if clean_item.get("ocr_status") == "NOT_SELECTED":
                clean_item.pop("ocr_status", None)
            raw_title = clean_item.get("title")
            if (
                isinstance(raw_title, str)
                and _fold_ascii(raw_title) in _GENERIC_TIMELINE_TITLES_FOLDED
            ):
                clean_item.pop("title", None)
            raw_summary = clean_item.get("ocr_summary")
            if isinstance(raw_summary, dict):
                clean_item["ocr_summary"] = {k: v for k, v in raw_summary.items() if v is not None}
            compact_timeline.append(clean_item)
        compacted["timeline"] = compact_timeline

    return compacted


def enrich_bundle(
    input_bundle: Path,
    output_bundle: Path,
    data_dir: Path,
    max_inspections_per_site: int = 2,
    max_workers: int = 5,
    thinking_budget: int | None = 256,
    skip_l2: bool = False,
    model: str = DEFAULT_GEMINI_MODEL,
    endpoint: str = DEFAULT_GEMINI_ENDPOINT,
    env_path: Path | None = None,
    delay_seconds: float = 0.22,
    limit: int | None = None,
    reference_date: date | None = None,
    pretty: bool = False,
    max_timeline_items: int | None = None,
) -> dict[str, Any]:
    """Run Level 1 Georisques history + Level 2 OCR enrichment on a VigilSite bundle.

    Args:
        input_bundle: Existing VigilSite sandbox JSON bundle path.
        output_bundle: Destination enriched bundle JSON path.
        data_dir: Gitignored workspace directory for raw caches, PDFs, and usage logs.
        max_inspections_per_site: Maximum recent 2025-2026 inspections OCR'd per site.
        max_workers: Concurrent worker threads for Level 2 download + Gemini OCR.
        thinking_budget: Gemini thinkingBudget cap (None uses model default).
        skip_l2: When True, run Level 1 metadata enrichment only (0 Gemini calls).
        model: Gemini model identifier.
        endpoint: Gemini API backend ('vertex-express' or 'ai-studio').
        env_path: Optional .env path for GEMINI_API_KEY lookup.
        delay_seconds: Polite pause after live Georisques API calls.
        limit: Optional slice limit on number of bundle records processed.
        reference_date: Optional override for overdue deadline comparison date.
        pretty: When True, pretty-print output bundle (default False for compact web size).

    Returns:
        Summary statistics dictionary for the enrichment run.

    Raises:
        HistoryEnrichmentError: If input_bundle is malformed.
        SchemaValidationError: If any enriched record violates schema invariants.
    """
    raw_bundle = json.loads(input_bundle.read_text(encoding="utf-8"))
    if not isinstance(raw_bundle, dict) or not isinstance(raw_bundle.get("records"), list):
        raise HistoryEnrichmentError(f"Invalid input bundle structure: {input_bundle}")

    records_in: list[dict[str, Any]] = raw_bundle["records"]
    if limit is not None:
        records_in = records_in[:limit]

    data_dir.mkdir(parents=True, exist_ok=True)
    history_cache_dir = data_dir / "history_raw"
    pdfs_l2_dir = data_dir / "pdfs_l2"
    l2_cache_path = data_dir / "l2_ocr_cache.json"
    usage_path = data_dir / "l2_extraction_usage.json"

    # Phase 1: Level 1 native Georisques metadata extraction (cached per site_id).
    l1_rows: list[
        tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]
    ] = []
    l1_errors: list[dict[str, str]] = []
    history_sites_matched = 0

    for rec in records_in:
        site_id = str(rec.get("site_id") or "")
        site_payload: dict[str, Any] | None = None
        try:
            site_payload = fetch_site_history_by_aiot(
                site_id=site_id,
                cache_dir=history_cache_dir,
                delay_seconds=delay_seconds,
            )
            if site_payload is not None:
                history_sites_matched += 1
        except (UpstreamApiError, PdfInspectionError, OSError) as exc:
            l1_errors.append({"site_id": site_id, "error": str(exc)})

        profile = parse_site_profile(site_payload)
        rubriques = parse_rubriques_detailed(site_payload)
        timeline = build_level1_timeline(rec, site_payload)
        l1_rows.append((rec, profile, rubriques, timeline))

    # Phase 2: Level 2 OCR candidate selection, cache reuse, and parallel execution.
    l2_cache = _load_l2_cache(l2_cache_path)
    usage_rows: list[dict[str, Any]] = []
    l2_errors: list[dict[str, str]] = []
    cached_reused_count = 0
    selected_urls_by_idx: list[set[str]] = []

    if not skip_l2:
        pending_tasks: dict[str, tuple[str, str, dict[str, Any]]] = {}
        reused_urls: set[str] = set()
        for rec, _profile, _rubriques, timeline in l1_rows:
            candidates = select_l2_documents(
                rec=rec,
                timeline=timeline,
                max_inspections_per_site=max_inspections_per_site,
            )
            site_urls: set[str] = set()
            for item in candidates:
                url = str(item["source_pdf_url"])
                site_urls.add(url)
                if url in l2_cache:
                    reused_urls.add(url)
                elif url not in pending_tasks:
                    pending_tasks[url] = (
                        str(rec.get("site_id") or ""),
                        str(rec.get("establishment_name") or ""),
                        item,
                    )
            selected_urls_by_idx.append(site_urls)
        cached_reused_count = len(reused_urls)

        if pending_tasks:
            api_key = load_api_key(env_path)
            usage_rows, l2_errors, _ = _run_l2_batch(
                pending_tasks=pending_tasks,
                l2_cache=l2_cache,
                l2_cache_path=l2_cache_path,
                pdfs_l2_dir=pdfs_l2_dir,
                api_key=api_key,
                model=model,
                endpoint=endpoint,
                thinking_budget=thinking_budget,
                max_workers=max_workers,
            )

        for idx, (_rec, _profile, _rubriques, timeline) in enumerate(l1_rows):
            chosen = selected_urls_by_idx[idx]
            for item in timeline:
                url = str(item["source_pdf_url"])
                if url not in chosen:
                    continue
                cached = l2_cache.get(url)
                if cached is not None:
                    _apply_l2_entry_to_item(item, cached)
                else:
                    item["ocr_status"] = "FAILED"

    # Phase 3: Lifecycle resolution, site_stats, strict validation, and bundle export.
    generated_at = datetime.now(tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    ref_date = reference_date or date.fromisoformat(generated_at[:10])

    enriched_records: list[dict[str, Any]] = []
    enforcement_counts: dict[str, int] = {code: 0 for code in sorted(VALID_ENFORCEMENT_CODES)}
    total_timeline_events = 0
    total_inspections = 0
    total_acts = 0
    total_l2_extracted = 0
    total_l2_skipped = 0
    l2_sites_covered = 0

    for rec, profile, rubriques, timeline in l1_rows:
        status = compute_enforcement_status(rec, timeline, reference_date=ref_date)
        stats = compute_site_stats(timeline)
        enriched: dict[str, Any] = {
            **rec,
            "site_profile": profile,
            "rubriques_detailed": rubriques,
            "site_stats": stats,
            "enforcement_status": status,
            "timeline": timeline,
        }
        exported = compact_record_for_export(enriched, max_timeline_items=max_timeline_items)
        val_errors = validate_enriched_record(exported)
        if val_errors:
            raise SchemaValidationError(
                f"Enriched record {rec.get('site_id')} failed validation: {'; '.join(val_errors)}"
            )
        enriched_records.append(exported)

        enforcement_counts[status["code"]] = enforcement_counts.get(status["code"], 0) + 1
        total_timeline_events += len(timeline)
        total_inspections += int(stats["inspections_total"])
        total_acts += int(stats["acts_total"])
        site_l2_extracted = sum(1 for item in timeline if item.get("ocr_status") == "EXTRACTED")
        total_l2_extracted += site_l2_extracted
        total_l2_skipped += sum(
            1 for item in timeline if item.get("ocr_status") == "SKIPPED_OVERSIZED"
        )
        if site_l2_extracted >= 1:
            l2_sites_covered += 1

    probe_summary = dict(raw_bundle.get("probe_summary") or {})
    probe_summary.update(
        {
            "history_sites_matched": history_sites_matched,
            "timeline_events_total": total_timeline_events,
            "timeline_inspections_total": total_inspections,
            "timeline_acts_total": total_acts,
            "l2_ocr_documents_extracted": total_l2_extracted,
            "l2_ocr_sites_covered": l2_sites_covered,
            "enforcement_status_counts": enforcement_counts,
        }
    )

    out_bundle: dict[str, Any] = {
        "generated_at": generated_at,
        "source_attribution": raw_bundle.get(
            "source_attribution",
            "Données publiques MTE / DREAL — API Géorisques (Licence Ouverte Etalab v2.0)",
        ),
        "probe_summary": probe_summary,
        "records": enriched_records,
    }
    _write_json_atomic(output_bundle, out_bundle, pretty=pretty)

    prompt_total = sum(int(row["promptTokenCount"]) for row in usage_rows)
    cand_total = sum(int(row["candidatesTokenCount"]) for row in usage_rows)
    thoughts_total = sum(int(row["thoughtsTokenCount"]) for row in usage_rows)
    # Vertex AI europe-west1 standard rates: $1.65 / 1M input, $9.90 / 1M output+thinking.
    est_usd = round((prompt_total * 1.65 + (cand_total + thoughts_total) * 9.90) / 1_000_000, 4)

    # Also compute cumulative totals across all cached EXTRACTED entries used in this bundle
    # so resumed runs retain exact end-to-end cost visibility.
    seen_selected_urls: set[str] = (
        set().union(*selected_urls_by_idx) if selected_urls_by_idx else set()
    )
    cum_prompt = 0
    cum_cand = 0
    cum_thoughts = 0
    for url in seen_selected_urls:
        cached_doc = l2_cache.get(url)
        if cached_doc and isinstance(cached_doc.get("usage"), dict):
            u = cached_doc["usage"]
            cum_prompt += int(u.get("promptTokenCount") or 0)
            cum_cand += int(u.get("candidatesTokenCount") or 0)
            cum_thoughts += int(u.get("thoughtsTokenCount") or 0)
    cum_est_usd = round((cum_prompt * 1.65 + (cum_cand + cum_thoughts) * 9.90) / 1_000_000, 4)

    usage_summary: dict[str, Any] = {
        "generated_at": generated_at,
        "model": model,
        "endpoint": endpoint,
        "thinking_budget": thinking_budget,
        "max_inspections_per_site": max_inspections_per_site,
        "max_workers": max_workers,
        "skip_l2": skip_l2,
        "records_total": len(enriched_records),
        "history_sites_matched": history_sites_matched,
        "l1_errors_count": len(l1_errors),
        "cached_reused_count": cached_reused_count,
        "live_api_calls": len(usage_rows),
        "extracted_count": total_l2_extracted,
        "skipped_oversized_count": total_l2_skipped,
        "failed_count": len(l2_errors),
        "l2_sites_covered": l2_sites_covered,
        "enforcement_status_counts": enforcement_counts,
        "prompt_tokens_total": prompt_total,
        "candidates_tokens_total": cand_total,
        "thoughts_tokens_total": thoughts_total,
        "estimated_cost_usd_europe_west1": est_usd,
        "cumulative_prompt_tokens_total": cum_prompt,
        "cumulative_candidates_tokens_total": cum_cand,
        "cumulative_thoughts_tokens_total": cum_thoughts,
        "cumulative_estimated_cost_usd_europe_west1": cum_est_usd,
        "l1_errors": l1_errors[:50],
        "l2_errors": l2_errors[:50],
        "per_document": usage_rows,
    }
    _write_json_atomic(usage_path, usage_summary, pretty=True)
    return usage_summary


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments for the longitudinal history enrichment script."""
    parser = argparse.ArgumentParser(
        description="Enrich a VigilSite sandbox bundle with Georisques Level 1 + Level 2 OCR."
    )
    parser.add_argument(
        "--input-bundle",
        type=Path,
        default=Path("niches/01-vigilsite-icpe/sample/sandbox/data/sample_250.json"),
        help="Input VigilSite JSON bundle path.",
    )
    parser.add_argument(
        "--output-bundle",
        type=Path,
        default=Path("niches/01-vigilsite-icpe/sample/sandbox/data/sample_250.json"),
        help="Destination enriched JSON bundle path.",
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=Path("data/01-vigilsite-icpe"),
        help="Gitignored cache/PDF/usage directory.",
    )
    parser.add_argument(
        "--max-inspections-per-site",
        type=int,
        default=2,
        help="Maximum recent 2025-2026 inspection PDFs OCR'd per SIRET (default: 2).",
    )
    parser.add_argument(
        "--max-workers",
        type=int,
        default=5,
        help="Concurrent worker threads for Level 2 PDF download & Gemini OCR (default: 5).",
    )
    parser.add_argument(
        "--thinking-budget",
        type=int,
        default=256,
        help="Gemini thinkingBudget token cap (pass -1 for model default).",
    )
    parser.add_argument(
        "--skip-l2",
        action="store_true",
        help="Run Level 1 native Georisques enrichment only without Gemini OCR calls.",
    )
    parser.add_argument(
        "--model",
        default=os.environ.get("GEMINI_MODEL", DEFAULT_GEMINI_MODEL),
        help="Gemini model identifier (default: gemini-3.5-flash).",
    )
    parser.add_argument(
        "--endpoint",
        choices=sorted(ENDPOINT_BASES),
        default=os.environ.get("GEMINI_ENDPOINT", DEFAULT_GEMINI_ENDPOINT),
        help="Gemini API backend ('vertex-express' or 'ai-studio').",
    )
    parser.add_argument(
        "--delay-seconds",
        type=float,
        default=0.22,
        help="Polite delay in seconds after live Georisques API requests (default: 0.22).",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Optional cap on number of records processed (for dry-run smoke tests).",
    )
    parser.add_argument(
        "--pretty",
        action="store_true",
        help="Pretty-print output bundle JSON (default: compact separators for web size budget).",
    )
    parser.add_argument(
        "--max-timeline-items",
        type=int,
        default=None,
        help="Optional cap on exported timeline entries per site (default: None = lossless).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    """CLI entrypoint."""
    args = _parse_args(argv)
    budget = None if args.thinking_budget < 0 else args.thinking_budget
    summary = enrich_bundle(
        input_bundle=args.input_bundle,
        output_bundle=args.output_bundle,
        data_dir=args.data_dir,
        max_inspections_per_site=args.max_inspections_per_site,
        max_workers=args.max_workers,
        thinking_budget=budget,
        skip_l2=args.skip_l2,
        model=args.model,
        endpoint=args.endpoint,
        delay_seconds=args.delay_seconds,
        limit=args.limit,
        pretty=args.pretty,
        max_timeline_items=args.max_timeline_items,
    )
    output_bytes = args.output_bundle.stat().st_size if args.output_bundle.is_file() else 0
    printable = {
        k: v for k, v in summary.items() if k not in {"per_document", "l1_errors", "l2_errors"}
    }
    printable["output_bundle_bytes"] = output_bytes
    printable["allowed_pdf_hosts"] = sorted(ALLOWED_PDF_HOSTS)
    print(json.dumps(printable, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
