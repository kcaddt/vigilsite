"""Vertex AI Gemini Helium (thinkingLevel=LOW) OCR extractor for ICPE PDFs.

Features:
- Pure stdin invocation of ``/usr/bin/pdfinfo -`` and ``/usr/bin/pdftotext - -``
  (zero untrusted filenames passed to subprocess).
- DREAL corrupted font ``ToUnicode`` CMap detection (``is_readable_native_text``)
  so unreadable native layers automatically fall back to multimodal PDF OCR.
- Uses ``gemini-helium`` with ``thinkingConfig: {"thinkingLevel": "LOW"}`` on
  Vertex AI ``locations/global`` via IAM/ADC (zero static API key required in
  production) with optional Vertex Express ``x-goog-api-key`` fallback.
- Enforces hard per-run ``max_cost_usd`` budget ceilings and strips incidental
  emails and French phone numbers from every extracted text field.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import re
import subprocess
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Final, Literal

import google.auth
import google.auth.transport.requests
import httpx

from vigilsite.exceptions import VigilSiteError
from vigilsite.pipeline.georisques_client import MAX_PDF_DOWNLOAD_BYTES, PDF_MAGIC_BYTES

logger = logging.getLogger(__name__)

DEFAULT_GEMINI_MODEL: Final[str] = "gemini-helium"
DEFAULT_THINKING_LEVEL: Final[str] = "LOW"
DEFAULT_SUMMARY_THINKING_LEVEL: Final[str] = "MINIMAL"
DEFAULT_VERTEX_LOCATION: Final[str] = "global"
DEFAULT_ENDPOINT_MODE: Final[Literal["vertex-adc", "vertex-express"]] = "vertex-adc"

# Verified public Vertex AI pricing for gemini-helium (USD per 1M tokens).
HELIUM_INPUT_USD_PER_1M: Final[float] = 1.50
HELIUM_OUTPUT_USD_PER_1M: Final[float] = 7.50
# Conservative pre-call budget reserves so max_cost_usd is never exceeded by an in-flight call.
ESTIMATED_MAX_CALL_RESERVE_USD: Final[float] = 0.020
ESTIMATED_MAX_SUMMARY_RESERVE_USD: Final[float] = 0.005
MAX_AI_SUMMARY_CHARS: Final[int] = 700
MAX_SUMMARY_TIMELINE_EVENTS: Final[int] = 10

MAX_OCR_PAGES: Final[int] = 40
MAX_NATIVE_TEXT_CHARS: Final[int] = 45_000
SCANNED_CHARS_PER_PAGE_THRESHOLD: Final[float] = 100.0
MIN_READABLE_NATIVE_CHARS: Final[int] = 100
MIN_READABLE_ALPHA_RATIO: Final[float] = 0.50

_MODEL_NAME_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9._-]{3,64}$")
_LOCATION_RE: Final[re.Pattern[str]] = re.compile(r"^[a-z0-9-]{2,32}$")
_PROJECT_RE: Final[re.Pattern[str]] = re.compile(r"^[a-z][a-z0-9-]{4,30}$")
_PAGES_RE: Final[re.Pattern[str]] = re.compile(r"^Pages:\s+(\d+)\s*$", re.MULTILINE)
_EMAIL_RE: Final[re.Pattern[str]] = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)
_FRENCH_PHONE_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<!\d)(?:\+33\s*[1-9]|0[1-9])(?:[\s.-]?\d{2}){4}(?!\d)"
)
_ISO_DATE_RE: Final[re.Pattern[str]] = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_ALLOWED_THINKING_LEVELS: Final[frozenset[str]] = frozenset(
    {"MINIMAL", "LOW", "MEDIUM", "HIGH", "XHIGH"}
)
_RETRYABLE_STATUS_CODES: Final[frozenset[int]] = frozenset({429, 500, 502, 503, 504})

VALID_ACT_TYPES: Final[frozenset[str]] = frozenset(
    {
        "APMD_FORMAL_NOTICE",
        "SANCTION_FINE_OR_SUSPENSION",
        "INSPECTION_REPORT",
        "APC_COMPLEMENTARY_ORDER",
        "AUTHORIZATION_ORDER",
        "LIFTING_ORDER",
    }
)
VALID_CATEGORIES: Final[frozenset[str]] = frozenset(
    {
        "FIRE_SAFETY_SPRINKLER",
        "RETENTION_CONTAINMENT",
        "WATER_DISCHARGE_VLE",
        "AIR_EMISSIONS_VLE",
        "PFAS_HAZARDOUS_SUBSTANCES",
        "UNLABELED_OR_ILLEGAL_STORAGE",
        "WASTE_MANAGEMENT",
        "NOISE_NUISANCE",
        "ADMINISTRATIVE_DECLARATION",
        "OTHER",
    }
)
VALID_SEVERITIES: Final[frozenset[str]] = frozenset({"CRITICAL", "MAJOR", "MINOR"})
VALID_INSPECTOR_FOLLOWUPS: Final[frozenset[str]] = frozenset(
    {"PROPOSED_APMD", "ADMIN_FOLLOWUP", "COMPLIANT", "UNKNOWN"}
)

_PRIMARY_SYSTEM_PROMPT: Final[
    str
] = """You extract structured French ICPE regulatory acts into strict JSON.
Return ONLY a single JSON object with these exact keys:
{
  "act_type": one of [
    "APMD_FORMAL_NOTICE", "SANCTION_FINE_OR_SUSPENSION", "INSPECTION_REPORT",
    "APC_COMPLEMENTARY_ORDER", "AUTHORIZATION_ORDER", "LIFTING_ORDER"
  ],
  "act_date": "YYYY-MM-DD" or null,
  "non_conformities": [
    {
      "category": one of [
        "FIRE_SAFETY_SPRINKLER", "RETENTION_CONTAINMENT", "WATER_DISCHARGE_VLE",
        "AIR_EMISSIONS_VLE", "PFAS_HAZARDOUS_SUBSTANCES", "UNLABELED_OR_ILLEGAL_STORAGE",
        "WASTE_MANAGEMENT", "NOISE_NUISANCE", "ADMINISTRATIVE_DECLARATION", "OTHER"
      ],
      "severity": one of ["CRITICAL", "MAJOR", "MINOR"],
      "summary": concise factual French summary with ZERO personal names/emails/phones,
      "compliance_deadline_date": "YYYY-MM-DD" or null,
      "compliance_deadline_months": integer >= 0 or null,
      "referenced_article": string or null,
      "source_pdf_page": integer >= 1 or null
    }
  ],
  "financial_exposure": {
    "has_fine_or_astreinte": boolean,
    "administrative_fine_eur": number or null,
    "daily_astreinte_eur": number or null,
    "suspension_risk": boolean
  },
  "verbatim_excerpt": short exact French quote (<= 300 chars) with ZERO personal PII or null
}
Rules:
- Never hallucinate non-conformities, fines, or deadlines not explicitly stated in the PDF.
- For immediate or sub-month deadlines ("sans délai", "immédiatement", "sous N jours",
  "sous 1 semaine"), set compliance_deadline_months to 0 (or exact compliance_deadline_date
  when explicitly stated or directly calculable from act_date) rather than omitting them.
- Set financial_exposure.suspension_risk to true ONLY when the PDF explicitly mentions
  suspension ("suspendre", "suspension", "suspension du fonctionnement", or
  "article L. 171-8-II 3°" / "3° du II de l'article L. 171-8"). Do NOT set suspension_risk
  to true on generic boilerplate citing only "l'article L. 171-8" or "les sanctions prévues
  au II de l'article L. 171-8".
- Strip strictly natural-person PII (inspectors, prefects, residents, personal emails, and
  phone numbers). NEVER redact corporate legal entity names (e.g., "La société ACME") or
  replace company names with "[nom masqué]" / "[REDACTED]".
"""

_L2_SYSTEM_PROMPT: Final[
    str
] = """You extract concise structured metadata from a French ICPE document.
Return ONLY a single JSON object with these exact keys:
{
  "summary": concise factual French summary (<= 240 chars) with ZERO personal names/emails/phones,
  "major_non_conformities_count": integer >= 0 or null,
  "minor_observations_count": integer >= 0 or null,
  "inspector_followup": one of ["PROPOSED_APMD", "ADMIN_FOLLOWUP", "COMPLIANT", "UNKNOWN"],
  "themes": up to 3 short French themes,
  "lifted_apmd_date": "YYYY-MM-DD" or null,
  "sanction_amount_eur": number or null,
  "daily_astreinte_eur": number or null,
  "source_pdf_page": integer >= 1 or null
}
Rules:
- Never hallucinate counts, dates, fines, or follow-up proposals not stated in the PDF.
- Strip all personal names (inspectors, prefects, operators, residents), emails, and phones.
"""

_SUMMARY_SYSTEM_PROMPT: Final[str] = (
    "You write concise, factual French regulatory history syntheses for B2B ICPE "
    "industrial risk analysts.\n"
    "Return ONLY a single JSON object:\n"
    '{"summary": "2 to 3 crisp, factual French sentences (<= 550 chars total)"}\n'
    "Strict rules:\n"
    "- Rely EXCLUSIVELY on the provided structured Géorisques JSON (never invent "
    "dates, motives, fines, or compliance).\n"
    "- Summarize the chronological trajectory: regime/Seveso/IED profile, "
    "inspection/enforcement history, current formal notice (APMD) motives and "
    "deadlines (mentioning art. L.171-8 II suspension exposure if true), and any "
    "subsequent follow-up, lifting, or sanction.\n"
    "- NEVER certify regulatory compliance (an absence of published order or "
    "lifting does not certify compliance).\n"
    "- ZERO personal names, emails, or phone numbers.\n"
    "- Plain French prose only (no Markdown bullets, no titles, no emojis).\n"
)

_ENFORCEMENT_ACT_TYPES_FOR_SUMMARY: Final[frozenset[str]] = frozenset(
    {"APMD_FORMAL_NOTICE", "SANCTION_FINE_OR_SUSPENSION", "LIFTING_ORDER"}
)
_ENFORCEMENT_STATUS_CODES_FOR_SUMMARY: Final[frozenset[str]] = frozenset(
    {"OVERDUE", "OPEN", "LIFTED", "SANCTIONED"}
)


class OcrExtractionError(VigilSiteError):
    """Raised when PDF inspection or Vertex AI Gemini OCR extraction fails."""

    error_code: str = "OCR_EXTRACTION_ERROR"
    http_status: int = 502


class BudgetExhaustedError(OcrExtractionError):
    """Raised when the configured per-run USD OCR budget ceiling is reached."""

    error_code: str = "OCR_BUDGET_EXHAUSTED"
    http_status: int = 429


@dataclass(frozen=True)
class PdfInspection:
    """Poppler inspection metrics for a single PDF payload."""

    size_bytes: int
    page_count: int
    native_text: str
    is_scanned: bool
    use_native_text: bool


def strip_pii(text: str) -> str:
    """Redact incidental emails and French telephone numbers from extracted text."""
    redacted = _EMAIL_RE.sub("[REDACTED_EMAIL]", text)
    return _FRENCH_PHONE_RE.sub("[REDACTED_PHONE]", redacted)


def is_readable_native_text(
    text: str,
    *,
    min_chars: int = MIN_READABLE_NATIVE_CHARS,
    min_alpha_ratio: float = MIN_READABLE_ALPHA_RATIO,
) -> bool:
    """Return True when ``pdftotext`` output is readable prose rather than broken CMap soup.

    French DREAL PDFs occasionally ship corrupted font ``ToUnicode`` CMaps whose
    extracted text has alphabetic ratios of 0.05-0.20 vs >= 0.85 on clean prose.

    Args:
        text: Raw text returned by ``pdftotext``.
        min_chars: Minimum non-whitespace character count.
        min_alpha_ratio: Minimum ratio of Unicode alphabetic characters.

    Returns:
        True when safe to send as text instead of multimodal inline PDF.
    """
    non_ws = "".join(text.split())
    if len(non_ws) < min_chars:
        return False
    alpha_chars = sum(1 for ch in non_ws if ch.isalpha())
    return (alpha_chars / len(non_ws)) >= min_alpha_ratio


def annotate_pdf_pages(raw_text: str) -> str:
    """Insert 1-based ``=== PAGE N ===`` markers from ``pdftotext`` form feeds."""
    pages = raw_text.split("\f")
    if len(pages) > 1 and not pages[-1].strip():
        pages = pages[:-1]
    return "\n\n".join(
        f"=== PAGE {idx} ===\n{chunk.strip()}" for idx, chunk in enumerate(pages, start=1)
    )


def inspect_pdf_bytes(pdf_bytes: bytes) -> PdfInspection:
    """Inspect PDF page count and native text layer strictly via poppler stdin.

    Passes PDF bytes over stdin to constant hardcoded binary arguments
    (``["/usr/bin/pdfinfo", "-"]`` and ``["/usr/bin/pdftotext", "-", "-"]``),
    eliminating temporary files and CLI argument injection risks.

    Args:
        pdf_bytes: Validated raw PDF bytes.

    Returns:
        Populated ``PdfInspection`` dataclass.

    Raises:
        OcrExtractionError: If magic bytes, size bounds, or poppler execution fail.
    """
    if not pdf_bytes.startswith(PDF_MAGIC_BYTES):
        raise OcrExtractionError("PDF payload lacks %PDF- header.")
    size_bytes = len(pdf_bytes)
    if size_bytes == 0 or size_bytes > MAX_PDF_DOWNLOAD_BYTES:
        raise OcrExtractionError(f"PDF byte length out of bounds: {size_bytes}.")

    try:
        info_proc = subprocess.run(
            ["/usr/bin/pdfinfo", "-"],
            input=pdf_bytes,
            capture_output=True,
            check=True,
            timeout=30,
        )
        text_proc = subprocess.run(
            ["/usr/bin/pdftotext", "-", "-"],
            input=pdf_bytes,
            capture_output=True,
            check=True,
            timeout=60,
        )
    except (subprocess.SubprocessError, OSError) as exc:
        raise OcrExtractionError(f"Poppler inspection failed: {exc}") from exc

    info_stdout = info_proc.stdout.decode("utf-8", errors="replace")
    match = _PAGES_RE.search(info_stdout)
    if not match:
        raise OcrExtractionError("Could not parse page count from pdfinfo output.")
    page_count = int(match.group(1))
    if page_count <= 0:
        raise OcrExtractionError(f"Invalid PDF page count: {page_count}.")

    native_text = text_proc.stdout.decode("utf-8", errors="replace")
    non_ws_chars = len("".join(native_text.split()))
    is_scanned = (non_ws_chars / page_count) < SCANNED_CHARS_PER_PAGE_THRESHOLD
    use_native = (not is_scanned) and is_readable_native_text(native_text)
    return PdfInspection(
        size_bytes=size_bytes,
        page_count=page_count,
        native_text=native_text,
        is_scanned=is_scanned,
        use_native_text=use_native,
    )


def build_helium_ocr_payload(
    *,
    site_name: str,
    site_id: str,
    act_type: str,
    act_date: str | None,
    page_count: int,
    native_text: str,
    pdf_bytes: bytes | None,
    use_native_text: bool,
    thinking_level: str = DEFAULT_THINKING_LEVEL,
    mode: Literal["primary", "l2"] = "primary",
) -> dict[str, Any]:
    """Build a Vertex AI ``gemini-helium`` ``generateContent`` JSON payload.

    Uses ``thinkingConfig: {"thinkingLevel": "LOW"}`` (omitting legacy numeric
    ``thinkingBudget`` which triggers ``400 INVALID_ARGUMENT`` on Helium).

    Args:
        site_name: Establishment display name.
        site_id: Canonical French Code AIOT.
        act_type: Classified VigilSite ``act_type`` hint.
        act_date: Optional ISO act date hint.
        page_count: Measured PDF page count.
        native_text: Native text layer extracted by ``pdftotext``.
        pdf_bytes: Raw PDF bytes used when ``use_native_text`` is False.
        use_native_text: Whether to send text instead of inline base64 PDF.
        thinking_level: Helium reasoning level (default ``"LOW"``).
        mode: ``"primary"`` (APMD/sanction non-conformities) or ``"l2"`` (summary).

    Returns:
        JSON-serializable Vertex AI request dictionary.
    """
    normalized_level = thinking_level.strip().upper()
    if normalized_level not in _ALLOWED_THINKING_LEVELS:
        raise OcrExtractionError(f"Unsupported thinkingLevel: {thinking_level!r}.")

    context_header = (
        f"Site: {site_name} (AIOT: {site_id}, "
        f"Hint act_type: {act_type}, Hint act_date: {act_date}, Pages: {page_count})\n"
        "Extract structured JSON strictly per system instructions."
    )
    parts: list[dict[str, Any]] = [{"text": context_header}]
    if use_native_text and native_text.strip():
        annotated = annotate_pdf_pages(native_text)
        parts.append({"text": f"--- PDF TEXT ---\n{annotated[:MAX_NATIVE_TEXT_CHARS]}"})
    else:
        if not pdf_bytes:
            raise OcrExtractionError("Multimodal OCR requires raw PDF bytes.")
        if len(pdf_bytes) > MAX_PDF_DOWNLOAD_BYTES:
            raise OcrExtractionError(f"PDF exceeds inline upload cap ({len(pdf_bytes)} bytes).")
        encoded = base64.b64encode(pdf_bytes).decode("ascii")
        parts.append({"inlineData": {"mimeType": "application/pdf", "data": encoded}})

    system_prompt = _PRIMARY_SYSTEM_PROMPT if mode == "primary" else _L2_SYSTEM_PROMPT
    return {
        "systemInstruction": {"parts": [{"text": system_prompt}]},
        "contents": [{"role": "user", "parts": parts}],
        "generationConfig": {
            "temperature": 0.0,
            "responseMimeType": "application/json",
            "maxOutputTokens": 8192,
            "thinkingConfig": {"thinkingLevel": normalized_level},
        },
    }


def _build_compact_site_facts(record: dict[str, Any]) -> dict[str, Any]:
    """Extract canonical regulatory facts from a site record for hashing and synthesis.

    Deliberately excludes volatile technical metadata (``georisques_date_maj``,
    ``ai_summary*``, mirror paths) so cosmetic updates never trigger LLM calls.
    """
    classification = record.get("classification")
    cls_dict = classification if isinstance(classification, dict) else {}
    enforcement = record.get("enforcement_status")
    enf_dict = enforcement if isinstance(enforcement, dict) else {}
    financial = record.get("financial_exposure")
    fin_dict = financial if isinstance(financial, dict) else {}
    stats = record.get("site_stats")
    stats_dict = stats if isinstance(stats, dict) else {}
    location = record.get("location")
    loc_dict = location if isinstance(location, dict) else {}

    ncs_clean: list[dict[str, Any]] = []
    for nc in record.get("non_conformities") or []:
        if not isinstance(nc, dict):
            continue
        ncs_clean.append(
            {
                "category": str(nc.get("category") or ""),
                "severity": str(nc.get("severity") or ""),
                "summary": str(nc.get("summary") or "")[:300],
                "deadline": nc.get("compliance_deadline_date"),
                "months": nc.get("compliance_deadline_months"),
            }
        )

    timeline_clean: list[dict[str, Any]] = []
    for ev in record.get("timeline") or []:
        if not isinstance(ev, dict):
            continue
        ocr = ev.get("ocr_summary")
        ocr_dict = ocr if isinstance(ocr, dict) else {}
        summary = ocr_dict.get("summary") if "summary" in ocr_dict else ev.get("summary")
        followup = (
            ocr_dict.get("inspector_followup")
            if "inspector_followup" in ocr_dict
            else ev.get("inspector_followup")
        )
        major_nc = (
            ocr_dict.get("major_non_conformities_count")
            if "major_non_conformities_count" in ocr_dict
            else ev.get("major_non_conformities_count")
        )
        timeline_clean.append(
            {
                "date": str(ev.get("date") or ""),
                "act_type": str(ev.get("act_type") or ""),
                "title": str(ev.get("title") or "")[:120],
                "summary": str(summary or "")[:240] if summary else "",
                "followup": str(followup or ""),
                "major_nc": major_nc,
            }
        )
    timeline_clean.sort(
        key=lambda item: (item["date"], item["act_type"], item["title"], item["summary"]),
        reverse=True,
    )

    return {
        "site_id": str(record.get("site_id") or ""),
        "name": str(record.get("establishment_name") or record.get("name") or ""),
        "city": str(loc_dict.get("municipality") or ""),
        "dept": str(loc_dict.get("department") or ""),
        "regime": str(cls_dict.get("regime") or ""),
        "seveso": str(cls_dict.get("seveso_status") or ""),
        "is_ied": bool(cls_dict.get("is_ied", False)),
        "act_type": str(record.get("act_type") or ""),
        "act_date": record.get("act_date"),
        "status_code": str(enf_dict.get("code") or "NONE"),
        "earliest_deadline_date": enf_dict.get("earliest_deadline_date"),
        "lifted_date": enf_dict.get("lifted_date"),
        "sanction_date": enf_dict.get("sanction_date"),
        "suspension_risk": bool(fin_dict.get("suspension_risk", False)),
        "has_fine_or_astreinte": bool(fin_dict.get("has_fine_or_astreinte", False)),
        "administrative_fine_eur": fin_dict.get("administrative_fine_eur"),
        "daily_astreinte_eur": fin_dict.get("daily_astreinte_eur"),
        "stats": {
            "inspections_total": stats_dict.get("inspections_total", 0),
            "acts_total": stats_dict.get("acts_total", 0),
            "apmd_total": stats_dict.get("apmd_total", 0),
            "lifting_total": stats_dict.get("lifting_total", 0),
            "sanction_total": stats_dict.get("sanction_total", 0),
        },
        "non_conformities": ncs_clean,
        "timeline": timeline_clean,
    }


def compute_site_history_fingerprint(record: dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 fingerprint of a site's regulatory events.

    Changes ONLY when a real regulatory event, status, prescription, or OCR
    summary changes — never on cosmetic ``dateMaj`` metadata ticks.

    Args:
        record: Raw or merged site dictionary.

    Returns:
        64-character lowercase hexadecimal SHA-256 digest.
    """
    facts = _build_compact_site_facts(record)
    canonical = json.dumps(facts, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _extract_iso_year(raw: Any) -> int | None:
    """Return 4-digit year from an ISO date prefix or ``None``."""
    if not isinstance(raw, str) or len(raw.strip()) < 4:
        return None
    head = raw.strip()[:4]
    return int(head) if head.isdigit() else None


def is_site_eligible_for_llm_summary(
    record: dict[str, Any],
    *,
    min_enforcement_year: int = 2025,
) -> bool:
    """Return True under Option A when a site has >= 1 recent ICPE Enforcement act.

    Sites with zero enforcement acts (or only historical acts strictly older
    than ``min_enforcement_year``) keep the free deterministic summary.

    Args:
        record: Raw or merged site dictionary.
        min_enforcement_year: Earliest enforcement year triggering LLM synthesis.

    Returns:
        True when the site qualifies for ``gemini-helium`` synthesis.
    """
    enf = record.get("enforcement_status")
    if (
        isinstance(enf, dict)
        and str(enf.get("code") or "").upper() in _ENFORCEMENT_STATUS_CODES_FOR_SUMMARY
    ):
        return True
    act_type = str(record.get("act_type") or "").upper()
    act_year = _extract_iso_year(record.get("act_date"))
    if act_type in _ENFORCEMENT_ACT_TYPES_FOR_SUMMARY:
        if act_year is None or act_year >= min_enforcement_year:
            return True
    if record.get("non_conformities") and (act_year is None or act_year >= min_enforcement_year):
        return True
    for ev in record.get("timeline") or []:
        if not isinstance(ev, dict):
            continue
        if str(ev.get("act_type") or "").upper() not in _ENFORCEMENT_ACT_TYPES_FOR_SUMMARY:
            continue
        ev_year = _extract_iso_year(ev.get("date"))
        if ev_year is None or ev_year >= min_enforcement_year:
            return True
    return False


def build_helium_filedata_ocr_payload(
    *,
    site_name: str,
    site_id: str,
    act_type: str,
    act_date: str | None,
    gcs_uri: str,
    thinking_level: str = DEFAULT_THINKING_LEVEL,
    mode: Literal["primary", "l2"] = "primary",
) -> dict[str, Any]:
    """Build a Vertex AI Batch OCR request referencing a GCS PDF via ``fileData``.

    Reuses the exact production system prompts, ``maxOutputTokens=8192``, and
    ``thinkingConfig`` from ``build_helium_ocr_payload``.
    """
    normalized_level = thinking_level.strip().upper()
    if normalized_level not in _ALLOWED_THINKING_LEVELS:
        raise OcrExtractionError(f"Unsupported thinkingLevel: {thinking_level!r}.")
    if not gcs_uri.startswith("gs://"):
        raise OcrExtractionError(f"Invalid GCS URI for fileData: {gcs_uri!r}.")

    system_prompt = _PRIMARY_SYSTEM_PROMPT if mode == "primary" else _L2_SYSTEM_PROMPT
    user_header = (
        f"Établissement: {site_name} (Code AIOT: {site_id})\n"
        f"Type d'acte attendu: {act_type}\n"
        f"Date d'acte Géorisques: {act_date or 'inconnue'}\n"
        "Document: PDF officiel Géorisques (analyser chaque page et indiquer source_pdf_page).\n"
    )
    return {
        "systemInstruction": {"parts": [{"text": system_prompt}]},
        "contents": [
            {
                "role": "user",
                "parts": [
                    {"text": user_header},
                    {"fileData": {"mimeType": "application/pdf", "fileUri": gcs_uri}},
                ],
            }
        ],
        "generationConfig": {
            "temperature": 0.0,
            "responseMimeType": "application/json",
            "maxOutputTokens": 8192,
            "thinkingConfig": {"thinkingLevel": normalized_level},
        },
    }


def parse_and_validate_ocr_response(
    response_json: dict[str, Any],
    *,
    mode: Literal["primary", "l2"] = "primary",
) -> dict[str, Any]:
    """Parse and PII-sanitize a Vertex AI ``generateContent`` or Batch response."""
    try:
        parts = response_json["candidates"][0]["content"]["parts"]
        text_chunks = [
            str(part["text"])
            for part in parts
            if isinstance(part, dict) and isinstance(part.get("text"), str)
        ]
        parsed = json.loads(_strip_json_fences("".join(text_chunks)))
    except (KeyError, IndexError, TypeError, ValueError) as exc:
        raise OcrExtractionError(f"Unparseable Gemini Helium response: {exc}") from exc

    if not isinstance(parsed, dict):
        raise OcrExtractionError("Gemini Helium output root must be a JSON object.")
    if mode == "primary":
        return _sanitize_primary_extraction(parsed)
    return _sanitize_l2_extraction(parsed)


def parse_and_validate_summary_response(response_json: dict[str, Any]) -> str:
    """Parse and PII-sanitize a Vertex AI site-summary response."""
    try:
        parts = response_json["candidates"][0]["content"]["parts"]
        text_chunks = [
            str(part["text"])
            for part in parts
            if isinstance(part, dict) and isinstance(part.get("text"), str)
        ]
        parsed = json.loads(_strip_json_fences("".join(text_chunks)))
    except (KeyError, IndexError, TypeError, ValueError) as exc:
        raise OcrExtractionError(f"Unparseable Gemini Helium summary response: {exc}") from exc

    if not isinstance(parsed, dict):
        raise OcrExtractionError("Gemini Helium summary root must be a JSON object.")
    raw_summary = parsed.get("summary")
    if not isinstance(raw_summary, str) or not raw_summary.strip():
        raise OcrExtractionError("Gemini Helium returned an empty site summary.")
    cleaned = strip_pii(" ".join(raw_summary.split()))
    if len(cleaned) > MAX_AI_SUMMARY_CHARS:
        cleaned = cleaned[: MAX_AI_SUMMARY_CHARS - 1].rstrip() + "…"
    return cleaned


def build_site_summary_payload(
    record: dict[str, Any],
    *,
    thinking_level: str = DEFAULT_SUMMARY_THINKING_LEVEL,
) -> dict[str, Any]:
    """Build a compact text-only ``gemini-helium`` (MINIMAL) synthesis payload.

    Sends strictly pre-extracted structured JSON (capped at the 10 most recent
    timeline events, never raw PDFs) to bound input cost to ~0.0025 USD/call.

    Args:
        record: Site record dictionary with extracted non-conformities/timeline.
        thinking_level: Reasoning level (default ``"MINIMAL"``).

    Returns:
        JSON-serializable Vertex AI request body.
    """
    normalized_level = thinking_level.strip().upper()
    if normalized_level not in _ALLOWED_THINKING_LEVELS:
        raise OcrExtractionError(f"Unsupported thinkingLevel: {thinking_level!r}.")

    facts = _build_compact_site_facts(record)
    facts["timeline"] = list(facts["timeline"])[:MAX_SUMMARY_TIMELINE_EVENTS]
    facts_json = json.dumps(facts, ensure_ascii=False, separators=(",", ":"))

    return {
        "systemInstruction": {"parts": [{"text": _SUMMARY_SYSTEM_PROMPT}]},
        "contents": [
            {
                "role": "user",
                "parts": [
                    {
                        "text": (
                            "Rédige la synthèse factuelle de l'historique ICPE de cet "
                            f"établissement à partir du JSON ci-dessous :\n{facts_json}"
                        )
                    }
                ],
            }
        ],
        "generationConfig": {
            "temperature": 0.0,
            "responseMimeType": "application/json",
            "maxOutputTokens": 512,
            "thinkingConfig": {"thinkingLevel": normalized_level},
        },
    }


def _strip_json_fences(raw_text: str) -> str:
    """Remove optional Markdown JSON fences around model output."""
    cleaned = raw_text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```[a-zA-Z]*\n?", "", cleaned)
        cleaned = re.sub(r"\n?```$", "", cleaned)
    return cleaned.strip()


def _sanitize_primary_extraction(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize and PII-strip primary APMD/sanction extraction output."""
    raw_act = str(raw.get("act_type") or "APMD_FORMAL_NOTICE")
    act_type = raw_act if raw_act in VALID_ACT_TYPES else "APMD_FORMAL_NOTICE"

    raw_date = raw.get("act_date")
    act_date = raw_date if isinstance(raw_date, str) and _ISO_DATE_RE.match(raw_date) else None

    clean_ncs: list[dict[str, Any]] = []
    for item in raw.get("non_conformities") or []:
        if not isinstance(item, dict):
            continue
        cat = str(item.get("category") or "OTHER")
        if cat not in VALID_CATEGORIES:
            cat = "OTHER"
        sev = str(item.get("severity") or "MAJOR")
        if sev not in VALID_SEVERITIES:
            sev = "MAJOR"
        dl_date = item.get("compliance_deadline_date")
        if not isinstance(dl_date, str) or not _ISO_DATE_RE.match(dl_date):
            dl_date = None
        dl_months = item.get("compliance_deadline_months")
        months_val = (
            dl_months
            if isinstance(dl_months, int) and not isinstance(dl_months, bool) and dl_months >= 0
            else None
        )
        raw_page = item.get("source_pdf_page")
        page_val = (
            raw_page
            if isinstance(raw_page, int) and not isinstance(raw_page, bool) and raw_page >= 1
            else None
        )
        ref_art = item.get("referenced_article")
        clean_ncs.append(
            {
                "category": cat,
                "severity": sev,
                "summary": strip_pii(" ".join(str(item.get("summary") or "").split()))[:1500],
                "compliance_deadline_date": dl_date,
                "compliance_deadline_months": months_val,
                "referenced_article": (
                    strip_pii(" ".join(str(ref_art).split()))[:300] if ref_art else None
                ),
                "source_pdf_page": page_val,
            }
        )

    fin = raw.get("financial_exposure")
    fin_dict = fin if isinstance(fin, dict) else {}
    excerpt = raw.get("verbatim_excerpt")
    return {
        "act_type": act_type,
        "act_date": act_date,
        "non_conformities": clean_ncs,
        "financial_exposure": {
            "has_fine_or_astreinte": bool(fin_dict.get("has_fine_or_astreinte", False)),
            "administrative_fine_eur": fin_dict.get("administrative_fine_eur"),
            "daily_astreinte_eur": fin_dict.get("daily_astreinte_eur"),
            "suspension_risk": bool(fin_dict.get("suspension_risk", False)),
        },
        "verbatim_excerpt": strip_pii(" ".join(str(excerpt).split()))[:300] if excerpt else None,
    }


def _sanitize_l2_extraction(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize and PII-strip Level 2 inspection/lifting/sanction OCR summary."""
    summary = strip_pii(" ".join(str(raw.get("summary") or "").split()))[:240]
    followup_raw = str(raw.get("inspector_followup") or "UNKNOWN").strip().upper()
    followup = followup_raw if followup_raw in VALID_INSPECTOR_FOLLOWUPS else "UNKNOWN"
    themes: list[str] = []
    for entry in raw.get("themes") or []:
        cleaned = strip_pii(" ".join(str(entry).split()))[:60]
        if cleaned and cleaned not in themes:
            themes.append(cleaned)
        if len(themes) >= 3:
            break

    raw_lifted = raw.get("lifted_apmd_date")
    lifted_date = (
        raw_lifted if isinstance(raw_lifted, str) and _ISO_DATE_RE.match(raw_lifted) else None
    )
    raw_major = raw.get("major_non_conformities_count")
    major = (
        raw_major
        if isinstance(raw_major, int) and not isinstance(raw_major, bool) and raw_major >= 0
        else None
    )
    raw_minor = raw.get("minor_observations_count")
    minor = (
        raw_minor
        if isinstance(raw_minor, int) and not isinstance(raw_minor, bool) and raw_minor >= 0
        else None
    )
    raw_page = raw.get("source_pdf_page")
    page = (
        raw_page
        if isinstance(raw_page, int) and not isinstance(raw_page, bool) and raw_page >= 1
        else None
    )
    return {
        "summary": summary,
        "major_non_conformities_count": major,
        "minor_observations_count": minor,
        "inspector_followup": followup,
        "themes": themes,
        "lifted_apmd_date": lifted_date,
        "sanction_amount_eur": raw.get("sanction_amount_eur"),
        "daily_astreinte_eur": raw.get("daily_astreinte_eur"),
        "source_pdf_page": page,
    }


class VertexGeminiOcrClient:
    """Budget-capped Vertex AI Gemini Helium OCR client using IAM/ADC or API key."""

    def __init__(
        self,
        *,
        project_id: str = "marble-fund",
        location: str = DEFAULT_VERTEX_LOCATION,
        model: str = DEFAULT_GEMINI_MODEL,
        thinking_level: str = DEFAULT_THINKING_LEVEL,
        endpoint_mode: Literal["vertex-adc", "vertex-express"] = DEFAULT_ENDPOINT_MODE,
        api_key: str | None = None,
        max_cost_usd: float = 2.0,
        timeout_seconds: float = 90.0,
        max_retries: int = 3,
        http_client: httpx.Client | None = None,
        token_provider: Callable[[], str] | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        """Initialize the Vertex AI Gemini Helium OCR client.

        Args:
            project_id: GCP project hosting Vertex AI quota (``marble-fund``).
            location: Vertex AI location (``global`` verified for ``gemini-helium``).
            model: Gemini model identifier (default ``gemini-helium``).
            thinking_level: Reasoning level (default ``LOW``).
            endpoint_mode: ``"vertex-adc"`` (IAM OAuth Bearer) or ``"vertex-express"``.
            api_key: Optional Vertex Express API key (only used in ``vertex-express``).
            max_cost_usd: Hard USD ceiling enforced prior to every API call.
            timeout_seconds: HTTP timeout in seconds.
            max_retries: Retry attempts on transient 429/5xx errors.
            http_client: Optional injected ``httpx.Client`` for testing.
            token_provider: Optional callable returning an OAuth access token.
            sleep_fn: Injectable sleep callable for testing.
        """
        if not _MODEL_NAME_RE.fullmatch(model):
            raise OcrExtractionError(f"Invalid Gemini model identifier: {model!r}.")
        if not _LOCATION_RE.fullmatch(location):
            raise OcrExtractionError(f"Invalid Vertex AI location: {location!r}.")
        if endpoint_mode == "vertex-adc" and not _PROJECT_RE.fullmatch(project_id):
            raise OcrExtractionError(f"Invalid GCP project ID: {project_id!r}.")

        self.project_id = project_id
        self.location = location
        self.model = model
        self.thinking_level = thinking_level.strip().upper()
        self.endpoint_mode = endpoint_mode
        self._api_key = (api_key or os.environ.get("GEMINI_API_KEY", "")).strip()
        self.max_cost_usd = max(0.0, max_cost_usd)
        self._max_retries = max(1, max_retries)
        self._owns_client = http_client is None
        self._client = (
            http_client
            if http_client is not None
            else httpx.Client(follow_redirects=False, timeout=timeout_seconds)
        )
        self._token_provider = token_provider
        self._credentials: Any | None = None
        self._sleep = sleep_fn
        self._lock = threading.Lock()

        self.calls_made: int = 0
        self.prompt_tokens: int = 0
        self.output_tokens: int = 0
        self.total_cost_usd: float = 0.0

    def close(self) -> None:
        """Close owned HTTP client resources."""
        if self._owns_client:
            self._client.close()

    def _build_endpoint_url(self) -> str:
        """Build the validated Vertex AI generateContent HTTPS endpoint URL."""
        if self.endpoint_mode == "vertex-express":
            return (
                f"https://aiplatform.googleapis.com/v1/publishers/google/models/"
                f"{self.model}:generateContent"
            )
        host = (
            "aiplatform.googleapis.com"
            if self.location == "global"
            else f"{self.location}-aiplatform.googleapis.com"
        )
        return (
            f"https://{host}/v1/projects/{self.project_id}/locations/{self.location}/"
            f"publishers/google/models/{self.model}:generateContent"
        )

    def _get_auth_headers(self) -> dict[str, str]:
        """Build Vertex AI authentication headers without leaking secrets to URLs."""
        if self.endpoint_mode == "vertex-express":
            if not self._api_key:
                raise OcrExtractionError("GEMINI_API_KEY is required in vertex-express mode.")
            return {
                "Content-Type": "application/json",
                "x-goog-api-key": self._api_key,
            }

        if self._token_provider is not None:
            token = self._token_provider()
        else:
            with self._lock:
                if self._credentials is None:
                    creds, _ = google.auth.default(
                        scopes=["https://www.googleapis.com/auth/cloud-platform"]
                    )
                    self._credentials = creds
                if not self._credentials.valid or not self._credentials.token:
                    self._credentials.refresh(google.auth.transport.requests.Request())
                token = str(self._credentials.token or "")
        if not token:
            raise OcrExtractionError("Unable to acquire Vertex AI ADC OAuth token.")
        return {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
        }

    def _check_budget_before_call(self, *, reserve_usd: float) -> None:
        """Abort before issuing a paid call if remaining budget is below reserve."""
        with self._lock:
            if self.total_cost_usd + reserve_usd > self.max_cost_usd:
                raise BudgetExhaustedError(
                    f"OCR budget ceiling reached (${self.total_cost_usd:.4f} / "
                    f"${self.max_cost_usd:.2f})."
                )

    def _invoke_generate_content(
        self,
        payload: dict[str, Any],
        *,
        reserve_usd: float,
    ) -> dict[str, Any]:
        """Execute a budget-checked, retried Vertex AI generateContent JSON call."""
        self._check_budget_before_call(reserve_usd=reserve_usd)
        url = self._build_endpoint_url()
        headers = self._get_auth_headers()

        response_json: dict[str, Any] | None = None
        last_detail = "unknown error"
        for attempt in range(1, self._max_retries + 1):
            try:
                response = self._client.post(url, headers=headers, json=payload)
            except httpx.HTTPError as exc:
                last_detail = str(exc)
                if attempt < self._max_retries:
                    self._sleep(1.5 * (2 ** (attempt - 1)))
                    continue
                raise OcrExtractionError(f"Vertex AI request failed: {last_detail}") from exc

            if response.status_code in _RETRYABLE_STATUS_CODES:
                last_detail = f"HTTP {response.status_code}"
                if attempt < self._max_retries:
                    self._sleep(1.5 * (2 ** (attempt - 1)))
                    continue
                raise OcrExtractionError(f"Vertex AI returned {last_detail} after retries.")

            if response.status_code != 200:
                snippet = response.text[:250]
                raise OcrExtractionError(f"Vertex AI HTTP {response.status_code}: {snippet}")

            try:
                response_json = response.json()
            except ValueError as exc:
                raise OcrExtractionError("Vertex AI returned invalid JSON.") from exc
            break

        if not isinstance(response_json, dict):
            raise OcrExtractionError(f"Vertex AI request failed: {last_detail}")

        usage = response_json.get("usageMetadata")
        with self._lock:
            if isinstance(usage, dict):
                p_tok = int(usage.get("promptTokenCount") or 0)
                c_tok = int(usage.get("candidatesTokenCount") or 0)
                t_tok = int(usage.get("thoughtsTokenCount") or 0)
                out_tok = c_tok + t_tok
                self.prompt_tokens += p_tok
                self.output_tokens += out_tok
                self.total_cost_usd += (p_tok / 1_000_000.0) * HELIUM_INPUT_USD_PER_1M + (
                    out_tok / 1_000_000.0
                ) * HELIUM_OUTPUT_USD_PER_1M
            self.calls_made += 1

        try:
            parts = response_json["candidates"][0]["content"]["parts"]
            text_chunks = [
                str(part["text"])
                for part in parts
                if isinstance(part, dict) and isinstance(part.get("text"), str)
            ]
            parsed = json.loads(_strip_json_fences("".join(text_chunks)))
        except (KeyError, IndexError, TypeError, ValueError) as exc:
            raise OcrExtractionError(f"Unparseable Gemini Helium response: {exc}") from exc

        if not isinstance(parsed, dict):
            raise OcrExtractionError("Gemini Helium output root must be a JSON object.")
        return parsed

    def extract_json(
        self,
        payload: dict[str, Any],
        *,
        mode: Literal["primary", "l2"] = "primary",
    ) -> dict[str, Any]:
        """Invoke Vertex AI Gemini Helium and return PII-stripped structured JSON."""
        parsed = self._invoke_generate_content(
            payload,
            reserve_usd=ESTIMATED_MAX_CALL_RESERVE_USD,
        )
        if mode == "primary":
            return _sanitize_primary_extraction(parsed)
        return _sanitize_l2_extraction(parsed)

    def generate_site_summary(
        self,
        record: dict[str, Any],
        *,
        thinking_level: str = DEFAULT_SUMMARY_THINKING_LEVEL,
    ) -> str:
        """Generate a PII-stripped French factual site history synthesis via Helium.

        Args:
            record: Canonical site record containing structured Géorisques events.
            thinking_level: Reasoning level (default ``"MINIMAL"``).

        Returns:
            Concise factual French synthesis string (bounded to 700 chars).

        Raises:
            BudgetExhaustedError: If shared per-run USD ceiling is reached.
            OcrExtractionError: If Vertex AI returns an empty or malformed summary.
        """
        payload = build_site_summary_payload(record, thinking_level=thinking_level)
        parsed = self._invoke_generate_content(
            payload,
            reserve_usd=ESTIMATED_MAX_SUMMARY_RESERVE_USD,
        )
        raw_summary = parsed.get("summary")
        if not isinstance(raw_summary, str) or not raw_summary.strip():
            raise OcrExtractionError("Gemini Helium returned an empty site summary.")
        cleaned = strip_pii(" ".join(raw_summary.split()))
        if len(cleaned) > MAX_AI_SUMMARY_CHARS:
            cleaned = cleaned[: MAX_AI_SUMMARY_CHARS - 1].rstrip() + "…"
        return cleaned
