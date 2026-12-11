"""Gemini REST API structured extractor for the 30-site VigilSite sample.

Reads the gitignored manifest_30.json produced by probe_and_fetch.py, sends
each native PDF's text (or inline base64 PDF bytes for scanned documents) to
the Gemini generateContent REST API using the x-goog-api-key header, strips
incidental PII, validates every row against VigilSite's schema.json contract,
and exports sample.json, sample.csv, and review_checklist.md.
"""

from __future__ import annotations

import argparse
import base64
import csv
import json
import os
import re
import subprocess
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

VERTEX_EXPRESS_API_BASE = "https://aiplatform.googleapis.com/v1/publishers/google/models"
AI_STUDIO_API_BASE = "https://generativelanguage.googleapis.com/v1beta/models"
ENDPOINT_BASES: dict[str, str] = {
    "vertex-express": VERTEX_EXPRESS_API_BASE,
    "ai-studio": AI_STUDIO_API_BASE,
}
DEFAULT_GEMINI_ENDPOINT = "vertex-express"
DEFAULT_GEMINI_MODEL = "gemini-3.5-flash"
PDFTOTEXT_BIN = "/usr/bin/pdftotext"
MAX_NATIVE_TEXT_CHARS = 45_000
MAX_INLINE_PDF_BYTES = 18 * 1024 * 1024

_MODEL_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_FRENCH_PHONE_RE = re.compile(r"(?<!\d)(?:\+33\s*[1-9]|0[1-9])(?:[\s.-]?\d{2}){4}(?!\d)")
_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

VALID_ACT_TYPES = frozenset(
    {
        "APMD_FORMAL_NOTICE",
        "SANCTION_FINE_OR_SUSPENSION",
        "INSPECTION_REPORT",
        "APC_COMPLEMENTARY_ORDER",
        "AUTHORIZATION_ORDER",
        "LIFTING_ORDER",
    }
)
VALID_CATEGORIES = frozenset(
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
VALID_SEVERITIES = frozenset({"CRITICAL", "MAJOR", "MINOR"})
_SEVERITY_RANK = {"CRITICAL": 3, "MAJOR": 2, "MINOR": 1}

_SYSTEM_PROMPT = """You extract structured French ICPE industrial regulatory acts into strict JSON.
Return ONLY a single JSON object with these exact keys:
{
  "act_type": one of [
    "APMD_FORMAL_NOTICE", "SANCTION_FINE_OR_SUSPENSION", "INSPECTION_REPORT",
    "APC_COMPLEMENTARY_ORDER", "AUTHORIZATION_ORDER", "LIFTING_ORDER"
  ],
  "act_date": "YYYY-MM-DD" or null,
  "parent_group_name": string or null (ONLY if explicitly mentioned in the document),
  "non_conformities": [
    {
      "category": one of [
        "FIRE_SAFETY_SPRINKLER", "RETENTION_CONTAINMENT", "WATER_DISCHARGE_VLE",
        "AIR_EMISSIONS_VLE", "PFAS_HAZARDOUS_SUBSTANCES", "UNLABELED_OR_ILLEGAL_STORAGE",
        "WASTE_MANAGEMENT", "NOISE_NUISANCE", "ADMINISTRATIVE_DECLARATION", "OTHER"
      ],
      "severity": one of ["CRITICAL", "MAJOR", "MINOR"],
      "summary": concise factual summary (FR or EN) with ZERO personal names/emails/phones,
      "compliance_deadline_date": "YYYY-MM-DD" or null,
      "compliance_deadline_months": number or null,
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
  "verbatim_excerpt": short exact quote (<= 300 chars) with ZERO personal PII or null
}
Rules:
- Never hallucinate non-conformities, fines, or deadlines not explicitly stated in the PDF.
- If an inspection report found zero non-conformities, return an empty non_conformities list.
- Strip any inspector, prefect, or resident personal names, emails, and phone numbers.
"""


class GeminiExtractionError(Exception):
    """Raised when loading credentials or calling the Gemini REST API fails."""


class SchemaValidationError(Exception):
    """Raised when an extracted record fails VigilSite schema validation."""


def load_api_key(env_path: Path | None = None) -> str:
    """Load GEMINI_API_KEY from process environment or local .env file.

    Args:
        env_path: Optional path to a .env file (defaults to ./.env).

    Returns:
        Non-empty Gemini API key string.

    Raises:
        GeminiExtractionError: If GEMINI_API_KEY is missing or empty.
    """
    from_env = os.environ.get("GEMINI_API_KEY", "").strip()
    if from_env:
        return from_env

    dotenv = env_path or Path(".env")
    if dotenv.is_file():
        for raw_line in dotenv.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            if key.strip() == "GEMINI_API_KEY":
                cleaned = value.strip().strip("'\"")
                if cleaned:
                    return cleaned

    raise GeminiExtractionError("GEMINI_API_KEY not found in environment or .env file.")


def strip_pii(text: str) -> str:
    """Redact incidental personal emails and French phone numbers from free text.

    Args:
        text: Unsanitized text extracted from an administrative PDF.

    Returns:
        Text with emails and French telephone numbers replaced by redaction tags.
    """
    redacted = _EMAIL_RE.sub("[REDACTED_EMAIL]", text)
    return _FRENCH_PHONE_RE.sub("[REDACTED_PHONE]", redacted)


def annotate_pdf_pages(raw_text: str) -> str:
    """Insert explicit 1-based page markers from pdftotext form-feed separators.

    Args:
        raw_text: Raw pdftotext output where pages are delimited by '\\f'.

    Returns:
        Text prefixed with '=== PAGE N ===' markers so LLM citations stay accurate.
    """
    pages = raw_text.split("\f")
    # pdftotext emits a trailing form-feed after the final page; drop empty tail.
    if len(pages) > 1 and not pages[-1].strip():
        pages = pages[:-1]
    return "\n\n".join(f"=== PAGE {idx} ===\n{chunk.strip()}" for idx, chunk in enumerate(pages, 1))


def build_gemini_request_payload(
    manifest_record: dict[str, Any],
    pdf_text: str | None,
    pdf_bytes: bytes | None,
    thinking_budget: int | None = None,
) -> dict[str, Any]:
    """Build a Gemini generateContent JSON request payload for one ICPE PDF.

    Sends extracted plain text for native PDFs to reduce token cost and latency,
    falling back to inline base64 PDF multimodal OCR for scanned PDFs.

    Args:
        manifest_record: Site and document metadata from manifest JSON.
        pdf_text: Text extracted by pdftotext (may be empty for scanned PDFs).
        pdf_bytes: Raw PDF file bytes for scanned fallback.
        thinking_budget: Optional token cap for Gemini thinkingConfig to bound
            reasoning token cost on factual extraction.

    Returns:
        JSON-serializable request body for Gemini generateContent.

    Raises:
        GeminiExtractionError: If neither usable text nor bounded PDF bytes exist.
    """
    doc_meta = manifest_record.get("selected_document") or {}
    pdf_meta = manifest_record.get("pdf_metrics") or {}
    is_scanned = bool(pdf_meta.get("is_scanned"))

    context_header = (
        f"Site: {manifest_record.get('establishment_name')} "
        f"(AIOT: {manifest_record.get('site_id')}, "
        f"Hint act_type: {doc_meta.get('act_type')}, "
        f"Hint act_date: {doc_meta.get('act_date')}, "
        f"Pages: {pdf_meta.get('page_count')})\n"
        "Extract structured fields according to the system instructions."
    )

    parts: list[dict[str, Any]] = [{"text": context_header}]
    if not is_scanned and pdf_text and pdf_text.strip():
        annotated = annotate_pdf_pages(pdf_text)
        parts.append({"text": f"--- PDF TEXT ---\n{annotated[:MAX_NATIVE_TEXT_CHARS]}"})
    else:
        if not pdf_bytes:
            raise GeminiExtractionError("Scanned PDF requires raw bytes for multimodal OCR.")
        if len(pdf_bytes) > MAX_INLINE_PDF_BYTES:
            raise GeminiExtractionError(
                f"PDF too large for inline Gemini upload ({len(pdf_bytes)} bytes)."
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
        "systemInstruction": {"parts": [{"text": _SYSTEM_PROMPT}]},
        "contents": [{"role": "user", "parts": parts}],
        "generationConfig": generation_config,
    }


def _strip_json_fences(raw_text: str) -> str:
    """Remove optional ```json ... ``` wrappers from model output."""
    cleaned = raw_text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```[a-zA-Z]*\n?", "", cleaned)
        cleaned = re.sub(r"\n?```$", "", cleaned)
    return cleaned.strip()


def call_gemini_api_with_usage(
    payload: dict[str, Any],
    api_key: str,
    model: str = DEFAULT_GEMINI_MODEL,
    endpoint: str = DEFAULT_GEMINI_ENDPOINT,
    timeout: float = 90.0,
    max_retries: int = 3,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Call Gemini generateContent REST API and return parsed JSON + usageMetadata.

    Retries transient HTTP 429/5xx and socket errors with exponential backoff.

    Args:
        payload: Request body produced by build_gemini_request_payload.
        api_key: Gemini API key passed strictly via x-goog-api-key header.
        model: Gemini model identifier (allow-listed characters only).
        endpoint: API backend selector ('vertex-express' or 'ai-studio').
        timeout: HTTP timeout in seconds.
        max_retries: Number of attempts on transient failures.

    Returns:
        Tuple of (parsed_json_object, usage_metadata_dict).

    Raises:
        GeminiExtractionError: On invalid model/endpoint, HTTP failure, or bad JSON.
    """
    if not _MODEL_NAME_RE.match(model):
        raise GeminiExtractionError(f"Invalid Gemini model identifier: {model!r}")
    if endpoint not in ENDPOINT_BASES:
        raise GeminiExtractionError(f"Unsupported Gemini endpoint: {endpoint!r}")

    url = f"{ENDPOINT_BASES[endpoint]}/{model}:generateContent"
    body = json.dumps(payload).encode("utf-8")
    # Pass the secret in the x-goog-api-key header rather than a URL query
    # parameter so credentials never leak into URL logs or traces.
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "x-goog-api-key": api_key,
        },
        method="POST",
    )

    response_json: dict[str, Any] | None = None
    last_exc: Exception | None = None
    attempts = max(1, max_retries)
    for attempt in range(attempts):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                response_json = json.loads(resp.read().decode("utf-8"))
                break
        except urllib.error.HTTPError as exc:
            last_exc = exc
            if exc.code in {429, 500, 502, 503, 504} and attempt < attempts - 1:
                time.sleep(1.5 * (2**attempt))
                continue
            error_snippet = (
                exc.read().decode("utf-8", errors="replace")[:300]
                if exc.fp is not None
                else str(exc.reason)
            )
            raise GeminiExtractionError(f"Gemini HTTP {exc.code}: {error_snippet}") from exc
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            last_exc = exc
            if attempt < attempts - 1:
                time.sleep(1.5 * (2**attempt))
                continue
            raise GeminiExtractionError(f"Gemini API request failed: {exc}") from exc

    if response_json is None:
        raise GeminiExtractionError(f"Gemini API request failed after retries: {last_exc}")

    try:
        text = response_json["candidates"][0]["content"]["parts"][0]["text"]
        parsed = json.loads(_strip_json_fences(text))
    except (KeyError, IndexError, TypeError, json.JSONDecodeError) as exc:
        raise GeminiExtractionError(f"Unparseable Gemini response structure: {exc}") from exc

    if not isinstance(parsed, dict):
        raise GeminiExtractionError("Gemini output root must be a JSON object.")
    usage = response_json.get("usageMetadata")
    return parsed, usage if isinstance(usage, dict) else {}


def call_gemini_api(
    payload: dict[str, Any],
    api_key: str,
    model: str = DEFAULT_GEMINI_MODEL,
    endpoint: str = DEFAULT_GEMINI_ENDPOINT,
    timeout: float = 90.0,
) -> dict[str, Any]:
    """Call Gemini generateContent REST API and return only the parsed JSON payload."""
    parsed, _ = call_gemini_api_with_usage(
        payload=payload,
        api_key=api_key,
        model=model,
        endpoint=endpoint,
        timeout=timeout,
    )
    return parsed


def _sanitize_non_conformity(raw_item: dict[str, Any]) -> dict[str, Any]:
    """Normalize and PII-strip one non_conformity item."""
    category = str(raw_item.get("category") or "OTHER")
    if category not in VALID_CATEGORIES:
        category = "OTHER"
    severity = str(raw_item.get("severity") or "MINOR")
    if severity not in VALID_SEVERITIES:
        severity = "MINOR"

    deadline_date = raw_item.get("compliance_deadline_date")
    if isinstance(deadline_date, str) and not _ISO_DATE_RE.match(deadline_date):
        deadline_date = None

    raw_page = raw_item.get("source_pdf_page")
    page_num = raw_page if isinstance(raw_page, int) and raw_page >= 1 else None

    return {
        "category": category,
        "severity": severity,
        "summary": strip_pii(str(raw_item.get("summary") or "").strip()),
        "compliance_deadline_date": deadline_date,
        "compliance_deadline_months": raw_item.get("compliance_deadline_months"),
        "referenced_article": (
            strip_pii(str(raw_item["referenced_article"]).strip())
            if raw_item.get("referenced_article")
            else None
        ),
        "source_pdf_page": page_num,
    }


def normalize_and_validate_record(
    manifest_record: dict[str, Any],
    extracted: dict[str, Any],
) -> dict[str, Any]:
    """Merge authoritative upstream metadata with PII-stripped Gemini output.

    Args:
        manifest_record: Verified site/PDF metadata from probe_and_fetch.py.
        extracted: Structured extraction dictionary from Gemini.

    Returns:
        Schema-compliant VigilSite record dictionary.

    Raises:
        SchemaValidationError: If the merged record violates schema.json rules.
    """
    doc_meta = manifest_record["selected_document"]
    pdf_meta = manifest_record["pdf_metrics"]

    raw_act_type = str(extracted.get("act_type") or doc_meta["act_type"])
    act_type = raw_act_type if raw_act_type in VALID_ACT_TYPES else str(doc_meta["act_type"])

    raw_act_date = extracted.get("act_date")
    fallback_date = (
        doc_meta.get("act_date") or manifest_record.get("georisques_date_maj") or "1970-01-01"
    )
    act_date = (
        raw_act_date
        if isinstance(raw_act_date, str) and _ISO_DATE_RE.match(raw_act_date)
        else fallback_date
    )

    raw_ncs = extracted.get("non_conformities") or []
    non_conformities = [
        _sanitize_non_conformity(item) for item in raw_ncs if isinstance(item, dict)
    ]

    fin_raw = extracted.get("financial_exposure") or {}
    financial_exposure = {
        "has_fine_or_astreinte": bool(fin_raw.get("has_fine_or_astreinte", False)),
        "administrative_fine_eur": fin_raw.get("administrative_fine_eur"),
        "daily_astreinte_eur": fin_raw.get("daily_astreinte_eur"),
        "suspension_risk": bool(fin_raw.get("suspension_risk", False)),
    }

    excerpt_raw = extracted.get("verbatim_excerpt")
    verbatim_excerpt = strip_pii(str(excerpt_raw).strip()) if excerpt_raw else None
    parent_raw = extracted.get("parent_group_name")
    parent_group_name = strip_pii(str(parent_raw).strip()) if parent_raw else None

    merged: dict[str, Any] = {
        "country_code": "FR",
        "regime_framework": "FR_ICPE",
        "site_id": str(manifest_record["site_id"]),
        "siret": manifest_record.get("siret"),
        "siren": manifest_record.get("siren"),
        "parent_group_name": parent_group_name,
        "establishment_name": str(manifest_record["establishment_name"]),
        "location": manifest_record["location"],
        "classification": manifest_record["classification"],
        "act_type": act_type,
        "act_date": act_date,
        "non_conformities": non_conformities,
        "financial_exposure": financial_exposure,
        "source_pdf_url": str(doc_meta["url"]),
        "source_pdf_pages": pdf_meta.get("page_count"),
        "source_pdf_is_scanned": pdf_meta.get("is_scanned"),
        "georisques_date_maj": manifest_record.get("georisques_date_maj"),
        "verbatim_excerpt": verbatim_excerpt,
        "extracted_at": datetime.now(tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }

    errors = validate_record(merged)
    if errors:
        raise SchemaValidationError("; ".join(errors))
    return merged


def validate_record(record: dict[str, Any]) -> list[str]:
    """Validate a VigilSite record against schema.json constraints.

    Args:
        record: Normalized VigilSite record dictionary.

    Returns:
        List of human-readable validation error strings (empty when valid).
    """
    errors: list[str] = []
    required_keys = (
        "country_code",
        "regime_framework",
        "site_id",
        "establishment_name",
        "act_type",
        "act_date",
        "source_pdf_url",
        "extracted_at",
    )
    for key in required_keys:
        if not record.get(key):
            errors.append(f"Missing required field: {key}")

    if record.get("act_type") not in VALID_ACT_TYPES:
        errors.append(f"Invalid act_type: {record.get('act_type')!r}")

    act_date = record.get("act_date")
    if not isinstance(act_date, str) or not _ISO_DATE_RE.match(act_date):
        errors.append(f"Invalid act_date format: {act_date!r}")

    for idx, item in enumerate(record.get("non_conformities") or []):
        if item.get("category") not in VALID_CATEGORIES:
            errors.append(f"non_conformities[{idx}].category invalid: {item.get('category')!r}")
        if item.get("severity") not in VALID_SEVERITIES:
            errors.append(f"non_conformities[{idx}].severity invalid: {item.get('severity')!r}")
        page = item.get("source_pdf_page")
        if page is not None and (not isinstance(page, int) or page < 1):
            errors.append(f"non_conformities[{idx}].source_pdf_page must be >= 1: {page!r}")

    return errors


def export_csv(records: list[dict[str, Any]], output_path: Path) -> None:
    """Export flattened VigilSite sample records to a buyer-friendly CSV file.

    Args:
        records: Validated VigilSite record dictionaries.
        output_path: Destination CSV path.
    """
    fieldnames = [
        "site_id",
        "siret",
        "siren",
        "establishment_name",
        "department",
        "municipality",
        "regime",
        "seveso_status",
        "is_ied",
        "rubriques",
        "act_type",
        "act_date",
        "georisques_date_maj",
        "source_pdf_pages",
        "source_pdf_is_scanned",
        "non_conformity_count",
        "categories",
        "max_severity",
        "earliest_deadline",
        "has_fine_or_astreinte",
        "administrative_fine_eur",
        "daily_astreinte_eur",
        "suspension_risk",
        "source_pdf_url",
        "verbatim_excerpt",
    ]
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for rec in records:
            ncs = rec.get("non_conformities") or []
            categories = sorted({str(nc["category"]) for nc in ncs})
            max_sev = (
                max((str(nc["severity"]) for nc in ncs), key=lambda s: _SEVERITY_RANK.get(s, 0))
                if ncs
                else ""
            )
            deadlines = sorted(
                str(nc["compliance_deadline_date"])
                for nc in ncs
                if nc.get("compliance_deadline_date")
            )
            fin = rec.get("financial_exposure") or {}
            loc = rec.get("location") or {}
            cls = rec.get("classification") or {}
            writer.writerow(
                {
                    "site_id": rec.get("site_id", ""),
                    "siret": rec.get("siret") or "",
                    "siren": rec.get("siren") or "",
                    "establishment_name": rec.get("establishment_name", ""),
                    "department": loc.get("department") or "",
                    "municipality": loc.get("municipality") or "",
                    "regime": cls.get("regime") or "",
                    "seveso_status": cls.get("seveso_status") or "",
                    "is_ied": cls.get("is_ied", False),
                    "rubriques": "|".join(cls.get("rubriques") or []),
                    "act_type": rec.get("act_type", ""),
                    "act_date": rec.get("act_date", ""),
                    "georisques_date_maj": rec.get("georisques_date_maj") or "",
                    "source_pdf_pages": rec.get("source_pdf_pages") or "",
                    "source_pdf_is_scanned": rec.get("source_pdf_is_scanned"),
                    "non_conformity_count": len(ncs),
                    "categories": "|".join(categories),
                    "max_severity": max_sev,
                    "earliest_deadline": deadlines[0] if deadlines else "",
                    "has_fine_or_astreinte": fin.get("has_fine_or_astreinte", False),
                    "administrative_fine_eur": fin.get("administrative_fine_eur") or "",
                    "daily_astreinte_eur": fin.get("daily_astreinte_eur") or "",
                    "suspension_risk": fin.get("suspension_risk", False),
                    "source_pdf_url": rec.get("source_pdf_url", ""),
                    "verbatim_excerpt": rec.get("verbatim_excerpt") or "",
                }
            )


def export_review_checklist(records: list[dict[str, Any]], output_path: Path) -> None:
    """Generate a Markdown checklist for 100% manual verification before demos.

    Args:
        records: Validated VigilSite record dictionaries.
        output_path: Destination Markdown path.
    """
    lines: list[str] = [
        "# VigilSite 30-Site Sample — Manual Verification Checklist",
        "",
        "Verify every row against the official source PDF before sharing with prospects.",
        "",
    ]
    for idx, rec in enumerate(records, start=1):
        loc = rec.get("location") or {}
        lines.append(
            f"## {idx:02d}. [ ] {rec['establishment_name']} "
            f"(AIOT `{rec['site_id']}`, Dept `{loc.get('department')}`)"
        )
        lines.append(
            f"- **Act:** `{rec['act_type']}` | **Date:** `{rec['act_date']}` | "
            f"**Pages:** `{rec.get('source_pdf_pages')}` | "
            f"**Scanned:** `{rec.get('source_pdf_is_scanned')}`"
        )
        lines.append(f"- **PDF:** {rec['source_pdf_url']}")
        if rec.get("verbatim_excerpt"):
            lines.append(f"- **Excerpt:** > {rec['verbatim_excerpt']}")
        ncs = rec.get("non_conformities") or []
        if not ncs:
            lines.append("- **Non-conformities:** None extracted")
        for nc in ncs:
            page_label = f"p.{nc['source_pdf_page']}" if nc.get("source_pdf_page") else "p.?"
            lines.append(
                f"  - `[{nc['severity']}]` `{nc['category']}` ({page_label}): {nc['summary']}"
            )
        lines.append("")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(lines), encoding="utf-8")


def _extract_native_pdf_text(pdf_path: Path) -> str:
    """Read native text layer from a local PDF using /usr/bin/pdftotext."""
    try:
        proc = subprocess.run(
            [PDFTOTEXT_BIN, "--", str(pdf_path.resolve()), "-"],
            capture_output=True,
            text=True,
            check=True,
            timeout=60,
        )
    except (subprocess.SubprocessError, OSError) as exc:
        raise GeminiExtractionError(f"pdftotext failed for {pdf_path.name}: {exc}") from exc
    return proc.stdout


def load_existing_records(sample_path: Path | None) -> dict[tuple[str, str], dict[str, Any]]:
    """Index previously extracted valid records by (site_id, source_pdf_url).

    Accepts either a flat JSON list (sample.json) or a sandbox bundle dict
    containing a top-level 'records' list (sample_50.json).

    Args:
        sample_path: Optional path to an existing sample.json or bundle file.

    Returns:
        Dictionary mapping (site_id, source_pdf_url) to the validated record.
    """
    if sample_path is None or not sample_path.is_file():
        return {}
    raw = json.loads(sample_path.read_text(encoding="utf-8"))
    if isinstance(raw, dict) and isinstance(raw.get("records"), list):
        items = raw["records"]
    elif isinstance(raw, list):
        items = raw
    else:
        return {}
    indexed: dict[tuple[str, str], dict[str, Any]] = {}
    for rec in items:
        if not isinstance(rec, dict) or validate_record(rec):
            continue
        key = (str(rec["site_id"]), str(rec["source_pdf_url"]))
        indexed[key] = rec
    return indexed


def export_sandbox_bundle(
    records: list[dict[str, Any]],
    probe_metrics_path: Path | None,
    output_path: Path,
) -> None:
    """Validate records and export a clean static JSON bundle for the V0 sandbox.

    Args:
        records: Extracted VigilSite records.
        probe_metrics_path: Optional path to probe_metrics.json for KPI context.
        output_path: Destination JSON path inside sample/sandbox/data/.

    Raises:
        SchemaValidationError: If any record fails validation or carries an
            untrusted PDF URL.
    """
    for rec in records:
        errors = validate_record(rec)
        if errors:
            raise SchemaValidationError(f"Record {rec.get('site_id')}: {'; '.join(errors)}")
        url = str(rec.get("source_pdf_url") or "")
        if not url.startswith(("https://www.georisques.gouv.fr/", "https://georisques.gouv.fr/")):
            raise SchemaValidationError(f"Untrusted source_pdf_url: {url!r}")

    probe_summary: dict[str, Any] = {}
    if probe_metrics_path and probe_metrics_path.is_file():
        raw_metrics = json.loads(probe_metrics_path.read_text(encoding="utf-8"))
        if isinstance(raw_metrics, dict) and isinstance(raw_metrics.get("summary"), dict):
            probe_summary = raw_metrics["summary"]

    bundle = {
        "generated_at": datetime.now(tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source_attribution": (
            "Données publiques MTE / DREAL — API Géorisques (Licence Ouverte Etalab v2.0)"
        ),
        "probe_summary": probe_summary,
        "records": records,
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(bundle, indent=2, ensure_ascii=False), encoding="utf-8")


def _extract_single_item(
    item: dict[str, Any],
    api_key: str,
    model: str,
    endpoint: str,
    thinking_budget: int | None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Run Gemini OCR/text extraction and schema normalization for one manifest item."""
    site_id = str(item.get("site_id") or "")
    pdf_path = Path(item["pdf_metrics"]["file_path"])
    is_scanned = bool(item["pdf_metrics"].get("is_scanned"))
    pdf_text = "" if is_scanned else _extract_native_pdf_text(pdf_path)
    use_inline = is_scanned or not pdf_text.strip()
    pdf_bytes = pdf_path.read_bytes() if use_inline else None
    payload = build_gemini_request_payload(
        item,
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
    record = normalize_and_validate_record(item, raw_extracted)
    usage_row = {
        "site_id": site_id,
        "pages": item["pdf_metrics"].get("page_count"),
        "is_scanned": is_scanned,
        "promptTokenCount": int(usage.get("promptTokenCount") or 0),
        "candidatesTokenCount": int(usage.get("candidatesTokenCount") or 0),
        "thoughtsTokenCount": int(usage.get("thoughtsTokenCount") or 0),
    }
    return record, usage_row


def run_extraction(
    manifest_path: Path,
    output_dir: Path,
    model: str = DEFAULT_GEMINI_MODEL,
    endpoint: str = DEFAULT_GEMINI_ENDPOINT,
    env_path: Path | None = None,
    limit: int | None = None,
    delay_seconds: float = 0.5,
    thinking_budget: int | None = 256,
    resume_from: Path | None = None,
    probe_metrics_path: Path | None = None,
    sandbox_json_path: Path | None = None,
    max_workers: int = 1,
    target_records: int | None = None,
) -> list[dict[str, Any]]:
    """Run Gemini structured extraction over a manifest and export outputs.

    Args:
        manifest_path: Path to manifest JSON produced by probe_and_fetch.py.
        output_dir: Gitignored output directory for sample.json/csv/checklist.
        model: Gemini model identifier.
        endpoint: API backend selector ('vertex-express' or 'ai-studio').
        env_path: Optional .env path for GEMINI_API_KEY lookup.
        limit: Optional cap on number of manifest items considered.
        delay_seconds: Polite pause between sequential Gemini API calls.
        thinking_budget: Token cap for thinkingConfig (None leaves model default).
        resume_from: Existing sample.json or bundle to reuse matching rows.
        probe_metrics_path: Optional probe_metrics.json to embed in sandbox bundle.
        sandbox_json_path: Optional destination for curated static sandbox JSON.
        max_workers: Bounded concurrency for live Gemini API calls (>= 1).
        target_records: Optional cap on total valid extracted records to stop early.

    Returns:
        List of validated VigilSite record dictionaries.
    """
    existing = load_existing_records(resume_from)
    manifest: list[dict[str, Any]] = json.loads(manifest_path.read_text(encoding="utf-8"))
    if limit is not None:
        manifest = manifest[:limit]

    output_dir.mkdir(parents=True, exist_ok=True)
    records_by_idx: dict[int, dict[str, Any]] = {}
    pending: list[tuple[int, dict[str, Any]]] = []
    errors: list[dict[str, str]] = []
    usage_rows: list[dict[str, Any]] = []
    reused_count = 0

    for idx, item in enumerate(manifest):
        site_id = str(item.get("site_id") or "")
        doc_url = str(item["selected_document"]["url"])
        cached = existing.get((site_id, doc_url))
        if cached is not None:
            records_by_idx[idx] = cached
            reused_count += 1
        else:
            pending.append((idx, item))

    def _ordered_records() -> list[dict[str, Any]]:
        ordered = [records_by_idx[idx] for idx in sorted(records_by_idx)]
        if target_records is not None:
            return ordered[:target_records]
        return ordered

    def _still_needed() -> int:
        if target_records is None:
            return len(pending)
        return max(0, target_records - len(records_by_idx))

    if pending and _still_needed() > 0:
        api_key = load_api_key(env_path)
        workers = max(1, max_workers)
        cursor = 0
        completed_live = 0

        # Process in waves sized to the exact remaining deficit so buffer items
        # are only sent to Gemini if earlier PDFs fail validation or OCR.
        while cursor < len(pending) and _still_needed() > 0:
            wave_size = _still_needed() if target_records is not None else len(pending) - cursor
            wave = pending[cursor : cursor + wave_size]
            cursor += len(wave)

            if workers == 1:
                for idx, item in wave:
                    site_id = str(item.get("site_id") or "")
                    try:
                        rec, usage_row = _extract_single_item(
                            item, api_key, model, endpoint, thinking_budget
                        )
                        records_by_idx[idx] = rec
                        usage_rows.append(usage_row)
                    except (GeminiExtractionError, SchemaValidationError, OSError) as exc:
                        errors.append({"site_id": site_id, "error": str(exc)})
                    completed_live += 1
                    if completed_live % 25 == 0:
                        (output_dir / "sample.json").write_text(
                            json.dumps(_ordered_records(), indent=2, ensure_ascii=False),
                            encoding="utf-8",
                        )
                    if delay_seconds > 0:
                        time.sleep(delay_seconds)
            else:
                with ThreadPoolExecutor(max_workers=workers) as pool:
                    future_map = {
                        pool.submit(
                            _extract_single_item, item, api_key, model, endpoint, thinking_budget
                        ): (idx, item)
                        for idx, item in wave
                    }
                    for future in as_completed(future_map):
                        idx, item = future_map[future]
                        site_id = str(item.get("site_id") or "")
                        try:
                            rec, usage_row = future.result()
                            records_by_idx[idx] = rec
                            usage_rows.append(usage_row)
                        except (GeminiExtractionError, SchemaValidationError, OSError) as exc:
                            errors.append({"site_id": site_id, "error": str(exc)})
                        completed_live += 1
                        if completed_live % 25 == 0:
                            current = _ordered_records()
                            (output_dir / "sample.json").write_text(
                                json.dumps(current, indent=2, ensure_ascii=False),
                                encoding="utf-8",
                            )
                            print(
                                f"[extract] valid={len(records_by_idx)} "
                                f"live_done={completed_live} errors={len(errors)}",
                                flush=True,
                            )

    extracted_records = _ordered_records()
    (output_dir / "sample.json").write_text(
        json.dumps(extracted_records, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    export_csv(extracted_records, output_dir / "sample.csv")
    export_review_checklist(extracted_records, output_dir / "review_checklist.md")
    (output_dir / "extraction_errors.json").write_text(
        json.dumps(errors, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    prompt_total = sum(row["promptTokenCount"] for row in usage_rows)
    cand_total = sum(row["candidatesTokenCount"] for row in usage_rows)
    thoughts_total = sum(row["thoughtsTokenCount"] for row in usage_rows)
    # Vertex AI europe-west1 standard rates: $1.65 / 1M input, $9.90 / 1M output+thinking.
    est_usd = round((prompt_total * 1.65 + (cand_total + thoughts_total) * 9.90) / 1_000_000, 4)
    usage_summary = {
        "model": model,
        "endpoint": endpoint,
        "thinking_budget": thinking_budget,
        "reused_cached_records": reused_count,
        "live_api_calls": len(usage_rows),
        "prompt_tokens_total": prompt_total,
        "candidates_tokens_total": cand_total,
        "thoughts_tokens_total": thoughts_total,
        "estimated_cost_usd_europe_west1": est_usd,
        "per_document": usage_rows,
    }
    (output_dir / "extraction_usage.json").write_text(
        json.dumps(usage_summary, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    if sandbox_json_path is not None:
        export_sandbox_bundle(extracted_records, probe_metrics_path, sandbox_json_path)

    return extracted_records


def _parse_args() -> argparse.Namespace:
    """Parse CLI arguments for the extraction script."""
    parser = argparse.ArgumentParser(description="Extract structured ICPE acts with Gemini.")
    parser.add_argument(
        "--manifest",
        type=Path,
        default=Path("data/01-vigilsite-icpe/manifest_30.json"),
        help="Input manifest JSON produced by probe_and_fetch.py.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("data/01-vigilsite-icpe"),
        help="Gitignored output directory for sample.json, sample.csv, and checklist.",
    )
    parser.add_argument(
        "--model",
        default=os.environ.get("GEMINI_MODEL", DEFAULT_GEMINI_MODEL),
        help="Gemini model name (default: GEMINI_MODEL env or gemini-3.5-flash).",
    )
    parser.add_argument(
        "--endpoint",
        choices=sorted(ENDPOINT_BASES),
        default=os.environ.get("GEMINI_ENDPOINT", DEFAULT_GEMINI_ENDPOINT),
        help="Gemini API backend ('vertex-express' or 'ai-studio').",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Optional cap on number of documents to process.",
    )
    parser.add_argument(
        "--thinking-budget",
        type=int,
        default=256,
        help="Gemini thinkingBudget cap (pass -1 to use model default).",
    )
    parser.add_argument(
        "--resume-from",
        type=Path,
        default=None,
        help="Optional existing sample.json to reuse matching (site_id, pdf_url) rows.",
    )
    parser.add_argument(
        "--probe-metrics",
        type=Path,
        default=Path("data/01-vigilsite-icpe/probe_metrics.json"),
        help="Optional probe_metrics.json to embed in sandbox bundle.",
    )
    parser.add_argument(
        "--sandbox-json",
        type=Path,
        default=None,
        help="Optional output path for the curated static sandbox JSON bundle.",
    )
    parser.add_argument(
        "--max-workers",
        type=int,
        default=1,
        help="Number of concurrent Gemini API worker threads (default: 1).",
    )
    parser.add_argument(
        "--target-records",
        type=int,
        default=None,
        help="Stop once this many validated records have been collected.",
    )
    return parser.parse_args()


def main() -> None:
    """CLI entrypoint."""
    args = _parse_args()
    budget = None if args.thinking_budget < 0 else args.thinking_budget
    records = run_extraction(
        manifest_path=args.manifest,
        output_dir=args.output_dir,
        model=args.model,
        endpoint=args.endpoint,
        limit=args.limit,
        thinking_budget=budget,
        resume_from=args.resume_from,
        probe_metrics_path=args.probe_metrics,
        sandbox_json_path=args.sandbox_json,
        max_workers=args.max_workers,
        target_records=args.target_records,
    )
    print(f"Extracted and validated {len(records)} records into {args.output_dir}")


if __name__ == "__main__":
    main()
