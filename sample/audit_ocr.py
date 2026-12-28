"""One-shot 4-layer OCR reliability audit suite for VigilSite.

Evaluates all existing ICPE PDF extractions (250 Primary APMDs + 426 L2
inspections/liftings/sanctions + 250 GCS Gemini Helium site syntheses) in a
single reproducible run:

1. Layer 1 (100% Deterministic, 0 USD): Poppler page/CMap integrity, native PDF
   ground-truth checks (articles, excerpts, amounts, deadlines, L.171-8
   clauses), lifecycle parity drift (enrich_history vs daily_sync), Zero-PII,
   and Legal Safe-Harbor verification across OCR & AI summaries.
2. Layer 2 (Cross-Model Benchmark & Adjudication, budget-capped): Runs the live
   production extractor (``vigilsite.pipeline.ocr_extractor`` on
   ``gemini-helium`` ``LOW``) over a reproducible stratified sample (or full
   corpus), computes field-by-field diffs against legacy ``gemini-3.5-flash``,
   and escalates disagreements (+ agreement calibration checks) to a
   position-bias-randomized ``gemini-helium`` ``HIGH`` forced-inline-PDF
   adjudicator with atomic JSONL checkpointing.
3. Layer 3 (Visual Human Gold-Set Workbench): Renders targeted PDF pages via
   stdin-only ``/usr/bin/pdftoppm`` into a strict-CSP, zero-CDN HTML workbench
   (``data/ocr_audit/human_review_pack.html``) exporting ``gold_labels.json``.
4. Layer 4 (Scorecard & Go/No-Go Gates): Computes finite-population-corrected
   Wilson 95% CIs, error taxonomies, model head-to-head metrics, and writes
   ``ocr_reliability_report.md`` + ``audit_results.json``.
"""

from __future__ import annotations

import argparse
import base64
import calendar
import hashlib
import html
import json
import logging
import math
import os
import re
import subprocess
import threading
import time
import unicodedata
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any, Final, Literal, cast

from probe_and_fetch import safe_resolve_under

from vigilsite.exceptions import VigilSiteError
from vigilsite.pipeline.daily_sync import _compute_enforcement_status as _daily_sync_status
from vigilsite.pipeline.ocr_extractor import (
    DEFAULT_GEMINI_MODEL,
    DEFAULT_THINKING_LEVEL,
    DEFAULT_VERTEX_LOCATION,
    ESTIMATED_MAX_CALL_RESERVE_USD,
    MAX_OCR_PAGES,
    BudgetExhaustedError,
    OcrExtractionError,
    PdfInspection,
    VertexGeminiOcrClient,
    build_helium_ocr_payload,
    inspect_pdf_bytes,
)

logger = logging.getLogger(__name__)

AuditTier = Literal["tier-a", "tier-b", "tier-c", "tier-d"]
SuspensionRule = Literal["strict_explicit", "statutory_l171_8_ii"]
CorpusKind = Literal["primary", "l2", "summary"]
FindingSeverity = Literal["CRITICAL", "WARN", "INFO"]
MatchKind = Literal["EXACT", "EQUIVALENT", "DISAGREE"]
WinnerKind = Literal["LEGACY", "HELIUM", "BOTH_CORRECT", "BOTH_WRONG", "UNCLEAR"]

PDFTOPPM_BIN: Final[str] = "/usr/bin/pdftoppm"
GCLOUD_BIN: Final[str] = "/usr/bin/gcloud"
DEFAULT_SEED: Final[int] = 20261228
DEFAULT_ADJUDICATOR_THINKING_LEVEL: Final[str] = "MEDIUM"
DEFAULT_OUTPUT_DIR: Final[Path] = Path("data/ocr_audit")
DEFAULT_SAMPLE_PATH: Final[Path] = Path("sample/sandbox/data/sample_250.json")
DEFAULT_MANIFEST_PATH: Final[Path] = Path("data/manifest_250.json")
DEFAULT_PDFS_DIR: Final[Path] = Path("data/pdfs")
DEFAULT_PDFS_L2_DIR: Final[Path] = Path("data/pdfs_l2")
DEFAULT_SUMMARIES_DIR: Final[Path] = Path("data/ocr_audit/summaries_snapshot")

_WILSON_Z_95: Final[float] = 1.959963984540054
_EMAIL_RE: Final[re.Pattern[str]] = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)
_FRENCH_PHONE_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<!\d)(?:\+33\s*[1-9]|0[1-9])(?:[\s.-]?\d{2}){4}(?!\d)"
)
# Matches personal honorifics followed by a capitalized surname while excluding
# institutional roles such as "M. le Préfet" or "Madame la Préfète".
_PERSONAL_NAME_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:M\.|Mme|Monsieur|Madame|Mlle|Dr)\s+"
    r"(?!(?:le|la|les|l['’]|de|du|des)\b)"
    r"[A-Z\u00C0-\u00DD][A-Za-z\u00C0-\u00FF'-]{2,}"
)
_SAFE_HARBOR_VIOLATION_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:"
    r"(?:le\s+)?site\s+(?:est\s+)?conforme|"
    r"(?:l['’])?établissement\s+(?:est\s+)?conforme|"
    r"en\s+conformité\s+(?:totale|complète|réglementaire)|"
    r"attestation\s+de\s+conformité|"
    r"RAS\b|"
    r"aucun\s+risque\s+(?:réglementaire|environnemental|industriel)|"
    r"sans\s+anomalie"
    r")",
    re.IGNORECASE,
)
_SAFE_HARBOR_NEGATION_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:ne\s+vaut\s+pas|n['’]atteste\s+pas|ne\s+certifie\s+pas|sans\s+préjuger|"
    r"défaut\s+d['’]|absence\s+d['’]|non[- ]?transmission\s+d['’]|manquement)",
    re.IGNORECASE,
)
_CORPORATE_OVER_REDACTION_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:société|exploitant|entreprise|établissement)\s+"
    r"(?:\[nom\s+masqué\]|\[REDACTED[^\]]*\]|\[anonymisé\])",
    re.IGNORECASE,
)
_STRICT_SUSPENSION_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:suspendre|suspension|L\.?\s*171[- ]8[- ]?(?:II)?\s*[-–]?\s*3[°o]?)",
    re.IGNORECASE,
)
_STATUTORY_L171_8_II_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:L\.?\s*171[- ]8[- ]?II\b|II\s+de\s+l['’]article\s+L\.?\s*171[- ]8|suspendre|suspension)",
    re.IGNORECASE,
)
_CODE_ARTICLE_TOKEN_RE: Final[re.Pattern[str]] = re.compile(
    r"\b([LRD]\.?\s*\d{3}-\d+(?:-\d+)?)\b",
    re.IGNORECASE,
)
_NUM_ARTICLE_TOKEN_RE: Final[re.Pattern[str]] = re.compile(
    r"\barticle(?:s)?\s+(?:n°?\s*)?(\d+(?:\.\d+)*(?:er)?)\b",
    re.IGNORECASE,
)
_ISO_DATE_RE: Final[re.Pattern[str]] = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_FR_DATE_RE: Final[re.Pattern[str]] = re.compile(r"\b(\d{2})/(\d{2})/(\d{4})\b")
_EUR_AMOUNT_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<!\d)(\d{1,3}(?:[\s\u00a0\u202f]\d{3})+|\d{3,})(?:[.,](\d{1,2}))?\s*(?:€|EUR\b|euros?\b)",
    re.IGNORECASE,
)
_ACCOUNT_EMAIL_RE: Final[re.Pattern[str]] = re.compile(
    r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$"
)
_SAFE_DOC_KEY_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9_-]{4,80}$")

# Common French prose words for deadline durations (0..24 months) used in native grounding checks.
_FR_MONTH_WORDS: Final[dict[int, tuple[str, ...]]] = {
    1: ("1 mois", "un mois", "30 jours", "trente jours"),
    2: ("2 mois", "deux mois", "60 jours"),
    3: ("3 mois", "trois mois", "90 jours"),
    4: ("4 mois", "quatre mois"),
    5: ("5 mois", "cinq mois"),
    6: ("6 mois", "six mois"),
    9: ("9 mois", "neuf mois"),
    12: ("12 mois", "douze mois", "1 an", "un an"),
    18: ("18 mois", "dix-huit mois"),
    24: ("24 mois", "vingt-quatre mois", "2 ans", "deux ans"),
}

_ADJUDICATOR_SYSTEM_PROMPT: Final[str] = (
    "You are an independent French ICPE regulatory OCR auditor.\n"
    "You are given the ORIGINAL PDF document and two anonymized JSON extractions:\n"
    '- "Extraction A"\n'
    '- "Extraction B"\n'
    "plus the exact list of fields where they disagree (or need verification) and the\n"
    "locked rule for `suspension_risk`.\n\n"
    "Inspect the ORIGINAL PDF pages visually and carefully. Return ONLY a single JSON object:\n"
    "{\n"
    '  "field_verdicts": {\n'
    '    "<field_name>": {\n'
    '      "winner": one of ["A", "B", "BOTH_CORRECT", "BOTH_WRONG", "UNCLEAR"],\n'
    '      "ground_truth_value": concise string of the exact value seen in the PDF,\n'
    '      "error_tag": one of [\n'
    '        "NONE", "HALLUCINATION", "OMISSION", "WRONG_DEADLINE", "WRONG_DATE",\n'
    '        "WRONG_PAGE", "WRONG_SUSPENSION_FLAG", "WRONG_CATEGORY", "WRONG_COUNT",\n'
    '        "WRONG_AMOUNT", "PII_LEAK", "OVER_REDACTION", "AMBIGUOUS_SOURCE"\n'
    "      ],\n"
    '      "rationale": concise factual FR/EN explanation (<= 200 chars, zero PII)\n'
    "    }\n"
    "  },\n"
    '  "evidence_page": 1-based integer page number supporting the verdict or null,\n'
    '  "evidence_quote": short verbatim excerpt (<= 220 chars, zero PII) or null\n'
    "}\n"
    "Rules:\n"
    "- Judge STRICTLY against the original PDF pixels/text, never guessing.\n"
    "- For `act_date`, prefer the prefectoral signature date written on the order.\n"
    "- For deadlines, treat `act_date + N months` and the exact calendar date as equivalent.\n"
    "- Strip all personal names (inspectors, prefects, residents), emails, and phones.\n"
)

# Pre-backfill Go/No-Go minimum accuracy thresholds.
GO_NOGO_GATES: Final[dict[str, float]] = {
    "pii_zero_leaks": 1.00,
    "safe_harbor_zero_violations": 1.00,
    "act_date": 0.98,
    "earliest_deadline": 0.95,
    "enforcement_status": 0.97,
    "nc_grounding": 0.98,
    "source_pdf_page": 0.95,
    "financial_exposure": 0.98,
    "suspension_risk": 0.95,
    "primary_category": 0.88,
}


def _deterministic_shuffle_order(
    items: Sequence[Any],
    *,
    seed: int,
    key_fn: Callable[[Any], str],
) -> list[Any]:
    """Deterministically permute items via SHA-256 keying (zero PRNG dependency)."""
    return sorted(
        items,
        key=lambda item: hashlib.sha256(f"{seed}:{key_fn(item)}".encode()).hexdigest(),
    )


class AuditError(VigilSiteError):
    """Raised when audit inputs, subprocesses, or auth configuration fail."""

    error_code: str = "OCR_AUDIT_ERROR"
    http_status: int = 500


@dataclass(frozen=True)
class AuditConfig:
    """Runtime configuration for a one-shot OCR reliability audit."""

    tier: AuditTier = "tier-a"
    suspension_rule: SuspensionRule = "strict_explicit"
    include_gcs_summaries: bool = True
    endpoint_mode: Literal["vertex-adc", "vertex-express"] = "vertex-adc"
    gcp_project_id: str = "marble-fund"
    vertex_location: str = DEFAULT_VERTEX_LOCATION
    gemini_model: str = DEFAULT_GEMINI_MODEL
    thinking_level: str = DEFAULT_THINKING_LEVEL
    adjudicator_thinking_level: str = DEFAULT_ADJUDICATOR_THINKING_LEVEL
    gcloud_account: str | None = None
    max_cost_usd: float = 5.0
    max_workers: int = 4
    seed: int = DEFAULT_SEED
    output_dir: Path = DEFAULT_OUTPUT_DIR
    dry_run: bool = False


@dataclass(frozen=True)
class AuditDocument:
    """Normalized representation of one OCR-extracted PDF document under audit."""

    doc_key: str
    corpus: Literal["primary", "l2"]
    site_id: str
    establishment_name: str
    act_type: str
    act_date: str | None
    metadata_act_date: str | None
    source_pdf_url: str
    pdf_path: Path | None
    stored_pages: int | None
    stored_is_scanned: bool | None
    legacy_extraction: dict[str, Any]
    parent_record: dict[str, Any] | None = None


@dataclass(frozen=True)
class AuditCorpus:
    """Complete corpus loaded for a one-shot OCR reliability audit."""

    primary_docs: list[AuditDocument]
    l2_docs: list[AuditDocument]
    ai_summaries: dict[str, str]


@dataclass(frozen=True)
class DeterministicFinding:
    """Single deterministic Layer 1 invariant or ground-truth finding."""

    doc_key: str
    site_id: str
    corpus: CorpusKind
    severity: FindingSeverity
    code: str
    detail: str


@dataclass(frozen=True)
class FieldDiff:
    """Comparison of a single structured field between legacy and Helium OCR."""

    field_name: str
    legacy_value: Any
    helium_value: Any
    match_kind: MatchKind
    is_critical: bool


@dataclass(frozen=True)
class FieldVerdict:
    """Adjudicator verdict for a single disagreed or calibrated field."""

    winner: WinnerKind
    ground_truth_value: str
    error_tag: str
    rationale: str


@dataclass(frozen=True)
class AdjudicationVerdict:
    """Multimodal high-reasoning adjudication outcome for one document."""

    doc_key: str
    corpus: Literal["primary", "l2"]
    field_verdicts: dict[str, FieldVerdict]
    evidence_page: int | None
    evidence_quote: str | None
    order_swapped: bool
    is_calibration_check: bool = False


@dataclass(frozen=True)
class DocComparison:
    """Full Layer 2 comparison record for one audited document."""

    doc_key: str
    corpus: Literal["primary", "l2"]
    site_id: str
    act_type: str
    is_scanned: bool
    pages: int
    legacy_extraction: dict[str, Any]
    helium_extraction: dict[str, Any]
    diffs: list[FieldDiff]
    adjudication: AdjudicationVerdict | None = None
    helium_latency_s: float = 0.0

    @property
    def critical_disagreements(self) -> list[str]:
        """Return names of critical fields where legacy and Helium disagreed."""
        return [d.field_name for d in self.diffs if d.is_critical and d.match_kind == "DISAGREE"]


@dataclass(frozen=True)
class Layer2Result:
    """Aggregated outcome of Layer 2 cross-model verification & adjudication."""

    comparisons: list[DocComparison]
    helium_cost_usd: float
    adjudicator_cost_usd: float
    helium_calls_live: int
    helium_calls_cached: int
    adjudicator_calls_live: int
    adjudicator_calls_cached: int
    errors: list[dict[str, str]]
    budget_exhausted: bool


@dataclass(frozen=True)
class WilsonInterval:
    """Wilson score 95% confidence interval with optional finite population correction."""

    successes: int
    total: int
    rate: float
    ci_low: float
    ci_high: float
    fpc_applied: bool


@dataclass
class NativeGroundTruthStats:
    """Aggregated deterministic verification counters across native-layer PDFs."""

    native_docs_audited: int = 0
    articles_grounded: int = 0
    articles_on_exact_page: int = 0
    articles_total: int = 0
    excerpts_grounded: int = 0
    excerpts_total: int = 0
    numbers_grounded: int = 0
    numbers_total: int = 0
    suspension_strict_supported: int = 0
    suspension_flag_true_native: int = 0
    suspension_explicit_missed_native: int = 0


def _fold_ascii(text: str) -> str:
    """Normalize Unicode accents and collapse whitespace to lowercase ASCII."""
    decomposed = unicodedata.normalize("NFKD", text)
    stripped = decomposed.encode("ascii", "ignore").decode("ascii").lower()
    return re.sub(r"\s+", " ", stripped).strip()


def _parse_iso_date(raw: Any) -> date | None:
    """Parse strict YYYY-MM-DD strings into date objects."""
    if not isinstance(raw, str) or not _ISO_DATE_RE.match(raw):
        return None
    try:
        return date.fromisoformat(raw)
    except ValueError:
        return None


def _add_months(base: date, months: float) -> date:
    """Add integer or fractional months cleanly clamping month-end days."""
    whole = int(math.floor(months))
    frac = months - whole
    zero_m = (base.month - 1) + whole
    year = base.year + (zero_m // 12)
    month = (zero_m % 12) + 1
    last_day = calendar.monthrange(year, month)[1]
    shifted = date(year, month, min(base.day, last_day))
    if frac > 0:
        shifted += timedelta(days=round(frac * 30))
    return shifted


def _earliest_deadline(record: Mapping[str, Any]) -> date | None:
    """Compute the earliest compliance deadline from explicit dates or act_date + months."""
    act_d = _parse_iso_date(record.get("act_date"))
    deadlines: list[date] = []
    for nc in record.get("non_conformities") or []:
        if not isinstance(nc, Mapping):
            continue
        explicit = _parse_iso_date(nc.get("compliance_deadline_date"))
        if explicit is not None:
            deadlines.append(explicit)
            continue
        months = nc.get("compliance_deadline_months")
        if (
            act_d is not None
            and isinstance(months, (int, float))
            and not isinstance(months, bool)
            and float(months) >= 0
        ):
            deadlines.append(_add_months(act_d, float(months)))
    return min(deadlines) if deadlines else None


def _safe_doc_key(raw: str) -> str:
    """Convert any identifier into a filesystem-safe deterministic doc key."""
    cleaned = re.sub(r"[^A-Za-z0-9_-]", "_", raw)[:64]
    if _SAFE_DOC_KEY_RE.fullmatch(cleaned):
        return cleaned
    return f"doc_{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:16]}"


def make_gcloud_token_provider(account: str) -> Callable[[], str]:
    """Build a thread-safe cached OAuth token provider backed by ``/usr/bin/gcloud``.

    Validates the account email strictly against an allowlist regex, invokes the
    hardcoded ``/usr/bin/gcloud`` binary with DAK resource attribution, caches
    the bearer token in memory for 45 minutes, and never logs token values.

    Args:
        account: Authenticated gcloud account email (e.g., ``lucien.varacca@gmail.com``).

    Returns:
        Zero-argument callable returning a fresh OAuth2 access token.

    Raises:
        AuditError: If the email is malformed or token acquisition fails.
    """
    cleaned_account = account.strip()
    if not _ACCOUNT_EMAIL_RE.fullmatch(cleaned_account):
        raise AuditError(f"Invalid gcloud account email: {cleaned_account!r}.")

    lock = threading.Lock()
    cache: dict[str, Any] = {"token": "", "expires_at": 0.0}

    def _get_token() -> str:
        now = time.monotonic()
        with lock:
            if cache["token"] and now < float(cache["expires_at"]):
                return str(cache["token"])

            env = dict(os.environ)
            existing_env = env.get("CLOUDSDK_METRICS_ENVIRONMENT", "").strip()
            env["CLOUDSDK_METRICS_ENVIRONMENT"] = (
                f"{existing_env} datacloud.antigravity" if existing_env else "datacloud.antigravity"
            )
            try:
                proc = subprocess.run(
                    [
                        GCLOUD_BIN,
                        "auth",
                        "print-access-token",
                        f"--account={cleaned_account}",
                    ],
                    capture_output=True,
                    text=True,
                    check=True,
                    timeout=30,
                    env=env,
                )
            except (subprocess.SubprocessError, OSError) as exc:
                raise AuditError(
                    f"Failed to acquire gcloud OAuth token for {cleaned_account}."
                ) from exc
            token = proc.stdout.strip()
            if not token:
                raise AuditError(f"Empty OAuth token returned for {cleaned_account}.")
            cache["token"] = token
            cache["expires_at"] = now + 2700.0
            return token

    return _get_token


def load_audit_corpus(
    *,
    sample_path: Path = DEFAULT_SAMPLE_PATH,
    manifest_path: Path = DEFAULT_MANIFEST_PATH,
    pdfs_dir: Path = DEFAULT_PDFS_DIR,
    pdfs_l2_dir: Path = DEFAULT_PDFS_L2_DIR,
    summaries_dir: Path | None = DEFAULT_SUMMARIES_DIR,
) -> AuditCorpus:
    """Load all Primary APMD, Level 2, and optional GCS AI summary records.

    Args:
        sample_path: Path to ``sample_250.json``.
        manifest_path: Path to ``manifest_250.json`` linking primary PDFs and metadata.
        pdfs_dir: Directory containing primary APMD PDFs.
        pdfs_l2_dir: Directory containing Level 2 PDFs.
        summaries_dir: Optional directory of read-only GCS ``summaries/*.json`` snapshots.

    Returns:
        Populated ``AuditCorpus`` instance.

    Raises:
        AuditError: If required corpus JSON files are missing or malformed.
    """
    if not sample_path.is_file():
        raise AuditError(f"Sample bundle not found: {sample_path}")
    raw_sample = json.loads(sample_path.read_text(encoding="utf-8"))
    records = raw_sample.get("records") if isinstance(raw_sample, dict) else raw_sample
    if not isinstance(records, list):
        raise AuditError(f"Invalid records structure in {sample_path}")

    manifest_by_url: dict[str, dict[str, Any]] = {}
    if manifest_path.is_file():
        raw_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if isinstance(raw_manifest, list):
            for entry in raw_manifest:
                if isinstance(entry, dict):
                    doc_url = str((entry.get("selected_document") or {}).get("url") or "")
                    if doc_url:
                        manifest_by_url[doc_url] = entry

    primary_pdf_fallback = {p.name: p for p in pdfs_dir.glob("*.pdf")} if pdfs_dir.is_dir() else {}
    l2_files = list(pdfs_l2_dir.glob("*.pdf")) if pdfs_l2_dir.is_dir() else []
    l2_by_hash12: dict[str, Path] = {}
    for p in l2_files:
        parts = p.stem.rsplit("_", 1)
        if len(parts) == 2 and len(parts[1]) == 12:
            l2_by_hash12[parts[1]] = p

    primary_docs: list[AuditDocument] = []
    l2_docs: list[AuditDocument] = []

    for rec in records:
        if not isinstance(rec, dict):
            continue
        site_id = str(rec.get("site_id") or "").strip()
        name = str(rec.get("establishment_name") or "").strip()
        src_url = str(rec.get("source_pdf_url") or "").strip()
        manifest_row = manifest_by_url.get(src_url)

        pdf_path: Path | None = None
        meta_date: str | None = None
        if manifest_row is not None:
            meta_date = (manifest_row.get("selected_document") or {}).get("act_date")
            candidate = Path(str((manifest_row.get("pdf_metrics") or {}).get("file_path") or ""))
            if candidate.is_file():
                pdf_path = candidate
        if pdf_path is None:
            leaf = src_url.rstrip("/").rsplit("/", 1)[-1]
            for fname, fpath in primary_pdf_fallback.items():
                if leaf and leaf in fname:
                    pdf_path = fpath
                    break

        primary_docs.append(
            AuditDocument(
                doc_key=_safe_doc_key(f"primary_{site_id}"),
                corpus="primary",
                site_id=site_id,
                establishment_name=name,
                act_type=str(rec.get("act_type") or "APMD_FORMAL_NOTICE"),
                act_date=rec.get("act_date"),
                metadata_act_date=meta_date,
                source_pdf_url=src_url,
                pdf_path=pdf_path,
                stored_pages=rec.get("source_pdf_pages"),
                stored_is_scanned=rec.get("source_pdf_is_scanned"),
                legacy_extraction=rec,
                parent_record=rec,
            )
        )

        for ev in rec.get("timeline") or []:
            if not isinstance(ev, dict) or ev.get("ocr_status") != "EXTRACTED":
                continue
            ev_url = str(ev.get("source_pdf_url") or "").strip()
            url_hash12 = hashlib.sha256(ev_url.encode("utf-8")).hexdigest()[:12]
            l2_pdf = l2_by_hash12.get(url_hash12)
            l2_docs.append(
                AuditDocument(
                    doc_key=_safe_doc_key(f"l2_{site_id}_{url_hash12}"),
                    corpus="l2",
                    site_id=site_id,
                    establishment_name=name,
                    act_type=str(ev.get("act_type") or "INSPECTION_REPORT"),
                    act_date=ev.get("date"),
                    metadata_act_date=ev.get("date"),
                    source_pdf_url=ev_url,
                    pdf_path=l2_pdf,
                    stored_pages=ev.get("source_pdf_pages"),
                    stored_is_scanned=ev.get("source_pdf_is_scanned"),
                    legacy_extraction=dict(ev.get("ocr_summary") or {}),
                    parent_record=rec,
                )
            )

    ai_summaries: dict[str, str] = {}
    if summaries_dir is not None and summaries_dir.is_dir():
        for summary_file in sorted(summaries_dir.glob("*.json")):
            try:
                parsed = json.loads(summary_file.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if not isinstance(parsed, dict):
                continue
            sid = str(parsed.get("site_id") or summary_file.stem).strip()
            text = parsed.get("ai_summary") or parsed.get("summary")
            if sid and isinstance(text, str) and text.strip():
                ai_summaries[sid] = text.strip()

    return AuditCorpus(primary_docs=primary_docs, l2_docs=l2_docs, ai_summaries=ai_summaries)


def check_pii_and_safe_harbor(
    text: str,
    *,
    check_safe_harbor: bool = False,
) -> list[tuple[str, FindingSeverity, str]]:
    """Scan extracted prose for PII leaks and forbidden compliance attestations.

    Args:
        text: Extracted French or English summary/excerpt string.
        check_safe_harbor: When True, also checks for prohibited compliance claims.

    Returns:
        List of ``(code, severity, snippet)`` tuples for any detected violation.
    """
    if not text:
        return []
    hits: list[tuple[str, FindingSeverity, str]] = []
    email_match = _EMAIL_RE.search(text)
    if email_match:
        hits.append(("PII_EMAIL", "CRITICAL", f"Email detected: {email_match.group(0)}"))
    phone_match = _FRENCH_PHONE_RE.search(text)
    if phone_match:
        hits.append(("PII_PHONE", "CRITICAL", f"Phone detected: {phone_match.group(0)}"))
    name_match = _PERSONAL_NAME_RE.search(text)
    if name_match:
        hits.append(
            ("PII_PERSONAL_NAME", "CRITICAL", f"Personal name pattern: {name_match.group(0)}")
        )
    if check_safe_harbor:
        sh_match = _SAFE_HARBOR_VIOLATION_RE.search(text)
        if sh_match:
            # Allow explicit legal disclaimers ("ne vaut pas attestation de conformité").
            window_start = max(0, sh_match.start() - 40)
            context_window = text[window_start : sh_match.end() + 20]
            if not _SAFE_HARBOR_NEGATION_RE.search(context_window):
                hits.append(
                    (
                        "SAFE_HARBOR_VIOLATION",
                        "CRITICAL",
                        f"Forbidden compliance phrasing: {sh_match.group(0)!r}",
                    )
                )
    return hits


def _collect_record_dates_fr(record: Mapping[str, Any]) -> set[str]:
    """Collect all legitimate DD/MM/YYYY dates present in a site's structured JSON."""
    dates_fr: set[str] = set()

    def _add_iso(raw: Any) -> None:
        parsed = _parse_iso_date(raw)
        if parsed is not None:
            dates_fr.add(parsed.strftime("%d/%m/%Y"))

    _add_iso(record.get("act_date"))
    _add_iso(record.get("georisques_date_maj"))
    enf = record.get("enforcement_status")
    if isinstance(enf, Mapping):
        for k in ("earliest_deadline_date", "lifted_date", "sanction_date"):
            _add_iso(enf.get(k))
    stats = record.get("site_stats")
    if isinstance(stats, Mapping):
        for k in ("last_inspection_date", "first_record_date"):
            _add_iso(stats.get(k))
    for nc in record.get("non_conformities") or []:
        if isinstance(nc, Mapping):
            _add_iso(nc.get("compliance_deadline_date"))
            # Also allow exact derived deadline dates (act_date + months) in summaries.
            act_d = _parse_iso_date(record.get("act_date"))
            mo = nc.get("compliance_deadline_months")
            if act_d is not None and isinstance(mo, (int, float)) and not isinstance(mo, bool):
                dates_fr.add(_add_months(act_d, float(mo)).strftime("%d/%m/%Y"))
            for txt_k in ("summary", "referenced_article"):
                blob = nc.get(txt_k)
                if isinstance(blob, str):
                    for m in _FR_DATE_RE.finditer(blob):
                        dates_fr.add(m.group(0))
    for ev in record.get("timeline") or []:
        if isinstance(ev, Mapping):
            _add_iso(ev.get("date"))
            oc = ev.get("ocr_summary")
            if isinstance(oc, Mapping):
                _add_iso(oc.get("lifted_apmd_date"))
                ev_sum = oc.get("summary")
                if isinstance(ev_sum, str):
                    for m in _FR_DATE_RE.finditer(ev_sum):
                        dates_fr.add(m.group(0))
    return dates_fr


def _collect_record_eur_amounts(record: Mapping[str, Any]) -> set[int]:
    """Collect all legitimate integer EUR amounts present in a site's structured JSON."""
    amounts: set[int] = set()
    fin = record.get("financial_exposure")
    if isinstance(fin, Mapping):
        for k in ("administrative_fine_eur", "daily_astreinte_eur"):
            val = fin.get(k)
            if isinstance(val, (int, float)) and not isinstance(val, bool) and val > 0:
                amounts.add(round(float(val)))
    for ev in record.get("timeline") or []:
        if isinstance(ev, Mapping):
            oc = ev.get("ocr_summary")
            if isinstance(oc, Mapping):
                for k in ("sanction_amount_eur", "daily_astreinte_eur"):
                    val = oc.get(k)
                    if isinstance(val, (int, float)) and not isinstance(val, bool) and val > 0:
                        amounts.add(round(float(val)))
    # Also allow statutory EUR amounts explicitly quoted inside NC/timeline summaries.
    text_blobs: list[str] = []
    for nc in record.get("non_conformities") or []:
        if isinstance(nc, Mapping) and isinstance(nc.get("summary"), str):
            text_blobs.append(nc["summary"])
    for ev in record.get("timeline") or []:
        if isinstance(ev, Mapping):
            oc = ev.get("ocr_summary")
            if isinstance(oc, Mapping) and isinstance(oc.get("summary"), str):
                text_blobs.append(oc["summary"])
    for blob in text_blobs:
        for m in _EUR_AMOUNT_RE.finditer(blob):
            digits = re.sub(r"[\s\u00a0\u202f]", "", m.group(1))
            if digits.isdigit():
                amounts.add(int(digits))
    return amounts


def audit_ai_summary(
    site_id: str,
    summary_text: str,
    record: Mapping[str, Any],
) -> list[DeterministicFinding]:
    """Audit one pre-computed ``gemini-helium`` site synthesis for PII, safe-harbor & grounding.

    Args:
        site_id: Canonical French Code AIOT.
        summary_text: Generated French synthesis text.
        record: Underlying structured site record JSON.

    Returns:
        List of deterministic findings (empty when clean).
    """
    findings: list[DeterministicFinding] = []
    doc_key = _safe_doc_key(f"summary_{site_id}")

    for code, sev, detail in check_pii_and_safe_harbor(summary_text, check_safe_harbor=True):
        findings.append(
            DeterministicFinding(
                doc_key=doc_key,
                site_id=site_id,
                corpus="summary",
                severity=sev,
                code=code,
                detail=detail,
            )
        )

    known_dates = _collect_record_dates_fr(record)
    for m in _FR_DATE_RE.finditer(summary_text):
        cited = m.group(0)
        if cited not in known_dates:
            findings.append(
                DeterministicFinding(
                    doc_key=doc_key,
                    site_id=site_id,
                    corpus="summary",
                    severity="WARN",
                    code="SUMMARY_UNGROUNDED_DATE",
                    detail=f"Date {cited} cited in ai_summary not found in structured site JSON.",
                )
            )

    known_amounts = _collect_record_eur_amounts(record)
    for m in _EUR_AMOUNT_RE.finditer(summary_text):
        digits = re.sub(r"[\s\u00a0\u202f]", "", m.group(1))
        if digits.isdigit() and int(digits) not in known_amounts:
            findings.append(
                DeterministicFinding(
                    doc_key=doc_key,
                    site_id=site_id,
                    corpus="summary",
                    severity="CRITICAL",
                    code="SUMMARY_UNGROUNDED_AMOUNT",
                    detail=f"EUR amount {digits} cited in ai_summary not found in structured JSON.",
                )
            )

    return findings


def _check_number_in_native_text(amount: float, folded_text: str) -> bool:
    """Return True if a numeric EUR amount appears in formatted French PDF text."""
    whole = round(amount)
    compact_text = re.sub(r"[\s\u00a0\u202f.,]", "", folded_text)
    return str(whole) in compact_text


def _audit_native_primary_grounding(
    doc: AuditDocument,
    inspection: PdfInspection,
    suspension_rule: SuspensionRule,
    stats: NativeGroundTruthStats,
) -> list[DeterministicFinding]:
    """Run ground-truth lexical and numeric checks against readable native PDF text."""
    findings: list[DeterministicFinding] = []
    stats.native_docs_audited += 1
    pages_raw = inspection.native_text.split("\f")
    if len(pages_raw) > 1 and not pages_raw[-1].strip():
        pages_raw = pages_raw[:-1]
    folded_pages = [_fold_ascii(p) for p in pages_raw]
    folded_full = " ".join(folded_pages)

    rec = doc.legacy_extraction
    for idx, nc in enumerate(rec.get("non_conformities") or []):
        if not isinstance(nc, Mapping):
            continue
        ref_art = str(nc.get("referenced_article") or "").strip()
        if ref_art:
            tokens = [
                _fold_ascii(m.group(1)).replace(" ", "")
                for m in _CODE_ARTICLE_TOKEN_RE.finditer(ref_art)
            ] + [_fold_ascii(m.group(1)) for m in _NUM_ARTICLE_TOKEN_RE.finditer(ref_art)]
            if tokens:
                stats.articles_total += 1
                compact_full = folded_full.replace(" ", "")
                found_in_doc = any(
                    (tok in compact_full if tok[:1] in {"l", "r", "d"} else tok in folded_full)
                    for tok in tokens
                )
                if found_in_doc:
                    stats.articles_grounded += 1
                    cited_pg = nc.get("source_pdf_page")
                    if isinstance(cited_pg, int) and 1 <= cited_pg <= len(folded_pages):
                        pg_folded = folded_pages[cited_pg - 1]
                        pg_compact = pg_folded.replace(" ", "")
                        if any(
                            (tok in pg_compact if tok[:1] in {"l", "r", "d"} else tok in pg_folded)
                            for tok in tokens
                        ):
                            stats.articles_on_exact_page += 1
                        else:
                            findings.append(
                                DeterministicFinding(
                                    doc_key=doc.doc_key,
                                    site_id=doc.site_id,
                                    corpus="primary",
                                    severity="INFO",
                                    code="ARTICLE_WRONG_PAGE",
                                    detail=(
                                        f"NC[{idx}] article {ref_art!r} found in PDF but not on "
                                        f"cited page {cited_pg}."
                                    ),
                                )
                            )
                else:
                    findings.append(
                        DeterministicFinding(
                            doc_key=doc.doc_key,
                            site_id=doc.site_id,
                            corpus="primary",
                            severity="WARN",
                            code="UNGROUNDED_ARTICLE",
                            detail=f"NC[{idx}] article tokens {tokens} not found in native PDF.",
                        )
                    )

        months = nc.get("compliance_deadline_months")
        if isinstance(months, int) and not isinstance(months, bool) and months > 0:
            stats.numbers_total += 1
            variants = _FR_MONTH_WORDS.get(months, (f"{months} mois",))
            if any(v in folded_full for v in variants) or str(months) in folded_full:
                stats.numbers_grounded += 1
            else:
                findings.append(
                    DeterministicFinding(
                        doc_key=doc.doc_key,
                        site_id=doc.site_id,
                        corpus="primary",
                        severity="WARN",
                        code="UNGROUNDED_DEADLINE_MONTHS",
                        detail=f"NC[{idx}] deadline {months} mois not found in native PDF text.",
                    )
                )

    excerpt = str(rec.get("verbatim_excerpt") or "").strip()
    if excerpt:
        stats.excerpts_total += 1
        words = [w for w in re.findall(r"[a-z0-9]{4,}", _fold_ascii(excerpt)) if w != "masque"]
        if words:
            hit_ratio = sum(1 for w in words if w in folded_full) / len(words)
            if hit_ratio >= 0.70:
                stats.excerpts_grounded += 1
            else:
                findings.append(
                    DeterministicFinding(
                        doc_key=doc.doc_key,
                        site_id=doc.site_id,
                        corpus="primary",
                        severity="WARN",
                        code="UNGROUNDED_EXCERPT",
                        detail=f"Excerpt word overlap only {hit_ratio:.0%} against native PDF.",
                    )
                )

    fin = rec.get("financial_exposure") or {}
    if isinstance(fin, Mapping):
        for eur_key in ("administrative_fine_eur", "daily_astreinte_eur"):
            val = fin.get(eur_key)
            if isinstance(val, (int, float)) and not isinstance(val, bool) and val > 0:
                stats.numbers_total += 1
                if _check_number_in_native_text(float(val), folded_full):
                    stats.numbers_grounded += 1
                else:
                    findings.append(
                        DeterministicFinding(
                            doc_key=doc.doc_key,
                            site_id=doc.site_id,
                            corpus="primary",
                            severity="CRITICAL",
                            code="UNGROUNDED_NUMBER",
                            detail=f"{eur_key}={val} not found in native PDF text.",
                        )
                    )

        flag = bool(fin.get("suspension_risk", False))
        pattern = (
            _STRICT_SUSPENSION_RE
            if suspension_rule == "strict_explicit"
            else _STATUTORY_L171_8_II_RE
        )
        has_clause = bool(pattern.search(inspection.native_text))
        if flag:
            stats.suspension_flag_true_native += 1
            if has_clause:
                stats.suspension_strict_supported += 1
            else:
                findings.append(
                    DeterministicFinding(
                        doc_key=doc.doc_key,
                        site_id=doc.site_id,
                        corpus="primary",
                        severity="WARN",
                        code="SUSPENSION_FLAG_UNSUPPORTED",
                        detail=(
                            f"suspension_risk=True unsupported under rule {suspension_rule!r} "
                            "in native PDF text."
                        ),
                    )
                )
        elif suspension_rule == "strict_explicit" and has_clause:
            stats.suspension_explicit_missed_native += 1
            findings.append(
                DeterministicFinding(
                    doc_key=doc.doc_key,
                    site_id=doc.site_id,
                    corpus="primary",
                    severity="WARN",
                    code="SUSPENSION_FLAG_MISSED",
                    detail=(
                        "Native PDF explicitly mentions suspension/L.171-8-II 3° but flag=False."
                    ),
                )
            )

    return findings


def _audit_primary_invariants(
    doc: AuditDocument,
    inspection: PdfInspection | None,
    suspension_rule: SuspensionRule,
    stats: NativeGroundTruthStats,
) -> list[DeterministicFinding]:
    """Run all Layer 1 deterministic checks for one Primary APMD document."""
    findings: list[DeterministicFinding] = []
    rec = doc.legacy_extraction
    actual_pages = inspection.page_count if inspection is not None else doc.stored_pages

    if inspection is not None:
        if doc.stored_pages is not None and inspection.page_count != doc.stored_pages:
            findings.append(
                DeterministicFinding(
                    doc_key=doc.doc_key,
                    site_id=doc.site_id,
                    corpus="primary",
                    severity="WARN",
                    code="PAGE_COUNT_MISMATCH",
                    detail=f"Stored pages={doc.stored_pages} vs pdfinfo={inspection.page_count}.",
                )
            )
        if (
            doc.stored_is_scanned is False
            and not inspection.is_scanned
            and not inspection.use_native_text
        ):
            findings.append(
                DeterministicFinding(
                    doc_key=doc.doc_key,
                    site_id=doc.site_id,
                    corpus="primary",
                    severity="CRITICAL",
                    code="BROKEN_NATIVE_CMAP",
                    detail="Native-flagged primary PDF failed alpha_ratio readability check.",
                )
            )

    act_d = _parse_iso_date(rec.get("act_date"))
    meta_d = _parse_iso_date(doc.metadata_act_date)
    if act_d is not None and meta_d is not None and act_d != meta_d:
        delta = abs((meta_d - act_d).days)
        code = "ACT_DATE_LARGE_DELTA" if delta > 30 else "ACT_DATE_METADATA_LAG"
        sev: FindingSeverity = "WARN" if delta > 30 else "INFO"
        findings.append(
            DeterministicFinding(
                doc_key=doc.doc_key,
                site_id=doc.site_id,
                corpus="primary",
                severity=sev,
                code=code,
                detail=(
                    f"OCR act_date={act_d.isoformat()} vs Georisques "
                    f"meta={meta_d.isoformat()} ({delta}d)."
                ),
            )
        )

    for idx, nc in enumerate(rec.get("non_conformities") or []):
        if not isinstance(nc, Mapping):
            continue
        pg = nc.get("source_pdf_page")
        if isinstance(pg, int) and actual_pages is not None and (pg < 1 or pg > actual_pages):
            findings.append(
                DeterministicFinding(
                    doc_key=doc.doc_key,
                    site_id=doc.site_id,
                    corpus="primary",
                    severity="CRITICAL",
                    code="OOB_PDF_PAGE",
                    detail=f"NC[{idx}] source_pdf_page={pg} outside 1..{actual_pages}.",
                )
            )
        dl_d = _parse_iso_date(nc.get("compliance_deadline_date"))
        mo = nc.get("compliance_deadline_months")
        if dl_d is not None and act_d is not None and dl_d < act_d:
            findings.append(
                DeterministicFinding(
                    doc_key=doc.doc_key,
                    site_id=doc.site_id,
                    corpus="primary",
                    severity="CRITICAL",
                    code="DEADLINE_BEFORE_ACT",
                    detail=f"NC[{idx}] deadline {dl_d.isoformat()} < act_date {act_d.isoformat()}.",
                )
            )
        if isinstance(mo, (int, float)) and not isinstance(mo, bool) and (mo < 0 or mo > 60):
            findings.append(
                DeterministicFinding(
                    doc_key=doc.doc_key,
                    site_id=doc.site_id,
                    corpus="primary",
                    severity="WARN",
                    code="EXTREME_DEADLINE_MONTHS",
                    detail=f"NC[{idx}] compliance_deadline_months={mo} out of [0, 60].",
                )
            )
        if (
            dl_d is not None
            and act_d is not None
            and isinstance(mo, (int, float))
            and not isinstance(mo, bool)
            and 0 <= mo <= 60
        ):
            expected = _add_months(act_d, float(mo))
            if abs((dl_d - expected).days) > 31:
                findings.append(
                    DeterministicFinding(
                        doc_key=doc.doc_key,
                        site_id=doc.site_id,
                        corpus="primary",
                        severity="WARN",
                        code="DEADLINE_DATE_MONTHS_CONFLICT",
                        detail=(
                            f"NC[{idx}] deadline_date={dl_d.isoformat()} conflicts with "
                            f"act_date+{mo}m={expected.isoformat()}."
                        ),
                    )
                )

        for field_name in ("summary", "referenced_article"):
            val = str(nc.get(field_name) or "")
            for p_code, p_sev, p_det in check_pii_and_safe_harbor(val, check_safe_harbor=False):
                findings.append(
                    DeterministicFinding(
                        doc_key=doc.doc_key,
                        site_id=doc.site_id,
                        corpus="primary",
                        severity=p_sev,
                        code=p_code,
                        detail=f"NC[{idx}].{field_name}: {p_det}",
                    )
                )

    excerpt = str(rec.get("verbatim_excerpt") or "")
    if _CORPORATE_OVER_REDACTION_RE.search(excerpt):
        findings.append(
            DeterministicFinding(
                doc_key=doc.doc_key,
                site_id=doc.site_id,
                corpus="primary",
                severity="WARN",
                code="CORPORATE_OVER_REDACTION",
                detail=f"Corporate entity name over-redacted in excerpt: {excerpt[:100]!r}",
            )
        )
    for p_code, p_sev, p_det in check_pii_and_safe_harbor(excerpt, check_safe_harbor=False):
        findings.append(
            DeterministicFinding(
                doc_key=doc.doc_key,
                site_id=doc.site_id,
                corpus="primary",
                severity=p_sev,
                code=p_code,
                detail=f"verbatim_excerpt: {p_det}",
            )
        )

    fin = rec.get("financial_exposure") or {}
    if isinstance(fin, Mapping):
        has_flag = bool(fin.get("has_fine_or_astreinte", False))
        has_amt = bool(fin.get("administrative_fine_eur") or fin.get("daily_astreinte_eur"))
        if has_flag != has_amt:
            findings.append(
                DeterministicFinding(
                    doc_key=doc.doc_key,
                    site_id=doc.site_id,
                    corpus="primary",
                    severity="WARN",
                    code="FIN_EXPOSURE_INCONSISTENT",
                    detail=f"has_fine_or_astreinte={has_flag} vs amounts present={has_amt}.",
                )
            )

    # Check enrich_history vs daily_sync enforcement_status parity (catches same-day older lifting).
    stored_status = str((rec.get("enforcement_status") or {}).get("code") or "")
    if stored_status and rec.get("timeline"):
        daily_res = _daily_sync_status(
            act_date=rec.get("act_date"),
            non_conformities=rec.get("non_conformities") or [],
            timeline=rec.get("timeline") or [],
            today=date(2026, 12, 11),
        )
        if daily_res["code"] != stored_status and (
            daily_res["code"] == "LIFTED" or stored_status == "LIFTED"
        ):
            findings.append(
                DeterministicFinding(
                    doc_key=doc.doc_key,
                    site_id=doc.site_id,
                    corpus="primary",
                    severity="WARN",
                    code="LIFECYCLE_PARITY_DRIFT",
                    detail=(
                        f"enrich_history status={stored_status} vs daily_sync={daily_res['code']} "
                        "(daily_sync ignores lifted_apmd_date)."
                    ),
                )
            )

    if inspection is not None and inspection.use_native_text:
        findings.extend(_audit_native_primary_grounding(doc, inspection, suspension_rule, stats))

    return findings


def _audit_l2_invariants(
    doc: AuditDocument,
    inspection: PdfInspection | None,
    stats: NativeGroundTruthStats,
) -> list[DeterministicFinding]:
    """Run all Layer 1 deterministic checks for one Level 2 OCR document."""
    findings: list[DeterministicFinding] = []
    oc = doc.legacy_extraction
    actual_pages = inspection.page_count if inspection is not None else doc.stored_pages

    if inspection is not None:
        if doc.stored_pages is not None and inspection.page_count != doc.stored_pages:
            findings.append(
                DeterministicFinding(
                    doc_key=doc.doc_key,
                    site_id=doc.site_id,
                    corpus="l2",
                    severity="WARN",
                    code="PAGE_COUNT_MISMATCH",
                    detail=(
                        f"Stored L2 pages={doc.stored_pages} vs pdfinfo={inspection.page_count}."
                    ),
                )
            )
        if (
            doc.stored_is_scanned is False
            and not inspection.is_scanned
            and not inspection.use_native_text
        ):
            findings.append(
                DeterministicFinding(
                    doc_key=doc.doc_key,
                    site_id=doc.site_id,
                    corpus="l2",
                    severity="CRITICAL",
                    code="BROKEN_NATIVE_CMAP",
                    detail="Native-flagged L2 PDF failed alpha_ratio readability check.",
                )
            )

    pg = oc.get("source_pdf_page")
    if isinstance(pg, int) and actual_pages is not None and (pg < 1 or pg > actual_pages):
        findings.append(
            DeterministicFinding(
                doc_key=doc.doc_key,
                site_id=doc.site_id,
                corpus="l2",
                severity="CRITICAL",
                code="OOB_PDF_PAGE",
                detail=f"L2 source_pdf_page={pg} outside 1..{actual_pages}.",
            )
        )

    summary = str(oc.get("summary") or "").strip()
    if not summary:
        findings.append(
            DeterministicFinding(
                doc_key=doc.doc_key,
                site_id=doc.site_id,
                corpus="l2",
                severity="CRITICAL",
                code="EMPTY_L2_SUMMARY",
                detail="Extracted L2 ocr_summary.summary is empty.",
            )
        )

    for p_code, p_sev, p_det in check_pii_and_safe_harbor(summary, check_safe_harbor=True):
        findings.append(
            DeterministicFinding(
                doc_key=doc.doc_key,
                site_id=doc.site_id,
                corpus="l2",
                severity=p_sev,
                code=p_code,
                detail=f"L2 summary: {p_det}",
            )
        )

    if inspection is not None and inspection.use_native_text:
        stats.native_docs_audited += 1
        folded_full = _fold_ascii(inspection.native_text)
        for eur_key in ("sanction_amount_eur", "daily_astreinte_eur"):
            val = oc.get(eur_key)
            if isinstance(val, (int, float)) and not isinstance(val, bool) and val > 0:
                stats.numbers_total += 1
                if _check_number_in_native_text(float(val), folded_full):
                    stats.numbers_grounded += 1
                else:
                    findings.append(
                        DeterministicFinding(
                            doc_key=doc.doc_key,
                            site_id=doc.site_id,
                            corpus="l2",
                            severity="CRITICAL",
                            code="UNGROUNDED_NUMBER",
                            detail=f"L2 {eur_key}={val} not found in native PDF.",
                        )
                    )

    return findings


def run_layer1_deterministic(
    corpus: AuditCorpus,
    *,
    suspension_rule: SuspensionRule = "strict_explicit",
    inspector_fn: Callable[[bytes], PdfInspection] = inspect_pdf_bytes,
    native_stats_out: NativeGroundTruthStats | None = None,
) -> list[DeterministicFinding]:
    """Execute Layer 1 deterministic checks across 100% of Primary, L2, and AI summaries.

    Args:
        corpus: Loaded ``AuditCorpus``.
        suspension_rule: Locked rule governing ``suspension_risk`` verification.
        inspector_fn: Injectable Poppler inspection callable (defaults to stdin poppler).
        native_stats_out: Optional mutable stats object populated with native-PDF counters.

    Returns:
        Full list of ``DeterministicFinding`` items.
    """
    stats = native_stats_out if native_stats_out is not None else NativeGroundTruthStats()
    findings: list[DeterministicFinding] = []
    records_by_site = {d.site_id: d.legacy_extraction for d in corpus.primary_docs}

    def _inspect_doc(
        doc: AuditDocument,
    ) -> tuple[AuditDocument, PdfInspection | None, DeterministicFinding | None]:
        if doc.pdf_path is None or not doc.pdf_path.is_file():
            label = "primary" if doc.corpus == "primary" else "L2"
            return (
                doc,
                None,
                DeterministicFinding(
                    doc_key=doc.doc_key,
                    site_id=doc.site_id,
                    corpus=doc.corpus,
                    severity="CRITICAL",
                    code="PDF_MISSING",
                    detail=f"Local {label} PDF missing on disk.",
                ),
            )
        try:
            return doc, inspector_fn(doc.pdf_path.read_bytes()), None
        except OcrExtractionError as exc:
            return (
                doc,
                None,
                DeterministicFinding(
                    doc_key=doc.doc_key,
                    site_id=doc.site_id,
                    corpus=doc.corpus,
                    severity="CRITICAL",
                    code="PDF_INSPECT_ERROR",
                    detail=str(exc),
                ),
            )

    all_docs = list(corpus.primary_docs) + list(corpus.l2_docs)
    inspected: dict[str, tuple[PdfInspection | None, DeterministicFinding | None]] = {}
    if len(all_docs) <= 4:
        for doc in all_docs:
            _, insp, err_f = _inspect_doc(doc)
            inspected[doc.doc_key] = (insp, err_f)
    else:
        with ThreadPoolExecutor(max_workers=8) as pool:
            for doc, insp, err_f in pool.map(_inspect_doc, all_docs):
                inspected[doc.doc_key] = (insp, err_f)

    for doc in corpus.primary_docs:
        inspection, err_f = inspected[doc.doc_key]
        if err_f is not None:
            findings.append(err_f)
        findings.extend(_audit_primary_invariants(doc, inspection, suspension_rule, stats))

    for doc in corpus.l2_docs:
        inspection, err_f = inspected[doc.doc_key]
        if err_f is not None:
            findings.append(err_f)
        findings.extend(_audit_l2_invariants(doc, inspection, stats))

    for site_id, summary_text in sorted(corpus.ai_summaries.items()):
        rec = records_by_site.get(site_id)
        if rec is not None:
            findings.extend(audit_ai_summary(site_id, summary_text, rec))

    return findings


def compute_wilson_ci(
    successes: int,
    total: int,
    *,
    population_size: int | None = None,
    z: float = _WILSON_Z_95,
) -> WilsonInterval:
    """Compute a Wilson 95% CI with optional Finite Population Correction (FPC).

    Args:
        successes: Number of passing observations (``0 <= successes <= total``).
        total: Sample size ``n``.
        population_size: Optional finite population ``N >= n``. When ``n == N``,
            the interval collapses cleanly to the exact census rate.
        z: Normal quantile (default 1.95996 for two-sided 95% confidence).

    Returns:
        ``WilsonInterval`` dataclass bounded strictly within ``[0.0, 1.0]``.
    """
    if total <= 0:
        return WilsonInterval(0, 0, 0.0, 0.0, 1.0, False)
    clamped_k = max(0, min(successes, total))
    p = clamped_k / total

    fpc_applied = False
    n_eff = float(total)
    if population_size is not None and population_size >= total and population_size > 1:
        fpc_applied = True
        if population_size == total:
            return WilsonInterval(
                successes=clamped_k,
                total=total,
                rate=p,
                ci_low=p,
                ci_high=p,
                fpc_applied=True,
            )
        # Smooth finite-population effective sample size so center and width both shrink with FPC.
        n_eff = (total * (population_size - 1)) / (population_size - total)

    z2 = z * z
    denom = 1.0 + (z2 / n_eff)
    center = (p + z2 / (2.0 * n_eff)) / denom
    half_width = (z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * n_eff)) / n_eff)) / denom
    ci_low = max(0.0, center - half_width)
    ci_high = min(1.0, center + half_width)
    return WilsonInterval(
        successes=clamped_k,
        total=total,
        rate=p,
        ci_low=ci_low,
        ci_high=ci_high,
        fpc_applied=fpc_applied,
    )


def select_stratified_sample(
    corpus: AuditCorpus,
    l1_findings: Sequence[DeterministicFinding],
    *,
    tier: AuditTier,
    seed: int = DEFAULT_SEED,
    primary_target: int = 100,
    l2_target: int = 80,
) -> list[AuditDocument]:
    """Deterministically select documents for Layer 2 cross-model verification.

    Always prioritizes 100% of Layer 1 flagged anomalies, fines/astreintes, all
    native primary APMDs (exact ground-truth calibration), and all L2 lifting
    and sanction orders before filling remaining slots proportionally across
    scanned strata.

    Args:
        corpus: Complete loaded ``AuditCorpus``.
        l1_findings: Findings produced by Layer 1.
        tier: Audit tier (``tier-a``..``tier-d``).
        seed: Reproducible RNG seed.
        primary_target: Target primary count under ``tier-a`` (default 100).
        l2_target: Target L2 count under ``tier-a`` / ``tier-b`` (default 80).

    Returns:
        Ordered list of selected ``AuditDocument`` items.
    """
    if tier == "tier-d":
        return []
    if tier == "tier-c":
        return list(corpus.primary_docs) + list(corpus.l2_docs)

    flagged_keys = {f.doc_key for f in l1_findings if f.severity in {"CRITICAL", "WARN"}}

    # --- Primary selection ---
    if tier == "tier-b" or primary_target >= len(corpus.primary_docs):
        selected_primary = list(corpus.primary_docs)
    else:
        mandatory_p: list[AuditDocument] = []
        pool_p: list[AuditDocument] = []
        for doc in corpus.primary_docs:
            fin = doc.legacy_extraction.get("financial_exposure") or {}
            has_fine = bool(fin.get("has_fine_or_astreinte") or fin.get("administrative_fine_eur"))
            is_native = doc.stored_is_scanned is False
            if doc.doc_key in flagged_keys or has_fine or is_native:
                mandatory_p.append(doc)
            else:
                pool_p.append(doc)

        remaining = max(0, primary_target - len(mandatory_p))
        selected_primary = list(mandatory_p)
        if remaining > 0 and pool_p:
            # Stratify scanned pool by (suspension_risk, enforcement_status, page_bucket).
            buckets: dict[tuple[bool, str, str], list[AuditDocument]] = {}
            for doc in pool_p:
                susp = bool(
                    (doc.legacy_extraction.get("financial_exposure") or {}).get("suspension_risk")
                )
                st = str(
                    (doc.legacy_extraction.get("enforcement_status") or {}).get("code") or "OPEN"
                )
                pg = doc.stored_pages or 4
                pg_bucket = "short" if pg <= 3 else ("med" if pg <= 5 else "long")
                buckets.setdefault((susp, st, pg_bucket), []).append(doc)
            for key in sorted(buckets):
                buckets[key] = _deterministic_shuffle_order(
                    buckets[key], seed=seed, key_fn=lambda d: str(d.doc_key)
                )
            # Round-robin proportional draw across strata for balanced representation.
            ordered_keys = sorted(buckets)
            while len(selected_primary) < primary_target:
                added_any = False
                for key in ordered_keys:
                    if buckets[key] and len(selected_primary) < primary_target:
                        selected_primary.append(buckets[key].pop())
                        added_any = True
                if not added_any:
                    break

    # --- Level 2 selection ---
    if l2_target >= len(corpus.l2_docs):
        selected_l2 = list(corpus.l2_docs)
    else:
        mandatory_l2: list[AuditDocument] = []
        insp_scanned: list[AuditDocument] = []
        insp_native: list[AuditDocument] = []
        for doc in corpus.l2_docs:
            if doc.act_type in {"LIFTING_ORDER", "SANCTION_FINE_OR_SUSPENSION"} or (
                doc.doc_key in flagged_keys
            ):
                mandatory_l2.append(doc)
            elif doc.stored_is_scanned:
                insp_scanned.append(doc)
            else:
                insp_native.append(doc)

        selected_l2 = list(mandatory_l2)
        rem_l2 = max(0, l2_target - len(selected_l2))
        if rem_l2 > 0:
            insp_scanned = _deterministic_shuffle_order(
                insp_scanned, seed=seed, key_fn=lambda d: str(d.doc_key)
            )
            insp_native = _deterministic_shuffle_order(
                insp_native, seed=seed, key_fn=lambda d: str(d.doc_key)
            )
            # Balance 50/50 between scanned and native inspection reports.
            half = rem_l2 // 2
            take_scanned = insp_scanned[:half]
            take_native = insp_native[: rem_l2 - len(take_scanned)]
            selected_l2.extend(take_scanned)
            selected_l2.extend(take_native)
            # Backfill if one bucket was smaller than half.
            shortfall = l2_target - len(selected_l2)
            if shortfall > 0:
                leftovers = insp_scanned[len(take_scanned) :] + insp_native[len(take_native) :]
                selected_l2.extend(leftovers[:shortfall])

    return selected_primary + selected_l2


def _primary_category(record: Mapping[str, Any]) -> str | None:
    """Return the highest-severity (or first) category of a primary APMD."""
    ncs = record.get("non_conformities") or []
    rank = {"CRITICAL": 3, "MAJOR": 2, "MINOR": 1}
    best: tuple[int, str] | None = None
    for nc in ncs:
        if not isinstance(nc, Mapping):
            continue
        cat = str(nc.get("category") or "OTHER")
        sev_r = rank.get(str(nc.get("severity") or "MINOR"), 0)
        if best is None or sev_r > best[0]:
            best = (sev_r, cat)
    return best[1] if best is not None else None


def _first_nc_page(record: Mapping[str, Any]) -> int | None:
    """Return the first cited non-conformity page number."""
    for nc in record.get("non_conformities") or []:
        if isinstance(nc, Mapping) and isinstance(nc.get("source_pdf_page"), int):
            return int(nc["source_pdf_page"])
    return None


def _compare_numeric_amount(a: Any, b: Any) -> MatchKind:
    """Compare optional EUR amounts treating None and 0 identically."""
    val_a = float(a) if isinstance(a, (int, float)) and not isinstance(a, bool) and a > 0 else None
    val_b = float(b) if isinstance(b, (int, float)) and not isinstance(b, bool) and b > 0 else None
    if val_a == val_b:
        return "EXACT"
    if val_a is not None and val_b is not None and abs(val_a - val_b) <= 1.0:
        return "EQUIVALENT"
    return "DISAGREE"


def compare_primary_extractions(
    legacy: Mapping[str, Any],
    helium: Mapping[str, Any],
) -> list[FieldDiff]:
    """Compare legacy ``gemini-3.5-flash`` vs ``gemini-helium`` on one primary APMD.

    Recognizes semantic equivalences (such as ``act_date + N months`` vs exact
    explicit calendar deadline within ±3 days).

    Args:
        legacy: Historical ``sample_250.json`` record dictionary.
        helium: Fresh ``gemini-helium`` primary extraction dictionary.

    Returns:
        List of ``FieldDiff`` instances across all tracked fields.
    """
    diffs: list[FieldDiff] = []

    l_date = legacy.get("act_date")
    h_date = helium.get("act_date")
    diffs.append(
        FieldDiff(
            field_name="act_date",
            legacy_value=l_date,
            helium_value=h_date,
            match_kind="EXACT" if l_date == h_date else "DISAGREE",
            is_critical=True,
        )
    )

    l_nc_cnt = len(legacy.get("non_conformities") or [])
    h_nc_cnt = len(helium.get("non_conformities") or [])
    diffs.append(
        FieldDiff(
            field_name="nc_count",
            legacy_value=l_nc_cnt,
            helium_value=h_nc_cnt,
            match_kind="EXACT" if l_nc_cnt == h_nc_cnt else "DISAGREE",
            is_critical=True,
        )
    )

    l_cat = _primary_category(legacy)
    h_cat = _primary_category(helium)
    l_cats = {
        str(nc.get("category"))
        for nc in (legacy.get("non_conformities") or [])
        if isinstance(nc, Mapping) and nc.get("category")
    }
    h_cats = {
        str(nc.get("category"))
        for nc in (helium.get("non_conformities") or [])
        if isinstance(nc, Mapping) and nc.get("category")
    }
    if l_cat == h_cat:
        cat_match: MatchKind = "EXACT"
    elif l_cats and h_cats and l_cats == h_cats:
        cat_match = "EQUIVALENT"
    else:
        cat_match = "DISAGREE"
    diffs.append(
        FieldDiff(
            field_name="primary_category",
            legacy_value=l_cat,
            helium_value=h_cat,
            match_kind=cat_match,
            is_critical=True,
        )
    )

    l_dl = _earliest_deadline(legacy)
    # Fallback to legacy act_date when Helium omits act_date on undated scans.
    helium_with_date = dict(helium)
    if not helium_with_date.get("act_date"):
        helium_with_date["act_date"] = legacy.get("act_date")
    h_dl = _earliest_deadline(helium_with_date)
    if l_dl == h_dl:
        # Distinguish raw exact string vs computed month/date equivalence.
        l_raw_dates = [
            nc.get("compliance_deadline_date")
            for nc in (legacy.get("non_conformities") or [])
            if isinstance(nc, Mapping) and nc.get("compliance_deadline_date")
        ]
        h_raw_dates = [
            nc.get("compliance_deadline_date")
            for nc in (helium.get("non_conformities") or [])
            if isinstance(nc, Mapping) and nc.get("compliance_deadline_date")
        ]
        dl_match: MatchKind = "EXACT" if bool(l_raw_dates) == bool(h_raw_dates) else "EQUIVALENT"
    elif l_dl is not None and h_dl is not None and abs((l_dl - h_dl).days) <= 3:
        dl_match = "EQUIVALENT"
    else:
        dl_match = "DISAGREE"
    diffs.append(
        FieldDiff(
            field_name="earliest_deadline",
            legacy_value=l_dl.isoformat() if l_dl else None,
            helium_value=h_dl.isoformat() if h_dl else None,
            match_kind=dl_match,
            is_critical=True,
        )
    )

    l_fin = legacy.get("financial_exposure") or {}
    h_fin = helium.get("financial_exposure") or {}
    l_susp = bool(l_fin.get("suspension_risk", False))
    h_susp = bool(h_fin.get("suspension_risk", False))
    diffs.append(
        FieldDiff(
            field_name="suspension_risk",
            legacy_value=l_susp,
            helium_value=h_susp,
            match_kind="EXACT" if l_susp == h_susp else "DISAGREE",
            is_critical=True,
        )
    )

    l_has_fin = bool(l_fin.get("has_fine_or_astreinte", False))
    h_has_fin = bool(h_fin.get("has_fine_or_astreinte", False))
    diffs.append(
        FieldDiff(
            field_name="has_fine_or_astreinte",
            legacy_value=l_has_fin,
            helium_value=h_has_fin,
            match_kind="EXACT" if l_has_fin == h_has_fin else "DISAGREE",
            is_critical=True,
        )
    )

    for eur_field in ("administrative_fine_eur", "daily_astreinte_eur"):
        diffs.append(
            FieldDiff(
                field_name=eur_field,
                legacy_value=l_fin.get(eur_field),
                helium_value=h_fin.get(eur_field),
                match_kind=_compare_numeric_amount(l_fin.get(eur_field), h_fin.get(eur_field)),
                is_critical=True,
            )
        )

    l_pg = _first_nc_page(legacy)
    h_pg = _first_nc_page(helium)
    if l_pg == h_pg:
        pg_match: MatchKind = "EXACT"
    elif l_pg is not None and h_pg is not None and abs(l_pg - h_pg) <= 1:
        pg_match = "EQUIVALENT"
    else:
        pg_match = "DISAGREE"
    diffs.append(
        FieldDiff(
            field_name="first_source_pdf_page",
            legacy_value=l_pg,
            helium_value=h_pg,
            match_kind=pg_match,
            is_critical=True,
        )
    )

    return diffs


def compare_l2_extractions(
    legacy: Mapping[str, Any],
    helium: Mapping[str, Any],
) -> list[FieldDiff]:
    """Compare legacy ``gemini-3.5-flash`` vs ``gemini-helium`` on one L2 document."""
    diffs: list[FieldDiff] = []

    l_fu = str(legacy.get("inspector_followup") or "UNKNOWN")
    h_fu = str(helium.get("inspector_followup") or "UNKNOWN")
    diffs.append(
        FieldDiff(
            field_name="inspector_followup",
            legacy_value=l_fu,
            helium_value=h_fu,
            match_kind="EXACT" if l_fu == h_fu else "DISAGREE",
            is_critical=True,
        )
    )

    l_maj = legacy.get("major_non_conformities_count")
    h_maj = helium.get("major_non_conformities_count")
    diffs.append(
        FieldDiff(
            field_name="major_non_conformities_count",
            legacy_value=l_maj,
            helium_value=h_maj,
            match_kind="EXACT" if l_maj == h_maj else "DISAGREE",
            is_critical=True,
        )
    )

    l_lift = legacy.get("lifted_apmd_date")
    h_lift = helium.get("lifted_apmd_date")
    diffs.append(
        FieldDiff(
            field_name="lifted_apmd_date",
            legacy_value=l_lift,
            helium_value=h_lift,
            match_kind="EXACT" if l_lift == h_lift else "DISAGREE",
            is_critical=True,
        )
    )

    for eur_field in ("sanction_amount_eur", "daily_astreinte_eur"):
        diffs.append(
            FieldDiff(
                field_name=eur_field,
                legacy_value=legacy.get(eur_field),
                helium_value=helium.get(eur_field),
                match_kind=_compare_numeric_amount(legacy.get(eur_field), helium.get(eur_field)),
                is_critical=True,
            )
        )

    l_pg = legacy.get("source_pdf_page")
    h_pg = helium.get("source_pdf_page")
    if l_pg == h_pg:
        pg_match: MatchKind = "EXACT"
    elif isinstance(l_pg, int) and isinstance(h_pg, int) and abs(l_pg - h_pg) <= 1:
        pg_match = "EQUIVALENT"
    else:
        pg_match = "DISAGREE"
    diffs.append(
        FieldDiff(
            field_name="source_pdf_page",
            legacy_value=l_pg,
            helium_value=h_pg,
            match_kind=pg_match,
            is_critical=False,
        )
    )

    return diffs


def _compact_for_adjudication(
    data: Mapping[str, Any], corpus: Literal["primary", "l2"]
) -> dict[str, Any]:
    """Strip noisy metadata keys before presenting an anonymized extraction to the adjudicator."""
    if corpus == "primary":
        return {
            "act_type": data.get("act_type"),
            "act_date": data.get("act_date"),
            "non_conformities": data.get("non_conformities") or [],
            "financial_exposure": data.get("financial_exposure") or {},
            "verbatim_excerpt": data.get("verbatim_excerpt"),
        }
    return {
        "summary": data.get("summary"),
        "major_non_conformities_count": data.get("major_non_conformities_count"),
        "minor_observations_count": data.get("minor_observations_count"),
        "inspector_followup": data.get("inspector_followup"),
        "themes": data.get("themes") or [],
        "lifted_apmd_date": data.get("lifted_apmd_date"),
        "sanction_amount_eur": data.get("sanction_amount_eur"),
        "daily_astreinte_eur": data.get("daily_astreinte_eur"),
        "source_pdf_page": data.get("source_pdf_page"),
    }


def adjudicate_disagreement(
    *,
    doc: AuditDocument,
    legacy_data: Mapping[str, Any],
    helium_data: Mapping[str, Any],
    disagreed_fields: Sequence[str],
    suspension_rule: SuspensionRule,
    ocr_client: VertexGeminiOcrClient,
    swap_order: bool,
    thinking_level: str = DEFAULT_ADJUDICATOR_THINKING_LEVEL,
    is_calibration_check: bool = False,
) -> AdjudicationVerdict:
    """Adjudicate field disagreements using forced multimodal inline PDF pixels.

    Randomizes ``Extraction A`` vs ``Extraction B`` ordering to remove position
    bias and maps raw adjudicator winners back to ``LEGACY`` / ``HELIUM``.

    Args:
        doc: Target ``AuditDocument`` with a valid local PDF.
        legacy_data: Historical ``gemini-3.5-flash`` extraction.
        helium_data: Production ``gemini-helium`` extraction.
        disagreed_fields: Exact field names to adjudicate.
        suspension_rule: Locked ground-truth rule for ``suspension_risk``.
        ocr_client: Budget-capped ``VertexGeminiOcrClient``.
        swap_order: When True, A=Helium and B=Legacy; when False, A=Legacy and B=Helium.
        thinking_level: High-reasoning adjudicator level (default ``"HIGH"``).
        is_calibration_check: True when sampling agreements to measure shared-error rate.

    Returns:
        Normalized ``AdjudicationVerdict`` with unswapped winner attribution.
    """
    if doc.pdf_path is None or not doc.pdf_path.is_file():
        raise AuditError(f"Cannot adjudicate {doc.doc_key}: PDF file missing.")

    pdf_bytes = doc.pdf_path.read_bytes()
    encoded_pdf = base64.b64encode(pdf_bytes).decode("ascii")

    legacy_clean = _compact_for_adjudication(legacy_data, doc.corpus)
    helium_clean = _compact_for_adjudication(helium_data, doc.corpus)
    ext_a = helium_clean if swap_order else legacy_clean
    ext_b = legacy_clean if swap_order else helium_clean

    rule_desc = (
        "STRICT EXPLICIT: suspension_risk is true ONLY if the PDF explicitly mentions "
        "suspension / suspendre / article L.171-8-II 3° (NOT mere generic boilerplate citing "
        "article L.171-8 or II de l'article L.171-8)."
        if suspension_rule == "strict_explicit"
        else "STATUTORY L.171-8 II: suspension_risk is true whenever the PDF cites L.171-8 II "
        "or suspension."
    )
    prompt_body = (
        f"Document: {doc.establishment_name} (AIOT: {doc.site_id}, Corpus: {doc.corpus}, "
        f"Act Type: {doc.act_type}, Metadata Date: {doc.metadata_act_date})\n"
        f"Locked suspension_risk rule: {rule_desc}\n"
        f"Fields to adjudicate: {json.dumps(list(disagreed_fields), ensure_ascii=False)}\n\n"
        f"Extraction A:\n{json.dumps(ext_a, ensure_ascii=False, indent=2)}\n\n"
        f"Extraction B:\n{json.dumps(ext_b, ensure_ascii=False, indent=2)}\n"
    )
    payload: dict[str, Any] = {
        "systemInstruction": {"parts": [{"text": _ADJUDICATOR_SYSTEM_PROMPT}]},
        "contents": [
            {
                "role": "user",
                "parts": [
                    {"text": prompt_body},
                    {"inlineData": {"mimeType": "application/pdf", "data": encoded_pdf}},
                ],
            }
        ],
        "generationConfig": {
            "temperature": 0.0,
            "responseMimeType": "application/json",
            "maxOutputTokens": 8192,
            "thinkingConfig": {"thinkingLevel": thinking_level.strip().upper()},
        },
    }

    raw = ocr_client._invoke_generate_content(
        payload,
        reserve_usd=ESTIMATED_MAX_CALL_RESERVE_USD * 2.0,
    )

    raw_verdicts = raw.get("field_verdicts")
    verdicts_dict = raw_verdicts if isinstance(raw_verdicts, dict) else {}
    unswapped: dict[str, FieldVerdict] = {}
    for field_name in disagreed_fields:
        entry = verdicts_dict.get(field_name)
        if not isinstance(entry, dict):
            unswapped[field_name] = FieldVerdict(
                winner="UNCLEAR",
                ground_truth_value="",
                error_tag="AMBIGUOUS_SOURCE",
                rationale="Adjudicator omitted field verdict.",
            )
            continue
        raw_winner = str(entry.get("winner") or "UNCLEAR").strip().upper()
        if raw_winner == "A":
            mapped: WinnerKind = "HELIUM" if swap_order else "LEGACY"
        elif raw_winner == "B":
            mapped = "LEGACY" if swap_order else "HELIUM"
        elif raw_winner in {"BOTH_CORRECT", "BOTH_WRONG", "UNCLEAR"}:
            mapped = cast(WinnerKind, raw_winner)
        else:
            mapped = "UNCLEAR"
        unswapped[field_name] = FieldVerdict(
            winner=mapped,
            ground_truth_value=str(entry.get("ground_truth_value") or "")[:200],
            error_tag=str(entry.get("error_tag") or "NONE").strip().upper(),
            rationale=str(entry.get("rationale") or "")[:240],
        )

    raw_pg = raw.get("evidence_page")
    ev_page = (
        raw_pg if isinstance(raw_pg, int) and not isinstance(raw_pg, bool) and raw_pg >= 1 else None
    )
    raw_quote = raw.get("evidence_quote")
    ev_quote = str(raw_quote)[:240] if isinstance(raw_quote, str) and raw_quote.strip() else None

    return AdjudicationVerdict(
        doc_key=doc.doc_key,
        corpus=doc.corpus,
        field_verdicts=unswapped,
        evidence_page=ev_page,
        evidence_quote=ev_quote,
        order_swapped=swap_order,
        is_calibration_check=is_calibration_check,
    )


def _load_jsonl_cache(path: Path) -> dict[str, dict[str, Any]]:
    """Load crash-resumable JSONL cache keyed by ``doc_key``."""
    if not path.is_file():
        return {}
    cached: dict[str, dict[str, Any]] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        cleaned = line.strip()
        if not cleaned:
            continue
        try:
            row = json.loads(cleaned)
        except ValueError:
            continue
        if isinstance(row, dict) and isinstance(row.get("doc_key"), str):
            cached[row["doc_key"]] = row
    return cached


def _append_jsonl_cache(path: Path, row: Mapping[str, Any], lock: threading.Lock) -> None:
    """Append one JSON record atomically to a JSONL cache file under lock."""
    serialized = json.dumps(row, ensure_ascii=False) + "\n"
    with lock:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(serialized)
            handle.flush()


def _deserialize_adjudication(row: Mapping[str, Any]) -> AdjudicationVerdict:
    """Reconstruct an ``AdjudicationVerdict`` from cached JSONL data."""
    raw_fv = row.get("field_verdicts") or {}
    parsed_fv: dict[str, FieldVerdict] = {}
    if isinstance(raw_fv, Mapping):
        for fname, val in raw_fv.items():
            if isinstance(val, Mapping):
                parsed_fv[str(fname)] = FieldVerdict(
                    winner=cast(WinnerKind, str(val.get("winner") or "UNCLEAR")),
                    ground_truth_value=str(val.get("ground_truth_value") or ""),
                    error_tag=str(val.get("error_tag") or "NONE"),
                    rationale=str(val.get("rationale") or ""),
                )
    return AdjudicationVerdict(
        doc_key=str(row["doc_key"]),
        corpus=cast(Literal["primary", "l2"], str(row.get("corpus") or "primary")),
        field_verdicts=parsed_fv,
        evidence_page=row.get("evidence_page"),
        evidence_quote=row.get("evidence_quote"),
        order_swapped=bool(row.get("order_swapped", False)),
        is_calibration_check=bool(row.get("is_calibration_check", False)),
    )


def run_layer2_cross_model(
    selected_docs: Sequence[AuditDocument],
    config: AuditConfig,
    *,
    ocr_client: VertexGeminiOcrClient,
    adjudicator_client: VertexGeminiOcrClient | None = None,
    inspector_fn: Callable[[bytes], PdfInspection] = inspect_pdf_bytes,
    calibration_sample_size: int = 10,
) -> Layer2Result:
    """Run production ``gemini-helium`` OCR + disagreement adjudication over selected docs.

    Uses crash-resumable JSONL caching under ``config.output_dir`` so retries
    never double-pay for already-processed documents, and gracefully salvages
    partial comparisons if ``BudgetExhaustedError`` is hit.

    Args:
        selected_docs: Stratified documents selected for cross-model testing.
        config: Audit configuration.
        ocr_client: Primary/L2 ``VertexGeminiOcrClient`` (``gemini-helium`` ``LOW``).
        adjudicator_client: Optional ``VertexGeminiOcrClient`` for ``HIGH`` adjudication.
        inspector_fn: Injectable Poppler inspection callable.
        calibration_sample_size: Number of full-agreement docs to spot-check with
            the adjudicator to estimate shared-error rate.

    Returns:
        Populated ``Layer2Result`` with per-document comparisons and exact USD spend.
    """
    config.output_dir.mkdir(parents=True, exist_ok=True)
    helium_cache_path = config.output_dir / "helium_cache.jsonl"
    adj_cache_path = config.output_dir / "adjudications_cache.jsonl"
    helium_cache = _load_jsonl_cache(helium_cache_path)
    adj_cache = _load_jsonl_cache(adj_cache_path)

    cache_lock = threading.Lock()
    stop_event = threading.Event()
    errors: list[dict[str, str]] = []
    comparisons_by_key: dict[str, DocComparison] = {}
    live_calls = 0
    cached_calls = 0
    budget_hit = False

    def _run_one_extraction(doc: AuditDocument) -> tuple[DocComparison | None, bool, bool]:
        if doc.doc_key in helium_cache:
            entry = helium_cache[doc.doc_key]
            helium_out = dict(entry.get("extraction") or {})
            diffs = (
                compare_primary_extractions(doc.legacy_extraction, helium_out)
                if doc.corpus == "primary"
                else compare_l2_extractions(doc.legacy_extraction, helium_out)
            )
            return (
                DocComparison(
                    doc_key=doc.doc_key,
                    corpus=doc.corpus,
                    site_id=doc.site_id,
                    act_type=doc.act_type,
                    is_scanned=bool(entry.get("is_scanned", doc.stored_is_scanned)),
                    pages=int(entry.get("pages") or doc.stored_pages or 0),
                    legacy_extraction=doc.legacy_extraction,
                    helium_extraction=helium_out,
                    diffs=diffs,
                    helium_latency_s=float(entry.get("latency_s") or 0.0),
                ),
                True,
                False,
            )

        if stop_event.is_set():
            return None, False, False
        if doc.pdf_path is None or not doc.pdf_path.is_file():
            with cache_lock:
                errors.append({"doc_key": doc.doc_key, "stage": "helium", "error": "PDF missing"})
            return None, False, False

        pdf_bytes = doc.pdf_path.read_bytes()
        insp = inspector_fn(pdf_bytes)
        if insp.page_count > MAX_OCR_PAGES:
            with cache_lock:
                errors.append(
                    {
                        "doc_key": doc.doc_key,
                        "stage": "helium",
                        "error": f"Exceeds {MAX_OCR_PAGES} pages ({insp.page_count})",
                    }
                )
            return None, False, False

        payload = build_helium_ocr_payload(
            site_name=doc.establishment_name,
            site_id=doc.site_id,
            act_type=doc.act_type,
            act_date=doc.metadata_act_date or doc.act_date,
            page_count=insp.page_count,
            native_text=insp.native_text,
            pdf_bytes=None if insp.use_native_text else pdf_bytes,
            use_native_text=insp.use_native_text,
            thinking_level=config.thinking_level,
            mode=doc.corpus,
        )
        t0 = time.monotonic()
        try:
            helium_out = ocr_client.extract_json(payload, mode=doc.corpus)
        except BudgetExhaustedError:
            stop_event.set()
            return None, False, True
        except OcrExtractionError as exc:
            with cache_lock:
                errors.append({"doc_key": doc.doc_key, "stage": "helium", "error": str(exc)})
            return None, False, False

        latency_s = round(time.monotonic() - t0, 3)
        _append_jsonl_cache(
            helium_cache_path,
            {
                "doc_key": doc.doc_key,
                "corpus": doc.corpus,
                "site_id": doc.site_id,
                "is_scanned": insp.is_scanned,
                "pages": insp.page_count,
                "latency_s": latency_s,
                "extraction": helium_out,
            },
            cache_lock,
        )
        diffs = (
            compare_primary_extractions(doc.legacy_extraction, helium_out)
            if doc.corpus == "primary"
            else compare_l2_extractions(doc.legacy_extraction, helium_out)
        )
        return (
            DocComparison(
                doc_key=doc.doc_key,
                corpus=doc.corpus,
                site_id=doc.site_id,
                act_type=doc.act_type,
                is_scanned=insp.is_scanned,
                pages=insp.page_count,
                legacy_extraction=doc.legacy_extraction,
                helium_extraction=helium_out,
                diffs=diffs,
                helium_latency_s=latency_s,
            ),
            False,
            False,
        )

    workers = max(1, config.max_workers)
    if workers == 1:
        for doc in selected_docs:
            comp, was_cached, hit_budget = _run_one_extraction(doc)
            if hit_budget:
                budget_hit = True
            if comp is not None:
                comparisons_by_key[doc.doc_key] = comp
                if was_cached:
                    cached_calls += 1
                else:
                    live_calls += 1
    else:
        with ThreadPoolExecutor(max_workers=workers) as executor:
            futures = {executor.submit(_run_one_extraction, doc): doc for doc in selected_docs}
            for fut in as_completed(futures):
                comp, was_cached, hit_budget = fut.result()
                if hit_budget:
                    budget_hit = True
                if comp is not None:
                    comparisons_by_key[comp.doc_key] = comp
                    if was_cached:
                        cached_calls += 1
                    else:
                        live_calls += 1

    # --- Adjudication pass (disagreements + random calibration agreements) ---
    adj_live = 0
    adj_cached = 0
    docs_by_key = {d.doc_key: d for d in selected_docs}
    ordered_comparisons = [
        comparisons_by_key[d.doc_key] for d in selected_docs if d.doc_key in comparisons_by_key
    ]

    if adjudicator_client is not None and ordered_comparisons:
        # Cap adjudicator spend strictly to whatever headroom remains under max_cost_usd.
        adjudicator_client.max_cost_usd = min(
            adjudicator_client.max_cost_usd,
            max(0.0, config.max_cost_usd - ocr_client.total_cost_usd),
        )
        disagreement_targets: list[tuple[DocComparison, list[str], bool]] = []
        agreement_pool: list[DocComparison] = []
        for comp in ordered_comparisons:
            crit = comp.critical_disagreements
            if crit:
                disagreement_targets.append((comp, crit, False))
            else:
                agreement_pool.append(comp)

        agreement_pool = _deterministic_shuffle_order(
            agreement_pool, seed=config.seed + 17, key_fn=lambda c: str(c.doc_key)
        )
        for comp in agreement_pool[: max(0, calibration_sample_size)]:
            cal_fields = (
                ["act_date", "earliest_deadline", "suspension_risk"]
                if comp.corpus == "primary"
                else ["inspector_followup", "major_non_conformities_count"]
            )
            disagreement_targets.append((comp, cal_fields, True))

        adj_stop = threading.Event()

        def _run_one_adj(
            item: tuple[DocComparison, list[str], bool],
        ) -> tuple[str, AdjudicationVerdict | None, bool, bool]:
            comp, fields_to_check, is_cal = item
            if comp.doc_key in adj_cache:
                return comp.doc_key, _deserialize_adjudication(adj_cache[comp.doc_key]), True, False
            if adj_stop.is_set():
                return comp.doc_key, None, False, False
            doc = docs_by_key[comp.doc_key]
            # Deterministic per-doc coin flip for A/B order randomization.
            digest_byte = hashlib.sha256(f"{config.seed}:{comp.doc_key}".encode()).digest()[0]
            swap_order = bool(digest_byte % 2 == 1)
            try:
                verdict = adjudicate_disagreement(
                    doc=doc,
                    legacy_data=comp.legacy_extraction,
                    helium_data=comp.helium_extraction,
                    disagreed_fields=fields_to_check,
                    suspension_rule=config.suspension_rule,
                    ocr_client=adjudicator_client,
                    swap_order=swap_order,
                    thinking_level=config.adjudicator_thinking_level,
                    is_calibration_check=is_cal,
                )
            except BudgetExhaustedError:
                adj_stop.set()
                return comp.doc_key, None, False, True
            except (OcrExtractionError, AuditError) as exc:
                with cache_lock:
                    errors.append(
                        {"doc_key": comp.doc_key, "stage": "adjudicator", "error": str(exc)}
                    )
                return comp.doc_key, None, False, False

            _append_jsonl_cache(
                adj_cache_path,
                {
                    "doc_key": verdict.doc_key,
                    "corpus": verdict.corpus,
                    "field_verdicts": {k: asdict(v) for k, v in verdict.field_verdicts.items()},
                    "evidence_page": verdict.evidence_page,
                    "evidence_quote": verdict.evidence_quote,
                    "order_swapped": verdict.order_swapped,
                    "is_calibration_check": verdict.is_calibration_check,
                },
                cache_lock,
            )
            return comp.doc_key, verdict, False, False

        adjudications_by_key: dict[str, AdjudicationVerdict] = {}
        with ThreadPoolExecutor(max_workers=workers) as executor:
            futures_adj = [executor.submit(_run_one_adj, item) for item in disagreement_targets]
            for fut_adj in as_completed(futures_adj):
                dkey, verdict, was_cached, hit_budget = fut_adj.result()
                if hit_budget:
                    budget_hit = True
                if verdict is not None:
                    adjudications_by_key[dkey] = verdict
                    if was_cached:
                        adj_cached += 1
                    else:
                        adj_live += 1

        ordered_comparisons = [
            DocComparison(
                doc_key=c.doc_key,
                corpus=c.corpus,
                site_id=c.site_id,
                act_type=c.act_type,
                is_scanned=c.is_scanned,
                pages=c.pages,
                legacy_extraction=c.legacy_extraction,
                helium_extraction=c.helium_extraction,
                diffs=c.diffs,
                adjudication=adjudications_by_key.get(c.doc_key),
                helium_latency_s=c.helium_latency_s,
            )
            for c in ordered_comparisons
        ]

    return Layer2Result(
        comparisons=ordered_comparisons,
        helium_cost_usd=round(ocr_client.total_cost_usd, 5),
        adjudicator_cost_usd=round(adjudicator_client.total_cost_usd, 5)
        if adjudicator_client is not None
        else 0.0,
        helium_calls_live=live_calls,
        helium_calls_cached=cached_calls,
        adjudicator_calls_live=adj_live,
        adjudicator_calls_cached=adj_cached,
        errors=errors,
        budget_exhausted=budget_hit,
    )


def render_pdf_page_png(pdf_bytes: bytes, page_num: int, *, dpi: int = 150) -> bytes:
    """Render a single 1-based PDF page to PNG bytes strictly via stdin/stdout.

    Passes PDF bytes over stdin to hardcoded ``/usr/bin/pdftoppm`` without
    passing any filenames on the command line.

    Args:
        pdf_bytes: Validated PDF payload bytes.
        page_num: 1-based page number to render.
        dpi: Rasterization resolution (default 150 DPI).

    Returns:
        Raw PNG image bytes.

    Raises:
        AuditError: If ``page_num`` is invalid or ``pdftoppm`` fails.
    """
    if page_num < 1 or dpi < 72 or dpi > 300:
        raise AuditError(f"Invalid render parameters: page={page_num}, dpi={dpi}.")
    try:
        proc = subprocess.run(
            [
                PDFTOPPM_BIN,
                "-png",
                "-r",
                str(dpi),
                "-f",
                str(page_num),
                "-l",
                str(page_num),
                "-singlefile",
            ],
            input=pdf_bytes,
            capture_output=True,
            check=True,
            timeout=30,
        )
    except (subprocess.SubprocessError, OSError) as exc:
        raise AuditError(f"pdftoppm failed on page {page_num}: {exc}") from exc
    if not proc.stdout.startswith(b"\x89PNG\r\n\x1a\n"):
        raise AuditError(f"pdftoppm did not return valid PNG bytes for page {page_num}.")
    return proc.stdout


_WORKBENCH_CSS: Final[str] = """
* { box-sizing: border-box; }
body {
  font-family: system-ui, -apple-system, sans-serif;
  margin: 0; background: #F7F8FA; color: #111827;
}
header {
  background: #143D2B; color: #FFFFFF; padding: 14px 20px;
  display: flex; flex-wrap: wrap; gap: 12px; align-items: center;
  justify-content: space-between; position: sticky; top: 0; z-index: 10;
}
header h1 { font-size: 16px; margin: 0; }
.toolbar { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
button, select {
  font: inherit; font-size: 13px; padding: 6px 12px; border-radius: 4px;
  border: 1px solid #858C98; background: #FFFFFF; color: #111827; cursor: pointer;
}
button.primary { background: #143D2B; color: #FFFFFF; border-color: #FFFFFF; font-weight: 600; }
.status-bar {
  padding: 8px 20px; background: #E5E7EB; font-size: 13px;
  display: flex; justify-content: space-between; gap: 12px;
}
main {
  padding: 16px 20px; display: flex; flex-direction: column;
  gap: 20px; max-width: 1600px; margin: 0 auto;
}
.card { background: #FFFFFF; border: 1px solid #D1D5DB; border-radius: 6px; overflow: hidden; }
.card-head {
  padding: 12px 16px; background: #F3F4F6; border-bottom: 1px solid #E5E7EB;
  display: flex; flex-wrap: wrap; justify-content: space-between; gap: 8px;
}
.badge {
  display: inline-block; padding: 2px 8px; border-radius: 4px;
  font-size: 11px; font-weight: 600; background: #E5E7EB; color: #1F2937;
}
.badge-crit { background: #FEE2E2; color: #991B1B; }
.badge-warn { background: #FEF3C7; color: #92400E; }
.badge-ok { background: #DCFCE7; color: #166534; }
.card-body {
  display: grid; grid-template-columns: minmax(360px, 1.1fr) minmax(360px, 1fr);
  gap: 16px; padding: 16px;
}
@media (max-width: 960px) { .card-body { grid-template-columns: 1fr; } }
.pages {
  display: flex; flex-direction: column; gap: 12px; max-height: 780px;
  overflow-y: auto; border: 1px solid #E5E7EB; padding: 8px; background: #F9FAFB;
}
.pages figure { margin: 0; }
.pages figcaption { font-size: 12px; font-weight: 600; color: #4B5563; margin-bottom: 4px; }
.pages img { width: 100%; height: auto; border: 1px solid #D1D5DB; display: block; }
.fields { display: flex; flex-direction: column; gap: 10px; }
.field-row { border: 1px solid #E5E7EB; border-radius: 4px; padding: 10px; background: #FFFFFF; }
.field-row.disagree { border-color: #DC2626; background: #FEF2F2; }
.field-title {
  font-size: 12px; font-weight: 700; text-transform: uppercase;
  color: #374151; margin-bottom: 6px; display: flex; justify-content: space-between;
}
.val-grid {
  display: grid; grid-template-columns: 1fr 1fr; gap: 8px;
  font-size: 12px; margin-bottom: 8px;
}
.val-box {
  background: #F9FAFB; border: 1px solid #E5E7EB; padding: 6px;
  border-radius: 4px; white-space: pre-wrap; word-break: break-word;
}
.adj-note {
  font-size: 12px; color: #1E3A8A; background: #EFF6FF;
  border: 1px solid #BFDBFE; padding: 6px; border-radius: 4px; margin-bottom: 8px;
}
.verdict-group { display: flex; flex-wrap: wrap; gap: 6px; }
.verdict-btn { font-size: 12px; padding: 4px 8px; }
.verdict-btn.active {
  background: #143D2B; color: #FFFFFF; border-color: #143D2B; font-weight: 600;
}
.hidden { display: none; }
"""

_WORKBENCH_JS: Final[str] = """
(function () {
  "use strict";
  const rawEl = document.getElementById("audit-pack-data");
  const container = document.getElementById("cards-root");
  const progressEl = document.getElementById("progress-label");
  const statusEl = document.getElementById("export-status");
  const filterSelect = document.getElementById("filter-select");
  const exportBtn = document.getElementById("export-btn");
  if (!rawEl || !container) { return; }

  const pack = JSON.parse(rawEl.textContent || "{}");
  const items = Array.isArray(pack.items) ? pack.items : [];
  const state = {};

  const CHOICES = [
    ["BOTH_OK", "Both OK"],
    ["LEGACY_ONLY", "3.5-Flash OK"],
    ["HELIUM_ONLY", "Helium OK"],
    ["BOTH_ERR", "Both Err"],
    ["SKIP", "Skip"]
  ];

  function updateProgress() {
    let totalFields = 0;
    let labeledFields = 0;
    for (const item of items) {
      const fMap = state[item.doc_key] || {};
      for (const f of item.fields) {
        totalFields += 1;
        if (fMap[f.name]) { labeledFields += 1; }
      }
    }
    if (progressEl) {
      progressEl.textContent = (
        "Labeled fields: " + labeledFields + " / " + totalFields +
        " (" + items.length + " documents)"
      );
    }
  }

  function render() {
    const mode = filterSelect ? filterSelect.value : "all";
    container.replaceChildren();
    for (const item of items) {
      if (mode === "disagreements" && !item.has_disagreement) { continue; }
      if (mode === "primary" && item.corpus !== "primary") { continue; }
      if (mode === "l2" && item.corpus !== "l2") { continue; }

      const card = document.createElement("section");
      card.className = "card";

      const head = document.createElement("div");
      head.className = "card-head";
      const title = document.createElement("strong");
      title.textContent = (
        item.establishment_name + " (AIOT " + item.site_id + " · " + item.act_type + ")"
      );
      head.appendChild(title);

      const badges = document.createElement("div");
      const b1 = document.createElement("span");
      b1.className = "badge";
      b1.textContent = (
        item.corpus.toUpperCase() + " · " + (item.is_scanned ? "SCANNED" : "NATIVE") +
        " · " + item.pages + "p · " + item.stratum
      );
      badges.appendChild(b1);
      if (item.has_disagreement) {
        const b2 = document.createElement("span");
        b2.className = "badge badge-crit";
        b2.textContent = "DISAGREEMENT";
        badges.appendChild(document.createTextNode(" "));
        badges.appendChild(b2);
      }
      head.appendChild(badges);
      card.appendChild(head);

      const body = document.createElement("div");
      body.className = "card-body";

      const pagesPane = document.createElement("div");
      pagesPane.className = "pages";
      for (const pg of item.page_images) {
        const fig = document.createElement("figure");
        const cap = document.createElement("figcaption");
        cap.textContent = "Page " + pg.page + " of " + item.pages;
        const img = document.createElement("img");
        img.setAttribute("src", pg.rel_path);
        img.setAttribute("alt", "Rendered PDF page " + pg.page);
        img.setAttribute("loading", "lazy");
        fig.appendChild(cap);
        fig.appendChild(img);
        pagesPane.appendChild(fig);
      }
      body.appendChild(pagesPane);

      const fieldsPane = document.createElement("div");
      fieldsPane.className = "fields";
      for (const f of item.fields) {
        const row = document.createElement("div");
        row.className = "field-row" + (f.disagrees ? " disagree" : "");

        const ft = document.createElement("div");
        ft.className = "field-title";
        const ftName = document.createElement("span");
        ftName.textContent = f.name;
        const ftStatus = document.createElement("span");
        ftStatus.textContent = f.disagrees ? "DIFF" : "MATCH";
        ft.appendChild(ftName);
        ft.appendChild(ftStatus);
        row.appendChild(ft);

        const vgrid = document.createElement("div");
        vgrid.className = "val-grid";
        const boxL = document.createElement("div");
        boxL.className = "val-box";
        boxL.textContent = "3.5-Flash (Legacy): " + f.legacy_text;
        const boxH = document.createElement("div");
        boxH.className = "val-box";
        boxH.textContent = "Helium (Prod): " + f.helium_text;
        vgrid.appendChild(boxL);
        vgrid.appendChild(boxH);
        row.appendChild(vgrid);

        if (f.adjudicator_note) {
          const adj = document.createElement("div");
          adj.className = "adj-note";
          adj.textContent = "Adjudicator (HIGH): " + f.adjudicator_note;
          row.appendChild(adj);
        }

        const btnGroup = document.createElement("div");
        btnGroup.className = "verdict-group";
        for (const pair of CHOICES) {
          const code = pair[0];
          const label = pair[1];
          const btn = document.createElement("button");
          btn.type = "button";
          const isAct = (state[item.doc_key] || {})[f.name] === code;
          btn.className = "verdict-btn" + (isAct ? " active" : "");
          btn.textContent = label;
          btn.addEventListener("click", function () {
            if (!state[item.doc_key]) { state[item.doc_key] = {}; }
            state[item.doc_key][f.name] = code;
            for (const sib of btnGroup.querySelectorAll("button")) {
              sib.classList.remove("active");
            }
            btn.classList.add("active");
            updateProgress();
          });
          btnGroup.appendChild(btn);
        }
        row.appendChild(btnGroup);
        fieldsPane.appendChild(row);
      }
      body.appendChild(fieldsPane);
      card.appendChild(body);
      container.appendChild(card);
    }
    updateProgress();
  }

  if (filterSelect) {
    filterSelect.addEventListener("change", render);
  }
  if (exportBtn) {
    exportBtn.addEventListener("click", function () {
      const reviews = [];
      for (const item of items) {
        const fMap = state[item.doc_key];
        if (fMap && Object.keys(fMap).length > 0) {
          reviews.push({
            doc_key: item.doc_key,
            site_id: item.site_id,
            corpus: item.corpus,
            stratum: item.stratum,
            fields: fMap
          });
        }
      }
      const payload = {
        schema_version: "1",
        exported_at: new Date().toISOString(),
        reviews: reviews
      };
      const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.setAttribute("href", url);
      a.setAttribute("download", "gold_labels.json");
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      if (statusEl) {
        statusEl.textContent = (
          "Exported gold_labels.json (" + reviews.length + " documents)."
        );
      }
    });
  }

  render();
})();
"""


def _select_pages_to_render(doc: AuditDocument, comp: DocComparison | None) -> list[int]:
    """Choose the minimal high-signal PDF pages to rasterize for visual review."""
    max_pg = max(1, doc.stored_pages or 1)
    pages: set[int] = {1}
    if doc.corpus == "primary":
        for nc in doc.legacy_extraction.get("non_conformities") or []:
            if isinstance(nc, Mapping) and isinstance(nc.get("source_pdf_page"), int):
                pg = int(nc["source_pdf_page"])
                if 1 <= pg <= max_pg:
                    pages.add(pg)
        pages.add(max_pg)  # Signature & L.171-8 boilerplate typically live on final page.
    else:
        raw_l2_pg = doc.legacy_extraction.get("source_pdf_page")
        if isinstance(raw_l2_pg, int) and 1 <= raw_l2_pg <= max_pg:
            pages.add(raw_l2_pg)
        if max_pg >= 2:
            pages.add(max_pg)
    if comp is not None and comp.adjudication is not None and comp.adjudication.evidence_page:
        ev_pg = comp.adjudication.evidence_page
        if 1 <= ev_pg <= max_pg:
            pages.add(ev_pg)
    return sorted(pages)[:6]


def _build_workbench_fields(doc: AuditDocument, comp: DocComparison | None) -> list[dict[str, Any]]:
    """Build compact field-comparison rows for one document inside the HTML workbench."""
    rows: list[dict[str, Any]] = []
    helium = comp.helium_extraction if comp is not None else {}
    adj = comp.adjudication if comp is not None else None
    diff_map = {d.field_name: d for d in (comp.diffs if comp is not None else [])}

    if doc.corpus == "primary":
        legacy = doc.legacy_extraction
        l_ncs = legacy.get("non_conformities") or []
        h_ncs = helium.get("non_conformities") or []
        l_nc_txt = " | ".join(
            f"[{nc.get('category')}] p.{nc.get('source_pdf_page')}: "
            f"{str(nc.get('summary') or '')[:140]}"
            for nc in l_ncs
            if isinstance(nc, Mapping)
        )
        h_nc_txt = (
            " | ".join(
                f"[{nc.get('category')}] p.{nc.get('source_pdf_page')}: "
                f"{str(nc.get('summary') or '')[:140]}"
                for nc in h_ncs
                if isinstance(nc, Mapping)
            )
            if helium
            else "(not run)"
        )
        spec = [
            (
                "act_date",
                str(legacy.get("act_date")),
                str(helium.get("act_date") if helium else "(not run)"),
            ),
            (
                "earliest_deadline",
                str(_earliest_deadline(legacy)),
                str(_earliest_deadline(helium) if helium else "(not run)"),
            ),
            (
                "suspension_risk",
                str((legacy.get("financial_exposure") or {}).get("suspension_risk")),
                str((helium.get("financial_exposure") or {}).get("suspension_risk"))
                if helium
                else "(not run)",
            ),
            (
                "financial_exposure",
                json.dumps(legacy.get("financial_exposure") or {}, ensure_ascii=False),
                json.dumps(helium.get("financial_exposure") or {}, ensure_ascii=False)
                if helium
                else "(not run)",
            ),
            ("nc_grounding", l_nc_txt or "(none)", h_nc_txt or "(none)"),
            (
                "source_pdf_page",
                str(_first_nc_page(legacy)),
                str(_first_nc_page(helium)) if helium else "(not run)",
            ),
        ]
    else:
        legacy = doc.legacy_extraction
        spec = [
            (
                "summary",
                str(legacy.get("summary") or ""),
                str(helium.get("summary") or "(not run)") if helium else "(not run)",
            ),
            (
                "inspector_followup",
                str(legacy.get("inspector_followup")),
                str(helium.get("inspector_followup")) if helium else "(not run)",
            ),
            (
                "major_non_conformities_count",
                str(legacy.get("major_non_conformities_count")),
                str(helium.get("major_non_conformities_count")) if helium else "(not run)",
            ),
            (
                "lifted_apmd_date",
                str(legacy.get("lifted_apmd_date")),
                str(helium.get("lifted_apmd_date")) if helium else "(not run)",
            ),
            (
                "source_pdf_page",
                str(legacy.get("source_pdf_page")),
                str(helium.get("source_pdf_page")) if helium else "(not run)",
            ),
        ]

    for fname, l_txt, h_txt in spec:
        diff_obj = diff_map.get(fname) or (
            diff_map.get("first_source_pdf_page") if fname == "source_pdf_page" else None
        )
        disagrees = bool(diff_obj is not None and diff_obj.match_kind == "DISAGREE")
        adj_note = ""
        if adj is not None and fname in adj.field_verdicts:
            fv = adj.field_verdicts[fname]
            adj_note = (
                f"Winner={fv.winner} | Truth={fv.ground_truth_value} | "
                f"Tag={fv.error_tag} — {fv.rationale}"
            )
        rows.append(
            {
                "name": fname,
                "legacy_text": l_txt,
                "helium_text": h_txt,
                "disagrees": disagrees,
                "adjudicator_note": adj_note,
            }
        )
    return rows


def build_human_review_workbench(
    *,
    corpus: AuditCorpus,
    l1_findings: Sequence[DeterministicFinding],
    l2_comparisons: Sequence[DocComparison],
    output_dir: Path,
    seed: int = DEFAULT_SEED,
    primary_count: int = 30,
    l2_count: int = 15,
    page_renderer_fn: Callable[[bytes, int], bytes] = render_pdf_page_png,
) -> Path:
    """Generate a strict-CSP, XSS-safe visual HTML gold-set review workbench.

    Args:
        corpus: Complete loaded ``AuditCorpus``.
        l1_findings: Deterministic Layer 1 findings.
        l2_comparisons: Layer 2 comparison records (may be empty under Tier D).
        output_dir: Gitignored output directory (default ``data/ocr_audit/``).
        seed: Reproducible seed for random stratum selection.
        primary_count: Total primary APMDs to include (half pure random, half high-risk).
        l2_count: Total L2 documents to include.
        page_renderer_fn: Injectable PDF-to-PNG renderer.

    Returns:
        Path to generated ``human_review_pack.html``.
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    pages_dir = output_dir / "pages"
    pages_dir.mkdir(parents=True, exist_ok=True)

    comp_by_key = {c.doc_key: c for c in l2_comparisons}
    flagged_keys = {f.doc_key for f in l1_findings if f.severity in {"CRITICAL", "WARN"}}

    # Select Primary: half pure random + half high-risk/disagreements.
    chosen: list[tuple[AuditDocument, str]] = []
    chosen_keys: set[str] = set()
    if primary_count > 0 and corpus.primary_docs:
        pure_rand_n = min(primary_count // 2, len(corpus.primary_docs))
        shuffled_p = _deterministic_shuffle_order(
            corpus.primary_docs, seed=seed + 99, key_fn=lambda d: str(d.doc_key)
        )
        for doc in shuffled_p[:pure_rand_n]:
            chosen.append((doc, "random"))
            chosen_keys.add(doc.doc_key)

        high_risk_p = [
            d
            for d in corpus.primary_docs
            if d.doc_key not in chosen_keys
            and (
                (d.doc_key in comp_by_key and bool(comp_by_key[d.doc_key].critical_disagreements))
                or d.doc_key in flagged_keys
                or bool(
                    (d.legacy_extraction.get("financial_exposure") or {}).get(
                        "has_fine_or_astreinte"
                    )
                )
            )
        ]
        high_risk_p = _deterministic_shuffle_order(
            high_risk_p, seed=seed + 101, key_fn=lambda d: str(d.doc_key)
        )
        for doc in high_risk_p[: max(0, primary_count - len(chosen))]:
            chosen.append((doc, "high_risk"))
            chosen_keys.add(doc.doc_key)
        for doc in shuffled_p:
            if len(chosen) >= primary_count:
                break
            if doc.doc_key not in chosen_keys:
                chosen.append((doc, "random"))
                chosen_keys.add(doc.doc_key)

    # Select L2: liftings, sanction, disagreements, and random inspections.
    if l2_count > 0 and corpus.l2_docs:
        l2_added = 0
        liftings = _deterministic_shuffle_order(
            [d for d in corpus.l2_docs if d.act_type == "LIFTING_ORDER"],
            seed=seed + 103,
            key_fn=lambda d: str(d.doc_key),
        )
        sanctions = [d for d in corpus.l2_docs if d.act_type == "SANCTION_FINE_OR_SUSPENSION"]
        insps = _deterministic_shuffle_order(
            [d for d in corpus.l2_docs if d.act_type == "INSPECTION_REPORT"],
            seed=seed + 107,
            key_fn=lambda d: str(d.doc_key),
        )
        for doc in sanctions[:1]:
            if l2_added < l2_count:
                chosen.append((doc, "sanction"))
                chosen_keys.add(doc.doc_key)
                l2_added += 1
        for doc in liftings[: min(5, l2_count - l2_added)]:
            chosen.append((doc, "lifting"))
            chosen_keys.add(doc.doc_key)
            l2_added += 1
        disagreed_insps = [
            d
            for d in insps
            if d.doc_key in comp_by_key and bool(comp_by_key[d.doc_key].critical_disagreements)
        ]
        for doc in disagreed_insps[: max(0, (l2_count - l2_added) // 2)]:
            chosen.append((doc, "high_risk"))
            chosen_keys.add(doc.doc_key)
            l2_added += 1
        for doc in insps:
            if l2_added >= l2_count:
                break
            if doc.doc_key not in chosen_keys:
                chosen.append((doc, "random"))
                chosen_keys.add(doc.doc_key)
                l2_added += 1

    pack_items: list[dict[str, Any]] = []
    for doc, stratum in chosen:
        comp = comp_by_key.get(doc.doc_key)
        page_images: list[dict[str, Any]] = []
        if doc.pdf_path is not None and doc.pdf_path.is_file():
            pdf_bytes = doc.pdf_path.read_bytes()
            for pg in _select_pages_to_render(doc, comp):
                fname = f"{_safe_doc_key(doc.doc_key)}_p{pg}.png"
                img_path = safe_resolve_under(pages_dir, fname)
                if not img_path.is_file():
                    try:
                        img_path.write_bytes(page_renderer_fn(pdf_bytes, pg))
                    except AuditError as exc:
                        logger.warning("Skipping page render %s p.%s: %s", doc.doc_key, pg, exc)
                        continue
                page_images.append({"page": pg, "rel_path": f"pages/{fname}"})

        pack_items.append(
            {
                "doc_key": doc.doc_key,
                "site_id": doc.site_id,
                "establishment_name": doc.establishment_name,
                "corpus": doc.corpus,
                "act_type": doc.act_type,
                "is_scanned": bool(doc.stored_is_scanned),
                "pages": int(doc.stored_pages or 0),
                "stratum": stratum,
                "has_disagreement": bool(comp is not None and comp.critical_disagreements),
                "page_images": page_images,
                "fields": _build_workbench_fields(doc, comp),
            }
        )

    (output_dir / "review_pack.css").write_text(_WORKBENCH_CSS.strip() + "\n", encoding="utf-8")
    (output_dir / "review_pack.js").write_text(_WORKBENCH_JS.strip() + "\n", encoding="utf-8")

    # Escape `</` inside the inert JSON data block so no closing </script> injection is possible.
    safe_json = json.dumps({"items": pack_items}, ensure_ascii=False).replace("</", "<\\/")
    title_text = html.escape(
        f"VigilSite OCR Gold-Set Workbench ({len(pack_items)} docs)", quote=True
    )
    csp = "default-src 'none'; img-src 'self' data:; style-src 'self'; script-src 'self';"
    html_doc = (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '  <meta charset="utf-8">\n'
        '  <meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f'  <meta http-equiv="Content-Security-Policy" content="{csp}">\n'
        f"  <title>{title_text}</title>\n"
        '  <link rel="stylesheet" href="review_pack.css">\n'
        "</head>\n"
        "<body>\n"
        "  <header>\n"
        f"    <h1>{title_text}</h1>\n"
        '    <div class="toolbar">\n'
        '      <label for="filter-select">Filter:</label>\n'
        '      <select id="filter-select">\n'
        '        <option value="all">All documents</option>\n'
        '        <option value="disagreements">Disagreements only</option>\n'
        '        <option value="primary">Primary APMD</option>\n'
        '        <option value="l2">Level 2</option>\n'
        "      </select>\n"
        '      <button id="export-btn" type="button" class="primary">'
        "Export gold_labels.json</button>\n"
        "    </div>\n"
        "  </header>\n"
        '  <div class="status-bar">\n'
        '    <span id="progress-label">Loading workbench...</span>\n'
        '    <span id="export-status"></span>\n'
        "  </div>\n"
        '  <main id="cards-root"></main>\n'
        f'  <script id="audit-pack-data" type="application/json">{safe_json}</script>\n'
        '  <script src="review_pack.js"></script>\n'
        "</body>\n"
        "</html>\n"
    )
    html_path = output_dir / "human_review_pack.html"
    html_path.write_text(html_doc, encoding="utf-8")
    return html_path


def score_gold_labels(
    gold_payload: Mapping[str, Any],
    *,
    adjudications: Mapping[str, Mapping[str, FieldVerdict]] | None = None,
    population_sizes: Mapping[str, int] | None = None,
) -> dict[str, Any]:
    """Compute human-grounded Wilson 95% CIs and adjudicator calibration accuracy.

    Args:
        gold_payload: Parsed ``gold_labels.json`` exported by the HTML workbench.
        adjudications: Optional map ``doc_key -> {field_name: FieldVerdict}``.
        population_sizes: Optional finite population sizes ``{"primary": 250, "l2": 426}``.

    Returns:
        Nested dictionary containing per-corpus, per-field ``WilsonInterval``s for
        both ``legacy`` and ``helium`` plus adjudicator agreement counts.
    """
    pop = population_sizes or {}
    counts: dict[str, dict[str, dict[str, int]]] = {"primary": {}, "l2": {}}
    adj_matched = 0
    adj_total = 0

    for rev in gold_payload.get("reviews") or []:
        if not isinstance(rev, Mapping):
            continue
        corpus = str(rev.get("corpus") or "primary")
        if corpus not in counts:
            continue
        doc_key = str(rev.get("doc_key") or "")
        doc_adj = (adjudications or {}).get(doc_key, {})
        for fname, label in (rev.get("fields") or {}).items():
            code = str(label or "").strip().upper()
            if code not in {"BOTH_OK", "LEGACY_ONLY", "HELIUM_ONLY", "BOTH_ERR"}:
                continue
            bucket = counts[corpus].setdefault(
                str(fname), {"legacy_ok": 0, "helium_ok": 0, "total": 0}
            )
            bucket["total"] += 1
            if code in {"BOTH_OK", "LEGACY_ONLY"}:
                bucket["legacy_ok"] += 1
            if code in {"BOTH_OK", "HELIUM_ONLY"}:
                bucket["helium_ok"] += 1

            if fname in doc_adj:
                adj_winner = doc_adj[fname].winner
                expected_winner = {
                    "BOTH_OK": "BOTH_CORRECT",
                    "LEGACY_ONLY": "LEGACY",
                    "HELIUM_ONLY": "HELIUM",
                    "BOTH_ERR": "BOTH_WRONG",
                }[code]
                adj_total += 1
                if adj_winner == expected_winner:
                    adj_matched += 1

    result: dict[str, Any] = {
        "primary": {},
        "l2": {},
        "adjudicator_agreement": {"matched": adj_matched, "total": adj_total},
    }
    for corpus in ("primary", "l2"):
        n_pop = pop.get(corpus)
        for fname, stats in sorted(counts[corpus].items()):
            result[corpus][fname] = {
                "legacy": compute_wilson_ci(
                    stats["legacy_ok"], stats["total"], population_size=n_pop
                ),
                "helium": compute_wilson_ci(
                    stats["helium_ok"], stats["total"], population_size=n_pop
                ),
            }
    return result


def compute_scorecard(
    *,
    l1_findings: Sequence[DeterministicFinding],
    l2_result: Layer2Result | None,
    gold_metrics: Mapping[str, Any] | None,
    population_sizes: Mapping[str, int],
    native_stats: Mapping[str, int] | None = None,
) -> dict[str, Any]:
    """Compile the unified Layer 4 scorecard, error taxonomy, and Go/No-Go verdicts.

    Args:
        l1_findings: All Layer 1 deterministic findings.
        l2_result: Optional Layer 2 cross-model verification output.
        gold_metrics: Optional human-calibrated metrics from ``score_gold_labels``.
        population_sizes: Corpus sizes (``primary``, ``l2``, ``summaries``).
        native_stats: Optional native-PDF lexical verification counters.

    Returns:
        Structured scorecard dictionary ready for JSON export and Markdown rendering.
    """
    l1_by_code = Counter(f.code for f in l1_findings)
    l1_by_sev = Counter(f.severity for f in l1_findings)
    pii_leaks = sum(v for k, v in l1_by_code.items() if k.startswith("PII_"))
    sh_violations = l1_by_code.get("SAFE_HARBOR_VIOLATION", 0)

    # Layer 2 agreement and adjudicator-resolved accuracy per field.
    l2_field_summary: dict[str, dict[str, Any]] = {"primary": {}, "l2": {}}
    error_taxonomy: Counter[str] = Counter()
    calibration_checked = 0
    calibration_both_wrong = 0

    if l2_result is not None:
        for corpus_key in ("primary", "l2"):
            comps = [c for c in l2_result.comparisons if c.corpus == corpus_key]
            n_pop = population_sizes.get(corpus_key)
            if not comps:
                continue
            field_names = sorted({d.field_name for c in comps for d in c.diffs})
            for fname in field_names:
                agreed = 0
                legacy_wins = 0
                helium_wins = 0
                both_ok_adj = 0
                both_wrong_adj = 0
                unclear_adj = 0
                unadjudicated = 0
                total = 0
                for c in comps:
                    diff_obj = next((d for d in c.diffs if d.field_name == fname), None)
                    if diff_obj is None:
                        continue
                    total += 1
                    if diff_obj.match_kind in {"EXACT", "EQUIVALENT"}:
                        agreed += 1
                    elif c.adjudication is not None and fname in c.adjudication.field_verdicts:
                        fv = c.adjudication.field_verdicts[fname]
                        if fv.error_tag and fv.error_tag != "NONE":
                            error_taxonomy[fv.error_tag] += 1
                        if fv.winner == "LEGACY":
                            legacy_wins += 1
                        elif fv.winner == "HELIUM":
                            helium_wins += 1
                        elif fv.winner == "BOTH_CORRECT":
                            both_ok_adj += 1
                        elif fv.winner == "BOTH_WRONG":
                            both_wrong_adj += 1
                        else:
                            unclear_adj += 1
                    else:
                        unadjudicated += 1

                # Adjudicated accuracy scores strictly over resolved items (excludes unadjudicated).
                resolved_total = max(0, total - unadjudicated - unclear_adj)
                legacy_est_ok = agreed + both_ok_adj + legacy_wins
                helium_est_ok = agreed + both_ok_adj + helium_wins
                l2_field_summary[corpus_key][fname] = {
                    "total": total,
                    "resolved_total": resolved_total,
                    "unadjudicated": unadjudicated,
                    "agreement_rate": round(agreed / total, 4) if total else 0.0,
                    "agreed": agreed,
                    "legacy_wins": legacy_wins,
                    "helium_wins": helium_wins,
                    "both_correct_adj": both_ok_adj,
                    "both_wrong_adj": both_wrong_adj,
                    "unclear_adj": unclear_adj,
                    "legacy_ci": asdict(
                        compute_wilson_ci(legacy_est_ok, resolved_total, population_size=n_pop)
                    ),
                    "helium_ci": asdict(
                        compute_wilson_ci(helium_est_ok, resolved_total, population_size=n_pop)
                    ),
                }

        for c in l2_result.comparisons:
            if c.adjudication is not None and c.adjudication.is_calibration_check:
                for fv in c.adjudication.field_verdicts.values():
                    calibration_checked += 1
                    if fv.winner == "BOTH_WRONG":
                        calibration_both_wrong += 1

    # Evaluate explicit Go/No-Go gates.
    gates: list[dict[str, Any]] = [
        {
            "gate": "pii_zero_leaks",
            "target": "0 leaks (100%)",
            "measured": f"{pii_leaks} leaks",
            "status": "PASS" if pii_leaks == 0 else "FAIL",
        },
        {
            "gate": "safe_harbor_zero_violations",
            "target": "0 violations (100%)",
            "measured": f"{sh_violations} violations",
            "status": "PASS" if sh_violations == 0 else "FAIL",
        },
    ]

    p_fields = l2_field_summary.get("primary", {})
    gate_field_map = [
        ("act_date", "act_date", 0.98),
        ("earliest_deadline", "earliest_deadline", 0.95),
        ("source_pdf_page", "first_source_pdf_page", 0.95),
        ("suspension_risk", "suspension_risk", 0.95),
        ("primary_category", "primary_category", 0.88),
        ("financial_exposure", "has_fine_or_astreinte", 0.98),
    ]
    for gate_name, field_key, threshold in gate_field_map:
        if gold_metrics and gate_name in (gold_metrics.get("primary") or {}):
            ci_l = gold_metrics["primary"][gate_name]["legacy"]
            ci_h = gold_metrics["primary"][gate_name]["helium"]
            gates.append(
                {
                    "gate": f"{gate_name} (Gold)",
                    "target": f">= {threshold:.0%}",
                    "measured": (
                        f"3.5-flash {ci_l.rate:.1%} [{ci_l.ci_low:.1%}, {ci_l.ci_high:.1%}] | "
                        f"Helium {ci_h.rate:.1%} [{ci_h.ci_low:.1%}, {ci_h.ci_high:.1%}]"
                    ),
                    "status": "PASS" if min(ci_l.rate, ci_h.rate) >= threshold else "FAIL",
                }
            )
        elif field_key in p_fields:
            ci_l_dict = p_fields[field_key]["legacy_ci"]
            ci_h_dict = p_fields[field_key]["helium_ci"]
            gates.append(
                {
                    "gate": f"{gate_name} (L2 Adj)",
                    "target": f">= {threshold:.0%}",
                    "measured": (
                        f"3.5-flash {ci_l_dict['rate']:.1%} "
                        f"[{ci_l_dict['ci_low']:.1%}, {ci_l_dict['ci_high']:.1%}] | "
                        f"Helium {ci_h_dict['rate']:.1%} "
                        f"[{ci_h_dict['ci_low']:.1%}, {ci_h_dict['ci_high']:.1%}]"
                    ),
                    "status": "PASS"
                    if min(ci_l_dict["rate"], ci_h_dict["rate"]) >= threshold
                    else "FAIL",
                }
            )

    return {
        "generated_at": datetime.now(tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "population_sizes": dict(population_sizes),
        "layer1_summary": {
            "total_findings": len(l1_findings),
            "by_severity": dict(l1_by_sev),
            "by_code": dict(l1_by_code),
            "native_stats": dict(native_stats or {}),
        },
        "layer2_summary": {
            "executed": l2_result is not None,
            "docs_compared": len(l2_result.comparisons) if l2_result else 0,
            "helium_cost_usd": l2_result.helium_cost_usd if l2_result else 0.0,
            "adjudicator_cost_usd": l2_result.adjudicator_cost_usd if l2_result else 0.0,
            "total_cost_usd": round((l2_result.helium_cost_usd + l2_result.adjudicator_cost_usd), 5)
            if l2_result
            else 0.0,
            "budget_exhausted": l2_result.budget_exhausted if l2_result else False,
            "errors_count": len(l2_result.errors) if l2_result else 0,
            "fields": l2_field_summary,
            "error_taxonomy": dict(error_taxonomy),
            "agreement_calibration": {
                "fields_checked": calibration_checked,
                "both_wrong": calibration_both_wrong,
            },
        },
        "gold_metrics": {
            "primary": {
                k: {"legacy": asdict(v["legacy"]), "helium": asdict(v["helium"])}
                for k, v in (gold_metrics.get("primary") or {}).items()
            }
            if gold_metrics
            else {},
            "l2": {
                k: {"legacy": asdict(v["legacy"]), "helium": asdict(v["helium"])}
                for k, v in (gold_metrics.get("l2") or {}).items()
            }
            if gold_metrics
            else {},
            "adjudicator_agreement": gold_metrics.get("adjudicator_agreement", {})
            if gold_metrics
            else {},
        },
        "gates": gates,
    }


def render_markdown_report(scorecard: Mapping[str, Any], output_path: Path) -> None:
    """Render the Layer 4 OCR reliability report to Markdown."""
    pop = scorecard.get("population_sizes") or {}
    l1 = scorecard.get("layer1_summary") or {}
    l2 = scorecard.get("layer2_summary") or {}
    native = l1.get("native_stats") or {}

    lines: list[str] = [
        "# VigilSite One-Shot OCR Reliability Audit Report",
        "",
        f"- **Generated:** `{scorecard.get('generated_at')}`",
        (
            f"- **Corpus Audited:** `{pop.get('primary', 0)}` Primary APMDs + "
            f"`{pop.get('l2', 0)}` L2 docs + `{pop.get('summaries', 0)}` GCS AI summaries"
        ),
        (
            f"- **Layer 2 Cost:** `{l2.get('total_cost_usd', 0.0):.4f} USD` "
            f"(Helium LOW: `{l2.get('helium_cost_usd', 0.0):.4f}`, "
            f"Adjudicator HIGH: `{l2.get('adjudicator_cost_usd', 0.0):.4f}`, "
            f"Docs compared: `{l2.get('docs_compared', 0)}`, "
            f"Budget exhausted: `{l2.get('budget_exhausted', False)}`)"
        ),
        "",
        "## 1. Go/No-Go Pre-Backfill Scorecard (Wilson 95% CI)",
        "",
        "| Gate | Target | Measured | Status |",
        "|---|---|---|---|",
    ]
    for g in scorecard.get("gates") or []:
        lines.append(f"| `{g['gate']}` | {g['target']} | {g['measured']} | **{g['status']}** |")

    total_f = l1.get("total_findings", 0)
    by_sev = l1.get("by_severity", {})
    native_docs = native.get("native_docs_audited", 0)
    lines.extend(
        [
            "",
            "## 2. Layer 1 — 100% Deterministic Invariants & Native PDF Ground Truth",
            "",
            f"- **Total findings:** `{total_f}` (`{by_sev}`)",
            f"- **Native PDFs verified against `pdftotext`:** `{native_docs}`",
        ]
    )
    if native.get("articles_total"):
        art_g = native["articles_grounded"]
        art_t = native["articles_total"]
        art_p = native.get("articles_on_exact_page", 0)
        lines.append(
            f"- **Native article citation grounding:** `{art_g}/{art_t}` "
            f"(exact cited page: `{art_p}/{art_t}`)"
        )
    if native.get("excerpts_total"):
        exc_g = native["excerpts_grounded"]
        exc_t = native["excerpts_total"]
        lines.append(f"- **Native excerpt containment (`>= 70%` words):** `{exc_g}/{exc_t}`")
    if native.get("numbers_total"):
        num_g = native["numbers_grounded"]
        num_t = native["numbers_total"]
        lines.append(f"- **Native EUR/months numeric grounding:** `{num_g}/{num_t}`")
    if l1.get("by_code"):
        lines.extend(["", "| Finding Code | Count |", "|---|---:|"])
        for code, cnt in sorted((l1.get("by_code") or {}).items(), key=lambda x: (-x[1], x[0])):
            lines.append(f"| `{code}` | {cnt} |")

    if l2.get("executed"):
        l2_title = "## 3. Layer 2 — Cross-Model Head-to-Head (`3.5-flash` vs `gemini-helium:LOW`)"
        lines.extend(["", l2_title, ""])
        for corpus_key, heading in (("primary", "Primary APMDs"), ("l2", "Level 2 Documents")):
            fdict = (l2.get("fields") or {}).get(corpus_key) or {}
            if not fdict:
                continue
            tbl_header = (
                "| Field | n (res.) | Agreement | 3.5-Flash Wins | Helium Wins | Both OK | "
                "Both Err | Unadj. | 3.5-Flash Est. (Wilson 95% CI) | Helium Est. (Wilson 95% CI) |"
            )
            lines.extend(
                [
                    f"### {heading}",
                    "",
                    tbl_header,
                    "|---|---:|---:|---:|---:|---:|---:|---:|---|---|",
                ]
            )
            for fname, fstats in fdict.items():
                lci = fstats["legacy_ci"]
                hci = fstats["helium_ci"]
                res_n = fstats.get("resolved_total", fstats["total"])
                unadj_n = fstats.get("unadjudicated", 0)
                lines.append(
                    f"| `{fname}` | {fstats['total']} ({res_n}) | {fstats['agreement_rate']:.1%} | "
                    f"{fstats['legacy_wins']} | {fstats['helium_wins']} | "
                    f"{fstats['both_correct_adj']} | {fstats['both_wrong_adj']} | {unadj_n} | "
                    f"{lci['rate']:.1%} [{lci['ci_low']:.1%}, {lci['ci_high']:.1%}] | "
                    f"{hci['rate']:.1%} [{hci['ci_low']:.1%}, {hci['ci_high']:.1%}] |"
                )
            lines.append("")

        cal = l2.get("agreement_calibration") or {}
        cal_wrong = cal.get("both_wrong", 0)
        cal_total = cal.get("fields_checked", 0)
        lines.append(
            "- **Agreement Calibration Spot-Check (shared-error check):** "
            f"`{cal_wrong}` both-wrong out of `{cal_total}` agreed fields checked."
        )
        if l2.get("error_taxonomy"):
            lines.extend(
                ["", "### Adjudicated Error Taxonomy", "", "| Error Tag | Count |", "|---|---:|"]
            )
            for tag, cnt in sorted(
                (l2.get("error_taxonomy") or {}).items(), key=lambda x: (-x[1], x[0])
            ):
                lines.append(f"| `{tag}` | {cnt} |")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _estimate_layer2_usd(selected_docs: Sequence[AuditDocument]) -> float:
    """Estimate conservative upper-bound USD spend for Layer 2 before issuing calls."""
    # Empirical ~2,700 in + 550 out per APMD (~$0.0085); ~7,000 in + 300 out per L2 (~$0.013),
    # plus ~45% buffer for HIGH multimodal adjudication on disagreements.
    p_cnt = sum(1 for d in selected_docs if d.corpus == "primary")
    l2_cnt = sum(1 for d in selected_docs if d.corpus == "l2")
    base = p_cnt * 0.010 + l2_cnt * 0.014
    return round(base * 1.45, 2)


def _parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Parse CLI options for the one-shot OCR reliability audit."""
    parser = argparse.ArgumentParser(description="VigilSite One-Shot OCR Reliability Audit")
    parser.add_argument(
        "--tier",
        choices=["tier-a", "tier-b", "tier-c", "tier-d"],
        default="tier-a",
        help="Audit coverage tier (default: tier-a).",
    )
    parser.add_argument(
        "--suspension-rule",
        choices=["strict_explicit", "statutory_l171_8_ii"],
        default="strict_explicit",
        help="Ground-truth definition for suspension_risk (default: strict_explicit).",
    )
    parser.add_argument("--sample-path", type=Path, default=DEFAULT_SAMPLE_PATH)
    parser.add_argument("--manifest-path", type=Path, default=DEFAULT_MANIFEST_PATH)
    parser.add_argument("--pdfs-dir", type=Path, default=DEFAULT_PDFS_DIR)
    parser.add_argument("--pdfs-l2-dir", type=Path, default=DEFAULT_PDFS_L2_DIR)
    parser.add_argument("--summaries-dir", type=Path, default=DEFAULT_SUMMARIES_DIR)
    parser.add_argument("--no-summaries", action="store_true")
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    parser.add_argument(
        "--endpoint-mode",
        choices=["vertex-adc", "vertex-express"],
        default="vertex-adc",
    )
    parser.add_argument("--gcp-project", default="marble-fund")
    parser.add_argument("--vertex-location", default=DEFAULT_VERTEX_LOCATION)
    parser.add_argument("--model", default=DEFAULT_GEMINI_MODEL)
    parser.add_argument("--thinking-level", default=DEFAULT_THINKING_LEVEL)
    parser.add_argument("--adjudicator-thinking-level", default=DEFAULT_ADJUDICATOR_THINKING_LEVEL)
    parser.add_argument(
        "--gcloud-account",
        default=None,
        help="Optional gcloud account email used to mint OAuth Bearer tokens for Vertex AI.",
    )
    parser.add_argument("--max-cost-usd", type=float, default=5.0)
    parser.add_argument("--max-workers", type=int, default=4)
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--skip-workbench", action="store_true")
    parser.add_argument(
        "--score-gold",
        type=Path,
        default=None,
        help="Merge exported gold_labels.json into the existing audit_results.json scorecard.",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint executing the 4-layer one-shot OCR reliability audit."""
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    args = _parse_args(argv)
    output_dir: Path = args.output_dir
    output_dir.mkdir(parents=True, exist_ok=True)

    # Fast path: recompute scorecard from human gold_labels.json without re-running OCR.
    if args.score_gold is not None:
        audit_json_path = output_dir / "audit_results.json"
        if not audit_json_path.is_file():
            raise AuditError(f"Run audit first before --score-gold (missing {audit_json_path}).")
        prev = json.loads(audit_json_path.read_text(encoding="utf-8"))
        gold_payload = json.loads(args.score_gold.read_text(encoding="utf-8"))
        adj_map: dict[str, dict[str, FieldVerdict]] = {}
        for row in _load_jsonl_cache(output_dir / "adjudications_cache.jsonl").values():
            verdict = _deserialize_adjudication(row)
            adj_map[verdict.doc_key] = verdict.field_verdicts
        gold_metrics = score_gold_labels(
            gold_payload,
            adjudications=adj_map,
            population_sizes=prev.get("population_sizes") or {"primary": 250, "l2": 426},
        )
        # Re-hydrate minimal objects to recompute clean scorecard with gold metrics.
        prev_l1 = [DeterministicFinding(**item) for item in prev.get("l1_findings") or []]
        scorecard = compute_scorecard(
            l1_findings=prev_l1,
            l2_result=None,
            gold_metrics=gold_metrics,
            population_sizes=prev.get("population_sizes") or {"primary": 250, "l2": 426},
            native_stats=(prev.get("scorecard") or {})
            .get("layer1_summary", {})
            .get("native_stats"),
        )
        # Preserve Layer 2 numbers from prior audit while adding gold metrics + gates.
        if (prev.get("scorecard") or {}).get("layer2_summary", {}).get("executed"):
            scorecard["layer2_summary"] = prev["scorecard"]["layer2_summary"]
        render_markdown_report(scorecard, output_dir / "ocr_reliability_report.md")
        prev["scorecard"] = scorecard
        (output_dir / "audit_results.json").write_text(
            json.dumps(prev, indent=2, ensure_ascii=False, default=str), encoding="utf-8"
        )
        logger.info("Updated gold-calibrated report: %s", output_dir / "ocr_reliability_report.md")
        return 0

    config = AuditConfig(
        tier=args.tier,
        suspension_rule=args.suspension_rule,
        include_gcs_summaries=not args.no_summaries,
        endpoint_mode=args.endpoint_mode,
        gcp_project_id=args.gcp_project,
        vertex_location=args.vertex_location,
        gemini_model=args.model,
        thinking_level=args.thinking_level,
        adjudicator_thinking_level=args.adjudicator_thinking_level,
        gcloud_account=args.gcloud_account,
        max_cost_usd=args.max_cost_usd,
        max_workers=args.max_workers,
        seed=args.seed,
        output_dir=output_dir,
        dry_run=args.dry_run,
    )

    corpus = load_audit_corpus(
        sample_path=args.sample_path,
        manifest_path=args.manifest_path,
        pdfs_dir=args.pdfs_dir,
        pdfs_l2_dir=args.pdfs_l2_dir,
        summaries_dir=None if args.no_summaries else args.summaries_dir,
    )
    logger.info(
        "Loaded corpus: %d primary, %d L2, %d GCS summaries.",
        len(corpus.primary_docs),
        len(corpus.l2_docs),
        len(corpus.ai_summaries),
    )

    native_stats = NativeGroundTruthStats()
    l1_findings = run_layer1_deterministic(
        corpus,
        suspension_rule=config.suspension_rule,
        native_stats_out=native_stats,
    )
    logger.info(
        "Layer 1 complete: %d findings across %d PDFs + %d summaries.",
        len(l1_findings),
        len(corpus.primary_docs) + len(corpus.l2_docs),
        len(corpus.ai_summaries),
    )

    selected_docs = select_stratified_sample(
        corpus,
        l1_findings,
        tier=config.tier,
        seed=config.seed,
    )
    est_usd = _estimate_layer2_usd(selected_docs)
    logger.info(
        "Tier %s selected %d docs for Layer 2 (est. upper-bound ~%.2f USD, cap %.2f USD).",
        config.tier,
        len(selected_docs),
        est_usd,
        config.max_cost_usd,
    )

    l2_result: Layer2Result | None = None
    if not config.dry_run and selected_docs:
        token_provider = (
            make_gcloud_token_provider(config.gcloud_account)
            if config.gcloud_account and config.endpoint_mode == "vertex-adc"
            else None
        )
        # Allocate full cap to OCR first; adjudicator receives remaining headroom after OCR.
        ocr_client = VertexGeminiOcrClient(
            project_id=config.gcp_project_id,
            location=config.vertex_location,
            model=config.gemini_model,
            thinking_level=config.thinking_level,
            endpoint_mode=config.endpoint_mode,
            max_cost_usd=config.max_cost_usd,
            token_provider=token_provider,
        )
        adj_client = VertexGeminiOcrClient(
            project_id=config.gcp_project_id,
            location=config.vertex_location,
            model=config.gemini_model,
            thinking_level=config.adjudicator_thinking_level,
            endpoint_mode=config.endpoint_mode,
            max_cost_usd=config.max_cost_usd,
            token_provider=token_provider,
        )
        try:
            l2_result = run_layer2_cross_model(
                selected_docs,
                config,
                ocr_client=ocr_client,
                adjudicator_client=adj_client,
            )
        finally:
            ocr_client.close()
            adj_client.close()

    if not args.skip_workbench and not config.dry_run:
        wb_path = build_human_review_workbench(
            corpus=corpus,
            l1_findings=l1_findings,
            l2_comparisons=l2_result.comparisons if l2_result else [],
            output_dir=output_dir,
            seed=config.seed,
        )
        logger.info("Generated visual workbench: %s", wb_path)

    pop_sizes = {
        "primary": len(corpus.primary_docs),
        "l2": len(corpus.l2_docs),
        "summaries": len(corpus.ai_summaries),
    }
    scorecard = compute_scorecard(
        l1_findings=l1_findings,
        l2_result=l2_result,
        gold_metrics=None,
        population_sizes=pop_sizes,
        native_stats=asdict(native_stats),
    )
    render_markdown_report(scorecard, output_dir / "ocr_reliability_report.md")
    full_dump = {
        "population_sizes": pop_sizes,
        "config": asdict(config),
        "scorecard": scorecard,
        "l1_findings": [asdict(f) for f in l1_findings],
        "l2_comparisons": [asdict(c) for c in l2_result.comparisons] if l2_result else [],
        "l2_errors": l2_result.errors if l2_result else [],
    }
    (output_dir / "audit_results.json").write_text(
        json.dumps(full_dump, indent=2, ensure_ascii=False, default=str), encoding="utf-8"
    )
    logger.info("Audit report written to %s", output_dir / "ocr_reliability_report.md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
