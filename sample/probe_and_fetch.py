"""Empirical Georisques v1 API probe, DINUM enrichment, and PDF metrics tool.

This throwaway discovery script validates VigilSite's technical assumptions
before launching customer outreach:
1. Measures SIRET fill rate, document type mix (APMD, sanctions, inspections),
   and publication freshness across target ICPE rubriques on API Georisques v1.
2. Selects 30 representative establishments (prioritizing 2025-2026 APMD and
   sanction orders), enriches valid SIRETs via recherche-entreprises.api.gouv.fr,
   downloads their PDFs under gitignored data/, and inspects page counts,
   scanned-vs-native ratios, and incidental PII hits via poppler utilities.
"""

from __future__ import annotations

import argparse
import http.client
import json
import re
import statistics
import subprocess
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from datetime import date
from pathlib import Path
from typing import Any

GEORISQUES_V1_URL = "https://georisques.gouv.fr/api/v1/installations_classees"
RECHERCHE_ENTREPRISES_URL = "https://recherche-entreprises.api.gouv.fr/search"
ALLOWED_PDF_HOSTS = frozenset({"www.georisques.gouv.fr", "georisques.gouv.fr"})
PDFINFO_BIN = "/usr/bin/pdfinfo"
PDFTOTEXT_BIN = "/usr/bin/pdftotext"
MAX_PDF_BYTES = 25 * 1024 * 1024
SCANNED_CHARS_PER_PAGE_THRESHOLD = 100.0
USER_AGENT = "daas-labs-vigilsite-probe/0.1 (research; open-data-etalab-v2)"

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_FRENCH_PHONE_RE = re.compile(r"(?<!\d)(?:\+33\s*[1-9]|0[1-9])(?:[\s.-]?\d{2}){4}(?!\d)")
_SIRET_RE = re.compile(r"^\d{14}$")
_SAFE_ID_RE = re.compile(r"[^A-Za-z0-9_-]+")
_PAGES_RE = re.compile(r"^Pages:\s+(\d+)\s*$", re.MULTILINE)

_ACT_PRIORITY: dict[str, int] = {
    "APMD_FORMAL_NOTICE": 1,
    "SANCTION_FINE_OR_SUSPENSION": 2,
    "INSPECTION_REPORT": 3,
    "APC_COMPLEMENTARY_ORDER": 4,
    "AUTHORIZATION_ORDER": 5,
    "LIFTING_ORDER": 6,
}
ENFORCEMENT_ACT_TYPES = frozenset({"APMD_FORMAL_NOTICE", "SANCTION_FINE_OR_SUSPENSION"})


class UpstreamApiError(Exception):
    """Raised when an upstream public API request fails or violates host policy."""


class PdfInspectionError(Exception):
    """Raised when PDF path validation, magic-byte checks, or poppler commands fail."""


@dataclass(frozen=True)
class SectorSpec:
    """Configuration for a target ICPE sector to sample.

    Attributes:
        name: Machine-readable sector identifier.
        rubriques: ICPE nomenclature codes queried on API Georisques v1.
        target_count: Number of establishments to collect for the 30-site demo.
    """

    name: str
    rubriques: tuple[str, ...]
    target_count: int = 10


DEFAULT_SECTORS: tuple[SectorSpec, ...] = (
    SectorSpec(name="logistics_1510", rubriques=("1510",), target_count=10),
    SectorSpec(name="waste_27xx", rubriques=("2714", "2716", "2718", "2791"), target_count=10),
    SectorSpec(name="chemicals_agro", rubriques=("3410", "3420", "3642", "2220"), target_count=10),
)

METROPOLITAN_FRANCE_REGIONS: tuple[tuple[str, str], ...] = (
    ("11", "region_11_idf"),
    ("24", "region_24_cvl"),
    ("27", "region_27_bfc"),
    ("28", "region_28_normandie"),
    ("32", "region_32_hdf"),
    ("44", "region_44_grand_est"),
    ("52", "region_52_pdl"),
    ("53", "region_53_bretagne"),
    ("75", "region_75_naq"),
    ("76", "region_76_occitanie"),
    ("84", "region_84_aura"),
    ("93", "region_93_paca"),
    ("94", "region_94_corse"),
)
MAX_SANDBOX_PDF_BYTES = 15 * 1024 * 1024


@dataclass(frozen=True)
class SelectedDocument:
    """Normalized metadata for the highest-priority regulatory PDF on a site."""

    identifiant: str
    nom_fichier: str
    type_fichier: str
    act_type: str
    act_date: str | None
    url: str
    source_kind: str


@dataclass(frozen=True)
class PdfMetrics:
    """Empirical size, page count, OCR-need, and PII exposure stats for one PDF."""

    file_path: str
    size_bytes: int
    page_count: int
    extracted_chars: int
    chars_per_page: float
    is_scanned: bool
    pii_email_hits: int
    pii_phone_hits: int


@dataclass(frozen=True)
class ProbeSummary:
    """Aggregated empirical metrics from the Georisques pool and downloaded PDFs."""

    pool_sites_scanned: int
    sites_with_valid_siret: int
    siret_fill_rate_pct: float
    act_type_counts: dict[str, int]
    lag_sample_count: int
    lag_mean_days: float | None
    lag_median_days: float | None
    pdf_count: int
    pdf_mean_pages: float | None
    pdf_median_pages: float | None
    pdf_mean_mb: float | None
    pdf_median_mb: float | None
    pdf_scanned_count: int
    pdf_scanned_pct: float | None
    pdf_pii_present_count: int
    pdf_pii_present_pct: float | None

    def to_dict(self) -> dict[str, Any]:
        """Serialize summary to a JSON-compatible dictionary."""
        return asdict(self)


def _fold_ascii(text: str) -> str:
    """Normalize accented French text to lowercase ASCII for keyword matching."""
    decomposed = unicodedata.normalize("NFKD", text)
    return decomposed.encode("ascii", "ignore").decode("ascii").lower()


def sanitize_identifier(raw: str) -> str:
    """Sanitize an untrusted upstream ID into a safe filesystem token.

    Args:
        raw: Untrusted identifier such as codeAIOT or file hash.

    Returns:
        Safe ASCII token containing only [A-Za-z0-9_-].

    Raises:
        PdfInspectionError: If the sanitized identifier is empty.
    """
    cleaned = _SAFE_ID_RE.sub("_", raw).strip("._-")
    if not cleaned:
        raise PdfInspectionError(f"Identifier cannot be safely sanitized: {raw!r}")
    return cleaned[:80]


def safe_resolve_under(base_dir: Path, filename: str) -> Path:
    """Resolve a filename strictly inside base_dir to prevent path traversal.

    Args:
        base_dir: Trusted root directory for downloaded artifacts.
        filename: Untrusted leaf filename.

    Returns:
        Fully resolved path guaranteed to reside inside base_dir.

    Raises:
        PdfInspectionError: If the resolved path escapes base_dir.
    """
    root = base_dir.resolve()
    candidate = (root / filename).resolve()
    if not candidate.is_relative_to(root) or candidate == root:
        raise PdfInspectionError(f"Path traversal blocked for filename: {filename!r}")
    return candidate


def validate_pdf_url(url: str) -> str:
    """Verify that a PDF URL uses HTTPS on an allow-listed Georisques host.

    Args:
        url: Document URL returned by API Georisques.

    Returns:
        Validated URL string.

    Raises:
        UpstreamApiError: If scheme is not HTTPS or host is not allow-listed.
    """
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_PDF_HOSTS:
        raise UpstreamApiError(f"Refused non-allowlisted PDF URL: {url!r}")
    return url


def classify_act_type(doc_type: str, filename: str) -> str:
    """Map French Georisques document metadata to schema.json act_type enum.

    Args:
        doc_type: Upstream typeFichier label.
        filename: Upstream nomFichier label.

    Returns:
        Normalized VigilSite act_type enum value.
    """
    haystack = _fold_ascii(f"{doc_type} {filename}")
    # Evaluate lifting and sanction orders before APMD because a lifting order
    # filename often contains "levee de mise en demeure".
    if any(token in haystack for token in ("levee", "abrogation")):
        return "LIFTING_ORDER"
    if any(
        token in haystack
        for token in (
            "sanction",
            "amende",
            "astreinte",
            "consignation",
            "suspension",
            "fermeture",
        )
    ):
        return "SANCTION_FINE_OR_SUSPENSION"
    if "mise en demeure" in haystack or re.search(r"(?<![a-z0-9])(apmd|med)(?![a-z0-9])", haystack):
        return "APMD_FORMAL_NOTICE"
    if "inspection" in haystack or "rapport" in haystack:
        return "INSPECTION_REPORT"
    if any(token in haystack for token in ("complementaire", "prescription")) or re.search(
        r"(?<![a-z0-9])apc(?![a-z0-9])", haystack
    ):
        return "APC_COMPLEMENTARY_ORDER"
    if any(token in haystack for token in ("autorisation", "enregistrement")):
        return "AUTHORIZATION_ORDER"
    return "INSPECTION_REPORT"


def parse_georisques_date(raw: str | None) -> str | None:
    """Normalize Georisques date strings to ISO YYYY-MM-DD format.

    Handles ISO timestamps ("2026-10-14/11-18-02"), ISO dates ("2026-04-29"),
    and French slash dates ("10/02/2025").

    Args:
        raw: Raw date string from API Georisques or None.

    Returns:
        ISO YYYY-MM-DD string, or None when absent/unparseable.
    """
    if not raw:
        return None
    iso_match = re.search(r"(\d{4})-(\d{2})-(\d{2})", raw)
    if iso_match:
        return f"{iso_match.group(1)}-{iso_match.group(2)}-{iso_match.group(3)}"
    fr_match = re.search(r"(\d{2})/(\d{2})/(\d{4})", raw)
    if fr_match:
        return f"{fr_match.group(3)}-{fr_match.group(2)}-{fr_match.group(1)}"
    return None


def compute_lag_days(act_date: str | None, georisques_date_maj: str | None) -> int | None:
    """Compute signed days between an act date and Georisques date_maj.

    Args:
        act_date: ISO YYYY-MM-DD date of the order or inspection.
        georisques_date_maj: ISO YYYY-MM-DD update date from Georisques.

    Returns:
        Integer day delta (georisques_date_maj - act_date), or None if missing.
    """
    if not act_date or not georisques_date_maj:
        return None
    try:
        start = date.fromisoformat(act_date)
        end = date.fromisoformat(georisques_date_maj)
    except ValueError:
        return None
    return (end - start).days


def _extract_site_documents(site: dict[str, Any]) -> list[SelectedDocument]:
    """Flatten both documentsHorsInspection and inspections into normalized candidates."""
    candidates: list[SelectedDocument] = []

    for doc in site.get("documentsHorsInspection") or []:
        url = doc.get("urlFichier")
        ident = doc.get("identifiantFichier")
        if not url or not ident:
            continue
        doc_type = str(doc.get("typeFichier") or "")
        filename = str(doc.get("nomFichier") or "")
        candidates.append(
            SelectedDocument(
                identifiant=str(ident),
                nom_fichier=filename,
                type_fichier=doc_type,
                act_type=classify_act_type(doc_type, filename),
                act_date=parse_georisques_date(doc.get("dateFichier")),
                url=str(url),
                source_kind="document_hors_inspection",
            )
        )

    for insp in site.get("inspections") or []:
        file_info = insp.get("fichierInspection") or {}
        url = file_info.get("urlFichier")
        ident = file_info.get("identifiantFichier")
        if not url or not ident:
            continue
        doc_type = str(file_info.get("typeFichier") or "Rapport d'inspection")
        filename = str(file_info.get("nomFichier") or "")
        act_date = parse_georisques_date(file_info.get("dateFichier") or insp.get("dateInspection"))
        candidates.append(
            SelectedDocument(
                identifiant=str(ident),
                nom_fichier=filename,
                type_fichier=doc_type,
                act_type=classify_act_type(doc_type, filename),
                act_date=act_date,
                url=str(url),
                source_kind="inspection",
            )
        )
    return candidates


def parse_target_counts(raw: str, expected_len: int) -> tuple[int, ...]:
    """Parse a comma-separated list of positive per-sector sample counts.

    Args:
        raw: Comma-separated integers (e.g., "17,17,16").
        expected_len: Expected number of sector counts.

    Returns:
        Tuple of positive integer targets matching DEFAULT_SECTORS order.

    Raises:
        ValueError: If count length mismatches or any entry is <= 0.
    """
    parts = [part.strip() for part in raw.split(",") if part.strip()]
    if len(parts) != expected_len:
        raise ValueError(f"Expected {expected_len} target counts, got {len(parts)} from {raw!r}.")
    counts = tuple(int(part) for part in parts)
    if any(count <= 0 for count in counts):
        raise ValueError(f"All target counts must be > 0, got {counts}.")
    return counts


def is_metropolitan_coords(lat: Any, lon: Any) -> bool:
    """Return True when coordinates are valid WGS84 floats inside Metropolitan France.

    Args:
        lat: Raw latitude value from API Georisques.
        lon: Raw longitude value from API Georisques.

    Returns:
        True when (lat, lon) lies inside the Metropolitan France and Corsica bounding box.
    """
    if isinstance(lat, bool) or isinstance(lon, bool):
        return False
    if not isinstance(lat, (int, float)) or not isinstance(lon, (int, float)):
        return False
    return 41.0 <= float(lat) <= 51.5 and -5.5 <= float(lon) <= 10.0


def compute_region_quotas(needed: int) -> dict[str, int]:
    """Distribute a target sample size evenly across all 13 metropolitan regions.

    Corsica ('94') is capped proportionally so mainland regions carry balanced coverage.

    Args:
        needed: Total number of new establishments required beyond any seed manifest.

    Returns:
        Mapping from INSEE region code to integer target quota.
    """
    quotas = {code: 0 for code, _ in METROPOLITAN_FRANCE_REGIONS}
    if needed <= 0:
        return quotas
    if needed <= len(METROPOLITAN_FRANCE_REGIONS):
        for code, _ in METROPOLITAN_FRANCE_REGIONS[:needed]:
            quotas[code] = 1
        return quotas

    corse_quota = min(6, max(1, needed // 30))
    quotas["94"] = corse_quota
    mainland = [code for code, _ in METROPOLITAN_FRANCE_REGIONS if code != "94"]
    remaining = needed - corse_quota
    base, extra = divmod(remaining, len(mainland))
    for idx, code in enumerate(mainland):
        quotas[code] = base + (1 if idx < extra else 0)
    return quotas


def select_priority_document(
    site: dict[str, Any],
    min_year: int = 2025,
    only_enforcement: bool = False,
    strict_min_year: bool = False,
) -> SelectedDocument | None:
    """Pick the highest-value regulatory PDF for discovery sampling.

    Prefers documents dated >= min_year, ranking APMD and sanction orders
    above inspection reports and routine authorizations.

    Args:
        site: Raw establishment dictionary from API Georisques v1.
        min_year: Preferred minimum act year (default 2025).
        only_enforcement: When True, keep only APMD and sanction orders from
            documentsHorsInspection (excluding routine inspection reports).
        strict_min_year: When True, discard documents older than min_year.

    Returns:
        Highest-priority SelectedDocument, or None if no eligible PDF exists.
    """
    candidates = _extract_site_documents(site)
    if only_enforcement:
        candidates = [
            doc
            for doc in candidates
            if doc.source_kind == "document_hors_inspection"
            and doc.act_type in ENFORCEMENT_ACT_TYPES
        ]
    if strict_min_year:
        candidates = [
            doc
            for doc in candidates
            if doc.act_date and len(doc.act_date) >= 4 and int(doc.act_date[:4]) >= min_year
        ]
    if not candidates:
        return None

    def sort_key(doc: SelectedDocument) -> tuple[int, int, str]:
        year = int(doc.act_date[:4]) if doc.act_date and len(doc.act_date) >= 4 else 0
        is_recent_bucket = 0 if year >= min_year else 1
        priority = _ACT_PRIORITY.get(doc.act_type, 99)
        # Negate date string lexicographically via reverse sort in second pass?
        # Keep key monotonic by encoding descending ordinal via inverted year/month/day.
        date_key = doc.act_date or "0000-00-00"
        inverted_date = "".join(str(9 - int(ch)) if ch.isdigit() else ch for ch in date_key)
        return (is_recent_bucket, priority, inverted_date)

    return min(candidates, key=sort_key)


def parse_pdfinfo_output(stdout: str) -> int:
    """Extract integer page count from pdfinfo standard output.

    Args:
        stdout: Standard output produced by /usr/bin/pdfinfo.

    Returns:
        Positive page count.

    Raises:
        PdfInspectionError: If the Pages field is missing or invalid.
    """
    match = _PAGES_RE.search(stdout)
    if not match:
        raise PdfInspectionError("Could not parse page count from pdfinfo output.")
    pages = int(match.group(1))
    if pages <= 0:
        raise PdfInspectionError(f"Invalid page count returned by pdfinfo: {pages}")
    return pages


def is_scanned_pdf(
    extracted_text: str,
    page_count: int,
    threshold: float = SCANNED_CHARS_PER_PAGE_THRESHOLD,
) -> bool:
    """Determine whether a PDF lacks a usable embedded text layer.

    Args:
        extracted_text: Raw text extracted by pdftotext.
        page_count: Total PDF page count.
        threshold: Minimum average non-whitespace characters per page.

    Returns:
        True when the PDF is likely a scanned image requiring OCR.
    """
    if page_count <= 0:
        return True
    non_ws_chars = len("".join(extracted_text.split()))
    return (non_ws_chars / page_count) < threshold


def count_pii_hits(text: str) -> tuple[int, int]:
    """Count incidental email addresses and French phone numbers in text.

    Args:
        text: Extracted PDF text.

    Returns:
        Tuple of (email_hits, french_phone_hits).
    """
    return (len(_EMAIL_RE.findall(text)), len(_FRENCH_PHONE_RE.findall(text)))


def inspect_pdf(pdf_path: Path) -> PdfMetrics:
    """Verify PDF magic bytes and measure page count, scan ratio, and PII hits.

    Args:
        pdf_path: Local path to a downloaded PDF file.

    Returns:
        Populated PdfMetrics dataclass.

    Raises:
        PdfInspectionError: If the file is missing, oversized, non-PDF, or
            poppler inspection fails.
    """
    resolved = pdf_path.resolve()
    if not resolved.is_file():
        raise PdfInspectionError(f"PDF file does not exist: {resolved}")
    size_bytes = resolved.stat().st_size
    if size_bytes == 0 or size_bytes > MAX_PDF_BYTES:
        raise PdfInspectionError(f"PDF size out of bounds ({size_bytes} bytes): {resolved.name}")

    with resolved.open("rb") as handle:
        header = handle.read(5)
    if header != b"%PDF-":
        raise PdfInspectionError(f"File lacks %PDF- magic header: {resolved.name}")

    # Hardcoded binary paths and "--" separator ensure untrusted filenames
    # cannot be parsed as CLI flags or shell syntax.
    try:
        info_proc = subprocess.run(
            [PDFINFO_BIN, "--", str(resolved)],
            capture_output=True,
            text=True,
            check=True,
            timeout=30,
        )
        text_proc = subprocess.run(
            [PDFTOTEXT_BIN, "--", str(resolved), "-"],
            capture_output=True,
            text=True,
            check=True,
            timeout=60,
        )
    except (subprocess.SubprocessError, OSError) as exc:
        raise PdfInspectionError(f"Poppler failed on {resolved.name}: {exc}") from exc

    page_count = parse_pdfinfo_output(info_proc.stdout)
    extracted_text = text_proc.stdout
    non_ws_chars = len("".join(extracted_text.split()))
    chars_per_page = round(non_ws_chars / page_count, 2)
    email_hits, phone_hits = count_pii_hits(extracted_text)

    return PdfMetrics(
        file_path=str(resolved),
        size_bytes=size_bytes,
        page_count=page_count,
        extracted_chars=non_ws_chars,
        chars_per_page=chars_per_page,
        is_scanned=is_scanned_pdf(extracted_text, page_count),
        pii_email_hits=email_hits,
        pii_phone_hits=phone_hits,
    )


def _http_get_json(url: str, timeout: float = 20.0, max_retries: int = 3) -> dict[str, Any]:
    """Execute a polite HTTPS GET request with retries on transient chunked drops."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https":
        raise UpstreamApiError(f"HTTPS required for upstream API call: {url!r}")
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "application/json",
            "Connection": "close",
        },
        method="GET",
    )
    # Georisques sits behind an F5 BIG-IP proxy that occasionally drops chunked
    # HTTP/1.1 responses mid-stream (IncompleteRead); retry with linear backoff.
    last_exc: Exception | None = None
    raw = ""
    for attempt in range(1, max_retries + 1):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8")
            break
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as exc:
            last_exc = exc
            if attempt < max_retries:
                time.sleep(0.8 * attempt)
    else:
        raise UpstreamApiError(
            f"HTTP request failed for {parsed.hostname} after {max_retries} attempts: {last_exc}"
        ) from last_exc

    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise UpstreamApiError(f"Invalid JSON from {parsed.hostname}: {exc}") from exc
    if not isinstance(payload, dict):
        raise UpstreamApiError(f"Unexpected JSON root type from {parsed.hostname}")
    return payload


def download_pdf(
    url: str,
    dest_dir: Path,
    safe_stem: str,
    timeout: float = 30.0,
    max_retries: int = 3,
    overwrite: bool = False,
) -> Path:
    """Download a PDF from an allow-listed Georisques host with size & header guards.

    Args:
        url: Official Georisques PDF URL.
        dest_dir: Directory where the PDF will be saved.
        safe_stem: Raw stem sanitized before constructing the leaf filename.
        timeout: Socket timeout in seconds.
        max_retries: Maximum retry attempts on transient network/chunked errors.
        overwrite: When False, reuse an existing valid cached PDF on disk.

    Returns:
        Path to the verified downloaded PDF.

    Raises:
        UpstreamApiError: If the URL is disallowed or HTTP fetch fails.
        PdfInspectionError: If the payload exceeds MAX_PDF_BYTES or lacks %PDF-.
    """
    validated_url = validate_pdf_url(url)
    dest_dir.mkdir(parents=True, exist_ok=True)
    leaf_name = f"{sanitize_identifier(safe_stem)}.pdf"
    target = safe_resolve_under(dest_dir, leaf_name)
    if not overwrite and target.is_file() and 0 < target.stat().st_size <= MAX_PDF_BYTES:
        with target.open("rb") as handle:
            if handle.read(5) == b"%PDF-":
                return target

    req = urllib.request.Request(
        validated_url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "application/pdf",
            "Connection": "close",
        },
        method="GET",
    )
    content = b""
    last_exc: Exception | None = None
    for attempt in range(1, max_retries + 1):
        chunks: list[bytes] = []
        total = 0
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                while True:
                    chunk = resp.read(65_536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_PDF_BYTES:
                        raise PdfInspectionError(f"PDF exceeded {MAX_PDF_BYTES} bytes limit.")
                    chunks.append(chunk)
            content = b"".join(chunks)
            break
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as exc:
            last_exc = exc
            if attempt < max_retries:
                time.sleep(0.8 * attempt)
    else:
        raise UpstreamApiError(
            f"PDF download failed after {max_retries} attempts: {last_exc}"
        ) from last_exc

    if not content.startswith(b"%PDF-"):
        raise PdfInspectionError(f"Downloaded payload is not a valid PDF ({len(content)} bytes).")

    target.write_bytes(content)
    return target


def fetch_georisques_page(
    nomenclature: str,
    debut_inspection: str,
    page: int = 1,
    page_size: int = 25,
    timeout: float = 20.0,
) -> dict[str, Any]:
    """Query one page of ICPE sites from API Georisques v1.

    Args:
        nomenclature: ICPE rubrique code (e.g., "1510").
        debut_inspection: ISO date filter YYYY-MM-DD.
        page: 1-based page number.
        page_size: Results per page (v1 caps at 1000; keep modest for latency).
        timeout: HTTP timeout in seconds.

    Returns:
        Raw JSON dictionary returned by API Georisques v1.
    """
    params = urllib.parse.urlencode(
        {
            "nomenclature": nomenclature,
            "debutInspection": debut_inspection,
            "page": page,
            "page_size": page_size,
        }
    )
    return _http_get_json(f"{GEORISQUES_V1_URL}?{params}", timeout=timeout)


def fetch_georisques_region_page(
    region: str,
    debut_inspection: str,
    page: int,
    page_size: int = 10,
    timeout: float = 20.0,
) -> dict[str, Any]:
    """Fetch one paginated response from API Georisques v1 filtered by INSEE region."""
    params = urllib.parse.urlencode(
        {
            "region": region,
            "debutInspection": debut_inspection,
            "page": page,
            "page_size": page_size,
        }
    )
    return _http_get_json(f"{GEORISQUES_V1_URL}?{params}", timeout=timeout)


def enrich_siret(siret: str | None, timeout: float = 15.0) -> dict[str, Any] | None:
    """Enrich a valid 14-digit SIRET via DINUM recherche-entreprises.api.gouv.fr.

    Args:
        siret: Raw 14-digit SIRET string or None.
        timeout: HTTP timeout in seconds.

    Returns:
        Normalized legal-entity enrichment dict, or None if unavailable.
    """
    if not siret or not _SIRET_RE.match(siret):
        return None
    params = urllib.parse.urlencode({"q": siret, "per_page": 1})
    payload = _http_get_json(f"{RECHERCHE_ENTREPRISES_URL}?{params}", timeout=timeout)
    results = payload.get("results") or []
    if not results:
        return None
    top = results[0]
    return {
        "siren": top.get("siren"),
        "nom_complet": top.get("nom_complet"),
        "activite_principale": top.get("activite_principale"),
        "etat_administratif": top.get("etat_administratif"),
        "nombre_etablissements_ouverts": top.get("nombre_etablissements_ouverts"),
        "categorie_entreprise": top.get("categorie_entreprise"),
    }


def _normalize_regime(raw: str | None) -> str | None:
    """Map Georisques French regime strings to schema.json enum values."""
    if not raw:
        return None
    folded = _fold_ascii(raw)
    if "autorisation" in folded:
        return "AUTORISATION"
    if "enregistrement" in folded:
        return "ENREGISTREMENT"
    if "declaration" in folded:
        return "DECLARATION"
    return "UNKNOWN"


def _normalize_seveso(raw: str | None) -> str | None:
    """Map Georisques Seveso status strings to schema.json enum values."""
    if not raw:
        return None
    folded = _fold_ascii(raw)
    if "haut" in folded:
        return "SEUIL_HAUT"
    if "bas" in folded:
        return "SEUIL_BAS"
    if "non" in folded:
        return "NON_SEVESO"
    return None


def compute_probe_summary(
    pool_sites: list[dict[str, Any]],
    pdf_metrics: list[PdfMetrics],
) -> ProbeSummary:
    """Aggregate empirical API quality and PDF cost metrics.

    Args:
        pool_sites: All unique Georisques establishment payloads scanned.
        pdf_metrics: Measured PdfMetrics for each downloaded PDF.

    Returns:
        Aggregated ProbeSummary dataclass.
    """
    total_sites = len(pool_sites)
    valid_sirets = sum(
        1 for site in pool_sites if _SIRET_RE.match(str(site.get("siret") or "").strip())
    )
    fill_rate = round((valid_sirets / total_sites) * 100.0, 2) if total_sites else 0.0

    act_counts: dict[str, int] = {}
    lags: list[int] = []
    for site in pool_sites:
        date_maj = parse_georisques_date(site.get("date_maj"))
        for doc in _extract_site_documents(site):
            act_counts[doc.act_type] = act_counts.get(doc.act_type, 0) + 1
            if doc.act_date and doc.act_date >= "2025-01-01":
                lag = compute_lag_days(doc.act_date, date_maj)
                if lag is not None and lag >= 0:
                    lags.append(lag)

    pages = [m.page_count for m in pdf_metrics]
    sizes_mb = [m.size_bytes / (1024 * 1024) for m in pdf_metrics]
    scanned_count = sum(1 for m in pdf_metrics if m.is_scanned)
    pii_count = sum(1 for m in pdf_metrics if (m.pii_email_hits + m.pii_phone_hits) > 0)
    pdf_count = len(pdf_metrics)

    return ProbeSummary(
        pool_sites_scanned=total_sites,
        sites_with_valid_siret=valid_sirets,
        siret_fill_rate_pct=fill_rate,
        act_type_counts=act_counts,
        lag_sample_count=len(lags),
        lag_mean_days=round(statistics.mean(lags), 1) if lags else None,
        lag_median_days=round(statistics.median(lags), 1) if lags else None,
        pdf_count=pdf_count,
        pdf_mean_pages=round(statistics.mean(pages), 2) if pages else None,
        pdf_median_pages=round(statistics.median(pages), 2) if pages else None,
        pdf_mean_mb=round(statistics.mean(sizes_mb), 3) if sizes_mb else None,
        pdf_median_mb=round(statistics.median(sizes_mb), 3) if sizes_mb else None,
        pdf_scanned_count=scanned_count,
        pdf_scanned_pct=round((scanned_count / pdf_count) * 100.0, 2) if pdf_count else None,
        pdf_pii_present_count=pii_count,
        pdf_pii_present_pct=round((pii_count / pdf_count) * 100.0, 2) if pdf_count else None,
    )


def _build_manifest_entry(
    sector_name: str,
    site: dict[str, Any],
    doc: SelectedDocument,
    dinum: dict[str, Any] | None,
    metrics: PdfMetrics,
) -> dict[str, Any]:
    """Assemble one normalized manifest entry consumed by extract_sample.py."""
    siret_raw = str(site.get("siret") or "").strip()
    siret = siret_raw if _SIRET_RE.match(siret_raw) else None
    siren = (dinum or {}).get("siren") or (siret[:9] if siret else None)
    rubriques = sorted(
        {
            str(r.get("numeroRubrique")).strip()
            for r in (site.get("rubriques") or [])
            if r.get("numeroRubrique")
        }
    )
    insee = str(site.get("codeInsee") or "") or None
    department = insee[:2] if insee and len(insee) >= 2 else None
    date_maj = parse_georisques_date(site.get("date_maj"))

    return {
        "sector": sector_name,
        "site_id": str(site.get("codeAIOT") or ""),
        "siret": siret,
        "siren": siren,
        "establishment_name": str(site.get("raisonSociale") or ""),
        "location": {
            "address": site.get("adresse1"),
            "postal_code": site.get("codePostal"),
            "municipality": site.get("commune"),
            "insee_code": insee,
            "department": department,
            "latitude": site.get("latitude"),
            "longitude": site.get("longitude"),
        },
        "classification": {
            "regime": _normalize_regime(site.get("regime")),
            "seveso_status": _normalize_seveso(site.get("statutSeveso")),
            "is_ied": bool(site.get("ied")),
            "rubriques": rubriques,
        },
        "georisques_date_maj": date_maj,
        "dinum_enrichment": dinum,
        "selected_document": asdict(doc),
        "pdf_metrics": asdict(metrics),
    }


def _collect_sector_pool(
    sector: SectorSpec,
    debut_inspection: str,
    pages_per_rubrique: int,
    page_size: int,
    delay_seconds: float,
) -> list[dict[str, Any]]:
    """Fetch a deduplicated pool of sites for one sector from Georisques v1."""
    seen_aiot: set[str] = set()
    pool: list[dict[str, Any]] = []
    for rubrique in sector.rubriques:
        for page_num in range(1, pages_per_rubrique + 1):
            payload = fetch_georisques_page(
                nomenclature=rubrique,
                debut_inspection=debut_inspection,
                page=page_num,
                page_size=page_size,
            )
            rows = payload.get("data") or []
            if not rows:
                break
            for site in rows:
                aiot = str(site.get("codeAIOT") or "")
                if aiot and aiot not in seen_aiot:
                    seen_aiot.add(aiot)
                    pool.append(site)
            total_pages = int(payload.get("total_pages") or 0)
            time.sleep(delay_seconds)
            if page_num >= total_pages:
                break
    return pool


def _rank_sector_candidates(
    sector_sites: list[dict[str, Any]],
    global_seen_aiot: set[str],
    min_year: int = 2025,
    only_enforcement: bool = False,
) -> list[tuple[dict[str, Any], SelectedDocument]]:
    """Rank sector sites so 2025+ APMD and sanction PDFs are selected first."""
    scored: list[tuple[tuple[int, int, str], dict[str, Any], SelectedDocument]] = []
    for site in sector_sites:
        aiot = str(site.get("codeAIOT") or "")
        if not aiot or aiot in global_seen_aiot:
            continue
        doc = select_priority_document(site, min_year=min_year, only_enforcement=only_enforcement)
        if doc is None:
            continue
        year = int(doc.act_date[:4]) if doc.act_date and len(doc.act_date) >= 4 else 0
        recent_bucket = 0 if year >= min_year else 1
        priority = _ACT_PRIORITY.get(doc.act_type, 99)
        date_str = doc.act_date or "0000-00-00"
        inv_date = "".join(str(9 - int(c)) if c.isdigit() else c for c in date_str)
        scored.append(((recent_bucket, priority, inv_date), site, doc))
    scored.sort(key=lambda item: item[0])
    return [(site, doc) for _, site, doc in scored]


def run_probe(
    output_dir: Path,
    debut_inspection: str = "2025-01-01",
    pages_per_rubrique: int = 3,
    page_size: int = 10,
    delay_seconds: float = 0.35,
    target_counts: tuple[int, ...] | None = None,
    only_enforcement: bool = False,
    manifest_name: str = "manifest_30.json",
    metrics_name: str = "probe_metrics.json",
) -> ProbeSummary:
    """Execute the full Georisques v1 probe, enrichment, and PDF inspection.

    Args:
        output_dir: Gitignored directory (e.g., data/01-vigilsite-icpe).
        debut_inspection: Minimum inspection date filter (YYYY-MM-DD).
        pages_per_rubrique: Pages fetched per rubrique to build the pool.
        page_size: Records requested per API page.
        delay_seconds: Delay between HTTP calls (keeps throughput < 3 req/s).
        target_counts: Optional per-sector targets overriding DEFAULT_SECTORS.
        only_enforcement: Restrict selected PDFs to APMD and sanction orders.
        manifest_name: Output manifest JSON filename inside output_dir.
        metrics_name: Output metrics JSON filename inside output_dir.

    Returns:
        Aggregated ProbeSummary written to metrics_name.
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    pdf_dir = output_dir / "pdfs"

    counts = target_counts or tuple(s.target_count for s in DEFAULT_SECTORS)
    sectors = tuple(
        SectorSpec(name=spec.name, rubriques=spec.rubriques, target_count=count)
        for spec, count in zip(DEFAULT_SECTORS, counts, strict=True)
    )

    all_pool_by_aiot: dict[str, dict[str, Any]] = {}
    sector_pools: dict[str, list[dict[str, Any]]] = {}
    for sector in sectors:
        # Single-rubrique sectors (like 1510) fetch 3x pages so their pool
        # holds enough recent APMD candidates without starving the quota.
        rubrique_pages = (
            pages_per_rubrique * 3 if len(sector.rubriques) == 1 else pages_per_rubrique
        )
        sites = _collect_sector_pool(
            sector=sector,
            debut_inspection=debut_inspection,
            pages_per_rubrique=rubrique_pages,
            page_size=page_size,
            delay_seconds=delay_seconds,
        )
        sector_pools[sector.name] = sites
        for site in sites:
            aiot = str(site.get("codeAIOT") or "")
            if aiot:
                all_pool_by_aiot[aiot] = site

    manifest: list[dict[str, Any]] = []
    pdf_metrics_list: list[PdfMetrics] = []
    selected_aiots: set[str] = set()
    download_errors: list[dict[str, str]] = []

    for sector in sectors:
        ranked = _rank_sector_candidates(
            sector_pools[sector.name],
            selected_aiots,
            only_enforcement=only_enforcement,
        )
        collected = 0
        for site, doc in ranked:
            if collected >= sector.target_count:
                break
            aiot = str(site.get("codeAIOT") or "")
            stem = f"{sector.name}_{aiot}_{doc.identifiant}"
            try:
                pdf_path = download_pdf(doc.url, pdf_dir, stem, overwrite=False)
                metrics = inspect_pdf(pdf_path)
            except (UpstreamApiError, PdfInspectionError) as exc:
                download_errors.append(
                    {"site_id": aiot, "doc_id": doc.identifiant, "error": str(exc)}
                )
                time.sleep(delay_seconds)
                continue

            dinum: dict[str, Any] | None = None
            try:
                dinum = enrich_siret(site.get("siret"))
            except UpstreamApiError:
                dinum = None

            selected_aiots.add(aiot)
            pdf_metrics_list.append(metrics)
            manifest.append(_build_manifest_entry(sector.name, site, doc, dinum, metrics))
            collected += 1
            time.sleep(delay_seconds)

    summary = compute_probe_summary(list(all_pool_by_aiot.values()), pdf_metrics_list)
    metrics_payload = {
        "summary": summary.to_dict(),
        "sector_pool_sizes": {name: len(sites) for name, sites in sector_pools.items()},
        "selected_by_sector": {
            s.name: sum(1 for item in manifest if item["sector"] == s.name) for s in sectors
        },
        "selected_act_types": _count_manifest_act_types(manifest),
        "download_errors_count": len(download_errors),
        "download_errors": download_errors[:20],
    }

    (output_dir / metrics_name).write_text(
        json.dumps(metrics_payload, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    (output_dir / manifest_name).write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    return summary


def _collect_region_candidates(
    region_code: str,
    region_slug: str,
    quota: int,
    selected_aiots: set[str],
    debut_inspection: str,
    pages_per_region: int,
    page_size: int,
    delay_seconds: float,
    only_enforcement: bool,
) -> tuple[list[dict[str, Any]], list[tuple[str, dict[str, Any], SelectedDocument]]]:
    """Lazily page one INSEE region until enough valid 2025+ enforcement sites are found."""
    pool_sites: list[dict[str, Any]] = []
    candidates: list[tuple[tuple[int, int, str], str, dict[str, Any], SelectedDocument]] = []
    seen_local: set[str] = set()
    # Stop early once we have a comfortable buffer of valid-SIRET metropolitan candidates.
    target_buffer = quota + 6

    for page_num in range(1, pages_per_region + 1):
        payload = fetch_georisques_region_page(
            region=region_code,
            debut_inspection=debut_inspection,
            page=page_num,
            page_size=page_size,
        )
        rows = payload.get("data") or []
        if not rows:
            break
        for site in rows:
            aiot = str(site.get("codeAIOT") or "")
            if not aiot or aiot in seen_local:
                continue
            seen_local.add(aiot)
            pool_sites.append(site)
            if aiot in selected_aiots:
                continue
            if not is_metropolitan_coords(site.get("latitude"), site.get("longitude")):
                continue
            doc = select_priority_document(
                site,
                min_year=2025,
                only_enforcement=only_enforcement,
                strict_min_year=True,
            )
            if doc is None:
                continue
            siret_raw = str(site.get("siret") or "").strip()
            has_valid_siret = 0 if _SIRET_RE.match(siret_raw) else 1
            priority = _ACT_PRIORITY.get(doc.act_type, 99)
            date_str = doc.act_date or "0000-00-00"
            inv_date = "".join(str(9 - int(c)) if c.isdigit() else c for c in date_str)
            candidates.append(((has_valid_siret, priority, inv_date), region_slug, site, doc))

        total_pages = int(payload.get("total_pages") or 0)
        time.sleep(delay_seconds)
        valid_siret_hits = sum(1 for item in candidates if item[0][0] == 0)
        if valid_siret_hits >= target_buffer or page_num >= total_pages:
            break

    candidates.sort(key=lambda item: item[0])
    return pool_sites, [(slug, site, doc) for _, slug, site, doc in candidates]


def run_nationwide_probe(
    output_dir: Path,
    total_target: int = 250,
    seed_manifest_path: Path | None = None,
    debut_inspection: str = "2025-01-01",
    pages_per_region: int = 25,
    page_size: int = 10,
    delay_seconds: float = 0.22,
    only_enforcement: bool = True,
    manifest_name: str = "manifest_250.json",
    metrics_name: str = "probe_metrics_250.json",
) -> ProbeSummary:
    """Collect a balanced nationwide Metropolitan France manifest across all 13 regions.

    Preserves any existing seed manifest records first, then fills remaining capacity
    evenly across all 13 metropolitan INSEE regions with strict 2025+ enforcement PDFs.

    Args:
        output_dir: Gitignored output directory for PDFs, manifest, and metrics.
        total_target: Desired total manifest entries including seed entries.
        seed_manifest_path: Optional prior manifest JSON whose entries are kept intact.
        debut_inspection: Minimum inspection date filter (YYYY-MM-DD).
        pages_per_region: Maximum API pages fetched per INSEE region.
        page_size: Establishments requested per Georisques API page.
        delay_seconds: Polite pause between HTTP requests.
        only_enforcement: Restrict selection strictly to APMD and sanction orders.
        manifest_name: Output manifest JSON filename inside output_dir.
        metrics_name: Output metrics JSON filename inside output_dir.

    Returns:
        Aggregated ProbeSummary written to metrics_name.
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    pdf_dir = output_dir / "pdfs"

    manifest: list[dict[str, Any]] = []
    pdf_metrics_list: list[PdfMetrics] = []
    selected_aiots: set[str] = set()
    download_errors: list[dict[str, str]] = []

    if seed_manifest_path and seed_manifest_path.is_file():
        seed_entries: list[dict[str, Any]] = json.loads(
            seed_manifest_path.read_text(encoding="utf-8")
        )
        for entry in seed_entries:
            aiot = str(entry.get("site_id") or "")
            if not aiot or aiot in selected_aiots:
                continue
            selected_aiots.add(aiot)
            manifest.append(entry)
            raw_metrics = entry.get("pdf_metrics")
            if isinstance(raw_metrics, dict):
                pdf_metrics_list.append(PdfMetrics(**raw_metrics))

    needed = max(0, total_target - len(manifest))
    quotas = compute_region_quotas(needed)
    all_pool_by_aiot: dict[str, dict[str, Any]] = {}
    region_pool_sizes: dict[str, int] = {}
    spillover: list[tuple[str, dict[str, Any], SelectedDocument]] = []

    def try_materialize(sector_slug: str, site: dict[str, Any], doc: SelectedDocument) -> bool:
        aiot = str(site.get("codeAIOT") or "")
        if not aiot or aiot in selected_aiots:
            return False
        stem = f"{sector_slug}_{aiot}_{doc.identifiant}"
        try:
            pdf_path = download_pdf(doc.url, pdf_dir, stem, overwrite=False)
            metrics = inspect_pdf(pdf_path)
        except (UpstreamApiError, PdfInspectionError) as exc:
            download_errors.append({"site_id": aiot, "doc_id": doc.identifiant, "error": str(exc)})
            time.sleep(delay_seconds)
            return False

        # Skip oversized scans that would exceed Gemini inline upload limits.
        if metrics.size_bytes > MAX_SANDBOX_PDF_BYTES:
            download_errors.append(
                {
                    "site_id": aiot,
                    "doc_id": doc.identifiant,
                    "error": f"PDF size {metrics.size_bytes} exceeds sandbox inline cap",
                }
            )
            return False

        dinum: dict[str, Any] | None = None
        try:
            dinum = enrich_siret(site.get("siret"))
        except UpstreamApiError:
            dinum = None

        selected_aiots.add(aiot)
        pdf_metrics_list.append(metrics)
        manifest.append(_build_manifest_entry(sector_slug, site, doc, dinum, metrics))
        time.sleep(delay_seconds)
        return True

    for region_code, region_slug in METROPOLITAN_FRANCE_REGIONS:
        quota = quotas.get(region_code, 0)
        if quota <= 0 or len(manifest) >= total_target:
            continue
        pool_sites, ranked = _collect_region_candidates(
            region_code=region_code,
            region_slug=region_slug,
            quota=quota,
            selected_aiots=selected_aiots,
            debut_inspection=debut_inspection,
            pages_per_region=pages_per_region,
            page_size=page_size,
            delay_seconds=delay_seconds,
            only_enforcement=only_enforcement,
        )
        region_pool_sizes[region_slug] = len(pool_sites)
        for site in pool_sites:
            aiot = str(site.get("codeAIOT") or "")
            if aiot:
                all_pool_by_aiot[aiot] = site

        collected = 0
        for idx, (slug, site, doc) in enumerate(ranked):
            if collected >= quota or len(manifest) >= total_target:
                spillover.extend(ranked[idx:])
                break
            if try_materialize(slug, site, doc):
                collected += 1
        print(
            f"[{region_slug}] pool={len(pool_sites)} collected={collected}/{quota} "
            f"(total={len(manifest)}/{total_target})",
            flush=True,
        )

    # Spillover fill if any small region (e.g., Corsica) yielded fewer acts than its quota.
    for slug, site, doc in spillover:
        if len(manifest) >= total_target:
            break
        try_materialize(slug, site, doc)

    summary = compute_probe_summary(list(all_pool_by_aiot.values()), pdf_metrics_list)
    selected_by_sector: dict[str, int] = {}
    for item in manifest:
        sec = str(item.get("sector") or "unknown")
        selected_by_sector[sec] = selected_by_sector.get(sec, 0) + 1

    metrics_payload = {
        "summary": summary.to_dict(),
        "region_pool_sizes": region_pool_sizes,
        "selected_by_sector": selected_by_sector,
        "selected_act_types": _count_manifest_act_types(manifest),
        "download_errors_count": len(download_errors),
        "download_errors": download_errors[:25],
    }

    (output_dir / metrics_name).write_text(
        json.dumps(metrics_payload, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    (output_dir / manifest_name).write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    return summary


def _count_manifest_act_types(manifest: list[dict[str, Any]]) -> dict[str, int]:
    """Count selected document act types across the final 30-site manifest."""
    counts: dict[str, int] = {}
    for item in manifest:
        act_type = str(item["selected_document"]["act_type"])
        counts[act_type] = counts.get(act_type, 0) + 1
    return counts


def _parse_args() -> argparse.Namespace:
    """Parse CLI arguments for the probe script."""
    parser = argparse.ArgumentParser(
        description="Probe API Georisques v1 and inspect 30 ICPE PDFs."
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("data/01-vigilsite-icpe"),
        help="Gitignored output directory for PDFs, manifest, and metrics.",
    )
    parser.add_argument(
        "--debut-inspection",
        default="2025-01-01",
        help="Minimum inspection date filter (YYYY-MM-DD).",
    )
    parser.add_argument(
        "--pages-per-rubrique",
        type=int,
        default=3,
        help="Number of Georisques API pages fetched per rubrique.",
    )
    parser.add_argument(
        "--page-size",
        type=int,
        default=10,
        help="Establishments requested per Georisques API page.",
    )
    parser.add_argument(
        "--target-counts",
        default="10,10,10",
        help="Comma-separated per-sector target counts (logistics,waste,chemicals_agro).",
    )
    parser.add_argument(
        "--only-enforcement",
        action="store_true",
        help="Restrict selection strictly to APMD and sanction orders.",
    )
    parser.add_argument(
        "--manifest-name",
        default="manifest_30.json",
        help="Manifest output filename inside --output-dir.",
    )
    parser.add_argument(
        "--metrics-name",
        default="probe_metrics.json",
        help="Metrics output filename inside --output-dir.",
    )
    parser.add_argument(
        "--nationwide-target",
        type=int,
        default=None,
        help="When set, collect a nationwide 13-region manifest up to this total count.",
    )
    parser.add_argument(
        "--seed-manifest",
        type=Path,
        default=None,
        help="Optional prior manifest JSON to preserve before collecting nationwide entries.",
    )
    return parser.parse_args()


def main() -> None:
    """CLI entrypoint."""
    args = _parse_args()
    if args.nationwide_target is not None:
        summary = run_nationwide_probe(
            output_dir=args.output_dir,
            total_target=args.nationwide_target,
            seed_manifest_path=args.seed_manifest,
            debut_inspection=args.debut_inspection,
            pages_per_region=args.pages_per_rubrique,
            page_size=args.page_size,
            only_enforcement=args.only_enforcement,
            manifest_name=args.manifest_name,
            metrics_name=args.metrics_name,
        )
    else:
        counts = parse_target_counts(args.target_counts, expected_len=len(DEFAULT_SECTORS))
        summary = run_probe(
            output_dir=args.output_dir,
            debut_inspection=args.debut_inspection,
            pages_per_rubrique=args.pages_per_rubrique,
            page_size=args.page_size,
            target_counts=counts,
            only_enforcement=args.only_enforcement,
            manifest_name=args.manifest_name,
            metrics_name=args.metrics_name,
        )
    print(json.dumps(summary.to_dict(), indent=2))


if __name__ == "__main__":
    main()
